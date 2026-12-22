//! Standalone blind-edge tunnel engine implementing [`crate::contract::TunzipService`].
//!
//! Coordinates the local Ed25519 identity (`mesh.key` + `engine.key`), P-256 certificate store,
//! `iroh` edge client state machine, PROXY v2 + `tokio-rustls` visitor pipeline, local reverse
//! proxy / static dir / gate, and share expiry reaper.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use share_proto::{
    CsrQuery, EdgePins, ErrorCode, Event, Info, InterstitialRule, KillReason, NameInfo, NameKind,
    NameState, PublicKey, RoutesPut, ShareEdgeTicket, Welcome,
};
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::contract::{
    CertState, CoreEvent, EdgeState, NameAvailability, NameRecord, NameReleaseResult,
    NameTransferResult, ProgressSink, QueueInfo, ShareRecord, ShareSpec, ShareState, ShareTarget,
    StatusSnapshot, Target, TermsInfo, TunzipError, TunzipService,
};
use crate::edge::{
    Attachment, Client, Control, CsrAnswer, EdgeDialer, EdgeError, IrohDialer, SelfHolder, Stream,
    Timing,
};
use crate::files;
use crate::gate::{Gate, Operator};
#[cfg(feature = "password-gate")]
use crate::gate::{generate_password, hash_password};
use crate::keys::{CertStore, Identity, LocalNameKey, name_key};
use crate::proxy::Proxy;
use crate::routes::{Access, Mount, Table, normalize_host};
#[cfg(all(feature = "process-guard", feature = "yaml-config"))]
use crate::sources::pin_root;
use crate::sources::{DirPin, PortGuard};
use crate::state::LocalState;
use crate::visitor::{self, Certs};

/// Tunable options for [`TunzipCore::with_options`] (primarily used for tests).
pub struct CoreOptions {
    /// Custom edge dialer (defaults to [`IrohDialer`]).
    pub dialer: Option<Arc<dyn EdgeDialer>>,
    /// Custom port guard (defaults to [`PortGuard::default`]).
    pub port_guard: Option<PortGuard>,
    /// Custom edge client timings (defaults to [`Timing::default`]).
    pub timing: Timing,
    /// Timeout waiting for edge attach when a service call needs the tunnel.
    pub attach_timeout: Duration,
    /// Timeout waiting for ACME certificate issuance.
    pub cert_timeout: Duration,
}

impl Default for CoreOptions {
    fn default() -> Self {
        Self {
            dialer: None,
            port_guard: None,
            timing: Timing::default(),
            attach_timeout: Duration::from_secs(30),
            cert_timeout: Duration::from_secs(300),
        }
    }
}

struct ShareEntry {
    record: ShareRecord,
    live_ms: u64,
    #[allow(dead_code)]
    dir_pin: Option<DirPin>,
}

struct EngineState {
    config: Config,
    #[cfg_attr(not(feature = "yaml-config"), allow(dead_code))]
    config_path: Option<PathBuf>,
    local_state: LocalState,
    edge_state: EdgeState,
    last_error: Option<String>,
    control: Option<Control>,
    info: Option<Info>,
    welcome: Option<Welcome>,
    names: Vec<NameInfo>,
    shares: HashMap<String, ShareEntry>,
    pending_keys: HashMap<String, LocalNameKey>,
}

struct Shared {
    identity: Identity,
    data_dir: PathBuf,
    certs_store: CertStore,
    certs: Arc<Certs>,
    table: Arc<Table>,
    gate: Arc<Gate>,
    proxy: Arc<Proxy>,
    tls: tokio_rustls::TlsAcceptor,
    ports: PortGuard,
    events: broadcast::Sender<CoreEvent>,
    state: Mutex<EngineState>,
    state_tx: watch::Sender<(EdgeState, u64)>,
    welcome_tx: watch::Sender<u64>,
    terms_tx: watch::Sender<Option<String>>,
    need_tx: watch::Sender<bool>,
    attach_timeout: Duration,
    cert_timeout: Duration,
}

impl Shared {
    fn domain(&self, st: &EngineState) -> String {
        st.welcome
            .as_ref()
            .map(|w| w.domain.clone())
            .or_else(|| st.info.as_ref().map(|i| i.domain.clone()))
            .unwrap_or_else(|| "tun.zip".to_owned())
    }

    fn primary_name<'a>(&self, st: &'a EngineState) -> Option<&'a str> {
        st.local_state
            .primary_name
            .as_deref()
            .or(st.config.default_name.as_deref())
    }

    fn to_name_record(&self, st: &EngineState, n: &NameInfo) -> NameRecord {
        let domain = self.domain(st);
        let primary = self.primary_name(st).is_some_and(|p| p == n.name);
        NameRecord {
            name: n.name.clone(),
            fqdn: format!("{}.{domain}", n.name),
            kind: n.kind.into(),
            primary,
            cert_state: n.state.into(),
            ca: n.ca.clone(),
            not_after_ms: n.not_after,
            queue: n.queue.map(QueueInfo::from),
            transfer_to: n.transfer_to.map(|k| k.to_string()),
            transfer_until_ms: n.transfer_until_ms,
        }
    }

    fn name_records(&self, st: &EngineState) -> Vec<NameRecord> {
        let mut records: Vec<NameRecord> = st
            .names
            .iter()
            .map(|n| self.to_name_record(st, n))
            .collect();
        if !records.iter().any(|r| r.primary)
            && let Some(first) = records
                .iter_mut()
                .find(|r| !matches!(r.cert_state, CertState::Released | CertState::Banned))
        {
            first.primary = true;
        }
        records
    }

    fn share_records_redacted(&self, st: &EngineState) -> Vec<ShareRecord> {
        let mut out: Vec<ShareRecord> = st
            .shares
            .values()
            .map(|e| {
                let mut r = e.record.clone();
                r.password = None;
                r
            })
            .collect();
        out.sort_by_key(|r| r.created_ms);
        out
    }

    fn build_routes_put(&self, st: &EngineState) -> RoutesPut {
        let hosts = self.table.hosts();
        let mut published_ms = BTreeMap::new();
        for entry in st.shares.values() {
            let h = normalize_host(&entry.record.host);
            published_ms
                .entry(h)
                .and_modify(|t: &mut u64| *t = (*t).max(entry.live_ms))
                .or_insert(entry.live_ms);
        }
        RoutesPut {
            hosts,
            published_ms,
        }
    }

    fn persist_state_locked(&self, st: &mut EngineState) {
        st.local_state.shares = self.share_records_redacted(st);
        if let Err(e) = st.local_state.save(&self.data_dir) {
            tracing::warn!("failed to persist state.json: {e:#}");
        }
    }

    fn map_edge_err(&self, err: EdgeError) -> TunzipError {
        if err.code() == Some(ErrorCode::TermsRequired) {
            let st = self.state.lock();
            if let Some(ref info) = st.info {
                return TunzipError::EdgeCode {
                    code: ErrorCode::TermsRequired,
                    message: format!(
                        "terms acceptance required (rev {}): {}",
                        info.terms_rev, info.terms_url
                    ),
                    retry_after_s: None,
                    reclaim_after_ms: None,
                    reason: None,
                };
            }
        }
        err.into()
    }

    fn install_cert_for_name(
        &self,
        domain: &str,
        name: &str,
        chain_pem: &str,
        not_after: u64,
    ) -> anyhow::Result<()> {
        let pending = self.state.lock().pending_keys.get(name).cloned();
        let fqdn = format!("{name}.{domain}");

        // Prefer a pending rotation key if the issued chain matches it; otherwise fall back to disk.
        let matched_pending = if let Some(ref pk) = pending {
            self.certs.install(&fqdn, chain_pem, &pk.key_pem).is_ok()
        } else {
            false
        };

        if matched_pending {
            if let Some(pk) = self.state.lock().pending_keys.remove(name) {
                self.certs_store
                    .save_key(domain, name, &pk.key_pem, &pk.csr_der)?;
            }
            self.certs_store.save_chain(domain, name, chain_pem)?;
        } else {
            let stored = self
                .certs_store
                .load_key(domain, name)?
                .ok_or_else(|| anyhow::anyhow!("no local private key for {fqdn}"))?;
            self.certs.install(&fqdn, chain_pem, &stored.key_pem)?;
            self.certs_store.save_chain(domain, name, chain_pem)?;
        }

        let updated = {
            let mut st = self.state.lock();
            let cloned = st.names.iter_mut().find(|n| n.name == name).map(|info| {
                info.state = NameState::Valid;
                info.not_after = Some(not_after);
                info.queue = None;
                info.clone()
            });
            cloned.map(|info| self.to_name_record(&st, &info))
        };

        if let Some(rec) = updated {
            let _ = self.events.send(CoreEvent::NameUpdated { name: rec });
        }
        let _ = self.events.send(CoreEvent::CertReady {
            name: name.to_owned(),
            not_after_ms: not_after,
        });
        Ok(())
    }

    async fn ensure_attached(&self) -> Result<Control, TunzipError> {
        {
            let st = self.state.lock();
            if matches!(st.edge_state, EdgeState::Attached | EdgeState::Standby)
                && let Some(ref c) = st.control
                && !c.is_closed()
            {
                return Ok(c.clone());
            }
        }
        let _ = self.need_tx.send(true);
        let mut rx = self.state_tx.subscribe();
        let deadline = tokio::time::Instant::now() + self.attach_timeout;
        loop {
            {
                let st = self.state.lock();
                if matches!(st.edge_state, EdgeState::Attached | EdgeState::Standby)
                    && let Some(ref c) = st.control
                    && !c.is_closed()
                {
                    return Ok(c.clone());
                }
                if st.edge_state == EdgeState::Error {
                    let msg = st
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "edge connection error".into());
                    return Err(TunzipError::Edge(msg));
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(TunzipError::Edge("timed out connecting to edge".into()));
            }
            let remaining = deadline - now;
            match tokio::time::timeout(remaining, rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(TunzipError::Edge("engine shutting down".into())),
                Err(_) => return Err(TunzipError::Edge("timed out connecting to edge".into())),
            }
        }
    }

    async fn ensure_name_cert(
        &self,
        control: &Control,
        name: &str,
        rotate: bool,
        compromised: bool,
        progress: &ProgressSink,
    ) -> Result<(), TunzipError> {
        let domain = {
            let st = self.state.lock();
            self.domain(&st)
        };
        let fqdn = format!("{name}.{domain}");

        // Fast path when not rotating: if a valid cert matching local key is already installed, use it.
        if !rotate && self.certs.lookup(&fqdn).is_some() {
            let is_valid = {
                let st = self.state.lock();
                st.names
                    .iter()
                    .any(|n| n.name == name && n.state == NameState::Valid)
            };
            if is_valid {
                return Ok(());
            }
        }

        // If edge already has a valid cert and we have the matching local key, try fetching it first.
        if !rotate
            && self
                .certs_store
                .load_key(&domain, name)
                .ok()
                .flatten()
                .is_some()
            && let Ok(chain) = control.cert(name).await
            && self
                .install_cert_for_name(&domain, name, &chain.chain_pem, chain.not_after)
                .is_ok()
        {
            progress.report(
                "cert",
                format!("installed existing certificate for {fqdn}"),
                None,
                None,
            );
            return Ok(());
        }

        progress.report(
            "csr",
            format!("generating local P-256 key and CSR for {fqdn}"),
            None,
            None,
        );
        let csr_der = if rotate {
            let (key_pem, csr_der) =
                name_key(name, &domain).map_err(|e| TunzipError::Edge(e.to_string()))?;
            self.state.lock().pending_keys.insert(
                name.to_owned(),
                LocalNameKey {
                    key_pem,
                    csr_der: csr_der.clone(),
                },
            );
            csr_der
        } else {
            let nk = self
                .certs_store
                .ensure_key(&domain, name)
                .map_err(|e| TunzipError::Edge(e.to_string()))?;
            nk.csr_der
        };

        // Subscribe before submitting CSR so we never miss a fast SSE `cert` event.
        let mut ev_rx = self.events.subscribe();

        let query = CsrQuery {
            rotate,
            compromised,
        };
        let answer = control.csr(name, csr_der, query).await.map_err(|e| {
            if rotate {
                self.state.lock().pending_keys.remove(name);
            }
            self.map_edge_err(e)
        })?;

        match answer {
            CsrAnswer::Issued(chain) => {
                self.install_cert_for_name(&domain, name, &chain.chain_pem, chain.not_after)
                    .map_err(|e| TunzipError::Edge(e.to_string()))?;
                progress.report("cert", format!("certificate issued for {fqdn}"), None, None);
                Ok(())
            }
            CsrAnswer::Pending(pending) => {
                {
                    let mut st = self.state.lock();
                    if let Some(info) = st.names.iter_mut().find(|n| n.name == name) {
                        info.state = if pending.queue_pos.is_some() {
                            NameState::Queued
                        } else {
                            NameState::Slotted
                        };
                        info.queue = pending.queue_pos.map(|position| share_proto::QueuePos {
                            position,
                            eta_s: pending.eta_s,
                        });
                    }
                }
                let msg = match pending.queue_pos {
                    Some(pos) => format!(
                        "certificate queued for {fqdn} (position {pos}, eta {}s)",
                        pending.eta_s
                    ),
                    None => format!(
                        "ordering TLS certificate for {fqdn} (eta {}s)",
                        pending.eta_s
                    ),
                };
                progress.report("queue", msg, None, None);

                let deadline = tokio::time::Instant::now() + self.cert_timeout;
                loop {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        if rotate {
                            self.state.lock().pending_keys.remove(name);
                        }
                        return Err(TunzipError::Edge(format!(
                            "timed out waiting for TLS certificate for {fqdn}"
                        )));
                    }
                    match tokio::time::timeout(deadline - now, ev_rx.recv()).await {
                        Ok(Ok(CoreEvent::CertReady { name: n, .. })) if n == name => {
                            progress.report(
                                "cert",
                                format!("certificate installed for {fqdn}"),
                                None,
                                None,
                            );
                            return Ok(());
                        }
                        Ok(Ok(CoreEvent::CertQueued {
                            name: n,
                            position,
                            eta_s,
                        })) if n == name => {
                            progress.report(
                                "queue",
                                format!(
                                    "certificate queued for {fqdn} (position {position}, eta {eta_s}s)"
                                ),
                                None,
                                None,
                            );
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                            // Check if cert arrived while lagged.
                            if let Ok(chain) = control.cert(name).await
                                && self
                                    .install_cert_for_name(
                                        &domain,
                                        name,
                                        &chain.chain_pem,
                                        chain.not_after,
                                    )
                                    .is_ok()
                            {
                                return Ok(());
                            }
                        }
                        Ok(Err(broadcast::error::RecvError::Closed)) => {
                            return Err(TunzipError::Edge("engine closed".into()));
                        }
                        Err(_) => {
                            if rotate {
                                self.state.lock().pending_keys.remove(name);
                            }
                            return Err(TunzipError::Edge(format!(
                                "timed out waiting for TLS certificate for {fqdn}"
                            )));
                        }
                    }
                }
            }
        }
    }
}

struct CoreAttachment {
    shared: Arc<Shared>,
}

#[async_trait]
impl Attachment for CoreAttachment {
    async fn routes(&self) -> RoutesPut {
        let st = self.shared.state.lock();
        self.shared.build_routes_put(&st)
    }

    async fn welcome(&self, control: &Control, info: &Info, welcome: &Welcome, _standby: bool) {
        self.shared.gate.set_operator(Operator {
            name: welcome.domain.clone(),
            abuse_url: welcome.abuse_url.clone(),
        });

        let to_fetch: Vec<String>;
        let stopped_by_stop_all: Vec<(String, String)>;
        {
            let mut st = self.shared.state.lock();
            st.control = Some(control.clone());
            st.info = Some(info.clone());
            st.welcome = Some(welcome.clone());
            st.names = welcome.names.clone();
            st.last_error = None;

            // Honor `stop_all_ms`: drop any local share created at or before `stop_all_ms`.
            stopped_by_stop_all = if let Some(stop_ms) = welcome.stop_all_ms {
                let ids: Vec<(String, String)> = st
                    .shares
                    .values()
                    .filter(|e| e.live_ms <= stop_ms)
                    .map(|e| (e.record.id.clone(), e.record.host.clone()))
                    .collect();
                for (id, _) in &ids {
                    st.shares.remove(id);
                    self.shared.table.remove(id);
                    self.shared.gate.set_password(id, None);
                }
                ids
            } else {
                Vec::new()
            };

            // Collect valid names whose cert we should load from disk or fetch from edge.
            to_fetch = welcome
                .names
                .iter()
                .filter(|n| n.state == NameState::Valid)
                .map(|n| n.name.clone())
                .collect();

            // Keep terms watch synced if config already accepted this edge's rev.
            let edge_id_str = info.edge_id.to_string();
            if let Some(accepted) = st.config.accepted_terms.get(&edge_id_str).cloned()
                && *self.shared.terms_tx.borrow() != Some(accepted.clone())
            {
                let _ = self.shared.terms_tx.send(Some(accepted));
            }
        }

        for (id, host) in stopped_by_stop_all {
            let _ = self.shared.events.send(CoreEvent::ShareStopped {
                id,
                host,
                reason: Some("stop_all".into()),
            });
        }

        // Load cached chains from disk or fetch missing ones from the edge.
        let domain = welcome.domain.clone();
        for name in to_fetch {
            let fqdn = format!("{name}.{domain}");
            if self.shared.certs.lookup(&fqdn).is_some() {
                continue;
            }
            if let Ok(Some(nk)) = self.shared.certs_store.load_key(&domain, &name) {
                let mut installed = false;
                if let Ok(Some(chain_pem)) = self.shared.certs_store.load_chain(&domain, &name)
                    && self
                        .shared
                        .certs
                        .install(&fqdn, &chain_pem, &nk.key_pem)
                        .is_ok()
                {
                    installed = true;
                }
                if !installed
                    && let Ok(chain) = control.cert(&name).await
                    && let Err(e) = self.shared.install_cert_for_name(
                        &domain,
                        &name,
                        &chain.chain_pem,
                        chain.not_after,
                    )
                {
                    tracing::warn!("failed to install cert for {fqdn}: {e:#}");
                }
            }
        }

        let seq = *self.shared.welcome_tx.borrow() + 1;
        let _ = self.shared.welcome_tx.send(seq);
    }

    async fn pins_updated(&self, pins: EdgePins) {
        let mut st = self.shared.state.lock();
        st.local_state.pins = Some(pins);
        self.shared.persist_state_locked(&mut st);
    }

    async fn event(&self, control: &Control, event: Event) {
        match event {
            Event::Cert(c) => {
                let domain = {
                    let st = self.shared.state.lock();
                    self.shared.domain(&st)
                };
                match control.cert(&c.name).await {
                    Ok(chain) => {
                        if let Err(e) = self.shared.install_cert_for_name(
                            &domain,
                            &c.name,
                            &chain.chain_pem,
                            chain.not_after,
                        ) {
                            tracing::warn!("cert install failed for {}: {e:#}", c.name);
                        }
                    }
                    Err(e) => {
                        tracing::warn!("GET /v1/names/{}/cert failed: {e}", c.name);
                    }
                }
            }
            Event::Queue(q) => {
                let updated = {
                    let mut st = self.shared.state.lock();
                    let cloned = st.names.iter_mut().find(|n| n.name == q.name).map(|info| {
                        info.state = NameState::Queued;
                        info.queue = Some(share_proto::QueuePos {
                            position: q.position,
                            eta_s: q.eta_s,
                        });
                        info.clone()
                    });
                    cloned.map(|info| self.shared.to_name_record(&st, &info))
                };
                let _ = self.shared.events.send(CoreEvent::CertQueued {
                    name: q.name,
                    position: q.position,
                    eta_s: q.eta_s,
                });
                if let Some(rec) = updated {
                    let _ = self
                        .shared
                        .events
                        .send(CoreEvent::NameUpdated { name: rec });
                }
            }
            Event::Stats(s) => {
                let mut emitted = Vec::new();
                {
                    let mut st = self.shared.state.lock();
                    let target_host = normalize_host(&s.host);
                    for entry in st.shares.values_mut() {
                        if normalize_host(&entry.record.host) == target_host {
                            entry.record.bytes_in =
                                entry.record.bytes_in.saturating_add(s.bytes_in);
                            entry.record.bytes_out =
                                entry.record.bytes_out.saturating_add(s.bytes_out);
                            emitted.push((
                                entry.record.id.clone(),
                                entry.record.host.clone(),
                                entry.record.bytes_in,
                                entry.record.bytes_out,
                            ));
                        }
                    }
                }
                for (id, host, bytes_in, bytes_out) in emitted {
                    let _ = self.shared.events.send(CoreEvent::ShareStats {
                        id,
                        host,
                        bytes_in,
                        bytes_out,
                        visitors: s.visitors,
                        open: s.open,
                    });
                }
            }
            Event::Throttle(t) => {
                {
                    let mut st = self.shared.state.lock();
                    if let Some(ref mut w) = st.welcome {
                        w.throttled = t.throttled;
                    }
                }
                let _ = self.shared.events.send(CoreEvent::Throttled {
                    throttled: t.throttled,
                    mbit: t.mbit,
                });
            }
            Event::Drain(d) => {
                let _ = self
                    .shared
                    .events
                    .send(CoreEvent::Draining { secs: d.secs });
            }
            Event::Kill(k) => {
                let reason_str = serde_json::to_value(k.reason)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "unknown".into());
                let stopped = {
                    let mut st = self.shared.state.lock();
                    let ids: Vec<(String, String)> = match &k.host {
                        Some(h) => {
                            let h = normalize_host(h);
                            st.shares
                                .values()
                                .filter(|e| normalize_host(&e.record.host) == h)
                                .map(|e| (e.record.id.clone(), e.record.host.clone()))
                                .collect()
                        }
                        None if k.reason == KillReason::StopAll => st
                            .shares
                            .values()
                            .map(|e| (e.record.id.clone(), e.record.host.clone()))
                            .collect(),
                        None => Vec::new(),
                    };
                    for (id, _) in &ids {
                        st.shares.remove(id);
                        self.shared.table.remove(id);
                        self.shared.gate.set_password(id, None);
                    }
                    if !ids.is_empty() {
                        self.shared.persist_state_locked(&mut st);
                    }
                    ids
                };
                for (id, host) in stopped {
                    let _ = self.shared.events.send(CoreEvent::ShareStopped {
                        id,
                        host,
                        reason: Some(reason_str.clone()),
                    });
                }
                let _ = self.shared.events.send(CoreEvent::Killed {
                    host: k.host,
                    reason: reason_str,
                });
            }
            Event::Routes(r) => {
                tracing::debug!(host = %r.host, engine = ?r.engine, "edge route event");
            }
        }
    }

    fn visitor(&self, stream: Stream) {
        let tls = self.shared.tls.clone();
        let proxy = self.shared.proxy.clone();
        tokio::spawn(async move {
            if let Err(e) = visitor::serve(stream, tls, proxy).await {
                tracing::debug!("visitor stream ended: {e:#}");
            }
        });
    }

    fn lost(&self) {
        let mut st = self.shared.state.lock();
        st.control = None;
    }

    fn state(&self, state: EdgeState, detail: Option<String>) {
        let seq;
        {
            let mut st = self.shared.state.lock();
            st.edge_state = state;
            if state == EdgeState::Error {
                st.last_error = detail.clone();
            } else if matches!(state, EdgeState::Attached | EdgeState::Standby) {
                st.last_error = None;
            }
            seq = *self.shared.welcome_tx.borrow();
        }
        let _ = self.shared.state_tx.send((state, seq));
        let _ = self
            .shared
            .events
            .send(CoreEvent::EdgeStateChanged { state, detail });
    }
}

/// Standalone blind-edge tunnel engine implementing [`TunzipService`].
pub struct TunzipCore {
    shared: Arc<Shared>,
    iroh_dialer: Option<Arc<IrohDialer>>,
    cancel: CancellationToken,
}

impl TunzipCore {
    /// Construct a new [`TunzipCore`] using the default `iroh` dialer and OS `PortGuard`.
    pub fn new(config: Config, config_path: Option<PathBuf>) -> Result<Self, TunzipError> {
        Self::with_options(config, config_path, CoreOptions::default())
    }

    /// Construct a [`TunzipCore`] with custom options (dialer, port guard, timings).
    pub fn with_options(
        config: Config,
        config_path: Option<PathBuf>,
        options: CoreOptions,
    ) -> Result<Self, TunzipError> {
        config.validate()?;
        let data_dir = config.expanded_data_dir();
        files::private_dir(&data_dir)?;

        let identity =
            Identity::load_or_create(&data_dir).map_err(|e| TunzipError::Config(e.to_string()))?;
        let certs_store = CertStore::new(&data_dir);
        let cookie_key = crate::gate::load_key(&data_dir.join("keys").join("cookie.key"))
            .map_err(|e| TunzipError::Config(e.to_string()))?;
        let local_state =
            LocalState::load(&data_dir).map_err(|e| TunzipError::Config(e.to_string()))?;

        let tickets: Vec<ShareEdgeTicket> = config.edge_choice()?.tickets();
        if tickets.is_empty() {
            return Err(TunzipError::Config("no edge tickets configured".into()));
        }
        let pins = Client::init_pins(&tickets, local_state.pins.clone())
            .ok_or_else(|| TunzipError::Config("no edge tickets configured".into()))?;
        let pins_arc = Arc::new(Mutex::new(pins.clone()));

        // Pre-populate accepted terms revision for the preferred edge key, if already accepted.
        let initial_terms = config
            .accepted_terms
            .get(&pins.live.to_string())
            .cloned()
            .or_else(|| {
                pins.standby
                    .and_then(|s| config.accepted_terms.get(&s.to_string()).cloned())
            });

        let certs = Arc::new(Certs::default());
        let table = Arc::new(Table::default());
        let gate = Arc::new(Gate::new(cookie_key));
        let ports = options.port_guard.unwrap_or_default();
        let proxy = Arc::new(Proxy {
            table: table.clone(),
            ports: ports.clone(),
            gate: gate.clone(),
        });
        let tls = visitor::acceptor(certs.clone())
            .map_err(|e| TunzipError::Edge(format!("TLS acceptor init: {e}")))?;

        let (events, _) = broadcast::channel(256);
        let (state_tx, _) = watch::channel((EdgeState::Disconnected, 0u64));
        let (welcome_tx, _) = watch::channel(0u64);
        let (terms_tx, terms_rx) = watch::channel(initial_terms);
        let (need_tx, need_rx) = watch::channel(false);

        let shared = Arc::new(Shared {
            identity: identity.clone(),
            data_dir,
            certs_store,
            certs,
            table,
            gate,
            proxy,
            tls,
            ports,
            events,
            state: Mutex::new(EngineState {
                config,
                config_path,
                local_state,
                edge_state: EdgeState::Disconnected,
                last_error: None,
                control: None,
                info: None,
                welcome: None,
                names: Vec::new(),
                shares: HashMap::new(),
                pending_keys: HashMap::new(),
            }),
            state_tx,
            welcome_tx,
            terms_tx,
            need_tx,
            attach_timeout: options.attach_timeout,
            cert_timeout: options.cert_timeout,
        });

        let (dialer, iroh_dialer): (Arc<dyn EdgeDialer>, Option<Arc<IrohDialer>>) =
            match options.dialer {
                Some(d) => (d, None),
                None => {
                    let d = Arc::new(IrohDialer::new(identity.engine_key.clone(), &tickets));
                    (d.clone(), Some(d))
                }
            };

        let engine_id = identity.engine_id();
        let delegation = Arc::new(SelfHolder {
            mesh_key: identity.mesh_key,
            engine: engine_id,
        });

        let client = Client {
            dialer,
            delegation,
            tickets,
            pins: pins_arc,
            terms_rev: terms_rx,
            attachment: Arc::new(CoreAttachment {
                shared: shared.clone(),
            }),
            timing: options.timing,
        };

        let cancel = CancellationToken::new();

        // Spawn edge client state machine.
        {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    () = client.run(need_rx) => {}
                    () = cancel.cancelled() => {}
                }
            });
        }

        // Spawn share expiry reaper (ticks every 5 seconds).
        {
            let shared = shared.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(5));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = tick.tick() => {
                            reap_expired(&shared).await;
                        }
                        () = cancel.cancelled() => break,
                    }
                }
            });
        }

        Ok(Self {
            shared,
            iroh_dialer,
            cancel,
        })
    }

    /// Local mesh public key.
    pub fn mesh_id(&self) -> PublicKey {
        self.shared.identity.mesh_id()
    }

    /// Local engine public key.
    pub fn engine_id(&self) -> PublicKey {
        self.shared.identity.engine_id()
    }

    /// Explicitly initiate and wait for an edge attachment.
    pub async fn connect(&self) -> Result<(), TunzipError> {
        let _ = self.shared.ensure_attached().await?;
        Ok(())
    }

    /// Gracefully stop all background tasks, close routes, and close the iroh endpoint.
    pub async fn shutdown(&self) {
        let _ = self.shared.need_tx.send(false);
        self.shared.table.clear();
        let control = {
            let mut st = self.shared.state.lock();
            st.shares.clear();
            self.shared.persist_state_locked(&mut st);
            st.control.take()
        };
        if let Some(c) = control {
            let _ = c.put_routes(Vec::new()).await;
            c.close();
        }
        self.cancel.cancel();
        if let Some(ref d) = self.iroh_dialer {
            d.close().await;
        }
    }
}

impl Drop for TunzipCore {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn reap_expired(shared: &Shared) {
    let now = files::now_ms();
    let (expired, control, routes_put) = {
        let mut st = shared.state.lock();
        let expired: Vec<(String, String)> = st
            .shares
            .values()
            .filter(|e| e.record.expires_ms.is_some_and(|exp| now >= exp))
            .map(|e| (e.record.id.clone(), e.record.host.clone()))
            .collect();
        if expired.is_empty() {
            return;
        }
        for (id, _) in &expired {
            st.shares.remove(id);
            shared.table.remove(id);
            shared.gate.set_password(id, None);
        }
        shared.persist_state_locked(&mut st);
        (expired, st.control.clone(), shared.build_routes_put(&st))
    };
    if let Some(c) = control
        && !c.is_closed()
        && let Err(e) = c.put_routes_at(routes_put).await
    {
        tracing::warn!("PUT /v1/routes after expiry: {e}");
    }
    for (id, host) in expired {
        let _ = shared.events.send(CoreEvent::ShareStopped {
            id,
            host,
            reason: Some("expired".into()),
        });
    }
}

fn draw_random_name() -> String {
    loop {
        let u = uuid::Uuid::new_v4();
        let b = u.as_bytes();
        let cand = share_proto::names::random_name([b[0], b[1], b[2], b[3], b[4], b[5]]);
        if share_proto::names::check_random(&cand).is_ok() {
            return cand;
        }
    }
}

#[async_trait]
impl TunzipService for TunzipCore {
    async fn status(&self) -> Result<StatusSnapshot, TunzipError> {
        let st = self.shared.state.lock();
        let domain = self.shared.domain(&st);
        let edge_id = st.info.as_ref().map(|i| i.edge_id.to_string());
        let edge_agent = st.info.as_ref().map(|i| i.edge.clone());
        let terms_ok = st.welcome.as_ref().is_some_and(|w| w.terms_ok);
        let throttled = st.welcome.as_ref().is_some_and(|w| w.throttled);
        let bandwidth_mbit = st.welcome.as_ref().map(|w| {
            if w.throttled {
                w.limits.throttle_mbit
            } else {
                w.limits.tunnel_mbit
            }
        });
        let edge_full = st
            .welcome
            .as_ref()
            .map(|w| w.full)
            .or_else(|| st.info.as_ref().map(|i| i.full))
            .unwrap_or(false);
        let names = self.shared.name_records(&st);
        let shares = self.shared.share_records_redacted(&st);

        Ok(StatusSnapshot {
            edge_state: st.edge_state,
            domain,
            edge_id,
            edge_agent,
            mesh_id: self.shared.identity.mesh_id().to_string(),
            engine_id: self.shared.identity.engine_id().to_string(),
            terms_ok,
            throttled,
            bandwidth_mbit,
            edge_full,
            names,
            shares,
        })
    }

    async fn terms(&self) -> Result<TermsInfo, TunzipError> {
        let _ = self.shared.ensure_attached().await?;
        let st = self.shared.state.lock();
        let info = st
            .info
            .as_ref()
            .ok_or_else(|| TunzipError::Edge("edge info unavailable".into()))?;
        let edge_id = info.edge_id.to_string();
        let accepted_rev = st.config.accepted_terms.get(&edge_id).cloned();
        let accepted = st.welcome.as_ref().is_some_and(|w| w.terms_ok)
            || accepted_rev.as_deref() == Some(info.terms_rev.as_str());
        Ok(TermsInfo {
            edge_id,
            domain: info.domain.clone(),
            terms_url: info.terms_url.clone(),
            terms_rev: info.terms_rev.clone(),
            abuse_url: info.abuse_url.clone(),
            accepted,
            accepted_rev,
        })
    }

    async fn accept_terms(&self, edge: &str, rev: &str) -> Result<TermsInfo, TunzipError> {
        let edge = edge.trim();
        let rev = rev.trim();
        if edge.is_empty() || rev.is_empty() {
            return Err(TunzipError::InvalidInput(
                "edge and terms_rev must not be empty".into(),
            ));
        }

        // Persist accepted_terms in config.yaml if we have a config path.
        {
            let mut st = self.shared.state.lock();
            st.config
                .accepted_terms
                .insert(edge.to_owned(), rev.to_owned());
            #[cfg(feature = "yaml-config")]
            if let Some(ref cfg_path) = st.config_path {
                st.config.save(cfg_path)?;
            }
        }

        // Ensure attached and trigger a fresh `POST /v1/hello` carrying the new `terms_rev`.
        let _ = self.shared.ensure_attached().await?;
        let mut welcome_rx = self.shared.welcome_tx.subscribe();
        let before = *welcome_rx.borrow_and_update();
        let _ = self.shared.terms_tx.send(Some(rev.to_owned()));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while *welcome_rx.borrow() == before {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            if tokio::time::timeout(deadline - now, welcome_rx.changed())
                .await
                .is_err()
            {
                break;
            }
        }

        self.terms().await
    }

    async fn share_start(
        &self,
        spec: ShareSpec,
        progress: ProgressSink,
    ) -> Result<ShareRecord, TunzipError> {
        // 1. Validate local target, sub-label, path prefix, and max_live cap.
        #[cfg(not(feature = "password-gate"))]
        if spec.password {
            return Err(TunzipError::InvalidInput(
                "password-gate feature disabled".into(),
            ));
        }

        let dir_pin = match &spec.target {
            ShareTarget::Port(port) => {
                let g = self.shared.ports.clone();
                let p = *port;
                let checked = tokio::task::spawn_blocking(move || g.check(p))
                    .await
                    .map_err(|e| TunzipError::Edge(e.to_string()))?;
                if let Err(e) = checked {
                    return Err(TunzipError::InvalidInput(e.to_string()));
                }
                None
            }
            ShareTarget::Dir(dir) => {
                #[cfg(all(feature = "process-guard", feature = "yaml-config"))]
                {
                    let data_dir = self.shared.data_dir.clone();
                    let home = dirs::home_dir();
                    let pin = pin_root(dir, &data_dir, home.as_deref())
                        .map_err(|e| TunzipError::InvalidInput(e.to_string()))?;
                    Some(pin)
                }
                #[cfg(not(all(feature = "process-guard", feature = "yaml-config")))]
                {
                    let _ = dir;
                    return Err(TunzipError::InvalidInput(
                        "directory sharing requires the process-guard and yaml-config features"
                            .into(),
                    ));
                }
            }
        };

        let sub = match spec.sub.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => {
                let s = s.to_ascii_lowercase();
                share_proto::names::check_label(&s).map_err(|e| {
                    TunzipError::InvalidInput(format!("invalid subdomain {s:?}: {e}"))
                })?;
                Some(s)
            }
            None => None,
        };

        let path_str = match spec
            .path_prefix
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            Some(p) => {
                let normalized = if p == "/" {
                    "/".to_owned()
                } else {
                    p.trim_end_matches('/').to_owned()
                };
                share_proto::names::check_path(&normalized).map_err(|e| {
                    TunzipError::InvalidInput(format!("invalid path prefix {normalized:?}: {e}"))
                })?;
                normalized
            }
            None => "/".to_owned(),
        };

        {
            let st = self.shared.state.lock();
            if st.shares.len() as u32 >= st.config.max_live {
                return Err(TunzipError::InvalidInput(format!(
                    "local max_live share limit ({}) reached",
                    st.config.max_live
                )));
            }
        }

        // 2. Attach to edge.
        progress.report("attach", "connecting to blind edge", None, None);
        let control = self.shared.ensure_attached().await?;

        // 3. Enforce terms acceptance.
        {
            let st = self.shared.state.lock();
            let terms_ok = st.welcome.as_ref().is_some_and(|w| w.terms_ok);
            if !terms_ok {
                let msg = match st.info.as_ref() {
                    Some(info) => format!(
                        "terms acceptance required (rev {}): {}",
                        info.terms_rev, info.terms_url
                    ),
                    None => "terms acceptance required".into(),
                };
                return Err(TunzipError::edge_code(ErrorCode::TermsRequired, msg));
            }
        }

        // 4. Pick or allocate a name.
        let chosen_name = if let Some(ref requested) = spec.name {
            let requested = requested.trim().to_ascii_lowercase();
            let exists = {
                let st = self.shared.state.lock();
                st.names.iter().any(|n| {
                    n.name == requested
                        && !matches!(n.state, NameState::Released | NameState::Banned)
                })
            };
            if !exists {
                return Err(TunzipError::NotFound(format!(
                    "name {requested:?} is not held by this mesh (reserve it first with `tunzip reserve {requested}`)"
                )));
            }
            requested
        } else {
            let existing = {
                let st = self.shared.state.lock();
                let preferred = self.shared.primary_name(&st).map(str::to_owned);
                preferred
                    .filter(|p| {
                        st.names.iter().any(|n| {
                            n.name == *p
                                && !matches!(n.state, NameState::Released | NameState::Banned)
                        })
                    })
                    .or_else(|| {
                        st.names
                            .iter()
                            .find(|n| !matches!(n.state, NameState::Released | NameState::Banned))
                            .map(|n| n.name.clone())
                    })
            };
            match existing {
                Some(n) => n,
                None => {
                    progress.report("name", "allocating random name", None, None);
                    let mut allocated = None;
                    for _ in 0..5 {
                        let cand = draw_random_name();
                        match control.allocate(&cand).await {
                            Ok(granted) => {
                                allocated = Some(granted.name);
                                break;
                            }
                            Err(e) if e.code() == Some(ErrorCode::NameTaken) => continue,
                            Err(e) => return Err(self.shared.map_edge_err(e)),
                        }
                    }
                    let name = allocated.ok_or_else(|| {
                        TunzipError::Edge("failed to allocate a random name after retries".into())
                    })?;
                    let rec = {
                        let mut st = self.shared.state.lock();
                        let info = NameInfo {
                            name: name.clone(),
                            kind: NameKind::Random,
                            state: NameState::Allocated,
                            ca: None,
                            spki: None,
                            not_after: None,
                            queue: None,
                            transfer_to: None,
                            transfer_until_ms: None,
                        };
                        let rec = self.shared.to_name_record(&st, &info);
                        st.names.push(info);
                        rec
                    };
                    let _ = self
                        .shared
                        .events
                        .send(CoreEvent::NameUpdated { name: rec });
                    name
                }
            }
        };

        // 5. Ensure local P-256 key + valid TLS cert for `chosen_name`.
        self.shared
            .ensure_name_cert(&control, &chosen_name, false, false, &progress)
            .await?;

        // 6. Compute host, URL, expiry, interstitial, and optional password.
        let (domain, interstitial, expiry, prefix_mount) = {
            let st = self.shared.state.lock();
            let domain = self.shared.domain(&st);
            let required = st
                .welcome
                .as_ref()
                .is_some_and(|w| w.limits.interstitial == InterstitialRule::Required);
            let interstitial = if required {
                true
            } else {
                spec.interstitial.unwrap_or(st.config.interstitial)
            };
            let expiry = spec.expires.unwrap_or(st.config.default_expiry);
            let prefix_mount = if path_str == "/" {
                String::new()
            } else {
                path_str.clone()
            };
            (domain, interstitial, expiry, prefix_mount)
        };

        let host = share_proto::names::host(&chosen_name, sub.as_deref(), &domain);
        let url = share_proto::names::share_url(&host, &path_str);
        let share_id = format!("sh_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let now = files::now_ms();
        let expires_ms = Some(now.saturating_add(expiry.millis()));

        let password_plain = if spec.password {
            #[cfg(feature = "password-gate")]
            {
                let pw = generate_password();
                let pw_clone = pw.clone();
                let phc = tokio::task::spawn_blocking(move || hash_password(&pw_clone))
                    .await
                    .map_err(|e| TunzipError::Edge(e.to_string()))?
                    .map_err(|e| TunzipError::Edge(e.to_string()))?;
                self.shared.gate.set_password(&share_id, Some(phc));
                Some(pw)
            }
            #[cfg(not(feature = "password-gate"))]
            {
                return Err(TunzipError::InvalidInput(
                    "password-gate feature disabled".into(),
                ));
            }
        } else {
            None
        };

        let mount = Mount {
            share: share_id.clone(),
            host: host.clone(),
            prefix: prefix_mount.clone(),
            target: spec.target.clone(),
            access: if spec.password {
                Access::Password
            } else {
                Access::Public
            },
            interstitial,
            domain: domain.clone(),
            dir: dir_pin.clone(),
        };

        let record = ShareRecord {
            id: share_id.clone(),
            url,
            host: host.clone(),
            target: spec.target,
            path_prefix: if path_str == "/" {
                None
            } else {
                Some(path_str)
            },
            state: ShareState::Live,
            created_ms: now,
            expires_ms,
            interstitial,
            password_protected: spec.password,
            password: None,
            bytes_in: 0,
            bytes_out: 0,
        };

        // Check duplicate (host, prefix) locally and insert optimistically before PUT /v1/routes.
        let routes_put = {
            let mut st = self.shared.state.lock();
            let dup = st.shares.values().any(|e| {
                normalize_host(&e.record.host) == normalize_host(&host)
                    && e.record.path_prefix == record.path_prefix
            });
            if dup {
                self.shared.gate.set_password(&share_id, None);
                return Err(TunzipError::InvalidInput(format!(
                    "a share is already active on {}{}",
                    host, prefix_mount
                )));
            }
            self.shared.table.insert(mount);
            st.shares.insert(
                share_id.clone(),
                ShareEntry {
                    record: record.clone(),
                    live_ms: now,
                    dir_pin,
                },
            );
            self.shared.build_routes_put(&st)
        };

        progress.report("route", format!("publishing route {host}"), None, None);
        if let Err(e) = control.put_routes_at(routes_put).await {
            // Roll back local state on edge refusal.
            let mut st = self.shared.state.lock();
            st.shares.remove(&share_id);
            self.shared.table.remove(&share_id);
            self.shared.gate.set_password(&share_id, None);
            return Err(self.shared.map_edge_err(e));
        }

        {
            let mut st = self.shared.state.lock();
            self.shared.persist_state_locked(&mut st);
        }

        let _ = self.shared.events.send(CoreEvent::ShareUpdated {
            share: record.clone(),
        });

        let mut returned = record;
        returned.password = password_plain;
        Ok(returned)
    }

    async fn share_stop(&self, target: Target) -> Result<Vec<ShareRecord>, TunzipError> {
        match target {
            Target::All => {
                // Attempt mesh-wide emergency stop if attached (or try attaching).
                if let Ok(control) = self.shared.ensure_attached().await {
                    let _ = control.stop_all().await;
                }
                let stopped = {
                    let mut st = self.shared.state.lock();
                    let list: Vec<ShareRecord> = st
                        .shares
                        .drain()
                        .map(|(id, mut e)| {
                            self.shared.table.remove(&id);
                            self.shared.gate.set_password(&id, None);
                            e.record.state = ShareState::Stopped;
                            e.record.password = None;
                            e.record
                        })
                        .collect();
                    self.shared.persist_state_locked(&mut st);
                    list
                };
                for r in &stopped {
                    let _ = self.shared.events.send(CoreEvent::ShareStopped {
                        id: r.id.clone(),
                        host: r.host.clone(),
                        reason: Some("stop_all".into()),
                    });
                }
                Ok(stopped)
            }
            Target::Id(id) => {
                let (removed, control, routes_put) = {
                    let mut st = self.shared.state.lock();
                    let Some(mut entry) = st.shares.remove(&id) else {
                        return Err(TunzipError::NotFound(format!("share {id:?}")));
                    };
                    self.shared.table.remove(&id);
                    self.shared.gate.set_password(&id, None);
                    entry.record.state = ShareState::Stopped;
                    entry.record.password = None;
                    self.shared.persist_state_locked(&mut st);
                    (
                        entry.record,
                        st.control.clone(),
                        self.shared.build_routes_put(&st),
                    )
                };
                if let Some(c) = control
                    && !c.is_closed()
                {
                    c.put_routes_at(routes_put)
                        .await
                        .map_err(|e| self.shared.map_edge_err(e))?;
                }
                let _ = self.shared.events.send(CoreEvent::ShareStopped {
                    id: removed.id.clone(),
                    host: removed.host.clone(),
                    reason: Some("user_stop".into()),
                });
                Ok(vec![removed])
            }
            Target::Host(host) => {
                let want = normalize_host(&host);
                let (removed, control, routes_put) = {
                    let mut st = self.shared.state.lock();
                    let ids: Vec<String> = st
                        .shares
                        .values()
                        .filter(|e| normalize_host(&e.record.host) == want)
                        .map(|e| e.record.id.clone())
                        .collect();
                    if ids.is_empty() {
                        return Err(TunzipError::NotFound(format!("share on host {host:?}")));
                    }
                    let mut list = Vec::new();
                    for id in ids {
                        if let Some(mut entry) = st.shares.remove(&id) {
                            self.shared.table.remove(&id);
                            self.shared.gate.set_password(&id, None);
                            entry.record.state = ShareState::Stopped;
                            entry.record.password = None;
                            list.push(entry.record);
                        }
                    }
                    self.shared.persist_state_locked(&mut st);
                    (list, st.control.clone(), self.shared.build_routes_put(&st))
                };
                if let Some(c) = control
                    && !c.is_closed()
                {
                    c.put_routes_at(routes_put)
                        .await
                        .map_err(|e| self.shared.map_edge_err(e))?;
                }
                for r in &removed {
                    let _ = self.shared.events.send(CoreEvent::ShareStopped {
                        id: r.id.clone(),
                        host: r.host.clone(),
                        reason: Some("user_stop".into()),
                    });
                }
                Ok(removed)
            }
        }
    }

    async fn share_list(&self) -> Result<Vec<ShareRecord>, TunzipError> {
        let st = self.shared.state.lock();
        Ok(self.shared.share_records_redacted(&st))
    }

    async fn name_check(&self, name: &str) -> Result<NameAvailability, TunzipError> {
        let name = name.trim().to_ascii_lowercase();
        share_proto::names::check_reserved(&name, &[] as &[&str])
            .map_err(|e| TunzipError::InvalidInput(format!("invalid name {name:?}: {e}")))?;
        let control = self.shared.ensure_attached().await?;
        let wire = control
            .check_name(&name)
            .await
            .map_err(|e| self.shared.map_edge_err(e))?;
        Ok(NameAvailability::from_wire(name, wire))
    }

    async fn name_reserve(
        &self,
        name: &str,
        progress: ProgressSink,
    ) -> Result<NameRecord, TunzipError> {
        let name = name.trim().to_ascii_lowercase();
        share_proto::names::check_reserved(&name, &[] as &[&str])
            .map_err(|e| TunzipError::InvalidInput(format!("invalid name {name:?}: {e}")))?;

        progress.report("attach", "connecting to blind edge", None, None);
        let control = self.shared.ensure_attached().await?;

        progress.report("claim", format!("claiming name {name}"), None, None);
        let granted = control
            .claim(&name)
            .await
            .map_err(|e| self.shared.map_edge_err(e))?;

        {
            let mut st = self.shared.state.lock();
            if !st.names.iter().any(|n| n.name == granted.name) {
                st.names.push(NameInfo {
                    name: granted.name.clone(),
                    kind: NameKind::Reserved,
                    state: NameState::Allocated,
                    ca: None,
                    spki: None,
                    not_after: None,
                    queue: None,
                    transfer_to: None,
                    transfer_until_ms: None,
                });
            }
        }

        self.shared
            .ensure_name_cert(&control, &granted.name, false, false, &progress)
            .await?;

        let rec = {
            let st = self.shared.state.lock();
            let info = st
                .names
                .iter()
                .find(|n| n.name == granted.name)
                .ok_or_else(|| TunzipError::NotFound(granted.name.clone()))?;
            self.shared.to_name_record(&st, info)
        };
        let _ = self
            .shared
            .events
            .send(CoreEvent::NameUpdated { name: rec.clone() });
        Ok(rec)
    }

    async fn name_list(&self) -> Result<Vec<NameRecord>, TunzipError> {
        let _ = self.shared.ensure_attached().await?;
        let st = self.shared.state.lock();
        Ok(self.shared.name_records(&st))
    }

    async fn name_release(&self, name: &str) -> Result<NameReleaseResult, TunzipError> {
        let name = name.trim().to_ascii_lowercase();
        let control = self.shared.ensure_attached().await?;
        let released = control
            .release(&name)
            .await
            .map_err(|e| self.shared.map_edge_err(e))?;

        let (stopped, routes_put) = {
            let mut st = self.shared.state.lock();
            let domain = self.shared.domain(&st);
            let name_host = format!("{}.{domain}", released.name);
            let ids: Vec<String> = st
                .shares
                .values()
                .filter(|e| {
                    let h = normalize_host(&e.record.host);
                    h == name_host || h.ends_with(&format!(".{name_host}"))
                })
                .map(|e| e.record.id.clone())
                .collect();
            let mut stopped = Vec::new();
            for id in ids {
                if let Some(entry) = st.shares.remove(&id) {
                    self.shared.table.remove(&id);
                    self.shared.gate.set_password(&id, None);
                    stopped.push((entry.record.id, entry.record.host));
                }
            }
            st.names.retain(|n| n.name != released.name);
            if st.local_state.primary_name.as_deref() == Some(released.name.as_str()) {
                st.local_state.primary_name = None;
            }
            if st.config.default_name.as_deref() == Some(released.name.as_str()) {
                st.config.default_name = None;
                #[cfg(feature = "yaml-config")]
                if let Some(ref cfg_path) = st.config_path {
                    let _ = st.config.save(cfg_path);
                }
            }
            self.shared.certs.remove(&name_host);
            self.shared.certs_store.remove(&domain, &released.name);
            self.shared.persist_state_locked(&mut st);
            (stopped, self.shared.build_routes_put(&st))
        };

        if !stopped.is_empty() {
            let _ = control.put_routes_at(routes_put).await;
            for (id, host) in stopped {
                let _ = self.shared.events.send(CoreEvent::ShareStopped {
                    id,
                    host,
                    reason: Some("name_released".into()),
                });
            }
        }

        Ok(NameReleaseResult {
            name: released.name,
            reclaim_after_ms: released.reclaim_after_ms,
        })
    }

    async fn name_primary(&self, name: &str) -> Result<NameRecord, TunzipError> {
        let name = name.trim().to_ascii_lowercase();
        let _ = self.shared.ensure_attached().await?;
        let rec = {
            let mut st = self.shared.state.lock();
            if !st.names.iter().any(|n| {
                n.name == name && !matches!(n.state, NameState::Released | NameState::Banned)
            }) {
                return Err(TunzipError::NotFound(format!("held name {name:?}")));
            }
            st.local_state.primary_name = Some(name.clone());
            st.config.default_name = Some(name.clone());
            #[cfg(feature = "yaml-config")]
            if let Some(ref cfg_path) = st.config_path {
                st.config.save(cfg_path)?;
            }
            self.shared.persist_state_locked(&mut st);
            let info = st.names.iter().find(|n| n.name == name).unwrap();
            self.shared.to_name_record(&st, info)
        };
        let _ = self
            .shared
            .events
            .send(CoreEvent::NameUpdated { name: rec.clone() });
        Ok(rec)
    }

    async fn name_rotate(
        &self,
        name: &str,
        compromised: bool,
        progress: ProgressSink,
    ) -> Result<NameRecord, TunzipError> {
        let name = name.trim().to_ascii_lowercase();
        let control = self.shared.ensure_attached().await?;
        let exists = {
            let st = self.shared.state.lock();
            st.names.iter().any(|n| n.name == name)
        };
        if !exists {
            return Err(TunzipError::NotFound(format!("held name {name:?}")));
        }

        self.shared
            .ensure_name_cert(&control, &name, true, compromised, &progress)
            .await?;

        let rec = {
            let st = self.shared.state.lock();
            let info = st
                .names
                .iter()
                .find(|n| n.name == name)
                .ok_or_else(|| TunzipError::NotFound(name.clone()))?;
            self.shared.to_name_record(&st, info)
        };
        Ok(rec)
    }

    async fn name_transfer(
        &self,
        name: &str,
        to_mesh: &str,
    ) -> Result<NameTransferResult, TunzipError> {
        let name = name.trim().to_ascii_lowercase();
        let recipient: PublicKey = to_mesh
            .trim()
            .parse()
            .map_err(|e| TunzipError::InvalidInput(format!("invalid recipient mesh id: {e}")))?;
        let control = self.shared.ensure_attached().await?;
        let accepted = control
            .transfer(&name, recipient)
            .await
            .map_err(|e| self.shared.map_edge_err(e))?;

        let rec = {
            let mut st = self.shared.state.lock();
            let cloned = st.names.iter_mut().find(|n| n.name == name).map(|info| {
                info.transfer_to = Some(recipient);
                info.transfer_until_ms = Some(accepted.transfer_until_ms);
                info.clone()
            });
            cloned.map(|info| self.shared.to_name_record(&st, &info))
        };
        if let Some(r) = rec {
            let _ = self.shared.events.send(CoreEvent::NameUpdated { name: r });
        }

        Ok(NameTransferResult {
            name,
            to_mesh: recipient.to_string(),
            transfer_until_ms: accepted.transfer_until_ms,
        })
    }

    fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.shared.events.subscribe()
    }
}
