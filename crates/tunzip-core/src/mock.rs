//! Deterministic in-memory [`MockService`] implementing [`TunzipService`] (enabled by the `mock` feature).
//!
//! Used by CLI and MCP server tests to exercise every RPC, progress stream, error path, and
//! [`CoreEvent`] broadcast without requiring a live `iroh` tunnel or edge.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use share_proto::ErrorCode;
use tokio::sync::broadcast;

use crate::contract::{
    CertState, CoreEvent, EdgeState, Expiry, NameAvailability, NameKind, NameRecord,
    NameReleaseResult, NameTransferResult, ProgressSink, ShareRecord, ShareSpec, ShareState,
    StatusSnapshot, Target, TermsInfo, TunzipError, TunzipService,
};

const DEFAULT_DOMAIN: &str = "tun.zip";
const DEFAULT_EDGE_ID: &str = "mock-edge-72f4d775e18884ea9e349619f3500927641d63db";
const DEFAULT_MESH_ID: &str = "mock-mesh-1111111111111111111111111111111111111111";
const DEFAULT_ENGINE_ID: &str = "mock-engine-22222222222222222222222222222222222222";
const DEFAULT_TERMS_URL: &str = "https://tun.zip/terms";
const DEFAULT_ABUSE_URL: &str = "https://tun.zip/abuse";
const DEFAULT_TERMS_REV: &str = "2026-11-01";
const BASE_NOW_MS: u64 = 1_800_000_000_000;
const DAY_MS: u64 = 86_400_000;

struct MockState {
    domain: String,
    edge_id: String,
    mesh_id: String,
    engine_id: String,
    edge_state: EdgeState,
    terms_url: String,
    terms_rev: String,
    abuse_url: String,
    accepted_rev: Option<String>,
    require_terms: bool,
    throttled: bool,
    edge_full: bool,
    now_ms: u64,
    next_share_seq: u64,
    next_random_seq: u64,
    taken_names: BTreeSet<String>,
    cooldown_names: BTreeMap<String, u64>,
    names: BTreeMap<String, NameRecord>,
    shares: BTreeMap<String, ShareRecord>,
}

impl MockState {
    fn new(terms_accepted: bool) -> Self {
        Self {
            domain: DEFAULT_DOMAIN.to_owned(),
            edge_id: DEFAULT_EDGE_ID.to_owned(),
            mesh_id: DEFAULT_MESH_ID.to_owned(),
            engine_id: DEFAULT_ENGINE_ID.to_owned(),
            edge_state: EdgeState::Attached,
            terms_url: DEFAULT_TERMS_URL.to_owned(),
            terms_rev: DEFAULT_TERMS_REV.to_owned(),
            abuse_url: DEFAULT_ABUSE_URL.to_owned(),
            accepted_rev: terms_accepted.then(|| DEFAULT_TERMS_REV.to_owned()),
            require_terms: true,
            throttled: false,
            edge_full: false,
            now_ms: BASE_NOW_MS,
            next_share_seq: 1,
            next_random_seq: 1,
            taken_names: BTreeSet::from(["taken".to_owned()]),
            cooldown_names: BTreeMap::new(),
            names: BTreeMap::new(),
            shares: BTreeMap::new(),
        }
    }

    fn terms_ok(&self) -> bool {
        !self.require_terms || self.accepted_rev.as_deref() == Some(self.terms_rev.as_str())
    }

    fn ensure_terms(&self) -> Result<(), TunzipError> {
        if !self.terms_ok() {
            return Err(TunzipError::edge_code(
                ErrorCode::TermsRequired,
                format!("accept terms rev {} at {}", self.terms_rev, self.terms_url),
            ));
        }
        Ok(())
    }

    fn terms_info(&self) -> TermsInfo {
        TermsInfo {
            edge_id: self.edge_id.clone(),
            domain: self.domain.clone(),
            terms_url: self.terms_url.clone(),
            terms_rev: self.terms_rev.clone(),
            abuse_url: self.abuse_url.clone(),
            accepted: self.accepted_rev.as_deref() == Some(self.terms_rev.as_str()),
            accepted_rev: self.accepted_rev.clone(),
        }
    }

    fn tick(&mut self) -> u64 {
        self.now_ms += 1_000;
        self.now_ms
    }

    fn allocate_random_name(&mut self) -> NameRecord {
        let seq = self.next_random_seq;
        self.next_random_seq += 1;
        let label = format!("rnd{:03}", seq);
        let primary = self.names.is_empty();
        let rec = NameRecord {
            fqdn: format!("{label}.{}", self.domain),
            name: label.clone(),
            kind: NameKind::Random,
            primary,
            cert_state: CertState::Valid,
            ca: Some("letsencrypt".to_owned()),
            not_after_ms: Some(self.now_ms + 90 * DAY_MS),
            queue: None,
            transfer_to: None,
            transfer_until_ms: None,
        };
        self.names.insert(label, rec.clone());
        rec
    }
}

/// Deterministic in-memory implementation of [`TunzipService`] for tests.
pub struct MockService {
    state: Mutex<MockState>,
    events: broadcast::Sender<CoreEvent>,
}

impl Default for MockService {
    fn default() -> Self {
        Self::new()
    }
}

impl MockService {
    /// Creates a fresh [`MockService`] with terms **not yet accepted** (matching first-run state).
    pub fn new() -> Self {
        let (events, _) = broadcast::channel(128);
        Self {
            state: Mutex::new(MockState::new(false)),
            events,
        }
    }

    /// Creates a [`MockService`] with terms already accepted for convenience in happy-path tests.
    pub fn with_terms_accepted() -> Self {
        let (events, _) = broadcast::channel(128);
        Self {
            state: Mutex::new(MockState::new(true)),
            events,
        }
    }

    /// Controls whether name allocation/reservation requires prior `accept_terms`.
    pub fn set_require_terms(&self, require: bool) {
        self.state.lock().expect("mock lock").require_terms = require;
    }

    /// Marks a name as already taken by another mesh for `name_check`/`name_reserve` tests.
    pub fn add_taken_name(&self, name: impl Into<String>) {
        self.state
            .lock()
            .expect("mock lock")
            .taken_names
            .insert(name.into());
    }

    /// Injects an arbitrary [`CoreEvent`] onto the broadcast stream for subscriber tests.
    pub fn emit_event(&self, event: CoreEvent) {
        let _ = self.events.send(event);
    }

    fn broadcast(&self, event: CoreEvent) {
        let _ = self.events.send(event);
    }
}

fn validate_reserved_name(name: &str) -> Result<(), TunzipError> {
    let valid_len = (3..=32).contains(&name.len());
    let valid_chars = name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let valid_edges = !name.starts_with('-') && !name.ends_with('-') && !name.starts_with("xn--");
    if valid_len && valid_chars && valid_edges {
        Ok(())
    } else {
        Err(TunzipError::EdgeCode {
            code: ErrorCode::Invalid,
            message: format!("invalid reserved name {name:?}"),
            retry_after_s: None,
            reclaim_after_ms: None,
            reason: Some("syntax".to_owned()),
        })
    }
}

#[async_trait]
impl TunzipService for MockService {
    async fn status(&self) -> Result<StatusSnapshot, TunzipError> {
        let st = self.state.lock().expect("mock lock");
        Ok(StatusSnapshot {
            edge_state: st.edge_state,
            domain: st.domain.clone(),
            edge_id: Some(st.edge_id.clone()),
            edge_agent: Some("theuth-share-edge/mock-1.0.0".to_owned()),
            mesh_id: st.mesh_id.clone(),
            engine_id: st.engine_id.clone(),
            terms_ok: st.terms_ok(),
            throttled: st.throttled,
            bandwidth_mbit: Some(if st.throttled { 2 } else { 50 }),
            edge_full: st.edge_full,
            names: st.names.values().cloned().collect(),
            shares: st.shares.values().cloned().collect(),
        })
    }

    async fn terms(&self) -> Result<TermsInfo, TunzipError> {
        Ok(self.state.lock().expect("mock lock").terms_info())
    }

    async fn accept_terms(&self, edge: &str, rev: &str) -> Result<TermsInfo, TunzipError> {
        let mut st = self.state.lock().expect("mock lock");
        if !edge.is_empty() && edge != st.edge_id {
            return Err(TunzipError::InvalidInput(format!(
                "unknown edge id {edge:?}; expected {:?}",
                st.edge_id
            )));
        }
        if rev != st.terms_rev {
            return Err(TunzipError::InvalidInput(format!(
                "terms revision mismatch: got {rev:?}, edge requires {:?}",
                st.terms_rev
            )));
        }
        st.accepted_rev = Some(rev.to_owned());
        Ok(st.terms_info())
    }

    async fn share_start(
        &self,
        spec: ShareSpec,
        progress: ProgressSink,
    ) -> Result<ShareRecord, TunzipError> {
        progress.report("attach", "attached to mock edge", Some(1), Some(4));

        let (created, stored, maybe_new_name) = {
            let mut st = self.state.lock().expect("mock lock");
            st.ensure_terms()?;

            let (name_rec, is_new_name) = match &spec.name {
                Some(requested) => {
                    if let Some(existing) = st.names.get(requested).cloned() {
                        (existing, false)
                    } else {
                        return Err(TunzipError::edge_code(
                            ErrorCode::NotOwner,
                            format!("mesh does not hold name {requested:?}"),
                        ));
                    }
                }
                None => {
                    if let Some(primary) = st.names.values().find(|n| n.primary).cloned() {
                        (primary, false)
                    } else if let Some(first) = st.names.values().next().cloned() {
                        (first, false)
                    } else {
                        (st.allocate_random_name(), true)
                    }
                }
            };

            let host = match &spec.sub {
                Some(sub) if !sub.is_empty() => format!("{sub}.{}", name_rec.fqdn),
                _ => name_rec.fqdn.clone(),
            };

            if st.shares.values().any(|s| s.host == host) {
                return Err(TunzipError::edge_code(
                    ErrorCode::RouteConflict,
                    format!("host {host} is already routed"),
                ));
            }

            let id = format!("sh-{:04}", st.next_share_seq);
            st.next_share_seq += 1;
            let now = st.tick();
            let expiry = spec.expires.unwrap_or(Expiry::H8);
            let path_prefix = spec.path_prefix.clone();
            let url = match &path_prefix {
                Some(prefix) if !prefix.is_empty() => {
                    let norm = if prefix.starts_with('/') {
                        prefix.clone()
                    } else {
                        format!("/{prefix}")
                    };
                    format!("https://{host}{norm}")
                }
                _ => format!("https://{host}"),
            };

            let generated_password = spec.password.then(|| format!("mock-pass-{id}"));
            let stored = ShareRecord {
                id: id.clone(),
                url,
                host,
                target: spec.target,
                path_prefix,
                state: ShareState::Live,
                created_ms: now,
                expires_ms: Some(now + expiry.millis()),
                interstitial: spec.interstitial.unwrap_or(true),
                password_protected: spec.password,
                password: None,
                bytes_in: 0,
                bytes_out: 0,
            };
            st.shares.insert(id, stored.clone());

            let mut created = stored.clone();
            created.password = generated_password;
            (created, stored, is_new_name.then_some(name_rec))
        };

        if let Some(name_rec) = maybe_new_name {
            progress.report(
                "cert",
                format!("issued certificate for {}", name_rec.fqdn),
                Some(2),
                Some(4),
            );
            self.broadcast(CoreEvent::NameUpdated {
                name: name_rec.clone(),
            });
            if let Some(not_after_ms) = name_rec.not_after_ms {
                self.broadcast(CoreEvent::CertReady {
                    name: name_rec.name,
                    not_after_ms,
                });
            }
        } else {
            progress.report("cert", "reused existing certificate", Some(2), Some(4));
        }

        progress.report(
            "route",
            format!("published route {}", stored.host),
            Some(3),
            Some(4),
        );
        self.broadcast(CoreEvent::ShareUpdated { share: stored });
        progress.report("live", format!("live at {}", created.url), Some(4), Some(4));

        Ok(created)
    }

    async fn share_stop(&self, target: Target) -> Result<Vec<ShareRecord>, TunzipError> {
        let stopped = {
            let mut st = self.state.lock().expect("mock lock");
            let matched_ids: Vec<String> = match &target {
                Target::All => st.shares.keys().cloned().collect(),
                Target::Id(id) => {
                    if st.shares.contains_key(id) {
                        vec![id.clone()]
                    } else {
                        return Err(TunzipError::NotFound(format!("share {id:?} not found")));
                    }
                }
                Target::Host(host) => {
                    let ids: Vec<String> = st
                        .shares
                        .values()
                        .filter(|s| s.host == *host)
                        .map(|s| s.id.clone())
                        .collect();
                    if ids.is_empty() {
                        return Err(TunzipError::NotFound(format!(
                            "no active share for host {host:?}"
                        )));
                    }
                    ids
                }
            };

            let mut out = Vec::with_capacity(matched_ids.len());
            for id in matched_ids {
                if let Some(mut rec) = st.shares.remove(&id) {
                    rec.state = ShareState::Stopped;
                    rec.password = None;
                    out.push(rec);
                }
            }
            out
        };

        let reason = match target {
            Target::All => Some("stop_all".to_owned()),
            _ => Some("user_stop".to_owned()),
        };
        for rec in &stopped {
            self.broadcast(CoreEvent::ShareStopped {
                id: rec.id.clone(),
                host: rec.host.clone(),
                reason: reason.clone(),
            });
        }
        Ok(stopped)
    }

    async fn share_list(&self) -> Result<Vec<ShareRecord>, TunzipError> {
        let st = self.state.lock().expect("mock lock");
        Ok(st.shares.values().cloned().collect())
    }

    async fn name_check(&self, name: &str) -> Result<NameAvailability, TunzipError> {
        if let Err(TunzipError::EdgeCode { reason, .. }) = validate_reserved_name(name) {
            return Ok(NameAvailability {
                name: name.to_owned(),
                available: false,
                reason,
                reclaim_after_ms: None,
            });
        }
        let st = self.state.lock().expect("mock lock");
        if st.names.contains_key(name) || st.taken_names.contains(name) {
            return Ok(NameAvailability {
                name: name.to_owned(),
                available: false,
                reason: Some("taken".to_owned()),
                reclaim_after_ms: None,
            });
        }
        if let Some(&until) = st.cooldown_names.get(name) {
            return Ok(NameAvailability {
                name: name.to_owned(),
                available: false,
                reason: Some("cooldown".to_owned()),
                reclaim_after_ms: Some(until),
            });
        }
        Ok(NameAvailability {
            name: name.to_owned(),
            available: true,
            reason: None,
            reclaim_after_ms: None,
        })
    }

    async fn name_reserve(
        &self,
        name: &str,
        progress: ProgressSink,
    ) -> Result<NameRecord, TunzipError> {
        validate_reserved_name(name)?;
        progress.report("claim", format!("claiming {name}"), Some(1), Some(4));

        let (rec, not_after_ms) = {
            let mut st = self.state.lock().expect("mock lock");
            st.ensure_terms()?;
            if st.names.contains_key(name) || st.taken_names.contains(name) {
                return Err(TunzipError::edge_code(
                    ErrorCode::NameTaken,
                    format!("name {name:?} is already taken"),
                ));
            }
            if let Some(&until) = st.cooldown_names.get(name) {
                return Err(TunzipError::EdgeCode {
                    code: ErrorCode::Cooldown,
                    message: format!("name {name:?} is in cooldown"),
                    retry_after_s: None,
                    reclaim_after_ms: Some(until),
                    reason: None,
                });
            }
            let now = st.tick();
            let not_after_ms = now + 90 * DAY_MS;
            let primary = st.names.is_empty();
            let rec = NameRecord {
                name: name.to_owned(),
                fqdn: format!("{name}.{}", st.domain),
                kind: NameKind::Reserved,
                primary,
                cert_state: CertState::Valid,
                ca: Some("letsencrypt".to_owned()),
                not_after_ms: Some(not_after_ms),
                queue: None,
                transfer_to: None,
                transfer_until_ms: None,
            };
            st.names.insert(name.to_owned(), rec.clone());
            (rec, not_after_ms)
        };

        progress.report(
            "csr",
            format!("submitting CSR for {name}"),
            Some(2),
            Some(4),
        );
        progress.report(
            "queue",
            format!("issuing certificate for {}", rec.fqdn),
            Some(3),
            Some(4),
        );
        self.broadcast(CoreEvent::CertQueued {
            name: rec.name.clone(),
            position: 1,
            eta_s: 0,
        });
        self.broadcast(CoreEvent::CertReady {
            name: rec.name.clone(),
            not_after_ms,
        });
        self.broadcast(CoreEvent::NameUpdated { name: rec.clone() });
        progress.report(
            "ready",
            format!("certificate ready for {}", rec.fqdn),
            Some(4),
            Some(4),
        );
        Ok(rec)
    }

    async fn name_list(&self) -> Result<Vec<NameRecord>, TunzipError> {
        let st = self.state.lock().expect("mock lock");
        Ok(st.names.values().cloned().collect())
    }

    async fn name_release(&self, name: &str) -> Result<NameReleaseResult, TunzipError> {
        let (released_rec, reclaim_after_ms) = {
            let mut st = self.state.lock().expect("mock lock");
            let Some(mut rec) = st.names.remove(name) else {
                return Err(TunzipError::edge_code(
                    ErrorCode::NotOwner,
                    format!("mesh does not hold name {name:?}"),
                ));
            };
            let now = st.tick();
            let reclaim_after_ms = (now + 30 * DAY_MS).max(rec.not_after_ms.unwrap_or(0));
            st.cooldown_names.insert(name.to_owned(), reclaim_after_ms);
            rec.cert_state = CertState::Released;
            rec.primary = false;
            (rec, reclaim_after_ms)
        };

        self.broadcast(CoreEvent::NameUpdated { name: released_rec });
        Ok(NameReleaseResult {
            name: name.to_owned(),
            reclaim_after_ms,
        })
    }

    async fn name_primary(&self, name: &str) -> Result<NameRecord, TunzipError> {
        let updated = {
            let mut st = self.state.lock().expect("mock lock");
            if !st.names.contains_key(name) {
                return Err(TunzipError::edge_code(
                    ErrorCode::NotOwner,
                    format!("mesh does not hold name {name:?}"),
                ));
            }
            for (k, rec) in &mut st.names {
                rec.primary = k == name;
            }
            st.names.get(name).cloned().expect("checked above")
        };

        self.broadcast(CoreEvent::NameUpdated {
            name: updated.clone(),
        });
        Ok(updated)
    }

    async fn name_rotate(
        &self,
        name: &str,
        compromised: bool,
        progress: ProgressSink,
    ) -> Result<NameRecord, TunzipError> {
        let reason_label = if compromised {
            "keyCompromise"
        } else {
            "superseded"
        };
        progress.report(
            "keygen",
            format!("generating new P-256 key for {name} ({reason_label})"),
            Some(1),
            Some(3),
        );

        let (updated, not_after_ms) = {
            let mut st = self.state.lock().expect("mock lock");
            st.ensure_terms()?;
            let now = st.tick();
            let not_after_ms = now + 90 * DAY_MS;
            let Some(rec) = st.names.get_mut(name) else {
                return Err(TunzipError::edge_code(
                    ErrorCode::NotOwner,
                    format!("mesh does not hold name {name:?}"),
                ));
            };
            rec.cert_state = CertState::Valid;
            rec.not_after_ms = Some(not_after_ms);
            (rec.clone(), not_after_ms)
        };

        progress.report(
            "csr",
            format!("rotating certificate for {}", updated.fqdn),
            Some(2),
            Some(3),
        );
        self.broadcast(CoreEvent::CertReady {
            name: updated.name.clone(),
            not_after_ms,
        });
        self.broadcast(CoreEvent::NameUpdated {
            name: updated.clone(),
        });
        progress.report(
            "ready",
            format!("installed rotated certificate for {}", updated.fqdn),
            Some(3),
            Some(3),
        );
        Ok(updated)
    }

    async fn name_transfer(
        &self,
        name: &str,
        to_mesh: &str,
    ) -> Result<NameTransferResult, TunzipError> {
        if to_mesh.trim().is_empty() {
            return Err(TunzipError::InvalidInput(
                "recipient mesh ID must not be empty".to_owned(),
            ));
        }

        let (updated, transfer_until_ms) = {
            let mut st = self.state.lock().expect("mock lock");
            let now = st.tick();
            let transfer_until_ms = now + 7 * DAY_MS;
            let Some(rec) = st.names.get_mut(name) else {
                return Err(TunzipError::edge_code(
                    ErrorCode::NotOwner,
                    format!("mesh does not hold name {name:?}"),
                ));
            };
            rec.transfer_to = Some(to_mesh.to_owned());
            rec.transfer_until_ms = Some(transfer_until_ms);
            (rec.clone(), transfer_until_ms)
        };

        self.broadcast(CoreEvent::NameUpdated { name: updated });
        Ok(NameTransferResult {
            name: name.to_owned(),
            to_mesh: to_mesh.to_owned(),
            transfer_until_ms,
        })
    }

    fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.events.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::ShareTarget;

    #[tokio::test]
    async fn terms_gate_and_accept_flow() {
        let svc = MockService::new();
        let terms = svc.terms().await.unwrap();
        assert!(!terms.accepted);

        let err = svc
            .name_reserve("sky", ProgressSink::noop())
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), Some(ErrorCode::TermsRequired));

        let accepted = svc
            .accept_terms(&terms.edge_id, &terms.terms_rev)
            .await
            .unwrap();
        assert!(accepted.accepted);

        let status = svc.status().await.unwrap();
        assert!(status.terms_ok);
    }

    #[tokio::test]
    async fn full_name_and_share_lifecycle_emits_progress_and_events() {
        let svc = MockService::with_terms_accepted();
        let mut events = svc.subscribe();

        // Check availability.
        let avail = svc.name_check("sky").await.unwrap();
        assert!(avail.available);
        let taken = svc.name_check("taken").await.unwrap();
        assert!(!taken.available);
        assert_eq!(taken.reason.as_deref(), Some("taken"));

        // Reserve name with progress tracking.
        let (sink, mut progress_rx) = ProgressSink::channel();
        let rec = svc.name_reserve("sky", sink).await.unwrap();
        assert_eq!(rec.name, "sky");
        assert_eq!(rec.fqdn, "sky.tun.zip");
        assert!(rec.primary);
        assert_eq!(rec.cert_state, CertState::Valid);

        let mut stages = Vec::new();
        while let Ok(u) = progress_rx.try_recv() {
            stages.push(u.stage);
        }
        assert_eq!(stages, vec!["claim", "csr", "queue", "ready"]);

        // Start a password-protected share.
        let (share_sink, mut share_progress) = ProgressSink::channel();
        let created = svc
            .share_start(
                ShareSpec {
                    target: ShareTarget::Port(3000),
                    name: Some("sky".into()),
                    sub: Some("api".into()),
                    path_prefix: None,
                    expires: Some(Expiry::H1),
                    password: true,
                    interstitial: Some(true),
                },
                share_sink,
            )
            .await
            .unwrap();
        assert_eq!(created.host, "api.sky.tun.zip");
        assert_eq!(created.url, "https://api.sky.tun.zip");
        assert!(created.password.is_some());
        assert!(created.password_protected);
        assert!(share_progress.try_recv().is_ok());

        // Password must NOT leak in share_list or status.
        let listed = svc.share_list().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].password.is_none());
        let status = svc.status().await.unwrap();
        assert!(status.shares[0].password.is_none());

        // Rotate and transfer name.
        let rotated = svc
            .name_rotate("sky", true, ProgressSink::noop())
            .await
            .unwrap();
        assert!(rotated.not_after_ms.unwrap() > rec.not_after_ms.unwrap());

        let xfer = svc.name_transfer("sky", "other-mesh-id").await.unwrap();
        assert_eq!(xfer.to_mesh, "other-mesh-id");

        // Stop share by host and release name.
        let stopped = svc
            .share_stop(Target::Host("api.sky.tun.zip".into()))
            .await
            .unwrap();
        assert_eq!(stopped.len(), 1);
        assert_eq!(stopped[0].state, ShareState::Stopped);
        assert!(svc.share_list().await.unwrap().is_empty());

        let released = svc.name_release("sky").await.unwrap();
        assert_eq!(released.name, "sky");
        let after_release = svc.name_check("sky").await.unwrap();
        assert!(!after_release.available);
        assert_eq!(after_release.reason.as_deref(), Some("cooldown"));

        // Verify broadcast events flowed.
        let mut received = Vec::new();
        while let Ok(ev) = events.try_recv() {
            received.push(ev);
        }
        assert!(
            received
                .iter()
                .any(|e| matches!(e, CoreEvent::ShareUpdated { .. }))
        );
        assert!(
            received
                .iter()
                .any(|e| matches!(e, CoreEvent::ShareStopped { .. }))
        );
        assert!(
            received
                .iter()
                .any(|e| matches!(e, CoreEvent::CertReady { .. }))
        );
    }
}
