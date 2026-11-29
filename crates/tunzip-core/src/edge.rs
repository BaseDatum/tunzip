//! Blind-edge QUIC transport (`iroh` `presets::Minimal` + per-connection `QuicTransportConfig`),
//! self-signed 24h delegations (`SelfHolder`), HTTP/1.1-per-bi-stream control client (`Control`),
//! incremental SSE parser with 90s watchdog, and the edge connection state machine with 10-minute
//! standby failover and `welcome.retire` pin updates.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper_util::rt::TokioIo;
use iroh::endpoint::{ConnectOptions, QuicTransportConfig, presets};
use iroh::{Endpoint, RelayMap, RelayMode};
use iroh_base::{RelayUrl, TransportAddr};
use parking_lot::Mutex;
use serde::de::DeserializeOwned;
use share_proto::{
    CsrQuery, EdgePins, EndpointAddr, ErrorBody, ErrorCode, Event, Hello, Info, KillReason,
    NamesStatus, NamesStatusRequest, PublicKey, RoutesPut, SecretKey, ShareEdgeTicket, Signed,
    Welcome, limits, paths,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OnceCell, mpsc, watch};

use crate::contract::EdgeState;
use crate::files;

/// Per-stream QUIC receive window: 256 visitor streams × 256 KiB = 64 MiB connection window.
const STREAM_WINDOW: u32 = 256 * 1024;
/// Timeout for dialing the edge endpoint.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Per-connection QUIC transport config for the blind-edge tunnel.
pub fn tunnel_transport() -> QuicTransportConfig {
    let streams = limits::VISITOR_STREAMS_PER_TUNNEL;
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(streams.into())
        .stream_receive_window(STREAM_WINDOW.into())
        .receive_window((STREAM_WINDOW * streams).into())
        .send_window(u64::from(STREAM_WINDOW) * u64::from(streams))
        .build()
}

/// A bidirectional QUIC stream.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Boxed bidirectional stream.
pub type Stream = Box<dyn Io>;

/// Active QUIC connection to a blind edge on `theuth/share/1`.
#[async_trait::async_trait]
pub trait EdgeConn: Send + Sync {
    /// Open a client-initiated bi-stream for one HTTP/1.1 control request.
    async fn open(&self) -> io::Result<Stream>;
    /// Accept the next edge-initiated visitor bi-stream; `None` once closed.
    async fn accept(&self) -> Option<Stream>;
    /// Close the connection.
    fn close(&self);
    /// Returns `true` if the connection has already closed.
    fn is_closed(&self) -> bool {
        false
    }
}

#[async_trait::async_trait]
impl EdgeConn for iroh::endpoint::Connection {
    async fn open(&self) -> io::Result<Stream> {
        let open = tokio::time::timeout(
            Duration::from_millis(limits::OPEN_BI_TIMEOUT_MS),
            self.open_bi(),
        );
        let (send, recv) = open
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "open_bi to edge timed out"))?
            .map_err(io::Error::other)?;
        Ok(Box::new(tokio::io::join(recv, send)))
    }

    async fn accept(&self) -> Option<Stream> {
        let (send, recv) = self.accept_bi().await.ok()?;
        Some(Box::new(tokio::io::join(recv, send)))
    }

    fn close(&self) {
        iroh::endpoint::Connection::close(self, 0u32.into(), b"tunzip: closed");
    }

    fn is_closed(&self) -> bool {
        self.close_reason().is_some()
    }
}

/// Dials an edge `EndpointAddr` with the supported ALPNs.
#[async_trait::async_trait]
pub trait EdgeDialer: Send + Sync {
    /// Dial `addr` offering `alpns` (newest first).
    async fn dial(&self, addr: EndpointAddr, alpns: &[&[u8]]) -> anyhow::Result<Arc<dyn EdgeConn>>;
}

/// Standalone `iroh` dialer using `presets::Minimal`, the local `engine_key`, and the edge
/// ticket's relays/addrs (no pkarr/mDNS discovery published).
pub struct IrohDialer {
    engine_key: SecretKey,
    relay_urls: Vec<RelayUrl>,
    endpoint: OnceCell<Endpoint>,
}

impl IrohDialer {
    /// Construct a dialer for `engine_key`, configuring any relay URLs referenced by `tickets`.
    pub fn new(engine_key: SecretKey, tickets: &[ShareEdgeTicket]) -> Self {
        let mut relay_urls: Vec<RelayUrl> = Vec::new();
        for t in tickets {
            for addr in &t.addr.addrs {
                if let TransportAddr::Relay(url) = addr
                    && !relay_urls.contains(url)
                {
                    relay_urls.push(url.clone());
                }
            }
        }
        Self {
            engine_key,
            relay_urls,
            endpoint: OnceCell::new(),
        }
    }

    async fn endpoint(&self) -> anyhow::Result<&Endpoint> {
        self.endpoint
            .get_or_try_init(|| async {
                let relay_mode = if self.relay_urls.is_empty() {
                    RelayMode::Disabled
                } else {
                    RelayMode::Custom(RelayMap::from_iter(self.relay_urls.iter().cloned()))
                };
                Endpoint::builder(presets::Minimal)
                    .secret_key(self.engine_key.clone())
                    .relay_mode(relay_mode)
                    .bind()
                    .await
                    .context("bind local iroh endpoint")
            })
            .await
    }

    /// Close the underlying iroh endpoint if it was started.
    pub async fn close(&self) {
        if let Some(ep) = self.endpoint.get() {
            ep.close().await;
        }
    }
}

#[async_trait::async_trait]
impl EdgeDialer for IrohDialer {
    async fn dial(&self, addr: EndpointAddr, alpns: &[&[u8]]) -> anyhow::Result<Arc<dyn EdgeConn>> {
        let ep = self.endpoint().await?;
        let alpn = alpns.first().context("no ALPN to offer")?;
        let mut opts = ConnectOptions::new().with_transport_config(tunnel_transport());
        if alpns.len() > 1 {
            let extra: Vec<Vec<u8>> = alpns[1..].iter().map(|a| a.to_vec()).collect();
            opts = opts.with_additional_alpns(extra);
        }
        let id = addr.id;
        let dial = async {
            let connecting = ep.connect_with_opts(addr, alpn, opts).await?;
            anyhow::Ok(connecting.await?)
        };
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, dial)
            .await
            .context("dial edge timed out")?
            .with_context(|| format!("dial edge {}", id.fmt_short()))?;
        Ok(Arc::new(conn))
    }
}

/// Signs 24-hour delegations authorizing `engine` under `mesh`.
#[async_trait::async_trait]
pub trait DelegationSource: Send + Sync {
    /// Produce a signed [`share_proto::Delegation`] for `edge`/`domain`.
    async fn delegate(
        &self,
        edge: PublicKey,
        domain: &str,
        edge_now_ms: u64,
    ) -> anyhow::Result<Signed>;
}

/// Standalone "mesh of one" delegation signer: local `mesh_key` signs for distinct `engine` key.
pub struct SelfHolder {
    /// Owner Ed25519 key (`keys/mesh.key`).
    pub mesh_key: SecretKey,
    /// Distinct engine Ed25519 public key (`keys/engine.key`).
    pub engine: PublicKey,
}

#[async_trait::async_trait]
impl DelegationSource for SelfHolder {
    async fn delegate(
        &self,
        edge: PublicKey,
        domain: &str,
        edge_now_ms: u64,
    ) -> anyhow::Result<Signed> {
        anyhow::ensure!(
            self.mesh_key.public() != self.engine,
            "mesh key and engine key must be distinct"
        );
        let d = share_proto::Delegation::new(
            domain.to_owned(),
            edge,
            self.mesh_key.public(),
            self.engine,
            files::now_ms(),
            edge_now_ms,
        );
        Ok(d.sign(&self.mesh_key)?)
    }
}

/// Control-plane error returned by [`Control`].
#[derive(Debug, thiserror::Error)]
pub enum EdgeError {
    /// Edge responded `4xx`/`5xx` with a structured [`ErrorBody`].
    #[error("edge answered {status}: {}", body.code)]
    Http {
        /// HTTP status code.
        status: u16,
        /// Structured error payload.
        body: Box<ErrorBody>,
    },
    /// Stream, HTTP, or JSON transport error.
    #[error("edge transport: {0}")]
    Transport(#[from] anyhow::Error),
}

impl EdgeError {
    /// Returns the wire [`ErrorCode`] if the edge answered with one.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            EdgeError::Http { body, .. } => Some(body.code),
            EdgeError::Transport(_) => None,
        }
    }
}

impl From<EdgeError> for crate::contract::TunzipError {
    fn from(e: EdgeError) -> Self {
        match e {
            EdgeError::Http { body, .. } => crate::contract::TunzipError::from(*body),
            EdgeError::Transport(err) => crate::contract::TunzipError::Edge(err.to_string()),
        }
    }
}

/// Response from `POST /v1/names/{name}/csr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CsrAnswer {
    /// `200 OK`: certificate chain issued immediately.
    Issued(share_proto::CertChain),
    /// `202 Accepted`: order queued or in progress.
    Pending(share_proto::CertPending),
}

/// HTTP/1.1-per-bi-stream control-plane client over one [`EdgeConn`].
#[derive(Clone)]
pub struct Control {
    conn: Arc<dyn EdgeConn>,
}

type Resp = hyper::Response<hyper::body::Incoming>;

impl Control {
    /// Wrap `conn` in a control client.
    pub fn new(conn: Arc<dyn EdgeConn>) -> Self {
        Self { conn }
    }

    /// Returns `true` if the underlying connection is closed.
    pub fn is_closed(&self) -> bool {
        self.conn.is_closed()
    }

    /// Close the underlying connection.
    pub fn close(&self) {
        self.conn.close();
    }

    async fn send(
        &self,
        method: http::Method,
        path: &str,
        body: Bytes,
        ctype: &str,
    ) -> Result<Resp, EdgeError> {
        let stream = self.conn.open().await.map_err(anyhow::Error::from)?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(anyhow::Error::from)?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = http::Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::HOST, "edge")
            .header(http::header::CONTENT_TYPE, ctype)
            .body(Full::new(body))
            .map_err(anyhow::Error::from)?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(anyhow::Error::from)?;
        if resp.status().is_client_error() || resp.status().is_server_error() {
            let status = resp.status().as_u16();
            let bytes = read_limited(resp).await?;
            let body = serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| ErrorBody::new(ErrorCode::Unknown));
            return Err(EdgeError::Http {
                status,
                body: Box::new(body),
            });
        }
        Ok(resp)
    }

    async fn json<T: DeserializeOwned>(
        &self,
        method: http::Method,
        path: &str,
        body: Option<&impl serde::Serialize>,
    ) -> Result<(u16, T), EdgeError> {
        let bytes = match body {
            Some(b) => Bytes::from(serde_json::to_vec(b).map_err(anyhow::Error::from)?),
            None => Bytes::new(),
        };
        let resp = self.send(method, path, bytes, "application/json").await?;
        let status = resp.status().as_u16();
        let bytes = read_limited(resp).await?;
        let v = if bytes.is_empty() {
            serde_json::from_slice(b"null")
        } else {
            serde_json::from_slice(&bytes)
        }
        .map_err(anyhow::Error::from)?;
        Ok((status, v))
    }

    /// `GET /v1/info`.
    pub async fn info(&self) -> Result<Info, EdgeError> {
        Ok(self
            .json(http::Method::GET, paths::INFO, None::<&()>)
            .await?
            .1)
    }

    /// `POST /v1/hello`.
    pub async fn hello(&self, h: &Hello) -> Result<Welcome, EdgeError> {
        Ok(self
            .json(http::Method::POST, paths::HELLO, Some(h))
            .await?
            .1)
    }

    /// `POST /v1/names/status`.
    pub async fn names_status(&self, r: &NamesStatusRequest) -> Result<NamesStatus, EdgeError> {
        Ok(self
            .json(http::Method::POST, paths::NAMES_STATUS, Some(r))
            .await?
            .1)
    }

    /// `PUT /v1/routes` (atomic full-set replacement without per-host timestamps).
    pub async fn put_routes(&self, hosts: Vec<String>) -> Result<(), EdgeError> {
        self.put_routes_at(RoutesPut {
            hosts,
            published_ms: Default::default(),
        })
        .await
    }

    /// `PUT /v1/routes` with per-host `published_ms` timestamps.
    pub async fn put_routes_at(&self, put: RoutesPut) -> Result<(), EdgeError> {
        let _: (u16, serde_json::Value) = self
            .json(http::Method::PUT, paths::ROUTES, Some(&put))
            .await?;
        Ok(())
    }

    /// `POST /v1/names/{name}/transfer`.
    pub async fn transfer(
        &self,
        name: &str,
        to_mesh: PublicKey,
    ) -> Result<share_proto::TransferAccepted, EdgeError> {
        let req = share_proto::TransferRequest { to_mesh };
        Ok(self
            .json(http::Method::POST, &paths::name_transfer(name), Some(&req))
            .await?
            .1)
    }

    /// `GET /v1/mesh`.
    pub async fn mesh(&self) -> Result<share_proto::MeshStatus, EdgeError> {
        Ok(self
            .json(http::Method::GET, paths::MESH, None::<&()>)
            .await?
            .1)
    }

    /// `GET /v1/names/{name}`.
    pub async fn check_name(&self, name: &str) -> Result<share_proto::NameAvailability, EdgeError> {
        Ok(self
            .json(http::Method::GET, &paths::name(name), None::<&()>)
            .await?
            .1)
    }

    /// `POST /v1/names` (client-drawn random 6-char name).
    pub async fn allocate(&self, name: &str) -> Result<share_proto::NameGranted, EdgeError> {
        let req = share_proto::NameRequest {
            name: name.to_owned(),
        };
        Ok(self
            .json(http::Method::POST, paths::NAMES, Some(&req))
            .await?
            .1)
    }

    /// `PUT /v1/names/{name}` (claim reserved name or accept transfer).
    pub async fn claim(&self, name: &str) -> Result<share_proto::NameGranted, EdgeError> {
        Ok(self
            .json(http::Method::PUT, &paths::name(name), None::<&()>)
            .await?
            .1)
    }

    /// `DELETE /v1/names/{name}`.
    pub async fn release(&self, name: &str) -> Result<share_proto::NameReleased, EdgeError> {
        Ok(self
            .json(http::Method::DELETE, &paths::name(name), None::<&()>)
            .await?
            .1)
    }

    /// `POST /v1/names/{name}/csr` with DER PKCS#10 body and optional rotation flags.
    pub async fn csr(
        &self,
        name: &str,
        der: Vec<u8>,
        query: CsrQuery,
    ) -> Result<CsrAnswer, EdgeError> {
        let resp = self
            .send(
                http::Method::POST,
                &paths::name_csr_query(name, &query),
                der.into(),
                "application/pkcs10",
            )
            .await?;
        let status = resp.status().as_u16();
        let bytes = read_limited(resp).await?;
        Ok(if status == 202 {
            CsrAnswer::Pending(serde_json::from_slice(&bytes).map_err(anyhow::Error::from)?)
        } else {
            CsrAnswer::Issued(serde_json::from_slice(&bytes).map_err(anyhow::Error::from)?)
        })
    }

    /// `GET /v1/names/{name}/cert`.
    pub async fn cert(&self, name: &str) -> Result<share_proto::CertChain, EdgeError> {
        Ok(self
            .json(http::Method::GET, &paths::name_cert(name), None::<&()>)
            .await?
            .1)
    }

    /// `POST /v1/mesh/stop`.
    pub async fn stop_all(&self) -> Result<share_proto::StopAll, EdgeError> {
        Ok(self
            .json(http::Method::POST, paths::MESH_STOP, None::<&()>)
            .await?
            .1)
    }

    /// `GET /v1/events`: SSE stream with default 90-second idle watchdog.
    pub async fn events(&self) -> Result<mpsc::Receiver<Event>, EdgeError> {
        self.events_with_timeout(SSE_IDLE_TIMEOUT).await
    }

    /// `GET /v1/events` with an explicit idle watchdog duration.
    pub async fn events_with_timeout(
        &self,
        idle: Duration,
    ) -> Result<mpsc::Receiver<Event>, EdgeError> {
        let resp = self
            .send(
                http::Method::GET,
                paths::EVENTS,
                Bytes::new(),
                "text/event-stream",
            )
            .await?;
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut body = resp.into_body();
            let mut parser = SseParser::default();
            loop {
                let frame = match tokio::time::timeout(idle, body.frame()).await {
                    Ok(Some(Ok(f))) => f,
                    Ok(Some(Err(_))) | Ok(None) => break,
                    Err(_) => {
                        tracing::warn!("edge SSE stream silent for {idle:?}; closing to reconnect");
                        break;
                    }
                };
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                for ev in parser.push(&data) {
                    if tx.send(ev).await.is_err() {
                        return;
                    }
                }
            }
        });
        Ok(rx)
    }
}

async fn read_limited(resp: Resp) -> Result<Bytes, EdgeError> {
    Ok(Limited::new(resp.into_body(), limits::MAX_JSON_BODY)
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("edge body: {e}"))?
        .to_bytes())
}

/// Maximum SSE line length kept.
pub const SSE_MAX_LINE: usize = 64 * 1024;
/// Maximum SSE data payload size kept.
pub const SSE_MAX_DATA: usize = limits::MAX_JSON_BODY;

/// Incremental `text/event-stream` parser for `event:` + `data:` records.
#[derive(Default)]
pub struct SseParser {
    buf: Vec<u8>,
    skipping: bool,
    event: Option<String>,
    data: String,
    oversize: bool,
}

impl SseParser {
    /// Feed incoming bytes; returns all complete, recognized [`Event`]s.
    pub fn push(&mut self, mut bytes: &[u8]) -> Vec<Event> {
        let mut out = Vec::new();
        while let Some(i) = bytes.iter().position(|&b| b == b'\n') {
            let (head, tail) = (&bytes[..i], &bytes[i + 1..]);
            bytes = tail;
            if std::mem::take(&mut self.skipping) {
                self.buf.clear();
                continue;
            }
            if self.buf.len() + head.len() > SSE_MAX_LINE {
                self.buf.clear();
                continue;
            }
            self.buf.extend_from_slice(head);
            let raw = std::mem::take(&mut self.buf);
            let line = String::from_utf8_lossy(&raw);
            self.line(line.trim_end_matches('\r'), &mut out);
        }
        if !self.skipping {
            if self.buf.len() + bytes.len() > SSE_MAX_LINE {
                self.buf.clear();
                self.skipping = true;
            } else {
                self.buf.extend_from_slice(bytes);
            }
        }
        out
    }

    fn line(&mut self, line: &str, out: &mut Vec<Event>) {
        if line.is_empty() {
            if let Some(name) = self.event.take()
                && !std::mem::take(&mut self.oversize)
                && let Ok(Some(ev)) = Event::parse(&name, &self.data)
            {
                out.push(ev);
            }
            self.oversize = false;
            self.data.clear();
        } else if let Some(v) = line.strip_prefix("event:") {
            self.event = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("data:") {
            let v = v.trim_start();
            if self.oversize || self.data.len() + v.len() + 1 > SSE_MAX_DATA {
                self.oversize = true;
                self.data.clear();
                return;
            }
            if !self.data.is_empty() {
                self.data.push('\n');
            }
            self.data.push_str(v);
        }
    }
}

/// Protocol or client-version incompatibility with the edge.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Incompatible {
    /// Edge speaks a different protocol major.
    #[error("protocol_mismatch: edge speaks v{edge}, tunzip speaks v{ours}")]
    Protocol {
        /// Edge protocol major.
        edge: u32,
        /// Local protocol major.
        ours: u32,
    },
    /// Local client version is below `min_client`.
    #[error("client_too_old: edge requires {min} or newer")]
    ClientTooOld {
        /// Edge `min_client` version string.
        min: String,
    },
}

/// Validate edge protocol major and `min_client` against local agent string `me`.
pub fn compat(v: u32, min_client: &str, me: &str) -> Result<(), Incompatible> {
    if v != share_proto::PROTOCOL_MAJOR {
        return Err(Incompatible::Protocol {
            edge: v,
            ours: share_proto::PROTOCOL_MAJOR,
        });
    }
    if !share_proto::version::client_ok(me, min_client) {
        return Err(Incompatible::ClientTooOld {
            min: min_client.to_owned(),
        });
    }
    Ok(())
}

/// Callbacks from the edge [`Client`] state machine into [`crate::engine::TunzipCore`].
#[async_trait::async_trait]
pub trait Attachment: Send + Sync {
    /// Current route set to publish on attach (`PUT /v1/routes`).
    async fn routes(&self) -> RoutesPut;
    /// Called on every `welcome` (initial attach, renewal, or terms acceptance).
    async fn welcome(&self, control: &Control, info: &Info, welcome: &Welcome, standby: bool);
    /// Called when `welcome.retire` updates the pinned edge keys.
    async fn pins_updated(&self, pins: EdgePins);
    /// Called for SSE events other than `drain` (and non-fatal `kill`).
    async fn event(&self, control: &Control, event: Event);
    /// Called for each edge-opened visitor bi-stream.
    fn visitor(&self, stream: Stream);
    /// Called whenever the edge connection drops.
    fn lost(&self);
    /// Called whenever the high-level [`EdgeState`] changes.
    fn state(&self, state: EdgeState, detail: Option<String>);
}

/// Exponential backoff: 1 s doubling to 5 min, ±20% jitter.
pub fn backoff(attempt: u32) -> Duration {
    let base = 1000u64.saturating_mul(1u64 << attempt.min(9)).min(300_000);
    let jitter = (uuid::Uuid::new_v4().as_u128() % 401) as i64 - 200;
    Duration::from_millis((base as i64 + base as i64 * jitter / 1000).max(0) as u64)
}

/// Delegation renewal interval (12 hours).
pub const RENEW: Duration = Duration::from_millis(limits::DELEGATION_RENEW_MS);
/// Wait after clock skew rejection (5 minutes).
pub const CLOCK_RETRY: Duration = Duration::from_secs(300);
/// SSE silence watchdog (90 seconds; edge sends keepalives every 15 seconds).
pub const SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Time the primary edge must be unreachable before failing over to standby (10 minutes).
pub const STANDBY_AFTER: Duration = Duration::from_millis(limits::STANDBY_AFTER_MS);

/// Overridable timings for [`Client`] (used in tests for fast failover/renewal).
#[derive(Clone, Debug)]
pub struct Timing {
    /// Dial retry backoff function.
    pub backoff: fn(u32) -> Duration,
    /// Delegation renewal interval.
    pub renew: Duration,
    /// Wait after clock skew rejection.
    pub clock_retry: Duration,
    /// Random jitter before redialing after a drain.
    pub drain_redial: fn() -> Duration,
    /// SSE idle watchdog duration.
    pub sse_idle: Duration,
    /// Duration primary must be unreachable before dialing standby.
    pub standby_after: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            backoff,
            renew: RENEW,
            clock_retry: CLOCK_RETRY,
            drain_redial: || {
                Duration::from_millis(1000 + (uuid::Uuid::new_v4().as_u128() % 4000) as u64)
            },
            sse_idle: SSE_IDLE_TIMEOUT,
            standby_after: STANDBY_AFTER,
        }
    }
}

/// Edge tunnel state machine with 10-minute standby failover and `welcome.retire` pin updates.
pub struct Client {
    /// Endpoint dialer.
    pub dialer: Arc<dyn EdgeDialer>,
    /// Delegation signer.
    pub delegation: Arc<dyn DelegationSource>,
    /// Configured edge tickets (live first, optional standby second).
    pub tickets: Vec<ShareEdgeTicket>,
    /// Mutable pin state (tracks `welcome.retire` promotions).
    pub pins: Arc<Mutex<EdgePins>>,
    /// Accepted terms revision per edge (or active revision for current edge); changing it while
    /// attached triggers an immediate re-`hello`.
    pub terms_rev: watch::Receiver<Option<String>>,
    /// Engine callbacks.
    pub attachment: Arc<dyn Attachment>,
    /// Timings.
    pub timing: Timing,
}

enum Next {
    Dial,
    Idle,
    Error(String),
}

impl Client {
    /// Initialize [`EdgePins`] from `tickets`, reusing `saved` if its keys belong to `tickets`.
    pub fn init_pins(tickets: &[ShareEdgeTicket], saved: Option<EdgePins>) -> Option<EdgePins> {
        let first = tickets.first()?.edge_id();
        let second = tickets.get(1).map(|t| t.edge_id());
        if let Some(p) = saved
            && tickets.iter().any(|t| t.edge_id() == p.live)
        {
            return Some(p);
        }
        Some(EdgePins::new(first, second))
    }

    fn ticket_for(&self, id: PublicKey) -> Option<&ShareEdgeTicket> {
        self.tickets.iter().find(|t| t.edge_id() == id)
    }

    /// Run the connection state machine until `need` is dropped.
    pub async fn run(mut self, mut need: watch::Receiver<bool>) {
        let mut attempt = 0u32;
        let mut unreachable_since: Option<tokio::time::Instant> = None;

        loop {
            self.attachment.state(EdgeState::Disconnected, None);
            if need.wait_for(|n| *n).await.is_err() {
                return;
            }
            loop {
                if !*need.borrow() {
                    break;
                }
                self.attachment.state(EdgeState::Connecting, None);
                let next = tokio::select! {
                    n = self.session(&mut attempt, &mut unreachable_since) => n,
                    _ = need.wait_for(|n| !*n) => Next::Idle,
                };
                match next {
                    Next::Idle => break,
                    Next::Dial => {
                        let wait = (self.timing.backoff)(attempt);
                        attempt = attempt.saturating_add(1);
                        tokio::select! {
                            _ = tokio::time::sleep(wait) => {}
                            _ = need.wait_for(|n| !*n) => break,
                        }
                    }
                    Next::Error(reason) => {
                        self.attachment.state(EdgeState::Error, Some(reason));
                        if need.changed().await.is_err() {
                            return;
                        }
                        attempt = 0;
                        unreachable_since = None;
                    }
                }
            }
        }
    }

    async fn session(
        &mut self,
        attempt: &mut u32,
        unreachable_since: &mut Option<tokio::time::Instant>,
    ) -> Next {
        let pins = self.pins.lock().clone();
        let order = pins.dial_order();
        let allow_standby =
            unreachable_since.is_some_and(|t| t.elapsed() >= self.timing.standby_after);

        let mut candidates: Vec<(PublicKey, bool)> = Vec::new();
        for (i, id) in order.into_iter().enumerate() {
            let is_standby = i > 0;
            if is_standby && !allow_standby {
                continue;
            }
            candidates.push((id, is_standby));
        }
        if candidates.is_empty() {
            return Next::Error("no edge ticket configured".into());
        }

        let mut dialed = None;
        for (id, is_standby) in candidates {
            let Some(ticket) = self.ticket_for(id).cloned() else {
                continue;
            };
            match self
                .dialer
                .dial(ticket.addr.clone(), share_proto::ALPNS)
                .await
            {
                Ok(c) => {
                    dialed = Some((ticket, c, is_standby));
                    break;
                }
                Err(e) => {
                    tracing::debug!("dial edge {}: {e:#}", ticket.edge_id());
                    if !is_standby && unreachable_since.is_none() {
                        *unreachable_since = Some(tokio::time::Instant::now());
                    }
                }
            }
        }

        let Some((ticket, conn, is_standby)) = dialed else {
            return Next::Dial;
        };

        let _lost = Lost(conn.clone(), self.attachment.clone());
        let next = self
            .attached(&ticket, conn, is_standby, attempt, unreachable_since)
            .await;
        next
    }

    async fn attached(
        &mut self,
        ticket: &ShareEdgeTicket,
        conn: Arc<dyn EdgeConn>,
        mut is_standby: bool,
        attempt: &mut u32,
        unreachable_since: &mut Option<tokio::time::Instant>,
    ) -> Next {
        let control = Control::new(conn.clone());
        let info = match control.info().await {
            Ok(i) => i,
            Err(e) if e.code() == Some(ErrorCode::ClientTooOld) => {
                return Next::Error("client_too_old".into());
            }
            Err(_) => return Next::Dial,
        };
        if info.edge_id != ticket.edge_id() {
            return Next::Error("edge public key does not match ticket".into());
        }
        let me = files::client_agent();
        if let Err(e) = compat(info.v, &info.min_client, &me) {
            return Next::Error(e.to_string());
        }

        let welcome = match self.hello(&control, &info, ticket).await {
            Ok(w) => w,
            Err(n) => return n,
        };
        if let Err(e) = compat(welcome.v, &welcome.min_client, &me) {
            return Next::Error(e.to_string());
        }

        // Apply `welcome.retire` if the promoted standby retired the old live key.
        if let Some(ref retire) = welcome.retire {
            let updated = {
                let mut pins = self.pins.lock();
                match pins.accept_retire(retire, &info.edge_id) {
                    Ok(_) => Some(pins.clone()),
                    Err(e) => {
                        tracing::warn!("ignoring invalid welcome.retire: {e}");
                        None
                    }
                }
            };
            if let Some(pins) = updated {
                is_standby = false;
                self.attachment.pins_updated(pins).await;
            }
        }

        *attempt = 0;
        if !is_standby {
            *unreachable_since = None;
        }
        self.attachment
            .welcome(&control, &info, &welcome, is_standby)
            .await;

        let mut events = match control.events_with_timeout(self.timing.sse_idle).await {
            Ok(rx) => rx,
            Err(_) => return Next::Dial,
        };
        if let Err(e) = control.put_routes_at(self.attachment.routes().await).await {
            tracing::warn!("PUT /v1/routes on attach: {e}");
        }
        let live_state = if is_standby {
            EdgeState::Standby
        } else {
            EdgeState::Attached
        };
        self.attachment.state(live_state, None);

        let accept = {
            let (conn, att) = (conn.clone(), self.attachment.clone());
            tokio::spawn(async move {
                while let Some(s) = conn.accept().await {
                    att.visitor(s);
                }
            })
        };
        let _abort = AbortOnDrop(accept);

        let mut renew = tokio::time::interval_at(
            tokio::time::Instant::now() + self.timing.renew,
            self.timing.renew,
        );

        loop {
            tokio::select! {
                ev = events.recv() => match ev {
                    None => return Next::Dial,
                    Some(Event::Drain(d)) => {
                        self.attachment.state(EdgeState::Draining, None);
                        tokio::time::sleep(Duration::from_secs(d.secs)).await;
                        tokio::time::sleep((self.timing.drain_redial)()).await;
                        return Next::Dial;
                    }
                    Some(Event::Kill(k)) if k.host.is_none() => match k.reason {
                        KillReason::DelegationExpired => {
                            match self.hello(&control, &info, ticket).await {
                                Ok(w) => {
                                    self.attachment.welcome(&control, &info, &w, is_standby).await;
                                    self.attachment.state(live_state, None);
                                }
                                Err(n) => return n,
                            }
                        }
                        KillReason::Revoked => {
                            self.attachment.event(&control, Event::Kill(k)).await;
                            return Next::Error("engine revoked by edge".into());
                        }
                        _ => {
                            self.attachment.event(&control, Event::Kill(k)).await;
                            return Next::Dial;
                        }
                    },
                    Some(ev) => self.attachment.event(&control, ev).await,
                },
                _ = renew.tick() => {
                    match self.hello(&control, &info, ticket).await {
                        Ok(w) => {
                            self.attachment.welcome(&control, &info, &w, is_standby).await;
                            self.attachment.state(live_state, None);
                        }
                        Err(n) => return n,
                    }
                }
                changed = self.terms_rev.changed() => {
                    if changed.is_ok() {
                        match self.hello(&control, &info, ticket).await {
                            Ok(w) => {
                                self.attachment.welcome(&control, &info, &w, is_standby).await;
                                self.attachment.state(live_state, None);
                            }
                            Err(n) => return n,
                        }
                    }
                }
            }
        }
    }

    async fn hello(
        &mut self,
        control: &Control,
        info: &Info,
        ticket: &ShareEdgeTicket,
    ) -> Result<Welcome, Next> {
        let delegation = match self
            .delegation
            .delegate(info.edge_id, &info.domain, info.now_ms)
            .await
        {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!("delegation failed: {e:#}");
                return Err(Next::Dial);
            }
        };
        let terms_rev = self.terms_rev.borrow_and_update().clone();
        let hello = Hello {
            v: share_proto::PROTOCOL_MAJOR,
            delegation,
            invite: ticket.invite,
            client: files::client_agent(),
            terms_rev,
        };
        match control.hello(&hello).await {
            Ok(w) => Ok(w),
            Err(e) => Err(match e.code() {
                Some(ErrorCode::DelegationNotYetValid | ErrorCode::DelegationExpired) => {
                    tokio::time::sleep(self.timing.clock_retry).await;
                    Next::Dial
                }
                Some(
                    ErrorCode::Internal
                    | ErrorCode::Unknown
                    | ErrorCode::RateLimited
                    | ErrorCode::Paced
                    | ErrorCode::EdgeFull
                    | ErrorCode::MeshRekeyed,
                ) => Next::Dial,
                Some(code) => Next::Error(code.as_str().to_owned()),
                None => Next::Dial,
            }),
        }
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Lost(Arc<dyn EdgeConn>, Arc<dyn Attachment>);

impl Drop for Lost {
    fn drop(&mut self) {
        self.0.close();
        self.1.lost();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use share_proto::{Delegation, EdgeIdentity, Retire};

    #[tokio::test]
    async fn self_holder_delegation_verifies_against_share_proto() {
        let mesh = SecretKey::generate();
        let engine = SecretKey::generate();
        let edge = SecretKey::generate();
        let holder = SelfHolder {
            mesh_key: mesh.clone(),
            engine: engine.public(),
        };
        let now = files::now_ms();
        let signed = holder
            .delegate(edge.public(), "tun.zip", now)
            .await
            .unwrap();
        let id = EdgeIdentity {
            edge: edge.public(),
            domain: "tun.zip".into(),
        };
        let d = Delegation::verify(
            &signed,
            &engine.public(),
            &id,
            now,
            limits::DELEGATION_MAX_TTL_MS,
        )
        .unwrap();
        assert_eq!(d.mesh, mesh.public());
        assert_eq!(d.engine, engine.public());
        assert_ne!(d.mesh, d.engine);
        assert_eq!(d.expires_ms - d.issued_ms, limits::DELEGATION_TTL_MS);

        // Same key for mesh and engine is rejected.
        let bad = SelfHolder {
            mesh_key: mesh.clone(),
            engine: mesh.public(),
        };
        assert!(bad.delegate(edge.public(), "tun.zip", now).await.is_err());
    }

    #[test]
    fn sse_parser_handles_split_chunks_and_unknown_events() {
        let mut p = SseParser::default();
        assert!(p.push(b"event: cert\nda").is_empty());
        let evs = p.push(b"ta: {\"name\":\"sky\"}\n\nevent: future\ndata: {}\n\n");
        assert_eq!(
            evs,
            vec![Event::Cert(share_proto::events::CertEvent {
                name: "sky".into()
            })]
        );
    }

    #[test]
    fn standby_retire_updates_edge_pins() {
        let live = SecretKey::generate();
        let standby = SecretKey::generate();
        let mut pins = EdgePins::new(live.public(), Some(standby.public()));
        assert_eq!(pins.dial_order(), vec![live.public(), standby.public()]);

        let retire = Retire {
            v: Retire::VERSION,
            edge: standby.public(),
            retired: live.public(),
            issued_ms: files::now_ms(),
        }
        .sign(&standby)
        .unwrap();
        pins.accept_retire(&retire, &standby.public()).unwrap();
        assert_eq!(pins.live, standby.public());
        assert_eq!(pins.standby, None);
        assert_eq!(pins.dial_order(), vec![standby.public()]);
    }
}
