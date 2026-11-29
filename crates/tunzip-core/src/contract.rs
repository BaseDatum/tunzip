//! Frozen public contract between `tunzip-core`, `tunzip` (CLI), and `tunzip-mcp` (MCP server).
//!
//! Every DTO derives [`Serialize`], [`Deserialize`], and [`JsonSchema`] so CLI `--json` output
//! and MCP structured tool responses share identical schemas.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{broadcast, mpsc};

/// Lifetime preset for a public share, counted from when the route goes live.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum Expiry {
    /// One hour (`"1h"`).
    #[serde(rename = "1h")]
    H1,
    /// Eight hours (`"8h"`, default).
    #[default]
    #[serde(rename = "8h")]
    H8,
    /// Twenty-four hours (`"24h"`).
    #[serde(rename = "24h")]
    H24,
    /// Seven days (`"7d"`).
    #[serde(rename = "7d")]
    D7,
}

impl Expiry {
    /// Returns the duration corresponding to this expiry preset.
    pub fn duration(self) -> Duration {
        Duration::from_secs(match self {
            Expiry::H1 => 3_600,
            Expiry::H8 => 8 * 3_600,
            Expiry::H24 => 24 * 3_600,
            Expiry::D7 => 7 * 24 * 3_600,
        })
    }

    /// Returns the duration in milliseconds.
    pub fn millis(self) -> u64 {
        self.duration().as_millis() as u64
    }

    /// Returns the wire/config string representation (`"1h"`, `"8h"`, `"24h"`, `"7d"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Expiry::H1 => "1h",
            Expiry::H8 => "8h",
            Expiry::H24 => "24h",
            Expiry::D7 => "7d",
        }
    }
}

impl fmt::Display for Expiry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Expiry {
    type Err = TunzipError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "1h" => Ok(Expiry::H1),
            "8h" => Ok(Expiry::H8),
            "24h" => Ok(Expiry::H24),
            "7d" => Ok(Expiry::D7),
            other => Err(TunzipError::InvalidInput(format!(
                "invalid expiry {other:?}; expected one of 1h, 8h, 24h, 7d"
            ))),
        }
    }
}

/// Connection state of the local engine's tunnel to the blind edge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgeState {
    /// Not connected to any edge.
    #[default]
    Disconnected,
    /// Dialing the edge or completing `GET /v1/info` + `POST /v1/hello`.
    Connecting,
    /// Attached to the primary edge and holding an active SSE event stream.
    Attached,
    /// Attached to the promoted standby edge after failover.
    Standby,
    /// Edge sent a `drain` notice and the client is preparing to reconnect.
    Draining,
    /// Last attach or keepalive attempt failed.
    Error,
}

/// High-level status snapshot of the local `tunzip` engine, edge connection, names, and shares.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StatusSnapshot {
    /// Current tunnel state.
    pub edge_state: EdgeState,
    /// Edge domain served by the attached edge (e.g. `"tun.zip"`).
    pub domain: String,
    /// Edge endpoint public key (iroh `PublicKey` string).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_id: Option<String>,
    /// Edge software agent string (e.g. `"theuth-share-edge/2.33.3"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_agent: Option<String>,
    /// Local owner mesh public key (owns names and signs delegations).
    pub mesh_id: String,
    /// Local engine endpoint public key (distinct from `mesh_id`).
    pub engine_id: String,
    /// Whether the current edge's terms revision has been accepted.
    pub terms_ok: bool,
    /// Whether the edge is currently throttling this mesh's tunnel bandwidth.
    pub throttled: bool,
    /// Active per-tunnel bandwidth limit in Mbit/s when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_mbit: Option<u32>,
    /// Whether the edge reached `names_max` capacity.
    pub edge_full: bool,
    /// Names currently held by this mesh.
    pub names: Vec<NameRecord>,
    /// Currently active shares (passwords always redacted to `None`).
    pub shares: Vec<ShareRecord>,
}

/// Edge terms of service metadata and local acceptance status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TermsInfo {
    /// Edge endpoint public key identifying which edge these terms apply to.
    pub edge_id: String,
    /// Edge domain (e.g. `"tun.zip"`).
    pub domain: String,
    /// URL of the edge's terms of service document.
    pub terms_url: String,
    /// Current terms revision identifier required by the edge.
    pub terms_rev: String,
    /// URL of the edge's abuse reporting page.
    pub abuse_url: String,
    /// Whether this client has accepted `terms_rev` for `edge_id`.
    pub accepted: bool,
    /// Previously accepted terms revision for `edge_id`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_rev: Option<String>,
}

/// Local target exposed by a share.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ShareTarget {
    /// Local TCP port on loopback (`127.0.0.1:<port>`).
    Port(u16),
    /// Local directory served as static files.
    Dir(PathBuf),
}

/// Request specification for starting a new blind-edge share.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShareSpec {
    /// Local TCP port or static directory to expose.
    pub target: ShareTarget,
    /// Optional held name to publish under; uses primary/default or allocates a random name if omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional subdomain label under `<name>.<domain>` (resulting in `<sub>.<name>.<domain>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// Optional URL path prefix (e.g. `"/app"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Optional share lifetime; defaults to `Config::default_expiry` when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<Expiry>,
    /// When `true`, protects the share with a freshly generated password.
    #[serde(default)]
    pub password: bool,
    /// Optional interstitial override; ignored (forced `true`) when edge admission is `open`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interstitial: Option<bool>,
}

/// Lifecycle state of an individual share.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ShareState {
    /// Attaching tunnel and preparing route.
    Starting,
    /// Waiting for edge ACME DNS-01 certificate issuance.
    WaitingCert,
    /// Route is published and serving visitor traffic.
    Live,
    /// Route is being unpublished.
    Stopping,
    /// Share has been stopped cleanly.
    Stopped,
    /// Share failed or was terminated by the edge.
    Failed,
}

/// Metadata and traffic counters for a share.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShareRecord {
    /// Stable local identifier for this share.
    pub id: String,
    /// Full public HTTPS URL of the share.
    pub url: String,
    /// Routed hostname on the edge (`<name>.<domain>` or `<sub>.<name>.<domain>`).
    pub host: String,
    /// Local target exposed by this share.
    pub target: ShareTarget,
    /// Optional URL path prefix routed on `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Current lifecycle state.
    pub state: ShareState,
    /// Unix epoch milliseconds when the share was created.
    pub created_ms: u64,
    /// Unix epoch milliseconds when the share expires, if bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
    /// Whether the visitor interstitial warning page is active.
    pub interstitial: bool,
    /// Whether visitor access requires a password.
    pub password_protected: bool,
    /// Generated password returned **only** on `share_start` creation; `None` in lists and events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Cumulative bytes received from visitors.
    pub bytes_in: u64,
    /// Cumulative bytes sent to visitors.
    pub bytes_out: u64,
}

/// Classification of a held name (random 6-char label vs. chosen reserved label).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NameKind {
    /// Random 6-character `[a-z2-7]` label allocated via `POST /v1/names`.
    Random,
    /// Chosen reserved label (`[a-z0-9-]{3,32}`) claimed via `PUT /v1/names/{name}`.
    Reserved,
}

impl From<share_proto::NameKind> for NameKind {
    fn from(kind: share_proto::NameKind) -> Self {
        match kind {
            share_proto::NameKind::Random => NameKind::Random,
            share_proto::NameKind::Reserved => NameKind::Reserved,
        }
    }
}

/// Certificate and edge lifecycle state of a held name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertState {
    /// Name is allocated on the edge, but no CSR has been submitted yet.
    Allocated,
    /// CSR submitted and waiting in the edge certificate issuance queue.
    Queued,
    /// Edge holds an ACME slot and is actively issuing the certificate.
    Slotted,
    /// Valid leaf certificate chain is issued and installed locally.
    Valid,
    /// Name was released and is in its cooldown period.
    Released,
    /// Name was banned by the edge operator.
    Banned,
}

impl From<share_proto::NameState> for CertState {
    fn from(state: share_proto::NameState) -> Self {
        match state {
            share_proto::NameState::Allocated => CertState::Allocated,
            share_proto::NameState::Queued => CertState::Queued,
            share_proto::NameState::Slotted => CertState::Slotted,
            share_proto::NameState::Valid => CertState::Valid,
            share_proto::NameState::Released => CertState::Released,
            share_proto::NameState::Banned => CertState::Banned,
        }
    }
}

/// Certificate issuance queue position and ETA reported by the edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct QueueInfo {
    /// 1-based position within the edge issuance queue.
    pub position: u32,
    /// Estimated seconds until an ACME slot opens.
    pub eta_s: u64,
}

impl From<share_proto::QueuePos> for QueueInfo {
    fn from(pos: share_proto::QueuePos) -> Self {
        Self {
            position: pos.position,
            eta_s: pos.eta_s,
        }
    }
}

/// Record describing a name held by this mesh and its local certificate status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NameRecord {
    /// Short label under the edge domain (e.g. `"sky"`).
    pub name: String,
    /// Fully qualified domain name (e.g. `"sky.tun.zip"`).
    pub fqdn: String,
    /// Whether this is a random or reserved name.
    pub kind: NameKind,
    /// Whether this name is selected as the default/primary name for new shares.
    pub primary: bool,
    /// Edge and certificate lifecycle state.
    pub cert_state: CertState,
    /// Issuing certificate authority (e.g. `"letsencrypt"`), once ordered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    /// Leaf certificate expiration (`notAfter`) as Unix epoch milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_ms: Option<u64>,
    /// Queue position and ETA while `cert_state == CertState::Queued`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<QueueInfo>,
    /// Recipient mesh ID if a transfer offer is currently pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_to: Option<String>,
    /// Expiration timestamp (Unix epoch milliseconds) of a pending transfer offer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_until_ms: Option<u64>,
}

/// Result of checking whether a reserved name can be claimed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NameAvailability {
    /// Candidate name that was checked.
    pub name: String,
    /// Whether this mesh can claim the name right now.
    pub available: bool,
    /// Machine-readable reason when unavailable (e.g. `"taken"`, `"cooldown"`, `"reserved"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Unix epoch milliseconds when a release cooldown ends, if `reason == Some("cooldown")`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaim_after_ms: Option<u64>,
}

impl NameAvailability {
    /// Converts a wire [`share_proto::NameAvailability`] into a contract DTO.
    pub fn from_wire(name: impl Into<String>, wire: share_proto::NameAvailability) -> Self {
        Self {
            name: name.into(),
            available: wire.available,
            reason: wire.reason,
            reclaim_after_ms: wire.reclaim_after_ms,
        }
    }
}

/// Result of releasing a held name (`DELETE /v1/names/{name}`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NameReleaseResult {
    /// Name that was released.
    pub name: String,
    /// Unix epoch milliseconds until which only this mesh may reclaim the name.
    pub reclaim_after_ms: u64,
}

/// Result of offering a held name transfer (`POST /v1/names/{name}/transfer`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NameTransferResult {
    /// Name being offered for transfer.
    pub name: String,
    /// Recipient mesh public key string.
    pub to_mesh: String,
    /// Unix epoch milliseconds when the 7-day transfer offer expires.
    pub transfer_until_ms: u64,
}

/// Target selector for stopping one or all shares.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    /// Match a single share by its local identifier.
    Id(String),
    /// Match a single share by its routed hostname.
    Host(String),
    /// Stop every active share across the mesh (`POST /v1/mesh/stop`).
    All,
}

/// Asynchronous state-change event broadcast by [`TunzipService::subscribe`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CoreEvent {
    /// Tunnel connection state changed.
    EdgeStateChanged {
        /// New edge connection state.
        state: EdgeState,
        /// Optional human-readable detail (e.g. failover or error context).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// A share was created or updated (password always redacted to `None`).
    ShareUpdated {
        /// Updated share snapshot.
        share: ShareRecord,
    },
    /// A share stopped or was unpublished.
    ShareStopped {
        /// Local share identifier.
        id: String,
        /// Routed hostname that was unpublished.
        host: String,
        /// Optional reason (e.g. `"expired"`, `"user_stop"`, `"stop_all"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Authoritative 30-second traffic statistics pushed by the edge.
    ShareStats {
        /// Local share identifier.
        id: String,
        /// Routed hostname.
        host: String,
        /// Cumulative bytes received from visitors.
        bytes_in: u64,
        /// Cumulative bytes sent to visitors.
        bytes_out: u64,
        /// Distinct visitors in the reporting period.
        visitors: u64,
        /// Currently open visitor connections.
        open: u64,
    },
    /// A held name's metadata or certificate state changed.
    NameUpdated {
        /// Updated name record.
        name: NameRecord,
    },
    /// A certificate order moved in the edge issuance queue.
    CertQueued {
        /// Name waiting for issuance.
        name: String,
        /// 1-based queue position.
        position: u32,
        /// Estimated seconds remaining.
        eta_s: u64,
    },
    /// A fresh TLS certificate chain was fetched and installed locally.
    CertReady {
        /// Name whose certificate is ready.
        name: String,
        /// Leaf `notAfter` timestamp in Unix epoch milliseconds.
        not_after_ms: u64,
    },
    /// Mesh tunnel bandwidth throttling status changed.
    Throttled {
        /// Whether throttling is currently active.
        throttled: bool,
        /// Active per-tunnel bandwidth limit in Mbit/s.
        mbit: u32,
    },
    /// Edge announced an upcoming restart drain.
    Draining {
        /// Seconds until the edge closes the tunnel.
        secs: u64,
    },
    /// Edge forcibly closed a host route or the entire tunnel.
    Killed {
        /// Affected host, or `None` if the entire tunnel was closed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        /// Wire kill reason string (from `share_proto::KillReason`).
        reason: String,
    },
}

/// Incremental progress update emitted by long-running operations (`share_start`, `name_reserve`, `name_rotate`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProgressUpdate {
    /// Short machine-readable stage identifier (e.g. `"attach"`, `"csr"`, `"queue"`, `"cert"`, `"route"`).
    pub stage: String,
    /// Human-readable status message describing the current step.
    pub message: String,
    /// Optional numeric progress counter (0..=total).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<u64>,
    /// Optional total units for determinate progress bars.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
}

/// Cloneable sink for delivering [`ProgressUpdate`]s to CLI spinners or MCP `notifications/progress`.
#[derive(Clone, Default)]
pub struct ProgressSink {
    inner: SinkInner,
}

#[derive(Clone, Default)]
enum SinkInner {
    #[default]
    Noop,
    Channel(mpsc::UnboundedSender<ProgressUpdate>),
    Callback(Arc<dyn Fn(ProgressUpdate) + Send + Sync>),
}

impl fmt::Debug for ProgressSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.inner {
            SinkInner::Noop => f.write_str("ProgressSink::Noop"),
            SinkInner::Channel(_) => f.write_str("ProgressSink::Channel(..)"),
            SinkInner::Callback(_) => f.write_str("ProgressSink::Callback(..)"),
        }
    }
}

impl ProgressSink {
    /// Returns a no-op sink that discards all progress updates.
    pub fn noop() -> Self {
        Self {
            inner: SinkInner::Noop,
        }
    }

    /// Creates a sink paired with an unbounded receiver channel.
    pub fn channel() -> (Self, mpsc::UnboundedReceiver<ProgressUpdate>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self::from_sender(tx), rx)
    }

    /// Wraps an existing unbounded sender.
    pub fn from_sender(tx: mpsc::UnboundedSender<ProgressUpdate>) -> Self {
        Self {
            inner: SinkInner::Channel(tx),
        }
    }

    /// Wraps a synchronous callback invoked on each emitted update.
    pub fn from_callback<F>(callback: F) -> Self
    where
        F: Fn(ProgressUpdate) + Send + Sync + 'static,
    {
        Self {
            inner: SinkInner::Callback(Arc::new(callback)),
        }
    }

    /// Emits a structured [`ProgressUpdate`]. Dropped receivers are ignored silently.
    pub fn send(&self, update: ProgressUpdate) {
        match &self.inner {
            SinkInner::Noop => {}
            SinkInner::Channel(tx) => {
                let _ = tx.send(update);
            }
            SinkInner::Callback(cb) => cb(update),
        }
    }

    /// Convenience helper to construct and emit a [`ProgressUpdate`].
    pub fn report(
        &self,
        stage: impl Into<String>,
        message: impl Into<String>,
        progress: Option<u64>,
        total: Option<u64>,
    ) {
        self.send(ProgressUpdate {
            stage: stage.into(),
            message: message.into(),
            progress,
            total,
        });
    }
}

/// Unified error type returned by [`TunzipService`] and configuration helpers.
#[derive(Debug, Error)]
pub enum TunzipError {
    /// Structured error returned by the blind-edge control plane (`share_proto::ErrorCode`).
    #[error("edge error ({code}): {message}")]
    EdgeCode {
        /// Wire error code from `share-proto`.
        code: share_proto::ErrorCode,
        /// Human-readable error message.
        message: String,
        /// Seconds until retry when `code == ErrorCode::Paced`.
        retry_after_s: Option<u64>,
        /// Cooldown end timestamp (Unix ms) when `code == ErrorCode::Cooldown`.
        reclaim_after_ms: Option<u64>,
        /// Wire reason string when `code == ErrorCode::Invalid`.
        reason: Option<String>,
    },
    /// Configuration file parsing, serialization, or validation error.
    #[error("configuration error: {0}")]
    Config(String),
    /// Local filesystem or OS I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Edge transport, dial, TLS, or uncategorized protocol failure.
    #[error("edge error: {0}")]
    Edge(String),
    /// Caller supplied an invalid argument or a local safety guard refused the target.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Named resource (share or name) was not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Operation was cancelled before completion.
    #[error("operation cancelled")]
    Cancelled,
    /// Action requires explicit user confirmation (e.g. when MCP elicitation is unsupported).
    #[error("confirmation required for {what}; run `{command}`")]
    ConfirmationRequired {
        /// Human-readable description of the gated action.
        what: String,
        /// Exact CLI command the user can run to confirm and perform the action.
        command: String,
    },
}

impl TunzipError {
    /// Returns the underlying [`share_proto::ErrorCode`] if this error originated from an edge refusal.
    pub fn error_code(&self) -> Option<share_proto::ErrorCode> {
        match self {
            TunzipError::EdgeCode { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// Constructs a [`TunzipError::EdgeCode`] with a custom message.
    pub fn edge_code(code: share_proto::ErrorCode, message: impl Into<String>) -> Self {
        Self::EdgeCode {
            code,
            message: message.into(),
            retry_after_s: None,
            reclaim_after_ms: None,
            reason: None,
        }
    }
}

impl From<share_proto::ErrorCode> for TunzipError {
    fn from(code: share_proto::ErrorCode) -> Self {
        Self::EdgeCode {
            code,
            message: code.as_str().to_owned(),
            retry_after_s: None,
            reclaim_after_ms: None,
            reason: None,
        }
    }
}

impl From<share_proto::ErrorBody> for TunzipError {
    fn from(body: share_proto::ErrorBody) -> Self {
        let message = body
            .message
            .or_else(|| body.reason.clone())
            .unwrap_or_else(|| body.code.as_str().to_owned());
        Self::EdgeCode {
            code: body.code,
            message,
            retry_after_s: body.retry_after_s,
            reclaim_after_ms: body.reclaim_after_ms,
            reason: body.reason,
        }
    }
}

/// Frozen async service boundary implemented by the real blind-edge engine (Lane A) and [`crate::mock::MockService`].
///
/// Consumed by the CLI (`crates/tunzip`) and the MCP server (`crates/tunzip-mcp`).
#[async_trait]
pub trait TunzipService: Send + Sync {
    /// Returns the current engine, edge, name, and active share snapshot.
    async fn status(&self) -> Result<StatusSnapshot, TunzipError>;

    /// Fetches the edge's terms of service metadata and local acceptance state.
    async fn terms(&self) -> Result<TermsInfo, TunzipError>;

    /// Records acceptance of `rev` for edge `edge` and notifies the edge via `POST /v1/hello`.
    async fn accept_terms(&self, edge: &str, rev: &str) -> Result<TermsInfo, TunzipError>;

    /// Starts a new blind-edge share, streaming attach/certificate/route progress to `progress`.
    async fn share_start(
        &self,
        spec: ShareSpec,
        progress: ProgressSink,
    ) -> Result<ShareRecord, TunzipError>;

    /// Stops one share (by ID or host) or all shares across the mesh, returning the stopped records.
    async fn share_stop(&self, target: Target) -> Result<Vec<ShareRecord>, TunzipError>;

    /// Lists all active shares (with passwords redacted to `None`).
    async fn share_list(&self) -> Result<Vec<ShareRecord>, TunzipError>;

    /// Checks whether a reserved name is available to claim on the attached edge.
    async fn name_check(&self, name: &str) -> Result<NameAvailability, TunzipError>;

    /// Claims a reserved name, submits a locally generated CSR, and streams issuance progress.
    async fn name_reserve(
        &self,
        name: &str,
        progress: ProgressSink,
    ) -> Result<NameRecord, TunzipError>;

    /// Lists all names held by this mesh and their certificate states.
    async fn name_list(&self) -> Result<Vec<NameRecord>, TunzipError>;

    /// Releases a held name on the edge, starting its cooldown period.
    async fn name_release(&self, name: &str) -> Result<NameReleaseResult, TunzipError>;

    /// Marks an owned name as the default/primary name for future shares.
    async fn name_primary(&self, name: &str) -> Result<NameRecord, TunzipError>;

    /// Generates a new local P-256 keypair, submits a rotation CSR, and installs the new certificate.
    async fn name_rotate(
        &self,
        name: &str,
        compromised: bool,
        progress: ProgressSink,
    ) -> Result<NameRecord, TunzipError>;

    /// Offers a 7-day transfer of `name` to recipient mesh public key `to_mesh`.
    async fn name_transfer(
        &self,
        name: &str,
        to_mesh: &str,
    ) -> Result<NameTransferResult, TunzipError>;

    /// Subscribes to live [`CoreEvent`] broadcasts from the engine.
    fn subscribe(&self) -> broadcast::Receiver<CoreEvent>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use schemars::schema_for;

    #[test]
    fn dto_json_schemas_and_roundtrips() {
        let _ = schema_for!(StatusSnapshot);
        let _ = schema_for!(TermsInfo);
        let _ = schema_for!(ShareSpec);
        let _ = schema_for!(ShareRecord);
        let _ = schema_for!(NameRecord);
        let _ = schema_for!(NameAvailability);
        let _ = schema_for!(NameReleaseResult);
        let _ = schema_for!(NameTransferResult);
        let _ = schema_for!(Target);
        let _ = schema_for!(CoreEvent);
        let _ = schema_for!(ProgressUpdate);

        let spec = ShareSpec {
            target: ShareTarget::Port(3000),
            name: Some("sky".into()),
            sub: Some("app".into()),
            path_prefix: Some("/api".into()),
            expires: Some(Expiry::H24),
            password: true,
            interstitial: Some(false),
        };
        let json = serde_json::to_string(&spec).unwrap();
        let decoded: ShareSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, spec);

        assert_eq!("1h".parse::<Expiry>().unwrap(), Expiry::H1);
        assert_eq!("8h".parse::<Expiry>().unwrap(), Expiry::H8);
        assert_eq!("24h".parse::<Expiry>().unwrap(), Expiry::H24);
        assert_eq!("7d".parse::<Expiry>().unwrap(), Expiry::D7);
        assert!("99h".parse::<Expiry>().is_err());
    }

    #[test]
    fn error_maps_share_proto_codes() {
        let body = share_proto::ErrorBody::paced(42);
        let err = TunzipError::from(body);
        assert_eq!(err.error_code(), Some(share_proto::ErrorCode::Paced));
        match err {
            TunzipError::EdgeCode { retry_after_s, .. } => assert_eq!(retry_after_s, Some(42)),
            other => panic!("unexpected variant: {other:?}"),
        }

        let err2 = TunzipError::from(share_proto::ErrorCode::TermsRequired);
        assert_eq!(
            err2.error_code(),
            Some(share_proto::ErrorCode::TermsRequired)
        );
    }

    #[test]
    fn progress_sink_channel_and_callback() {
        let (sink, mut rx) = ProgressSink::channel();
        let cloned = sink.clone();
        cloned.report("attach", "connecting", Some(1), Some(3));
        let u = rx.try_recv().unwrap();
        assert_eq!(u.stage, "attach");
        assert_eq!(u.progress, Some(1));
        assert_eq!(u.total, Some(3));

        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_cb = Arc::clone(&seen);
        let cb_sink = ProgressSink::from_callback(move |upd| {
            seen_cb.lock().unwrap().push(upd.stage);
        });
        cb_sink.report("csr", "submitting", None, None);
        assert_eq!(*seen.lock().unwrap(), vec!["csr".to_owned()]);
    }
}
