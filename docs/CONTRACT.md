# tunzip Frozen Contract & Lane Ownership

Phase 0 freezes the service boundary between `tunzip-core`, `tunzip` (CLI), and `tunzip-mcp` (MCP server) so parallel lanes can build independently without merge conflicts.

## Frozen Files

Do **not** modify these files in parallel lanes without coordinating a cross-lane update:

- `Cargo.toml` (root workspace & `[workspace.dependencies]`)
- `crates/share-proto/**` (vendored verbatim from `BaseDatum/Theuth` `crates/share-proto`; wire v1 is additive-only)
- `crates/tunzip-core/src/contract.rs`
- `crates/tunzip-core/src/config.rs`

## Lane Ownership Table

| Lane | Scope | Owned Paths | Notes |
|---|---|---|---|
| **A. Core + CLI** | Blind-edge engine, daemon IPC, CLI | `crates/tunzip-core/**` *(except `src/contract.rs` & `src/config.rs`, frozen)*, `crates/tunzip/**` | Implements `TunzipService` and wires `tunzip` CLI + `tunzip mcp` entrypoints. |
| **B. MCP Server** | `rmcp 3.12.0` MCP server | `crates/tunzip-mcp/**` | Codes exclusively against `Arc<dyn TunzipService>`, `Config`, and `MockService` (`tunzip-core` feature `mock`). |
| **C. CI & Release** | Workflows, packaging, installer | `.github/**`, `scripts/**`, `install.sh`, `packaging/**` | CI gates, cross-target release builds, Homebrew formula, `install.sh`. |
| **D. Site & Deploy** | Marketing/docs site & k8s deploy | `site/**`, `deploy/**` | Static site for `https://tun.zip`, `llms.txt`, container & manifests. |

## Frozen Service Trait (`crates/tunzip-core/src/contract.rs`)

```rust
#[async_trait]
pub trait TunzipService: Send + Sync {
    async fn status(&self) -> Result<StatusSnapshot, TunzipError>;
    async fn terms(&self) -> Result<TermsInfo, TunzipError>;
    async fn accept_terms(&self, edge: &str, rev: &str) -> Result<TermsInfo, TunzipError>;
    async fn share_start(&self, spec: ShareSpec, progress: ProgressSink) -> Result<ShareRecord, TunzipError>;
    async fn share_stop(&self, target: Target) -> Result<Vec<ShareRecord>, TunzipError>;
    async fn share_list(&self) -> Result<Vec<ShareRecord>, TunzipError>;
    async fn name_check(&self, name: &str) -> Result<NameAvailability, TunzipError>;
    async fn name_reserve(&self, name: &str, progress: ProgressSink) -> Result<NameRecord, TunzipError>;
    async fn name_list(&self) -> Result<Vec<NameRecord>, TunzipError>;
    async fn name_release(&self, name: &str) -> Result<NameReleaseResult, TunzipError>;
    async fn name_primary(&self, name: &str) -> Result<NameRecord, TunzipError>;
    async fn name_rotate(&self, name: &str, compromised: bool, progress: ProgressSink) -> Result<NameRecord, TunzipError>;
    async fn name_transfer(&self, name: &str, to_mesh: &str) -> Result<NameTransferResult, TunzipError>;
    fn subscribe(&self) -> broadcast::Receiver<CoreEvent>;
}
```

## Shared DTOs (`Serialize + Deserialize + JsonSchema`)

| Type | Purpose |
|---|---|
| `StatusSnapshot` | Edge connection state (`EdgeState`), domain, `edge_id`, `edge_agent`, `mesh_id`, `engine_id`, `terms_ok`, `throttled`, `bandwidth_mbit`, `edge_full`, held `names`, active `shares`. |
| `EdgeState` | `disconnected` \| `connecting` \| `attached` \| `standby` \| `draining` \| `error`. |
| `TermsInfo` | `edge_id`, `domain`, `terms_url`, `terms_rev`, `abuse_url`, `accepted`, `accepted_rev`. |
| `ShareSpec` | `target: ShareTarget`, optional `name`, `sub`, `path_prefix`, `expires: Option<Expiry>`, `password: bool`, `interstitial: Option<bool>`. |
| `ShareTarget` | `Port(u16)` \| `Dir(PathBuf)`. |
| `Expiry` | `"1h"` \| `"8h"` (default) \| `"24h"` \| `"7d"`. |
| `ShareRecord` | `id`, `url`, `host`, `target`, `path_prefix`, `state: ShareState`, `created_ms`, `expires_ms`, `interstitial`, `password_protected`, `password` (`Some` **only** in `share_start` return value; always `None` in lists, status, and events), `bytes_in`, `bytes_out`. |
| `ShareState` | `starting` \| `waiting_cert` \| `live` \| `stopping` \| `stopped` \| `failed`. |
| `NameRecord` | `name`, `fqdn`, `kind: NameKind`, `primary`, `cert_state: CertState`, `ca`, `not_after_ms`, `queue: Option<QueueInfo>`, `transfer_to`, `transfer_until_ms`. |
| `NameKind` | `random` \| `reserved` (converts from `share_proto::NameKind`). |
| `CertState` | `allocated` \| `queued` \| `slotted` \| `valid` \| `released` \| `banned` (converts from `share_proto::NameState`). |
| `QueueInfo` | `position: u32`, `eta_s: u64` (converts from `share_proto::QueuePos`). |
| `NameAvailability` | `name`, `available`, `reason`, `reclaim_after_ms`. |
| `NameReleaseResult` | `name`, `reclaim_after_ms`. |
| `NameTransferResult` | `name`, `to_mesh`, `transfer_until_ms`. |
| `Target` | `Id(String)` \| `Host(String)` \| `All`. |
| `CoreEvent` | Tagged broadcast event (`EdgeStateChanged`, `ShareUpdated`, `ShareStopped`, `ShareStats`, `NameUpdated`, `CertQueued`, `CertReady`, `Throttled`, `Draining`, `Killed`). |
| `ProgressUpdate` | `stage`, `message`, `progress: Option<u64>`, `total: Option<u64>`. |
| `ProgressSink` | Cloneable sink supporting `ProgressSink::noop()`, `ProgressSink::channel()`, `ProgressSink::from_sender(...)`, and `ProgressSink::from_callback(...)`. |
| `TunzipError` | `thiserror` error mapping `share_proto::ErrorCode`/`ErrorBody` (`EdgeCode`) plus `Config`, `Io`, `Edge`, `InvalidInput`, `NotFound`, `Cancelled`, `ConfirmationRequired { what, command }`. |

## Configuration (`crates/tunzip-core/src/config.rs`)

- Path resolution: `TUNZIP_CONFIG` override → `$XDG_CONFIG_HOME/tunzip/config.yaml` (`~/.config/tunzip/config.yaml` on Unix) / `%APPDATA%\tunzip\config.yaml` on Windows.
- Keys: `edge` (`"default"` or `theuthedge...`), `default_name`, `default_expiry` (`8h`), `interstitial` (`true`), `max_live` (`8`), `data_dir`, `accepted_terms`, `mcp_http_addr` (`127.0.0.1:7799`), `mcp_elicit_consent` (`true`), `log_level` (`info`).
- Pinned default tickets: `DEFAULT_EDGE_TICKETS` + `default_edges()` + `EdgeChoice`.

## Testing Support (`mock` feature)

Enable `tunzip-core = { workspace = true, features = ["mock"] }` in `[dev-dependencies]` to access `tunzip_core::mock::MockService` — a deterministic in-memory `TunzipService` that enforces terms acceptance, redacts passwords in lists/status, emits `ProgressUpdate`s, and broadcasts `CoreEvent`s.

## MCP Integration Boundary (`crates/tunzip-mcp`)

Primary entrypoints (enabled with default interactive elicitation consent):

```rust
pub async fn serve_stdio(svc: Arc<dyn TunzipService>) -> anyhow::Result<()>;
pub async fn serve_http(
    svc: Arc<dyn TunzipService>,
    addr: SocketAddr,
    token: Option<String>,
) -> anyhow::Result<()>;
```

Optional configuration helpers (`HttpServerOptions`, `serve_stdio_with_consent`, `serve_http_with_options`) are also exported for callers that want to override `elicit_consent` from `Config::mcp_elicit_consent`.
