# tunzip architecture plan (architect report, 2026-11-29)

Owner additions: the site lives at the tun.zip apex (https://tun.zip), and basedatum.com and theuth link to it. Free and agent focused; keys never leave the machine and TLS terminates locally.

## 1. Exact Client ↔ Edge Protocol

### Transport & ALPN
- **Transport**: `iroh` 1.2 QUIC ([Cargo.toml:64](file:///Users/sky/Develop/skymoore/theuth/Cargo.toml#L64)), dialed directly from a `ShareEdgeTicket` (`KIND = "theuthedge"`, lowercase base32 postcard of `EndpointAddr { id, addrs }` + optional 16-byte `Invite`; [crates/share-proto/src/ticket.rs:68-112](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/ticket.rs#L68-L112)). No pkarr or mDNS discovery is published ([crates/mesh/src/net.rs:827-848](file:///Users/sky/Develop/skymoore/theuth/crates/mesh/src/net.rs#L827-L848)); the edge binds `Endpoint::builder(presets::Minimal)` with custom relay `https://iroh.relay.theuth.io` ([crates/share-edge/src/lib.rs:310-325](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/lib.rs#L310-L325), [deploy/share-edge/k8s/rwx-dev/configmap.yaml:19](file:///Users/sky/Develop/skymoore/theuth/deploy/share-edge/k8s/rwx-dev/configmap.yaml#L19)).
- **ALPN & versioning**: `ALPN = b"theuth/share/1"`, `PROTOCOL_MAJOR = 1` ([crates/share-proto/src/version.rs:12-23](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/version.rs#L12-L23)).
- **QUIC stream limits**: Client sets per-connection `QuicTransportConfig` with `max_concurrent_bidi_streams(256)`, `stream_receive_window(256 KiB)`, `receive_window(64 MiB)`, `send_window(64 MiB)` ([crates/share/src/wiring.rs:20-33](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/wiring.rs#L20-L33), [crates/share-proto/src/lib.rs:100](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/lib.rs#L100)).
- **Shipped default `tun.zip` edge tickets** (live + offline standby): pinned in [crates/share/src/config.rs:94-97](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/config.rs#L94-L97) (live `72f4d775…`, standby `8dc34c54…`, relay `iroh.relay.theuth.io`). Standby failover triggers after 10 min unreachable (`STANDBY_AFTER_MS`; [crates/share-proto/src/lib.rs:127](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/lib.rs#L127)); promoted standby sends a signed `Retire` in `welcome.retire` ([crates/share-proto/src/signed.rs:19,768-812](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/signed.rs#L19), [crates/share-edge/src/control.rs:542](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L542)).

### Identity & Delegation
- **Two distinct Ed25519 keys (`iroh_base::SecretKey`) are mandatory**:
  1. `engine` key: the client's iroh `Endpoint` key, authenticated by QUIC TLS as `conn.remote_id()` ([crates/share-edge/src/control.rs:58,312](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L58)).
  2. `mesh` key: the owner identity that holds names and signs delegations ([crates/share-proto/src/signed.rs:67-82](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/signed.rs#L67-L82)).
- **Hard edge invariant**: `if d.mesh == d.engine { return Err(ErrorCode::BadDelegation); }` ([crates/share-edge/src/control.rs:317-319](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L317-L319)). A standalone client cannot reuse one key for both.
- **Delegation format**: `Signed { body, sig }` (base64url postcard `Delegation` + Ed25519 over `b"theuth/share/delegation/1\0" || body`; [crates/share-proto/src/signed.rs:15,22-30,67-82](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/signed.rs#L15)). Fields: `{v: 1, domain, edge, mesh, engine, issued_ms, expires_ms}`. `issued_ms = min(local_now, edge.now_ms)`, TTL = 24h (`DELEGATION_TTL_MS`), edge max = 25h (`DELEGATION_MAX_TTL_MS`), clock skew ±5m, renewed at 12h via a fresh `POST /v1/hello` ([crates/share-proto/src/lib.rs:104-112](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/lib.rs#L104-L112), [crates/share/src/edge.rs:842-871](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/edge.rs#L842-L871)).

### Control Plane (HTTP/1.1, one request per client-opened QUIC bi-stream)
Served by `axum`/`hyper` (`keep_alive(false)`, ≤ 64 KiB JSON body, 10s header / 30s request timeout except SSE; [crates/share-edge/src/control.rs:39-41,140-155,244-265](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L39-L41); client in [crates/share/src/edge.rs:185-458](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/edge.rs#L185-L458)):

| Endpoint | Direction / Purpose | Notes & Citations |
|---|---|---|
| `GET /v1/info` | Pre-`hello` discovery | Returns `Info { v, edge, domain, edge_id, now_ms, min_client, admission, terms_url, terms_rev, abuse_url, full }`; client pins `info.edge_id == ticket.edge_id()` ([api.rs:29-52](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/api.rs#L29-L52), [edge.rs:803](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/edge.rs#L803)). |
| `POST /v1/names/status` | Pre-`hello` read-only name check | Checks delegation without attaching/counting presence ([api.rs:426-445](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/api.rs#L426-L445)). |
| `POST /v1/hello` | Attach / renew / accept terms | `Hello { v, delegation, invite?, client, terms_rev? }` → `Welcome { …, names, routes, revoked, stop_all_ms, limits, terms_ok, retire?, throttled }`. One tunnel per `engine` key ([api.rs:56-69,201-246](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/api.rs#L56-L69), [control.rs:391-546](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L391-L546)). |
| `GET /v1/events` | Persistent SSE stream | Held for tunnel life (15s keepalive, 90s client watchdog). Events: `queue`, `cert`, `routes`, `stats` (30s), `drain`, `kill`, `throttle` ([events.rs:115-173](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/events.rs#L115-L173), [control.rs:988-1005](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L988-L1005)). |
| `GET /v1/names/{name}` | Check availability | Rate-limited 30/min per tunnel/net ([control.rs:579-635](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L579-L635)). |
| `POST /v1/names` | Allocate random name | `{name}` = 6 chars `[a-z2-7]`, client-drawn ([names.rs:13-15,114](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/names.rs#L13-L15)). Requires terms accepted. |
| `PUT /v1/names/{name}` | Claim reserved / accept transfer | `[a-z0-9-]{3,32}`, no leading/trailing `-`, no `xn--`, not reserved/brand ([names.rs:9-24,101-110](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/names.rs#L9-L24)). Requires terms. |
| `DELETE /v1/names/{name}` | Release name | Revokes cert, deletes DNS, enters cooldown `max(30d, not_after)` ([api.rs:161-162](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/api.rs#L161-L162), [control.rs:762-783](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L762-L783)). |
| `POST /v1/names/{name}/transfer` | Offer transfer | `{to_mesh}` → 7-day offer (`TRANSFER_TTL_MS`); receiver claims via `PUT` with no cooldown ([control.rs:788-814](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L788-L814)). |
| `POST /v1/names/{name}/csr` | Submit/rotate CSR | Raw DER body (`application/pkcs10`), `?rotate=true[&compromised=true]` → `200 CertChain` or `202 CertPending { eta_s, queue_pos? }` ([control.rs:817-844](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L817-L844)). Requires terms. |
| `GET /v1/names/{name}/cert` | Fetch cert chain | `200 CertChain { chain_pem, not_after }` or `404` ([control.rs:847-853](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L847-L853)). |
| `PUT /v1/routes` | Publish / unpublish hosts | `{hosts: ["<name>.D" \| "<sub.<name>.D"], published_ms?}` — atomic full-set replacement (`204` or `409 route_conflict`/`stopped_all`). Unpublish = omit host ([control.rs:856-964](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L856-L964)). |
| `GET /v1/mesh`, `POST /v1/mesh/{stop,revoke,rekey}` | Mesh admin / emergency stop | `stop` drops all routes + sends `kill {stop_all}`; `rekey` takes dual-signed `SignedRekey` ([control.rs:1087-1189](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L1087-L1189)). |

- **Terms flow**: `terms_rev` is checked at `POST /v1/names`, `PUT /v1/names/{name}`, and `POST /v1/names/{name}/csr` ([control.rs:214-222,645,824](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L214-L222)). If missing/stale → `403 terms_required` with `terms_url` in `message`. Client accepts by persisting `terms_rev` locally and re-sending `POST /v1/hello` with `terms_rev: Some(rev)` ([edge.rs:897-903](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/edge.rs#L897-L903), [engine.rs:1215-1242](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/engine.rs#L1215-L1242)).

### TLS Certificates (Client holds key, Edge runs ACME DNS-01)
1. **Client** generates a P-256 ECDSA keypair locally (`rcgen::PKCS_ECDSA_P256_SHA256`) and builds a DER PKCS#10 CSR with exact DNS SANs `[<name>.D, *.<name>.D]` ([crates/share/src/keys.rs:40-46](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/keys.rs#L40-L46), [crates/share-proto/src/csr.rs:85-121](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/csr.rs#L85-L121)). **The private key never leaves the client.**
2. **Edge** validates the CSR signature and exact SANs (`check_csr`), writes `<name>.D` + `*.<name>.D` CNAME `edge.D` at Porkbun, runs Let's Encrypt ACME `dns-01` via `instant-acme` + `zone-update` (`_acme-challenge.<name>.D` TXT), and finalizes the order using the client's CSR ([crates/share-edge/src/acme.rs:84-90](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/acme.rs#L84-L90), [crates/share-edge/src/certs.rs:1-4,101-120](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/certs.rs#L1-L4), [deploy/share-edge/README.md:106-111](file:///Users/sky/Develop/skymoore/theuth/deploy/share-edge/README.md#L106-L111)).
3. On issuance (or automatic ARI / 2/3-lifetime renewal), edge pushes SSE `cert { name }`. Client downloads `GET /v1/names/{name}/cert`, verifies the leaf public key matches its local private key, and atomically installs `Arc<CertifiedKey>` via `ArcSwap` ([crates/share/src/visitor.rs:88-105](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/visitor.rs#L88-L105), [crates/share/src/engine.rs:1247-1289](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/engine.rs#L1247-L1289)).

### Visitor Traffic Splice & PROXY v2
1. Visitor hits TCP 443 → HAProxy Ingress (`ssl-passthrough: "true"`, `send-proxy-protocol: proxy-v2`) → `theuth-share-edge:8443` ([deploy/share-edge/k8s/rwx-dev/configmap.yaml:59-61](file:///Users/sky/Develop/skymoore/theuth/deploy/share-edge/k8s/rwx-dev/configmap.yaml#L59-L61)).
2. Edge strips trusted LB PROXY header (`10.244.0.0/16`), peeks raw TLS `ClientHello` via `rustls::server::Acceptor` (≤ 16 KiB, ≤ 5s; rejects `acme-tls/1` and apex; never presents a cert), and resolves SNI in `DashMap<host, Route>` ([crates/share-edge/src/sni.rs:123-172,251-284](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/sni.rs#L123-L172)).
3. Edge opens a QUIC bi-stream to the client (`tunnel.conn.open_bi()`, 5s timeout, ≤ 256 concurrent streams/tunnel), writes a **PROXY v2 preamble** (`ppp::v2::Builder`, `Command::Proxy`, `Protocol::Stream`, visitor src + edge local dst, `PP2_TYPE_AUTHORITY = 0x02` = lowercase SNI, custom TLV `0xE0` = 8-byte BE `conn_id`), replays the exact peeked `ClientHello` bytes, then runs `copy_bidirectional` with metering/shaping/5s write-stall/idle reset ([share-proto/src/proxy.rs:6-22](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/proxy.rs#L6-L22), [sni.rs:176-194,290-357](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/sni.rs#L176-L194)). Stream FIN ↔ TCP FIN; stream reset ↔ TCP RST.
4. Client accepts edge-opened bi-streams, parses the PROXY v2 header ([crates/share/src/visitor.rs:48-84](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/visitor.rs#L48-L84)), terminates TLS locally with `tokio-rustls` (`aws-lc-rs`, ALPN `h2`/`http/1.1`; [proxy.rs:34](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/proxy.rs#L34)), and serves HTTP/1.1+HTTP/2 via `hyper-util` (10s head deadline, max 100 h2 streams, `421 Misdirected Request` on unrouted/cross-name hosts, forwarding-header sanitization, WebSocket upgrades, optional interstitial/password gate; [visitor.rs:25-34](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/visitor.rs#L25-L34), [proxy.rs:102-130](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/proxy.rs#L102-L130), [routes.rs:156-174](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/routes.rs#L156-L174)).

---

## 2. Reusability Audit, Standalone Identity & Minimal Edge Changes

### Reusable As-Is vs. Entangled with Theuth
- **`crates/share-proto` — 100% reusable as-is.** Zero theuth crate deps ([crates/share-proto/Cargo.toml:9-19](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/Cargo.toml#L9-L19)). Covers the entire wire contract.
- **`crates/share` — directly portable modules (trivial decoupling)**:
  - `keys.rs`: P-256 keypair + CSR generation (`rcgen`), zero theuth deps ([keys.rs:40-46](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/keys.rs#L40-L46)).
  - `edge.rs`: `EdgeConn`, `EdgeDialer`, `DelegationSource`, `SelfHolder`, `Control`, `SseParser`, `Client` state machine — only calls `platform::time::now_ms()` and `platform::version::get()` ([edge.rs:119,592,806,901](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/edge.rs#L119)); trivial to replace with `SystemTime` + `tunzip/<ver>`. (Complete the `TODO(210-M4)` 10-min standby failover + `welcome.retire` pin update at [edge.rs:680](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/edge.rs#L680).)
  - `visitor.rs`, `routes.rs`, `proxy.rs`: PROXY v2 reader, `Certs` (`ArcSwap`), `tokio-rustls` + `hyper-util` h1/h2 server, longest-prefix `Table`, header rewriting & WebSocket upgrades — zero theuth deps.
  - `gate.rs`, `page.rs`: interstitial & argon2id password gate (`__Host-` signed cookies) — replace `platform::files` ([gate.rs:76-78](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/gate.rs#L76-L78)) and rebrand `/.theuth-share/*` → `/.tunzip/*` + HTML chrome.
  - `sources.rs`: `PortGuard` + race-free `DirPin` (`O_NOFOLLOW_ANY`/`openat2` containment). Keep `DirPin` + `OwnPorts` (block `tunzip`'s own MCP HTTP port/PID).
  - `config.rs`: `DEFAULT_EDGE_TICKETS` ([config.rs:94-97](file:///Users/sky/Develop/skymoore/theuth/crates/share/src/config.rs#L94-L97)).
- **`crates/share` — entangled with theuth (drop & replace with a small single-node engine)**:
  - `lib.rs` (`runtime::Plugin`, `wire::WireEvent`, `kameo`, `replica::attach`, `::tools`).
  - `wiring.rs` (`mesh::net()`, `secrets::Vault`, `mesh::share::is_lease_holder()`).
  - `family.rs`, `holder.rs`, `duties.rs`, `rekey.rs` (multi-machine lease holder, `theuth/rpc/1` forwarding, 60s `MeshSettle`, distributed unpair rekey state machine).
  - `rpc_share.rs`, `tools.rs` (`jsonrpsee`, `rpc_core`, human-only `Consent` approval cards).
  - `engine.rs` (3,156 LOC) + `store.rs` (4-table `replica` SQLite) — replace with a ~500 LOC single-node `TunzipCore` + local JSON state file.

### Does the Edge Require a Theuth Mesh?
- **No.** The edge knows nothing about `crates/mesh`, `replica`, or `secrets::Vault`. It only validates a `Delegation` signed by `mesh_key` authorizing `engine_key` where `mesh_key != engine_key` ([control.rs:312-319](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L312-L319)).
- **Standalone "mesh of one"**: `tunzip` generates two distinct 32-byte Ed25519 keys on disk (`mesh.key` and `engine.key`), creates its own `iroh::Endpoint::builder(presets::Minimal).secret_key(engine_key)` (dialing the edge ticket's relay + addrs with `tunnel_transport()`), and self-signs 24h delegations locally via `SelfHolder`.

### Edge-Side Changes Required (Precise & Minimal)
- **To connect and share today: ZERO code changes required.** Production `rwx-dev` has `admission: open` ([rwx-dev/configmap.yaml:22](file:///Users/sky/Develop/skymoore/theuth/deploy/share-edge/k8s/rwx-dev/configmap.yaml#L22)), `min_client` defaults to `"0.0.0"` ([crates/share-edge/src/config.rs:143](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/config.rs#L143)), and `parse_agent` accepts any `<prefix>/<major.minor.patch>` ([version.rs:90-93](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/version.rs#L90-L93)), so `tunzip/0.1.0` already passes `client_ok`.
- **Minimal recommended edge changes (pre-public-launch)**:
  1. **Config (`deploy/share-edge/k8s/rwx-dev/configmap.yaml:26-29`)**: replace `example.com` placeholder `terms_url`, `abuse_url`, `abuse_contact` with real URLs/address.
  2. **Config (`rwx-dev/kustomization.yaml:20`, `configmap.yaml:18-19`)**: currently `public_addrs: []` forces every client onto the relay, where the global `relayed_new_meshes_day: 20` (burst 4, 1/hr) bucket ([config.example.yaml:80-82](file:///Users/sky/Develop/skymoore/theuth/deploy/share-edge/config.example.yaml#L80-L82), [control.rs:426-430](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L426-L430)) will rate-limit new `tunzip` users almost immediately. Either enable `service-iroh-udp.yaml` (UDP 7850) or raise `limits.relayed_new_meshes_day` / `relayed_burst` in `configmap.yaml`.
  3. **Optional 15-line code guard (`share-edge/src/config.rs:63` + `control.rs:302`)**: if `min_client` is ever bumped above `"0.0.0"` for `theuth` (e.g., `"2.34.0"`), it would break `tunzip/0.1.0` because `client_ok` ignores the agent prefix. Add an optional `min_client_by_agent: HashMap<String, String>` (falling back to `min_client` only for `theuth`), or agree to keep `min_client: "0.0.0"` and enforce breaking changes via `PROTOCOL_MAJOR`.

---

## 3. Proposed Standalone Design

### Repository, Binary, Workspace & License
- **Repo**: `BaseDatum/tunzip` (matches `BaseDatum/Theuth` and `BaseDatum/homebrew-tap`).
- **Binary**: single binary `tunzip`.
- **License**: Recommend **`Apache-2.0`** (or `MIT OR Apache-2.0`) for maximum OSS/agent-ecosystem adoption — requires relicensing `crates/share-proto` from `GPL-3.0-or-later` ([Cargo.toml:9](file:///Users/sky/Develop/skymoore/theuth/Cargo.toml#L9)), which BaseDatum can do as sole copyright holder. (Alternative: `GPL-3.0-or-later` to match `theuth`.)
- **Proto reuse strategy**: **Recommend vendoring/copying `crates/share-proto` into `BaseDatum/tunzip/crates/share-proto`** (synced explicitly when wire v1 adds optional fields) rather than a `git` dependency on `BaseDatum/Theuth`. Reasons: (a) `cargo install tunzip` / crates.io forbids git deps; (b) `Theuth` is a huge monorepo with root `[patch.crates-io]` overrides ([Cargo.toml:519-562](file:///Users/sky/Develop/skymoore/theuth/Cargo.toml#L519-L562)); (c) `share-proto` is tiny (~2.6k LOC, zero theuth deps, additive-only v1 contract).
- **Workspace layout** (4 small crates):
  - `crates/share-proto` — vendored wire contract (identical to theuth's).
  - `crates/tunzip-core` — standalone blind-edge engine (iroh dialer, `SelfHolder`, `Control`/`Client` with standby failover + `retire`, local key/cert store, PROXY v2 + `tokio-rustls` TLS termination, HTTP/1+2 proxy/static dir/gate, YAML config, local daemon Unix-socket/named-pipe IPC).
  - `crates/tunzip-mcp` — `rmcp` `3.12.0` MCP server (stdio + Streamable HTTP) over `tunzip-core`.
  - `crates/tunzip` — thin `clap` CLI binary.

### CLI Surface (global `--json`, `--config <path>`)
- `tunzip init [--edge <ticket>] [--accept-terms]` — generates `mesh.key` + `engine.key` (0600), writes starter `config.yaml`, prints mesh ID.
- `tunzip terms [--accept]` — prints edge `terms_url` / `terms_rev` and records acceptance.
- `tunzip reserve <name>` — checks availability, claims reserved name, submits CSR, streams queue/issuance progress until cert is ready.
- `tunzip names [ls | check <name> | release <name> | primary <name> | rotate <name> [--compromised] | transfer <name> <to_mesh>]` — full name lifecycle (bare `tunzip names` = `ls`).
- `tunzip share <port|dir> [--name <name>] [--sub <label>] [--path </prefix>] [--expires 8h] [--password] [--no-interstitial] [--detach]` — direct foreground blind-edge tunnel (or attaches to running daemon with `--detach`); prints exact `https://…` URL (+ generated password if `--password`), cleans up route on `SIGINT`/`SIGTERM`.
- `tunzip ls` — lists active shares (ID, URL, target, state, expiry, traffic).
- `tunzip stop <id|host|all>` — unpublishes one share or mesh-wide `all` (`POST /v1/mesh/stop`).
- `tunzip status` — edge state, domain, mesh ID, engine ID, held names, active shares.
- `tunzip daemon` — long-lived background process holding the single iroh tunnel and local IPC socket so multiple CLI calls and MCP sessions share one tunnel/route set.
- `tunzip mcp [--stdio | --http <127.0.0.1:7799>] [--token <tok>]` — starts the `rmcp` MCP server (default `--stdio`; uses daemon IPC if running, else embeds `tunzip-core` in-process).

### YAML Config & Local Key/Cert Storage
- **Config path**: `$XDG_CONFIG_HOME/tunzip/config.yaml` (`~/.config/tunzip/config.yaml` on Unix, `%APPDATA%\tunzip\config.yaml` on Windows; override `TUNZIP_CONFIG`).
- **Schema (~10 keys, zero secrets in YAML)**:
  ```yaml
  edge: default                  # "default" (pinned tun.zip live+standby) | "theuthedge..." ticket
  default_name: null             # preferred held name (e.g. "sky")
  default_expiry: 8h             # 1h | 8h | 24h | 7d
  interstitial: true             # forced true when edge admission == open
  max_live: 8                    # local concurrent share cap
  data_dir: ~/.local/share/tunzip
  accepted_terms: {}             # { "<edge_id>": "<terms_rev>" }
  mcp_http_addr: 127.0.0.1:7799
  mcp_elicit_consent: true       # elicit confirmation on terms/reserve/release/transfer
  log_level: info
  ```
- **On-disk state (`data_dir`, dir mode `0700`, atomic temp-rename + `0600` on Unix / owner-only DACL on Windows, mirroring [crates/platform/src/files.rs:10-18,93-125](file:///Users/sky/Develop/skymoore/theuth/crates/platform/src/files.rs#L10-L18))**:
  - `keys/mesh.key` (`0600`, 32B Ed25519) & `keys/engine.key` (`0600`, 32B Ed25519, asserted `!= mesh.key`).
  - `keys/cookie.key` (`0600`, 64B signing key for interstitial/password cookies) & `keys/mcp.token` (`0600`, bearer token for `--http`).
  - `certs/<domain>/<name>/key.pem` (`0600`, P-256 PKCS#8 — never leaves machine), `csr.der` (`0644`), `chain.pem` (`0644`, auto-refreshed on `cert` SSE).
  - `state.json` (`0600`) — `EdgePins` (tracks `welcome.retire`), active/recent share metadata, local IPC socket path.

### MCP Server (`rmcp` `3.12.0`)
Verified on crates.io via `cargo info rmcp@3.12.0`: latest is **`rmcp = "3.12.0"`** (Apache-2.0, MSRV 1.88). Enable features: `["server", "macros", "schemars", "transport-io", "transport-streamable-http-server", "elicitation"]`.
- **Transports**:
  - **stdio** (`rmcp::transport::io::stdio()`): zero-config for Claude Code, Cursor, Codex, theuth, etc.
  - **Streamable HTTP** (`StreamableHttpService` + `LocalSessionManager`): loopback-only (`127.0.0.1`), `Host`/`Origin` DNS-rebinding guards via `StreamableHttpServerConfig::with_allowed_hosts` / `with_allowed_origins` + `Authorization: Bearer` (proven pattern in [crates/mcp-server/src/http.rs:31-38,90-99](file:///Users/sky/Develop/skymoore/theuth/crates/mcp-server/src/http.rs#L31-L38)).
- **Modern MCP features**:
  - **Typed tools + output schemas + `structured_content`**: every tool defines `schemars::JsonSchema` input & output structs, `ToolAnnotations` (`read_only_hint`, `destructive_hint`, `idempotent_hint`, `open_world_hint`), and returns both concise text and `CallToolResult::structured(...)`.
  - **Resources & subscriptions**: `tunzip://status`, `tunzip://shares`, `tunzip://shares/{id}`, `tunzip://names`; emits `notifications/resources/updated` on share/cert/edge state changes.
  - **Prompts**: `share-local-app` (guided port/dir exposure) and `claim-reserved-name` (availability → terms → reserve → cert wait).
  - **Progress notifications (`notifications/progress`)**: streams edge attach, ACME DNS-01 ordering, and queue position/ETA updates (driven by edge `queue` & `cert` SSE events) on `share_start`, `name_reserve`, and `name_rotate_cert`.
  - **Cancellation**: wires `RequestContext::ct` (`CancellationToken`) into `tokio::select!` on dial/cert waits so cancelled calls leave no leaked routes.
  - **Elicitation**: uses `rmcp`'s `elicitation` feature to request explicit user confirmation (displaying exact `terms_url`/`terms_rev`, name cooldown, transfer target, or public URL) for `terms_accept`, `name_reserve`, `name_release`, `name_transfer`, and optionally `share_start`; if the MCP client does not support elicitation, returns a structured `confirmation_required` response pointing to the exact CLI command (or explicit `confirmed: true` override only when configured).
  - **Logging (`notifications/message`)**: bridges `tracing` events (attach/drain/throttle/cert renewal — strictly redacting keys/passwords) honoring `logging/setLevel`.
- **Tool list (11 tools)**: `tunzip_status`, `tunzip_terms_accept`, `tunzip_share_start`, `tunzip_share_stop`, `tunzip_share_list`, `tunzip_name_check`, `tunzip_name_reserve`, `tunzip_name_list`, `tunzip_name_release`, `tunzip_name_rotate_cert`, `tunzip_name_transfer`.

### Release & Distribution
- **GitHub Actions (`.github/workflows/release.yml` on `v*` tag)**:
  - **Targets**: `aarch64-apple-darwin` + `x86_64-apple-darwin` (on `macos-15`, cross-compiling x86_64 is cheap for pure Rust + `aws-lc-rs`), `x86_64-unknown-linux-musl` + `aarch64-unknown-linux-musl` (static musl via `cargo-zigbuild` on `ubuntu-24.04`, matching [deploy/share-edge/Dockerfile](file:///Users/sky/Develop/skymoore/theuth/deploy/share-edge/Dockerfile) & [210-as-built-DEPLOY1.md:18-22](file:///Users/sky/Develop/skymoore/theuth/docs/design/210-as-built-DEPLOY1.md#L18-L22)), and `x86_64-pc-windows-msvc` (`windows-latest`).
  - **macOS signing & notarization**: reuse `BaseDatum`'s existing `APPLE_SIGNING_*` and `APPLE_NOTARY_*` secrets ([.github/workflows/release.yml:18-23](file:///Users/sky/Develop/skymoore/theuth/.github/workflows/release.yml#L18-L23), [scripts/notarize-macos.sh:43-48](file:///Users/sky/Develop/skymoore/theuth/scripts/notarize-macos.sh#L43-L48)) with a 4-line bare-binary flow (`codesign --force --options runtime --timestamp`, `ditto -c -k`, `xcrun notarytool submit --wait`; no `.app`/DMG/stapler needed).
  - **Signatures & integrity**: `SHA256SUMS` + **minisign** (`.minisig`, matching theuth's [release.yml:1110](file:///Users/sky/Develop/skymoore/theuth/.github/workflows/release.yml#L1110) and [scripts/release-s3.sh:15-21](file:///Users/sky/Develop/skymoore/theuth/scripts/release-s3.sh#L15-L21)) + GitHub `actions/attest-build-provenance` (cosign/Sigstore, zero secrets).
  - **Distribution channels**:
    1. **GitHub Releases**: primary artifact host (`tunzip_<ver>_<target>.tar.gz`/`.zip`, `.minisig`, `SHA256SUMS`). No S3/Wasabi mirror needed.
    2. **Homebrew tap**: auto-PR/push `Formula/tunzip.rb` to `BaseDatum/homebrew-tap` (reusing `HOMEBREW_TAP_TOKEN` + `brew audit --strict --online` from [scripts/release-s3.sh:648-711](file:///Users/sky/Develop/skymoore/theuth/scripts/release-s3.sh#L648-L711) & [scripts/tap/theuth.rb.formula.tmpl](file:///Users/sky/Develop/skymoore/theuth/scripts/tap/theuth.rb.formula.tmpl)), pointing at GitHub Releases URLs (`brew install basedatum/tap/tunzip`).
    3. **`install.sh`**: `curl -fsSL https://tun.zip/install.sh | sh` (verifies SHA-256 and optional `minisign`, installs to `~/.local/bin/tunzip`).
    4. **`cargo install tunzip`**: supported directly via crates.io once published (enabled by vendoring `share-proto`).

### Site (Domain, DNS/CAA & Hosting)
- **Current `tun.zip` routing & CAA constraints**:
  - HAProxy passthrough Ingresses match **`*.tun.zip`** and **`*.<name>.tun.zip`** ([deploy/share-edge/k8s/rwx-dev/configmap.yaml:47-92](file:///Users/sky/Develop/skymoore/theuth/deploy/share-edge/k8s/rwx-dev/configmap.yaml#L47-L92)); `share-edge` rejects apex `tun.zip` ([sni.rs:170](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/sni.rs#L170)). **Apex `tun.zip` does NOT collide with the edge's SNI passthrough.**
  - **Critical CAA constraint**: `tun.zip.` currently publishes strict CAA records pinned to the edge's Let's Encrypt `accounturi` and `validationmethods=dns-01` ([rwx-dev/configmap.yaml:30-33](file:///Users/sky/Develop/skymoore/theuth/deploy/share-edge/k8s/rwx-dev/configmap.yaml#L30-L33), checked daily by [acme.rs:376-415](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/acme.rs#L376-L415)). **GitHub Pages cannot issue a TLS cert for apex `tun.zip`** because GitHub uses its own LE account with HTTP-01, which `tun.zip.`'s CAA blocks (and loosening apex CAA to unconstrained `issue "letsencrypt.org"` would break §8.2 tenant-issuance protection).
- **Recommendation**: **Host static site at `https://tun.zip` (apex) on `rwx-dev` k8s** (same cluster + HAProxy + cert-manager pattern already serving `theuth.io` in [deploy/relay/k8s/rwx-dev/ingress.yaml:15-57](file:///Users/sky/Develop/skymoore/theuth/deploy/relay/k8s/rwx-dev/ingress.yaml#L15-L57)):
  - Tiny static nginx/caddy container in namespace `tunzip-site` + HAProxy `Ingress` for `host: tun.zip` (TLS-terminated, zero collision with `*.tun.zip` passthrough).
  - Add **one** narrow non-wildcard CAA record at Porkbun: `tun.zip. CAA 0 issue "letsencrypt.org; accounturi=<rwx-dev-cert-manager-acct>; validationmethods=http-01"` (keeps `issuewild` exclusively on the edge's DNS-01 account and keeps `caa_ok` passing!). Add `tun.zip.` `A`/`ALIAS` → `rwx-dev` ingress IP.
  - Static site pulls latest release/downloads from `https://api.github.com/repos/BaseDatum/tunzip/releases/latest` (exact pattern of [site/src/App.tsx:15-17](file:///Users/sky/Develop/skymoore/theuth/site/src/App.tsx#L15-L17)), serves `/install.sh`, `/llms.txt`, MCP config snippets, and (if desired) `/terms` + `/abuse`.
- **Zero-cluster alternative**: **`https://get.tun.zip` on GitHub Pages** — add `get` to `reserved_words` in `rwx-dev/configmap.yaml`, set `get.tun.zip CNAME basedatum.github.io`, and add leaf CAA `get.tun.zip. CAA 0 issue "letsencrypt.org"` (RFC 8659 tree-climbing overrides apex CAA for `get.tun.zip` only, zero HAProxy/cluster involvement).

---

## 4. Build Lanes & Shared Contract

### Must Land First (Phase 0 — Bootstrap & Frozen Contract)
Create `BaseDatum/tunzip` with:
1. Root `Cargo.toml` workspace + vendored `crates/share-proto` (tests passing).
2. Frozen public API in `crates/tunzip-core/src/contract.rs` (plus an in-memory `MockService` for tests):
   - `#[async_trait] pub trait TunzipService: Send + Sync`: `status()`, `terms()`, `accept_terms(edge, rev)`, `share_start(ShareSpec, ProgressSink)`, `share_stop(Target)`, `share_list()`, `name_check(name)`, `name_reserve(name, ProgressSink)`, `name_list()`, `name_release(name)`, `name_primary(name)`, `name_rotate(name, compromised, ProgressSink)`, `name_transfer(name, to_mesh)`, `subscribe() -> broadcast::Receiver<CoreEvent>`.
   - Shared `Serialize + Deserialize + JsonSchema` DTOs (`StatusSnapshot`, `TermsInfo`, `ShareSpec`, `ShareRecord`, `NameRecord`, `CoreEvent`, `ProgressUpdate`, `TunzipError` mapping edge `ErrorCode`s).

### 4 Parallel Builder Lanes (Disjoint Ownership)

| Lane | Owned Paths | Deliverable |
|---|---|---|
| **A. Core Engine + CLI** | `crates/tunzip-core/**`, `crates/tunzip/**` | iroh dialer (`presets::Minimal` + `tunnel_transport`), `SelfHolder` delegation, `Control`/`Client` state machine (with 10m standby failover & `welcome.retire`), `0600` key/cert store, PROXY v2 + `tokio-rustls` + `hyper-util` proxy/static/gate, YAML config, daemon IPC, all `tunzip` CLI commands + end-to-end test against an embedded/local edge harness. |
| **B. MCP Server** | `crates/tunzip-mcp/**` | `rmcp 3.12.0` `ServerHandler` coded against `Arc<dyn TunzipService>`: stdio + loopback Streamable HTTP (DNS-rebinding + Bearer auth), all 11 tools w/ output schemas & structured content, 4 resources + subscriptions, 2 prompts, progress notifications, `CancellationToken` plumbing, elicitation for consent, tracing→MCP logging, full test suite against `MockService`. |
| **C. Release, CI & Install** | `.github/workflows/**`, `scripts/**`, `install.sh` | PR CI (`fmt`/`clippy`/`test`), `v*` release workflow (macOS arm64+x86_64 signed/notarized, Linux musl static x86_64+arm64 via `cargo-zigbuild`, Windows x86_64), `SHA256SUMS` + `minisign` + build-provenance attestation, `Formula/tunzip.rb` template & `BaseDatum/homebrew-tap` bump script, `install.sh` with checksum/sig verification. |
| **D. Site & Deploy** | `site/**`, `deploy/site/**` | Fast static marketing + agent docs site (OS-detected GitHub Releases downloads, `curl \| sh` / `brew` / `cargo` install tabs, copy-paste MCP configs for Claude/Cursor/Codex/theuth, `llms.txt`, `sitemap.xml`, architecture explainer), container + `rwx-dev` kustomize manifests (or GitHub Pages deploy workflow). |

Final integration is a ~30-line `main.rs` wiring in `crates/tunzip` connecting `TunzipCore` (Lane A) into `tunzip_mcp::serve_stdio` / `serve_http` (Lane B).

---

## 5. Owner Decisions Needed (Max 4)

1. **License (`BaseDatum/tunzip` + `share-proto`)**
   - **Recommendation**: **Apache-2.0** (relicensing `share-proto` from `GPL-3.0-or-later` as sole copyright holder) so standalone developers, CI pipelines, and MCP clients can embed/adopt freely. (Alternative: `GPL-3.0-or-later` to match `theuth`.)
2. **Site domain & hosting**
   - **Recommendation**: **`https://tun.zip` (apex) on `rwx-dev` k8s** with one narrow cert-manager `accounturi` `issue` CAA record (cleanest URL `curl -fsSL https://tun.zip/install.sh | sh`, zero passthrough collision). (Alternative: **`https://get.tun.zip` on GitHub Pages** with `get` in `reserved_words` + leaf CAA.)
3. **Edge launch readiness (UDP 7850 / relay quota & Terms/Abuse URLs)**
   - **Recommendation**: Enable `deploy/share-edge/k8s/rwx-dev/service-iroh-udp.yaml` (or raise `relayed_new_meshes_day` above 20 in `rwx-dev/configmap.yaml`) and replace the `example.com` `terms_url`/`abuse_url` placeholders before launching `tunzip` publicly.
4. **macOS codesign & notarization in `BaseDatum/tunzip` CI**
   - **Recommendation**: Share the existing `APPLE_SIGNING_*` / `APPLE_NOTARY_*` secrets at the `BaseDatum` org level for bare-binary `codesign` + `notarytool` so macOS users never hit Gatekeeper blocks. (Alternative: unsigned binaries for v0.1.)

---

## 6. Risks (Max 5)

1. **Global 20/day relay newcomer cap on live `tun.zip` edge**: Because `rwx-dev` runs with `public_addrs: []` ([rwx-dev/configmap.yaml:19](file:///Users/sky/Develop/skymoore/theuth/deploy/share-edge/k8s/rwx-dev/configmap.yaml#L19)), every new `tunzip` user arrives relayed and shares one global `relayed_new_meshes_day: 20` (burst 4) bucket ([config.example.yaml:80-82](file:///Users/sky/Develop/skymoore/theuth/deploy/share-edge/config.example.yaml#L80-L82), [control.rs:426-430](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/control.rs#L426-L430)). Launch traffic will hit `429 paced` immediately unless UDP 7850 is enabled or the limit is raised.
2. **Cross-client `min_client` lockout**: `share_proto::version::client_ok` ([version.rs:98-103](file:///Users/sky/Develop/skymoore/theuth/crates/share-proto/src/version.rs#L98-L103)) compares semver regardless of agent name. Bumping `min_client` on `share-edge` from `"0.0.0"` to a `theuth` version (e.g. `"2.34.0"`) would reject `tunzip/0.1.0` with `426 client_too_old`. Mitigate via per-agent `min_client` or relying on `PROTOCOL_MAJOR`.
3. **Let's Encrypt 45 new-certs/week & 1,200-name Porkbun cap**: Until `tun.zip` is on the PSL and GTS (`dns-persist-01`) is enabled ([config.example.yaml:52,83](file:///Users/sky/Develop/skymoore/theuth/deploy/share-edge/config.example.yaml#L52)), free standalone usage can saturate weekly issuance and return `202 CertPending`. Both CLI and MCP must treat queued certs + `queue` SSE progress as a normal async state, not a failure.
4. **CAA edits breaking `share-edge` startup/admission**: `require_caa: true` ([rwx-dev/configmap.yaml:33](file:///Users/sky/Develop/skymoore/theuth/deploy/share-edge/k8s/rwx-dev/configmap.yaml#L33), [acme.rs:401-415](file:///Users/sky/Develop/skymoore/theuth/crates/share-edge/src/acme.rs#L401-L415)) checks `tun.zip.` CAA daily and flips admission to `closed` if the edge's `issue`/`issuewild` lines disappear; conversely, adding an unconstrained `0 issue "letsencrypt.org"` at apex weakens tenant isolation. Pin any apex site CAA strictly by `accounturi` (and `issue` only, never `issuewild`).
5. **Prompt-injected MCP agents exposing local services or files**: An autonomous agent calling `tunzip_share_start` could expose localhost admin servers or sensitive paths. Mitigate by porting `sources.rs` guards (`PortGuard` refusing `tunzip`'s own MCP HTTP port/PID, `DirPin` blocking `$HOME`/dotfiles/symlink races), enforcing default `8h` expiry, and requiring MCP elicitation for mutating/legal actions.