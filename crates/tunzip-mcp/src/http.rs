//! Loopback-only Streamable HTTP transport for the `tunzip` MCP server.
//!
//! Uses `rmcp`'s [`StreamableHttpService`] + [`LocalSessionManager`], pinned `Host` and
//! `Origin` allow-lists against DNS rebinding, and optional `Authorization: Bearer <token>`
//! authentication (ported from `theuth/crates/mcp-server/src/http.rs`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tunzip_core::TunzipService;

use crate::logging::{McpLogBus, global_log_bus};
use crate::server::TunzipMcpServer;

/// HTTP route path where MCP Streamable HTTP clients connect: `http://127.0.0.1:<port>/mcp`.
pub const MCP_HTTP_PATH: &str = "/mcp";

/// Configuration for serving MCP over loopback Streamable HTTP.
#[derive(Clone, Debug)]
pub struct HttpServerOptions {
    /// Loopback socket address to bind (must be loopback, e.g. `127.0.0.1:7799`).
    pub addr: SocketAddr,
    /// Optional `Authorization: Bearer <token>` secret. When `Some`, every request must present it.
    pub bearer_token: Option<String>,
    /// Whether to elicit interactive confirmation for mutating/legal actions.
    pub elicit_consent: bool,
}

impl HttpServerOptions {
    /// Creates options for binding `addr` with optional bearer token and default consent elicitation.
    pub fn new(addr: SocketAddr, bearer_token: Option<String>) -> Self {
        Self {
            addr,
            bearer_token,
            elicit_consent: true,
        }
    }
}

/// Builds the hardened [`StreamableHttpServerConfig`] for a loopback listener on `bound_addr`.
///
/// Pins `Host` strictly to the bound loopback authority (`127.0.0.1:<port>`, `localhost:<port>`,
/// and `[::1]:<port>` when IPv6) and restricts browser `Origin` headers to loopback origins.
pub fn streamable_http_config(
    bound_addr: SocketAddr,
    cancel: CancellationToken,
) -> StreamableHttpServerConfig {
    let port = bound_addr.port();
    let mut allowed_hosts = vec![format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    if bound_addr.is_ipv6() {
        allowed_hosts.push(format!("[::1]:{port}"));
    }

    StreamableHttpServerConfig::default()
        .with_allowed_hosts(allowed_hosts)
        .with_allowed_origins(["http://localhost:*", "http://127.0.0.1:*", "http://[::1]:*"])
        .with_sse_keep_alive(Some(Duration::from_secs(15)))
        .with_json_response(false)
        .with_cancellation_token(cancel)
}

/// Serves the `tunzip` MCP server over loopback Streamable HTTP on `addr` (`POST`/`GET`/`DELETE /mcp`).
///
/// Refuses non-loopback bind addresses to protect local ports and directories. When `token` is
/// `Some`, requires `Authorization: Bearer <token>` on every request (401 otherwise).
pub async fn serve_http(
    svc: Arc<dyn TunzipService>,
    addr: SocketAddr,
    token: Option<String>,
) -> Result<()> {
    serve_http_with_options(svc, HttpServerOptions::new(addr, token)).await
}

/// Serves the `tunzip` MCP server over loopback Streamable HTTP using explicit [`HttpServerOptions`].
pub async fn serve_http_with_options(
    svc: Arc<dyn TunzipService>,
    options: HttpServerOptions,
) -> Result<()> {
    if !options.addr.ip().is_loopback() {
        bail!(
            "refusing to bind MCP HTTP server on non-loopback address {}; bind 127.0.0.1 or ::1",
            options.addr
        );
    }
    let listener = TcpListener::bind(options.addr)
        .await
        .with_context(|| format!("failed to bind MCP HTTP listener on {}", options.addr))?;
    serve_http_listener(
        svc,
        listener,
        options.bearer_token,
        options.elicit_consent,
        global_log_bus().clone(),
        CancellationToken::new(),
    )
    .await
}

/// Serves the `tunzip` MCP server on an already-bound loopback [`TcpListener`] until `cancel` fires.
///
/// Useful for callers and tests that bind `127.0.0.1:0` and inspect `listener.local_addr()`.
pub async fn serve_http_listener(
    svc: Arc<dyn TunzipService>,
    listener: TcpListener,
    token: Option<String>,
    elicit_consent: bool,
    log_bus: McpLogBus,
    cancel: CancellationToken,
) -> Result<()> {
    let bound_addr = listener.local_addr()?;
    if !bound_addr.ip().is_loopback() {
        bail!(
            "refusing to serve MCP HTTP on non-loopback listener {bound_addr}; bind 127.0.0.1 or ::1"
        );
    }

    let config = streamable_http_config(bound_addr, cancel.clone());
    let mcp_service = StreamableHttpService::new(
        move || {
            Ok(TunzipMcpServer::with_options(
                Arc::clone(&svc),
                elicit_consent,
                log_bus.clone(),
            ))
        },
        Arc::new(LocalSessionManager::default()),
        config,
    );

    let mut router = Router::new().route_service(MCP_HTTP_PATH, mcp_service);

    if let Some(expected_token) = token {
        let expected: Arc<str> = expected_token.into();
        router = router.layer(middleware::from_fn(move |req: Request, next: Next| {
            let expected = Arc::clone(&expected);
            async move { require_bearer(expected, req, next).await }
        }));
    }

    tracing::info!(addr = %bound_addr, path = MCP_HTTP_PATH, "MCP Streamable HTTP server listening");

    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            cancel.cancelled().await;
        })
        .await
        .context("MCP Streamable HTTP server exited with error")
}

async fn require_bearer(expected: Arc<str>, req: Request, next: Next) -> Response {
    let provided = req
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    match provided {
        Some(tok) if constant_time_eq(tok.as_bytes(), expected.as_bytes()) => next.run(req).await,
        _ => (StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
