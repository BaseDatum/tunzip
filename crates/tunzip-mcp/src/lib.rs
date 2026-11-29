//! Model Context Protocol (MCP) server for `tunzip` built on `rmcp 3.12.0`.
//!
//! Phase 0 provides the compiling skeleton and public entrypoints; Lane B implements the
//! full `ServerHandler`, tools, resources, prompts, progress, cancellation, elicitation,
//! and logging against [`tunzip_core::TunzipService`].

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use tunzip_core::TunzipService;

/// Configuration for serving MCP over loopback Streamable HTTP.
#[derive(Clone, Debug)]
pub struct HttpServerOptions {
    /// Loopback socket address to bind (must be loopback, e.g. `127.0.0.1:7799`).
    pub addr: SocketAddr,
    /// Required `Authorization: Bearer <token>` secret.
    pub bearer_token: String,
    /// Whether to elicit interactive confirmation for mutating/legal actions.
    pub elicit_consent: bool,
}

/// Serves the `tunzip` MCP server over standard input/output (stdio).
pub async fn serve_stdio(_service: Arc<dyn TunzipService>, _elicit_consent: bool) -> Result<()> {
    anyhow::bail!("tunzip-mcp stdio server not yet implemented (Phase 0 skeleton)")
}

/// Serves the `tunzip` MCP server over loopback Streamable HTTP.
pub async fn serve_http(
    _service: Arc<dyn TunzipService>,
    _options: HttpServerOptions,
) -> Result<()> {
    anyhow::bail!("tunzip-mcp HTTP server not yet implemented (Phase 0 skeleton)")
}
