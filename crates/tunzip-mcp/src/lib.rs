//! Model Context Protocol (MCP) server for `tunzip` built on `rmcp 3.12.0`.
//!
//! Exposes 11 typed tools, 4 live resources with subscriptions, 2 guided prompts,
//! progress notifications, request cancellation, interactive elicitation with CLI
//! fallback, and redacted `tracing` -> `notifications/message` logging over stdio
//! and loopback-only Streamable HTTP.

pub mod http;
pub mod logging;
pub mod prompts;
pub mod resources;
pub mod schema;
pub mod server;
pub mod tools;

use std::sync::Arc;

use anyhow::{Context, Result};
use rmcp::ServiceExt;
use tunzip_core::TunzipService;

pub use crate::http::{
    HttpServerOptions, MCP_HTTP_PATH, serve_http, serve_http_listener, serve_http_with_options,
    streamable_http_config,
};
pub use crate::logging::{
    LogEvent, McpLogBus, McpTracingSubscriber, global_log_bus, redact_secrets,
};
pub use crate::server::{INSTRUCTIONS, TunzipMcpServer};

/// Serves the `tunzip` MCP server over standard input/output (stdio) with elicitation enabled.
pub async fn serve_stdio(svc: Arc<dyn TunzipService>) -> Result<()> {
    serve_stdio_with_consent(svc, true).await
}

/// Serves the `tunzip` MCP server over standard input/output (stdio) with configurable consent elicitation.
pub async fn serve_stdio_with_consent(
    svc: Arc<dyn TunzipService>,
    elicit_consent: bool,
) -> Result<()> {
    let server = TunzipMcpServer::with_options(svc, elicit_consent, global_log_bus().clone());
    let running = server
        .serve(rmcp::transport::io::stdio())
        .await
        .context("failed to initialize MCP stdio server")?;
    running
        .waiting()
        .await
        .context("MCP stdio server terminated with error")?;
    Ok(())
}
