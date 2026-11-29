//! `tunzip` CLI binary entrypoint (Phase 0 skeleton; Lane A implements subcommands).

use clap::Parser;
use tracing_subscriber::EnvFilter;

/// Standalone blind-edge tunnel client and MCP server for tun.zip.
#[derive(Debug, Parser)]
#[command(name = "tunzip", version, about)]
struct Cli {
    /// Print JSON output where supported.
    #[arg(long, global = true)]
    json: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _cli = Cli::parse();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();

    // Ensure workspace dependencies link cleanly in Phase 0 skeleton.
    let _ = tunzip_core::Config::default_path();
    let _ = std::any::type_name::<tunzip_mcp::HttpServerOptions>();

    println!("tunzip {}", env!("CARGO_PKG_VERSION"));
    Ok(())
}
