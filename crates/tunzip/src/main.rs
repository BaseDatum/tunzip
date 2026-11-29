//! `tunzip` standalone blind-edge tunnel CLI and MCP server launcher.

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, bail};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use tracing_subscriber::EnvFilter;
use tunzip_core::{
    Config, CoreEvent, EdgeChoice, Expiry, Identity, ProgressSink, ProxyService, ShareRecord,
    ShareSpec, ShareTarget, Target, TunzipCore, TunzipService,
};

/// Standalone blind-edge tunnel client and MCP server for tun.zip.
#[derive(Debug, Parser)]
#[command(name = "tunzip", version, about)]
struct Cli {
    /// Print machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Path to YAML configuration file (defaults to $TUNZIP_CONFIG or ~/.config/tunzip/config.yaml).
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Initialize local Ed25519 keys (mesh.key + engine.key) and starter config.yaml.
    Init {
        /// Edge selector: "default" (tun.zip) or a "theuthedge..." ticket.
        #[arg(long)]
        edge: Option<String>,
        /// Fetch and accept the edge's current terms of service during init.
        #[arg(long)]
        accept_terms: bool,
    },

    /// Inspect or accept the edge's terms of service.
    Terms {
        /// Record acceptance of the current terms revision and notify the edge.
        #[arg(long)]
        accept: bool,
    },

    /// Reserve a custom name, submit a local CSR, and wait for TLS certificate issuance.
    Reserve {
        /// Name label to reserve (e.g. "sky" for sky.tun.zip).
        name: String,
    },

    /// Manage held names (defaults to `ls` when no subcommand is given).
    Names {
        #[command(subcommand)]
        action: Option<NamesCommand>,
    },

    /// Expose a local TCP port or static directory over HTTPS.
    Share(ShareArgs),

    /// List active shares.
    Ls,

    /// Stop one share (by ID or hostname) or all shares across the mesh ("all").
    Stop {
        /// Share ID, routed hostname, or "all".
        target: String,
    },

    /// Show tunnel state, identity keys, held names, and active shares.
    Status,

    /// Run a long-lived background daemon holding the single tunnel and local IPC socket.
    Daemon,

    /// Start the tunzip Model Context Protocol (MCP) server (stdio by default).
    Mcp {
        /// Serve MCP over standard input/output (default).
        #[arg(long, conflicts_with = "http")]
        stdio: bool,
        /// Serve MCP over loopback Streamable HTTP (defaults to config mcp_http_addr when omitted).
        #[arg(long, value_name = "ADDR", num_args = 0..=1, default_missing_value = "")]
        http: Option<String>,
        /// Bearer token for --http (defaults to <data_dir>/keys/mcp.token).
        #[arg(long, value_name = "TOK")]
        token: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum NamesCommand {
    /// List held names and certificate states.
    Ls,
    /// Check whether a reserved name is available.
    Check {
        /// Candidate name label.
        name: String,
    },
    /// Release a held name (starts cooldown and revokes its certificate).
    Release {
        /// Held name label to release.
        name: String,
    },
    /// Set a held name as the default/primary name for future shares.
    Primary {
        /// Held name label.
        name: String,
    },
    /// Rotate the local P-256 keypair and TLS certificate for a held name.
    Rotate {
        /// Held name label (defaults to the primary held name if omitted).
        name: Option<String>,
        /// Revoke the old certificate with reason keyCompromise.
        #[arg(long)]
        compromised: bool,
    },
    /// Offer a 7-day transfer of a held name to another mesh public key.
    Transfer {
        /// Held name label.
        name: String,
        /// Recipient mesh public key.
        to_mesh: String,
    },
}

#[derive(Debug, Args)]
struct ShareArgs {
    /// Local TCP port (e.g. 3000) or directory path (e.g. ./dist) to expose.
    target: String,
    /// Held name to publish under (uses primary/default or allocates a random name if omitted).
    #[arg(long)]
    name: Option<String>,
    /// Optional subdomain label (results in <sub>.<name>.<domain>).
    #[arg(long)]
    sub: Option<String>,
    /// Optional URL path prefix (e.g. /app).
    #[arg(long)]
    path: Option<String>,
    /// Share lifetime: 1h, 8h, 24h, or 7d.
    #[arg(long)]
    expires: Option<Expiry>,
    /// Protect the share with a freshly generated password.
    #[arg(long)]
    password: bool,
    /// Disable the visitor interstitial warning page (ignored on open edges).
    #[arg(long)]
    no_interstitial: bool,
    /// Attach to a running `tunzip daemon` and return immediately.
    #[arg(long)]
    detach: bool,
}

#[derive(Serialize)]
struct InitOutput {
    config_path: PathBuf,
    data_dir: PathBuf,
    edge: String,
    mesh_id: String,
    engine_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    terms_accepted: Option<bool>,
}

enum ServiceHandle {
    Daemon(Arc<ProxyService>),
    InProcess(Arc<TunzipCore>),
}

impl ServiceHandle {
    fn as_service(&self) -> Arc<dyn TunzipService> {
        match self {
            ServiceHandle::Daemon(d) => d.clone(),
            ServiceHandle::InProcess(c) => c.clone(),
        }
    }

    async fn shutdown(self) {
        if let ServiceHandle::InProcess(core) = self {
            core.shutdown().await;
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg_path = cli.config.clone().unwrap_or_else(Config::default_path);
    let cfg = match (&cli.command, cli.config.as_deref()) {
        (Command::Init { .. }, Some(p)) if !p.exists() => Config::default(),
        _ => Config::load(cli.config.as_deref())?,
    };

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(cfg.log_level.as_str()));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();

    match cli.command {
        Command::Init { edge, accept_terms } => {
            cmd_init(cfg, &cfg_path, edge, accept_terms, cli.json).await
        }
        Command::Terms { accept } => cmd_terms(cfg, &cfg_path, accept, cli.json).await,
        Command::Reserve { name } => cmd_reserve(cfg, &cfg_path, name, cli.json).await,
        Command::Names { action } => {
            cmd_names(cfg, &cfg_path, action.unwrap_or(NamesCommand::Ls), cli.json).await
        }
        Command::Share(args) => cmd_share(cfg, &cfg_path, args, cli.json).await,
        Command::Ls => cmd_ls(cfg, &cfg_path, cli.json).await,
        Command::Stop { target } => cmd_stop(cfg, &cfg_path, target, cli.json).await,
        Command::Status => cmd_status(cfg, &cfg_path, cli.json).await,
        Command::Daemon => cmd_daemon(cfg, &cfg_path, cli.json).await,
        Command::Mcp {
            stdio: _,
            http,
            token,
        } => cmd_mcp(cfg, &cfg_path, http, token).await,
    }
}

async fn resolve_service(cfg: &Config, cfg_path: &Path) -> anyhow::Result<ServiceHandle> {
    let data_dir = cfg.expanded_data_dir();
    let sock = tunzip_core::default_socket_path(&data_dir);
    if let Some(proxy) = ProxyService::try_connect(sock).await {
        return Ok(ServiceHandle::Daemon(Arc::new(proxy)));
    }
    let core = TunzipCore::new(cfg.clone(), Some(cfg_path.to_path_buf()))?;
    Ok(ServiceHandle::InProcess(Arc::new(core)))
}

fn progress_sink(json: bool) -> ProgressSink {
    if json {
        ProgressSink::noop()
    } else {
        ProgressSink::from_callback(|u| {
            eprintln!("[{}] {}", u.stage, u.message);
        })
    }
}

fn print_json<T: Serialize>(value: &T) -> anyhow::Result<()> {
    let s = serde_json::to_string_pretty(value)?;
    println!("{s}");
    let _ = std::io::stdout().flush();
    Ok(())
}

async fn cmd_init(
    mut cfg: Config,
    cfg_path: &Path,
    edge: Option<String>,
    accept_terms: bool,
    json: bool,
) -> anyhow::Result<()> {
    if let Some(e) = edge {
        let _ = EdgeChoice::parse(&e)?;
        cfg.edge = e;
    }
    let data_dir = cfg.expanded_data_dir();
    let identity = Identity::load_or_create(&data_dir)?;
    cfg.save(cfg_path)?;

    let mut terms_accepted = None;
    if accept_terms {
        let core = TunzipCore::new(cfg.clone(), Some(cfg_path.to_path_buf()))?;
        let terms = core.terms().await?;
        let res = core.accept_terms(&terms.edge_id, &terms.terms_rev).await?;
        terms_accepted = Some(res.accepted);
        core.shutdown().await;
    }

    let out = InitOutput {
        config_path: cfg_path.to_path_buf(),
        data_dir,
        edge: cfg.edge,
        mesh_id: identity.mesh_id().to_string(),
        engine_id: identity.engine_id().to_string(),
        terms_accepted,
    };

    if json {
        print_json(&out)?;
    } else {
        println!("Initialized tunzip");
        println!("  config:    {}", out.config_path.display());
        println!("  data_dir:  {}", out.data_dir.display());
        println!("  edge:      {}", out.edge);
        println!("  mesh_id:   {}", out.mesh_id);
        println!("  engine_id: {}", out.engine_id);
        if let Some(ok) = out.terms_accepted {
            println!("  terms:     {}", if ok { "accepted" } else { "pending" });
        }
    }
    Ok(())
}

async fn cmd_terms(cfg: Config, cfg_path: &Path, accept: bool, json: bool) -> anyhow::Result<()> {
    let handle = resolve_service(&cfg, cfg_path).await?;
    let svc = handle.as_service();
    let mut info = svc.terms().await?;
    if accept {
        info = svc.accept_terms(&info.edge_id, &info.terms_rev).await?;
    }
    if json {
        print_json(&info)?;
    } else {
        println!("Edge:      {} ({})", info.domain, info.edge_id);
        println!("Terms URL: {}", info.terms_url);
        println!("Revision:  {}", info.terms_rev);
        println!("Abuse URL: {}", info.abuse_url);
        println!(
            "Status:    {}",
            if info.accepted {
                "accepted"
            } else {
                "not accepted (run `tunzip terms --accept`)"
            }
        );
    }
    handle.shutdown().await;
    Ok(())
}

async fn cmd_reserve(cfg: Config, cfg_path: &Path, name: String, json: bool) -> anyhow::Result<()> {
    let handle = resolve_service(&cfg, cfg_path).await?;
    let svc = handle.as_service();
    let rec = svc.name_reserve(&name, progress_sink(json)).await?;
    if json {
        print_json(&rec)?;
    } else {
        println!("Reserved {} ({:?})", rec.fqdn, rec.cert_state);
    }
    handle.shutdown().await;
    Ok(())
}

async fn cmd_names(
    cfg: Config,
    cfg_path: &Path,
    action: NamesCommand,
    json: bool,
) -> anyhow::Result<()> {
    let handle = resolve_service(&cfg, cfg_path).await?;
    let svc = handle.as_service();
    match action {
        NamesCommand::Ls => {
            let names = svc.name_list().await?;
            if json {
                print_json(&names)?;
            } else if names.is_empty() {
                println!(
                    "No names held yet. Run `tunzip reserve <name>` or `tunzip share <port>`."
                );
            } else {
                for n in &names {
                    let star = if n.primary { "*" } else { " " };
                    println!("{star} {:<28} {:?}  {:?}", n.fqdn, n.kind, n.cert_state);
                }
            }
        }
        NamesCommand::Check { name } => {
            let avail = svc.name_check(&name).await?;
            if json {
                print_json(&avail)?;
            } else if avail.available {
                println!("{} is available", avail.name);
            } else {
                println!(
                    "{} is unavailable ({})",
                    avail.name,
                    avail.reason.as_deref().unwrap_or("taken")
                );
            }
        }
        NamesCommand::Release { name } => {
            let res = svc.name_release(&name).await?;
            if json {
                print_json(&res)?;
            } else {
                println!(
                    "Released {} (cooldown until epoch {} ms)",
                    res.name, res.reclaim_after_ms
                );
            }
        }
        NamesCommand::Primary { name } => {
            let rec = svc.name_primary(&name).await?;
            if json {
                print_json(&rec)?;
            } else {
                println!("Primary name set to {}", rec.fqdn);
            }
        }
        NamesCommand::Rotate { name, compromised } => {
            let target_name = match name {
                Some(n) => n,
                None => {
                    let list = svc.name_list().await?;
                    list.iter()
                        .find(|n| n.primary)
                        .or_else(|| list.first())
                        .map(|n| n.name.clone())
                        .context("no held name found to rotate; pass a name explicitly")?
                }
            };
            let rec = svc
                .name_rotate(&target_name, compromised, progress_sink(json))
                .await?;
            if json {
                print_json(&rec)?;
            } else {
                println!("Rotated TLS key & certificate for {}", rec.fqdn);
            }
        }
        NamesCommand::Transfer { name, to_mesh } => {
            let res = svc.name_transfer(&name, &to_mesh).await?;
            if json {
                print_json(&res)?;
            } else {
                println!(
                    "Offered transfer of {} to {} (expires {} ms)",
                    res.name, res.to_mesh, res.transfer_until_ms
                );
            }
        }
    }
    handle.shutdown().await;
    Ok(())
}

fn parse_share_target(raw: &str) -> anyhow::Result<ShareTarget> {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let port: u16 = trimmed
            .parse()
            .with_context(|| format!("invalid TCP port: {trimmed}"))?;
        return Ok(ShareTarget::Port(port));
    }
    let p = PathBuf::from(trimmed);
    let abs = if p.is_absolute() {
        p
    } else {
        std::env::current_dir()?.join(p)
    };
    Ok(ShareTarget::Dir(abs))
}

fn parse_stop_target(raw: &str) -> Target {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("all") {
        Target::All
    } else if trimmed.contains('.') {
        Target::Host(trimmed.to_owned())
    } else {
        Target::Id(trimmed.to_owned())
    }
}

async fn cmd_share(
    cfg: Config,
    cfg_path: &Path,
    args: ShareArgs,
    json: bool,
) -> anyhow::Result<()> {
    let target = parse_share_target(&args.target)?;
    let spec = ShareSpec {
        target,
        name: args.name,
        sub: args.sub,
        path_prefix: args.path,
        expires: args.expires,
        password: args.password,
        interstitial: if args.no_interstitial {
            Some(false)
        } else {
            None
        },
    };

    let data_dir = cfg.expanded_data_dir();
    let sock = tunzip_core::default_socket_path(&data_dir);

    let handle = if args.detach {
        match ProxyService::try_connect(sock).await {
            Some(proxy) => ServiceHandle::Daemon(Arc::new(proxy)),
            None => bail!("--detach requires a running daemon; start one with `tunzip daemon`"),
        }
    } else {
        resolve_service(&cfg, cfg_path).await?
    };

    let svc = handle.as_service();
    let mut events = svc.subscribe();
    let rec = svc.share_start(spec, progress_sink(json)).await?;

    if json {
        print_json(&rec)?;
    } else {
        println!("{}", rec.url);
        if let Some(ref pw) = rec.password {
            println!("Password: {pw}");
        }
        if !args.detach {
            eprintln!("Share {} is live. Press Ctrl-C to stop.", rec.id);
        }
    }

    if args.detach {
        return Ok(());
    }

    // Wait for Ctrl-C / SIGTERM or external stop/expiry of this share.
    let share_id = rec.id.clone();
    let stop_event = async {
        loop {
            match events.recv().await {
                Ok(CoreEvent::ShareStopped { id, .. }) if id == share_id => return true,
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return false,
            }
        }
    };

    let already_stopped = tokio::select! {
        _ = wait_for_signal() => false,
        stopped = stop_event => stopped,
    };

    if !already_stopped {
        if !json {
            eprintln!("Stopping share {}...", rec.id);
        }
        let _ = svc.share_stop(Target::Id(rec.id)).await;
    }
    handle.shutdown().await;
    Ok(())
}

async fn cmd_ls(cfg: Config, cfg_path: &Path, json: bool) -> anyhow::Result<()> {
    let data_dir = cfg.expanded_data_dir();
    let sock = tunzip_core::default_socket_path(&data_dir);
    let shares: Vec<ShareRecord> = if let Some(proxy) = ProxyService::try_connect(sock).await {
        proxy.share_list().await?
    } else {
        let _ = cfg_path;
        Vec::new()
    };

    if json {
        print_json(&shares)?;
    } else if shares.is_empty() {
        println!("No active shares.");
    } else {
        for s in &shares {
            let target = match &s.target {
                ShareTarget::Port(p) => format!("localhost:{p}"),
                ShareTarget::Dir(d) => d.display().to_string(),
            };
            println!(
                "{:<16} {:<32} {:<20} {:?}  in={}B out={}B",
                s.id, s.url, target, s.state, s.bytes_in, s.bytes_out
            );
        }
    }
    Ok(())
}

async fn cmd_stop(cfg: Config, cfg_path: &Path, target: String, json: bool) -> anyhow::Result<()> {
    let target = parse_stop_target(&target);
    let handle = resolve_service(&cfg, cfg_path).await?;
    let svc = handle.as_service();
    let stopped = svc.share_stop(target).await?;
    if json {
        print_json(&stopped)?;
    } else if stopped.is_empty() {
        println!("No matching shares stopped.");
    } else {
        for s in &stopped {
            println!("Stopped {} ({})", s.id, s.url);
        }
    }
    handle.shutdown().await;
    Ok(())
}

async fn cmd_status(cfg: Config, cfg_path: &Path, json: bool) -> anyhow::Result<()> {
    let handle = resolve_service(&cfg, cfg_path).await?;
    if let ServiceHandle::InProcess(ref core) = handle {
        // Attempt an edge attach so standalone `tunzip status` reflects live edge info when online.
        let _ = core.connect().await;
    }
    let svc = handle.as_service();
    let snap = svc.status().await?;
    if json {
        print_json(&snap)?;
    } else {
        println!("Edge state: {:?}", snap.edge_state);
        println!("Domain:     {}", snap.domain);
        if let Some(ref eid) = snap.edge_id {
            println!("Edge ID:    {eid}");
        }
        println!("Mesh ID:    {}", snap.mesh_id);
        println!("Engine ID:  {}", snap.engine_id);
        println!("Terms OK:   {}", snap.terms_ok);
        println!("Names:      {}", snap.names.len());
        println!("Shares:     {}", snap.shares.len());
    }
    handle.shutdown().await;
    Ok(())
}

async fn cmd_daemon(cfg: Config, cfg_path: &Path, json: bool) -> anyhow::Result<()> {
    let data_dir = cfg.expanded_data_dir();
    let sock = tunzip_core::default_socket_path(&data_dir);
    let core = Arc::new(TunzipCore::new(cfg, Some(cfg_path.to_path_buf()))?);

    // Kick off edge attach; if currently offline, state machine continues retrying in background.
    if let Err(e) = core.connect().await {
        tracing::warn!("initial edge attach deferred: {e}");
    }

    let server = tunzip_core::DaemonServer::start(sock.clone(), core.clone()).await?;

    if json {
        print_json(&serde_json::json!({
            "socket": sock,
            "mesh_id": core.mesh_id().to_string(),
            "engine_id": core.engine_id().to_string(),
        }))?;
    } else {
        println!("tunzip daemon listening on {}", sock.display());
        println!("  mesh_id:   {}", core.mesh_id());
        println!("  engine_id: {}", core.engine_id());
    }

    wait_for_signal().await;
    if !json {
        eprintln!("Shutting down tunzip daemon...");
    }
    server.shutdown().await;
    core.shutdown().await;
    Ok(())
}

async fn cmd_mcp(
    cfg: Config,
    cfg_path: &Path,
    http: Option<String>,
    token: Option<String>,
) -> anyhow::Result<()> {
    let handle = resolve_service(&cfg, cfg_path).await?;
    let svc = handle.as_service();
    let res = match http {
        Some(addr_str) => {
            let effective = if addr_str.trim().is_empty() {
                cfg.mcp_http_addr.as_str()
            } else {
                addr_str.as_str()
            };
            let addr: SocketAddr = effective
                .parse()
                .with_context(|| format!("invalid --http address {effective:?}"))?;
            if !addr.ip().is_loopback() {
                bail!("--http must bind to a loopback address (got {addr})");
            }
            tunzip_core::register_own_port(addr.port());
            let data_dir = cfg.expanded_data_dir();
            let bearer_token = match token {
                Some(t) if !t.trim().is_empty() => t,
                _ => tunzip_core::load_or_create_mcp_token(&data_dir)?,
            };
            tunzip_mcp::serve_http_with_options(
                svc,
                tunzip_mcp::HttpServerOptions {
                    addr,
                    bearer_token: Some(bearer_token),
                    elicit_consent: cfg.mcp_elicit_consent,
                },
            )
            .await
        }
        None => tunzip_mcp::serve_stdio_with_consent(svc, cfg.mcp_elicit_consent).await,
    };
    handle.shutdown().await;
    res
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_all_subcommands() {
        let c = Cli::try_parse_from(["tunzip", "--json", "init", "--accept-terms"]).unwrap();
        assert!(c.json);
        assert!(matches!(
            c.command,
            Command::Init {
                edge: None,
                accept_terms: true
            }
        ));

        let c = Cli::try_parse_from(["tunzip", "terms", "--accept"]).unwrap();
        assert!(matches!(c.command, Command::Terms { accept: true }));

        let c = Cli::try_parse_from(["tunzip", "reserve", "sky"]).unwrap();
        assert!(matches!(c.command, Command::Reserve { ref name } if name == "sky"));

        let c = Cli::try_parse_from(["tunzip", "names"]).unwrap();
        assert!(matches!(c.command, Command::Names { action: None }));

        let c = Cli::try_parse_from(["tunzip", "names", "rotate", "sky", "--compromised"]).unwrap();
        assert!(matches!(
            c.command,
            Command::Names {
                action: Some(NamesCommand::Rotate {
                    name: Some(ref name),
                    compromised: true
                })
            } if name == "sky"
        ));

        let c = Cli::try_parse_from([
            "tunzip",
            "share",
            "3000",
            "--name",
            "sky",
            "--sub",
            "app",
            "--path",
            "/api",
            "--expires",
            "24h",
            "--password",
            "--no-interstitial",
            "--detach",
        ])
        .unwrap();
        match c.command {
            Command::Share(a) => {
                assert_eq!(a.target, "3000");
                assert_eq!(a.name.as_deref(), Some("sky"));
                assert_eq!(a.sub.as_deref(), Some("app"));
                assert_eq!(a.path.as_deref(), Some("/api"));
                assert_eq!(a.expires, Some(Expiry::H24));
                assert!(a.password);
                assert!(a.no_interstitial);
                assert!(a.detach);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let c = Cli::try_parse_from(["tunzip", "stop", "all"]).unwrap();
        assert!(matches!(c.command, Command::Stop { ref target } if target == "all"));

        let c = Cli::try_parse_from(["tunzip", "mcp", "--http", "127.0.0.1:7799"]).unwrap();
        assert!(matches!(
            c.command,
            Command::Mcp {
                stdio: false,
                http: Some(_),
                token: None
            }
        ));
    }

    #[test]
    fn target_parsers_work() {
        assert_eq!(parse_share_target("5173").unwrap(), ShareTarget::Port(5173));
        assert!(matches!(
            parse_share_target("/tmp/site").unwrap(),
            ShareTarget::Dir(_)
        ));
        assert_eq!(parse_stop_target("all"), Target::All);
        assert_eq!(parse_stop_target("ALL"), Target::All);
        assert_eq!(
            parse_stop_target("app.sky.tun.zip"),
            Target::Host("app.sky.tun.zip".into())
        );
        assert_eq!(
            parse_stop_target("sh_abc123"),
            Target::Id("sh_abc123".into())
        );
    }
}
