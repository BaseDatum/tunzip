//! `rmcp` [`ServerHandler`] implementation for `tunzip`.

#![allow(deprecated)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use rmcp::ErrorData as McpError;
use rmcp::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, GetPromptRequestParams, GetPromptResponse,
    Implementation, InitializeRequestParams, InitializeResult, ListPromptsResult,
    ListResourceTemplatesResult, ListResourcesResult, ListToolsResult, LoggingLevel,
    LoggingMessageNotificationParam, PaginatedRequestParams, ReadResourceRequestParams,
    ReadResourceResponse, ResourceUpdatedNotificationParam, ResourcesCapability,
    ServerCapabilities, ServerConfig, SetLevelRequestParams, SubscribeRequestParams,
    SubscriptionFilter, Tool, UnsubscribeRequestParams,
};
use rmcp::service::{NotificationContext, Peer, RequestContext, RoleServer, SubscriptionContext};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tunzip_core::TunzipService;

use crate::logging::{McpLogBus, core_event_log, global_log_bus, should_emit};
use crate::prompts;
use crate::resources;
use crate::tools;

/// Agent-focused server instructions advertised in MCP `initialize` / `discover`.
pub const INSTRUCTIONS: &str = "\
tunzip exposes local loopback TCP ports and local directories on the public internet over HTTPS \
via the tun.zip blind edge. Free and local-first: TLS terminates on this machine, and private \
keys (mesh.key, engine.key, cookie.key, and per-name P-256 TLS keys) never leave this machine.\n\
\n\
What becomes public:\n\
- `tunzip_share_start` makes the specified local port or directory reachable at a public https:// URL \
until stopped or expired (default 8h). Use `password: true` for sensitive local apps and call \
`tunzip_share_stop` when finished.\n\
- `tunzip_name_reserve` creates public DNS records and requests a Let's Encrypt TLS certificate \
(recorded in public Certificate Transparency logs).\n\
\n\
Recommended workflow:\n\
1. Call `tunzip_status` (or read `tunzip://status`) first to check edge state, `terms_ok`, held names, and active shares.\n\
2. If `terms_ok` is false, call `tunzip_terms_accept` before reserving names or starting shares.\n\
3. Mutating/legal actions (`tunzip_terms_accept`, `tunzip_name_reserve`, `tunzip_name_release`, \
`tunzip_name_transfer`) request explicit user confirmation via MCP elicitation. When a client does \
not support elicitation, they return a structured `confirmation_required` payload naming the exact \
CLI command unless `confirmed: true` is passed after obtaining user consent.\n\
4. Subscribe to `tunzip://status`, `tunzip://shares`, `tunzip://shares/{id}`, or `tunzip://names` \
for live state updates, and pass a `progressToken` to `tunzip_share_start`, `tunzip_name_reserve`, \
and `tunzip_name_rotate_cert` for real-time certificate and routing progress.";

struct SessionState {
    subscriptions: RwLock<HashSet<String>>,
    min_log_level: RwLock<LoggingLevel>,
    watcher_started: AtomicBool,
    shutdown: CancellationToken,
}

impl SessionState {
    fn new() -> Self {
        Self {
            subscriptions: RwLock::new(HashSet::new()),
            min_log_level: RwLock::new(LoggingLevel::Info),
            watcher_started: AtomicBool::new(false),
            shutdown: CancellationToken::new(),
        }
    }
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// `rmcp` [`ServerHandler`] backed by [`TunzipService`].
#[derive(Clone)]
pub struct TunzipMcpServer {
    svc: Arc<dyn TunzipService>,
    elicit_consent: bool,
    log_bus: McpLogBus,
    session: Arc<SessionState>,
}

impl TunzipMcpServer {
    /// Creates a new MCP server handler with interactive elicitation enabled and the global log bus.
    pub fn new(svc: Arc<dyn TunzipService>) -> Self {
        Self::with_options(svc, true, global_log_bus().clone())
    }

    /// Creates a new MCP server handler with explicit `elicit_consent` and [`McpLogBus`].
    pub fn with_options(
        svc: Arc<dyn TunzipService>,
        elicit_consent: bool,
        log_bus: McpLogBus,
    ) -> Self {
        Self {
            svc,
            elicit_consent,
            log_bus,
            session: Arc::new(SessionState::new()),
        }
    }

    /// Starts the per-session background task forwarding [`CoreEvent`] resource updates and
    /// redacted tracing/edge logs to `peer`.
    fn ensure_watcher(&self, peer: Peer<RoleServer>) {
        if self
            .session
            .watcher_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let mut core_rx = self.svc.subscribe();
        let mut log_rx = self.log_bus.subscribe();
        let session = Arc::clone(&self.session);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = session.shutdown.cancelled() => break,
                    ev = core_rx.recv() => {
                        match ev {
                            Ok(event) => {
                                if peer.is_transport_closed() {
                                    break;
                                }
                                let uris = resources::core_event_uris(&event);
                                let matched: Vec<String> = {
                                    let subs = session.subscriptions.read().expect("subs lock");
                                    uris.into_iter().filter(|u| subs.contains(u)).collect()
                                };
                                for uri in matched {
                                    if peer
                                        .notify_resource_updated(ResourceUpdatedNotificationParam::new(uri))
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                                if let Some(log_ev) = core_event_log(&event) {
                                    let min_level = *session.min_log_level.read().expect("level lock");
                                    if should_emit(log_ev.level, min_level) {
                                        let param = LoggingMessageNotificationParam::new(
                                            log_ev.level,
                                            serde_json::Value::String(log_ev.message),
                                        )
                                        .with_logger(log_ev.logger);
                                        if peer.notify_logging_message(param).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    log_res = log_rx.recv() => {
                        match log_res {
                            Ok(log_ev) => {
                                if peer.is_transport_closed() {
                                    break;
                                }
                                let min_level = *session.min_log_level.read().expect("level lock");
                                if should_emit(log_ev.level, min_level) {
                                    let param = LoggingMessageNotificationParam::new(
                                        log_ev.level,
                                        serde_json::Value::String(log_ev.message),
                                    )
                                    .with_logger(log_ev.logger);
                                    if peer.notify_logging_message(param).await.is_err() {
                                        return;
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });
    }
}

impl ServerHandler for TunzipMcpServer {
    fn get_info(&self) -> ServerConfig {
        let mut res_cap = ResourcesCapability::default();
        res_cap.subscribe = Some(true);
        res_cap.list_changed = Some(true);

        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources_with(res_cap)
            .enable_prompts()
            .enable_logging()
            .build();

        let server_info = Implementation::new("tunzip", env!("CARGO_PKG_VERSION"))
            .with_title("tunzip Blind-Edge Tunnel MCP Server")
            .with_description(
                "Free, agent-focused blind-edge HTTPS tunnel server for tun.zip where TLS terminates locally and private keys never leave this machine.",
            )
            .with_website_url("https://tun.zip");

        ServerConfig::new(capabilities)
            .with_server_info(server_info)
            .with_instructions(INSTRUCTIONS)
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, McpError> {
        context.peer.set_peer_info(request.clone());
        self.ensure_watcher(context.peer.clone());
        self.negotiate_initialize(&request)
    }

    async fn on_initialized(&self, context: NotificationContext<RoleServer>) {
        self.ensure_watcher(context.peer);
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(tools::tool_definitions()))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        tools::find_tool(name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let res = tools::dispatch_tool(&self.svc, self.elicit_consent, request, context).await?;
        Ok(CallToolResponse::from(res))
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let items = resources::list_resources(&self.svc).await?;
        Ok(ListResourcesResult::with_all_items(items))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        Ok(ListResourceTemplatesResult::with_all_items(
            resources::list_resource_templates(),
        ))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let res = resources::read_resource(&self.svc, &request.uri).await?;
        Ok(ReadResourceResponse::from(res))
    }

    async fn subscribe(
        &self,
        request: SubscribeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        if !resources::is_valid_resource_uri(&request.uri) {
            return Err(McpError::resource_not_found(
                format!("cannot subscribe to unknown resource URI: {}", request.uri),
                None,
            ));
        }
        self.session
            .subscriptions
            .write()
            .expect("subs lock")
            .insert(request.uri);
        self.ensure_watcher(context.peer);
        Ok(())
    }

    async fn unsubscribe(
        &self,
        request: UnsubscribeRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.session
            .subscriptions
            .write()
            .expect("subs lock")
            .remove(&request.uri);
        Ok(())
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        let mut accepted = SubscriptionFilter::default();
        if let Some(uris) = &requested.resource_subscriptions {
            let valid: Vec<String> = uris
                .iter()
                .filter(|u| resources::is_valid_resource_uri(u))
                .cloned()
                .collect();
            if !valid.is_empty() {
                accepted.resource_subscriptions = Some(valid);
            }
        }
        if requested.resources_list_changed == Some(true) {
            accepted.resources_list_changed = Some(true);
        }
        Some(accepted)
    }

    async fn listen(&self, context: SubscriptionContext) -> Result<(), McpError> {
        let mut rx = self.svc.subscribe();
        let accepted_uris: HashSet<String> = context
            .accepted()
            .resource_subscriptions
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect();
        let sink = context.sink().clone();
        loop {
            tokio::select! {
                biased;
                _ = context.cancelled() => break,
                ev = rx.recv() => match ev {
                    Ok(event) => {
                        for uri in resources::core_event_uris(&event) {
                            if accepted_uris.contains(&uri)
                                && sink.notify_resource_updated(uri).await.is_err()
                            {
                                return Ok(());
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                },
            }
        }
        Ok(())
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        Ok(ListPromptsResult::with_all_items(prompts::list_prompts()))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        let res = prompts::get_prompt(request)?;
        Ok(GetPromptResponse::from(res))
    }

    async fn set_level(
        &self,
        request: SetLevelRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        *self.session.min_log_level.write().expect("level lock") = request.level;
        self.ensure_watcher(context.peer);
        Ok(())
    }
}
