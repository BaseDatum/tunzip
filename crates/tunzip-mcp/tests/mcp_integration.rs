//! Comprehensive integration tests for `tunzip-mcp` against `tunzip_core::mock::MockService`.
//!
//! Exercises:
//! - Tool listing (all 11 tools, input + output JSON schemas, ToolAnnotations, agent descriptions)
//! - Calling all 11 tools end-to-end over an in-memory duplex transport
//! - Resources (`tunzip://status`, `tunzip://shares`, `tunzip://shares/{id}`, `tunzip://names`)
//!   plus live `resources/subscribe` + `notifications/resources/updated`
//! - Prompts (`share-local-app`, `claim-reserved-name`)
//! - Progress notifications (`notifications/progress`) on `share_start`, `name_reserve`, `name_rotate_cert`
//! - Cancellation (`notifications/cancelled` dropping an in-flight service future cleanly)
//! - Elicitation accept, decline, and no-elicitation `confirmation_required` + `confirmed: true` paths
//! - Tracing -> MCP `notifications/message` honouring `logging/setLevel` and redacting secrets
//! - Loopback Streamable HTTP (`serve_http` / `serve_http_listener` on `127.0.0.1:0`) with/without
//!   Bearer auth, bad `Host` header (DNS rebinding guard), bad `Origin`, and non-loopback rejection.

#![allow(deprecated)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rmcp::model::{
    CallToolRequest, CallToolRequestParams, CancelledNotificationParam, ClientCapabilities,
    ClientConfig, ClientRequest, ElicitRequestParams, ElicitResult, ElicitationAction,
    FormElicitationCapability, GetPromptRequestParams, Implementation, LoggingLevel,
    LoggingMessageNotificationParam, ProgressNotificationParam, ReadResourceRequestParams,
    ResourceContents, ResourceUpdatedNotificationParam, SetLevelRequestParams,
    SubscribeRequestParams,
};
use rmcp::service::{NotificationContext, PeerRequestOptions, RequestContext, RoleClient};
use rmcp::transport::streamable_http_client::{
    StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
};
use rmcp::{ClientHandler, ErrorData as McpError, ServiceExt};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, broadcast};
use tokio_util::sync::CancellationToken;
use tunzip_core::mock::MockService;
use tunzip_core::{
    CoreEvent, NameAvailability, NameRecord, NameReleaseResult, NameTransferResult, ProgressSink,
    ShareRecord, ShareSpec, StatusSnapshot, Target, TermsInfo, TunzipError, TunzipService,
};
use tunzip_mcp::{
    INSTRUCTIONS, MCP_HTTP_PATH, McpLogBus, McpTracingSubscriber, TunzipMcpServer, serve_http,
    serve_http_listener,
};

#[derive(Clone, Copy, Debug)]
enum ElicitBehavior {
    Unsupported,
    Accept,
    Decline,
}

#[derive(Default)]
struct ClientRecorder {
    progress: Mutex<Vec<ProgressNotificationParam>>,
    resource_updates: Mutex<Vec<String>>,
    logs: Mutex<Vec<LoggingMessageNotificationParam>>,
    elicit_messages: Mutex<Vec<String>>,
    resource_notify: Notify,
    log_notify: Notify,
}

#[derive(Clone)]
struct TestClient {
    elicit: ElicitBehavior,
    recorder: Arc<ClientRecorder>,
}

impl TestClient {
    fn new(elicit: ElicitBehavior) -> (Self, Arc<ClientRecorder>) {
        let recorder = Arc::new(ClientRecorder::default());
        (
            Self {
                elicit,
                recorder: Arc::clone(&recorder),
            },
            recorder,
        )
    }
}

impl ClientHandler for TestClient {
    fn get_info(&self) -> ClientConfig {
        let capabilities = match self.elicit {
            ElicitBehavior::Unsupported => ClientCapabilities::default(),
            ElicitBehavior::Accept | ElicitBehavior::Decline => {
                let mut caps = ClientCapabilities::default();
                caps.elicitation = Some(
                    rmcp::model::ElicitationCapability::new()
                        .with_form(FormElicitationCapability::new()),
                );
                caps
            }
        };
        ClientConfig::new(
            capabilities,
            Implementation::new("tunzip-mcp-test-client", "0.1.0"),
        )
    }

    async fn create_elicitation(
        &self,
        request: ElicitRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, McpError> {
        let msg = match &request {
            ElicitRequestParams::FormElicitationParams { message, .. } => message.clone(),
            ElicitRequestParams::UrlElicitationParams { message, .. } => message.clone(),
            _ => String::new(),
        };
        self.recorder
            .elicit_messages
            .lock()
            .expect("elicit lock")
            .push(msg);

        match self.elicit {
            ElicitBehavior::Accept => Ok(ElicitResult::new(ElicitationAction::Accept)
                .with_content(json!({ "confirm": true }))),
            ElicitBehavior::Decline | ElicitBehavior::Unsupported => {
                Ok(ElicitResult::new(ElicitationAction::Decline))
            }
        }
    }

    async fn on_progress(
        &self,
        params: ProgressNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        self.recorder
            .progress
            .lock()
            .expect("progress lock")
            .push(params);
    }

    async fn on_resource_updated(
        &self,
        params: ResourceUpdatedNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        self.recorder
            .resource_updates
            .lock()
            .expect("resource_updates lock")
            .push(params.uri);
        self.recorder.resource_notify.notify_waiters();
    }

    async fn on_logging_message(
        &self,
        params: LoggingMessageNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        self.recorder.logs.lock().expect("logs lock").push(params);
        self.recorder.log_notify.notify_waiters();
    }
}

async fn connect_duplex(
    svc: Arc<dyn TunzipService>,
    elicit: ElicitBehavior,
    log_bus: McpLogBus,
) -> (
    rmcp::service::RunningService<RoleClient, TestClient>,
    Arc<ClientRecorder>,
    tokio::task::JoinHandle<()>,
) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = TunzipMcpServer::with_options(svc, true, log_bus);

    let server_task = tokio::spawn(async move {
        let running = server.serve(server_io).await.expect("server init");
        let _ = running.waiting().await;
    });

    let (client_handler, recorder) = TestClient::new(elicit);
    let client = client_handler.serve(client_io).await.expect("client init");
    (client, recorder, server_task)
}

fn call_params(name: &'static str, args: Value) -> CallToolRequestParams {
    let map = args.as_object().cloned().unwrap_or_default();
    CallToolRequestParams::new(name).with_arguments(map)
}

#[tokio::test]
async fn list_tools_has_all_11_with_output_schemas_annotations_and_instructions() {
    let svc: Arc<dyn TunzipService> = Arc::new(MockService::new());
    let (client, _rec, server_task) =
        connect_duplex(svc, ElicitBehavior::Accept, McpLogBus::default()).await;

    let peer_info = client.peer_info().expect("server info");
    assert_eq!(
        peer_info.server_info.as_ref().expect("server_info").name,
        "tunzip"
    );
    assert_eq!(peer_info.instructions.as_deref(), Some(INSTRUCTIONS));
    assert!(peer_info.capabilities.tools.is_some());
    assert!(peer_info.capabilities.resources.is_some());
    assert!(peer_info.capabilities.prompts.is_some());
    assert!(peer_info.capabilities.logging.is_some());

    let listed = client.list_all_tools().await.expect("list tools");
    let expected: BTreeSet<&str> = [
        "tunzip_status",
        "tunzip_terms_accept",
        "tunzip_share_start",
        "tunzip_share_stop",
        "tunzip_share_list",
        "tunzip_name_check",
        "tunzip_name_reserve",
        "tunzip_name_list",
        "tunzip_name_release",
        "tunzip_name_rotate_cert",
        "tunzip_name_transfer",
    ]
    .into_iter()
    .collect();
    let actual: BTreeSet<&str> = listed.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(actual, expected);

    for tool in &listed {
        assert_eq!(
            tool.input_schema.get("type").and_then(Value::as_str),
            Some("object"),
            "tool {} input schema must be object",
            tool.name
        );
        let out_schema = tool
            .output_schema
            .as_ref()
            .unwrap_or_else(|| panic!("tool {} missing output_schema", tool.name));
        assert_eq!(
            out_schema.get("type").and_then(Value::as_str),
            Some("object"),
            "tool {} output schema must be object",
            tool.name
        );
        let ann = tool
            .annotations
            .as_ref()
            .unwrap_or_else(|| panic!("tool {} missing annotations", tool.name));
        assert!(ann.read_only_hint.is_some());
        assert!(ann.destructive_hint.is_some());
        assert!(ann.idempotent_hint.is_some());
        assert!(ann.open_world_hint.is_some());
        let desc = tool.description.as_deref().unwrap_or("");
        assert!(
            desc.contains("private key") || desc.contains("never leave") || desc.contains("local"),
            "tool {} description should clarify local-key guarantee: {desc}",
            tool.name
        );
    }

    client.cancel().await.expect("client cancel");
    server_task.await.expect("server join");
}

#[tokio::test]
async fn call_all_11_tools_with_progress_and_elicitation_accept() {
    let mock = Arc::new(MockService::new());
    let svc: Arc<dyn TunzipService> = mock.clone();
    let (client, recorder, server_task) =
        connect_duplex(svc, ElicitBehavior::Accept, McpLogBus::default()).await;

    // 1. tunzip_status (before terms accepted)
    let status_res = client
        .call_tool(call_params("tunzip_status", json!({})))
        .await
        .expect("status");
    assert_ne!(status_res.is_error, Some(true));
    let status: StatusSnapshot = status_res.into_typed().expect("typed status");
    assert!(!status.terms_ok);
    assert_eq!(status.domain, "tun.zip");

    // 2. tunzip_terms_accept (elicits consent showing terms URL + rev)
    let terms_res = client
        .call_tool(call_params("tunzip_terms_accept", json!({})))
        .await
        .expect("terms_accept");
    let terms_sc = terms_res.structured_content.expect("structured terms");
    assert_eq!(terms_sc["status"], "accepted");
    assert_eq!(terms_sc["terms"]["accepted"], true);
    {
        let msgs = recorder.elicit_messages.lock().unwrap();
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].contains("https://tun.zip/terms"));
        assert!(msgs[0].contains("2026-11-01"));
    }

    // 3. tunzip_name_check (available & taken)
    let check_ok = client
        .call_tool(call_params("tunzip_name_check", json!({ "name": "sky" })))
        .await
        .expect("name_check");
    let avail: NameAvailability = check_ok.into_typed().expect("typed avail");
    assert!(avail.available);

    let check_taken = client
        .call_tool(call_params("tunzip_name_check", json!({ "name": "taken" })))
        .await
        .expect("name_check taken");
    let taken: NameAvailability = check_taken.into_typed().expect("typed taken");
    assert!(!taken.available);
    assert_eq!(taken.reason.as_deref(), Some("taken"));

    // 4. tunzip_name_reserve (elicits consent showing public URL + streams progress)
    recorder.progress.lock().unwrap().clear();
    let reserve_res = client
        .call_tool(call_params("tunzip_name_reserve", json!({ "name": "sky" })))
        .await
        .expect("name_reserve");
    let reserve_sc = reserve_res.structured_content.expect("structured reserve");
    assert_eq!(reserve_sc["status"], "reserved");
    assert_eq!(reserve_sc["name"]["fqdn"], "sky.tun.zip");
    {
        let msgs = recorder.elicit_messages.lock().unwrap();
        assert!(msgs.last().unwrap().contains("https://sky.tun.zip"));
    }
    {
        let prog = recorder.progress.lock().unwrap();
        assert!(
            prog.len() >= 3,
            "expected progress notifications during name_reserve, got {}",
            prog.len()
        );
        assert!(
            prog.iter()
                .any(|p| p.message.as_deref().unwrap_or("").contains("[csr]"))
        );
    }

    // 5. tunzip_name_list
    let name_list_res = client
        .call_tool(call_params("tunzip_name_list", json!({})))
        .await
        .expect("name_list");
    let name_list_sc = name_list_res.structured_content.expect("structured names");
    assert_eq!(name_list_sc["count"], 1);
    assert_eq!(name_list_sc["names"][0]["name"], "sky");

    // 6. tunzip_share_start (with password + progress notifications)
    recorder.progress.lock().unwrap().clear();
    let share_res = client
        .call_tool(call_params(
            "tunzip_share_start",
            json!({
                "port": 3000,
                "name": "sky",
                "sub": "app",
                "expires": "1h",
                "password": true
            }),
        ))
        .await
        .expect("share_start");
    let share: ShareRecord = share_res.into_typed().expect("typed share");
    assert_eq!(share.url, "https://app.sky.tun.zip");
    assert!(share.password.is_some());
    assert!(share.password_protected);
    {
        let prog = recorder.progress.lock().unwrap();
        assert!(
            prog.len() >= 3,
            "expected progress notifications during share_start, got {}",
            prog.len()
        );
        assert!(
            prog.iter()
                .any(|p| p.message.as_deref().unwrap_or("").contains("[route]"))
        );
    }

    // 7. tunzip_share_list (password redacted)
    let list_res = client
        .call_tool(call_params("tunzip_share_list", json!({})))
        .await
        .expect("share_list");
    let list_sc = list_res.structured_content.expect("structured list");
    assert_eq!(list_sc["count"], 1);
    assert!(list_sc["shares"][0].get("password").is_none());

    // 8. tunzip_name_rotate_cert (streams progress)
    recorder.progress.lock().unwrap().clear();
    let rot_res = client
        .call_tool(call_params(
            "tunzip_name_rotate_cert",
            json!({ "name": "sky", "compromised": true }),
        ))
        .await
        .expect("rotate_cert");
    let rotated: NameRecord = rot_res.into_typed().expect("typed rotated");
    assert_eq!(rotated.name, "sky");
    {
        let prog = recorder.progress.lock().unwrap();
        assert!(
            prog.len() >= 2,
            "expected progress notifications during name_rotate_cert, got {}",
            prog.len()
        );
        assert!(
            prog.iter()
                .any(|p| p.message.as_deref().unwrap_or("").contains("[keygen]"))
        );
    }

    // 9. tunzip_name_transfer (elicits consent showing recipient mesh + public URL)
    let xfer_res = client
        .call_tool(call_params(
            "tunzip_name_transfer",
            json!({ "name": "sky", "to_mesh": "mesh-recipient-999" }),
        ))
        .await
        .expect("name_transfer");
    let xfer_sc = xfer_res.structured_content.expect("structured xfer");
    assert_eq!(xfer_sc["status"], "offered");
    assert_eq!(xfer_sc["transfer"]["to_mesh"], "mesh-recipient-999");
    {
        let msgs = recorder.elicit_messages.lock().unwrap();
        let last = msgs.last().unwrap();
        assert!(last.contains("https://sky.tun.zip"));
        assert!(last.contains("mesh-recipient-999"));
    }

    // 10. tunzip_share_stop (by host)
    let stop_res = client
        .call_tool(call_params(
            "tunzip_share_stop",
            json!({ "host": "app.sky.tun.zip" }),
        ))
        .await
        .expect("share_stop");
    let stop_sc = stop_res.structured_content.expect("structured stop");
    assert_eq!(stop_sc["count"], 1);
    assert_eq!(stop_sc["stopped"][0]["state"], "stopped");

    // 11. tunzip_name_release (elicits consent showing cooldown + public URL)
    let rel_res = client
        .call_tool(call_params("tunzip_name_release", json!({ "name": "sky" })))
        .await
        .expect("name_release");
    let rel_sc = rel_res.structured_content.expect("structured release");
    assert_eq!(rel_sc["status"], "released");
    assert_eq!(rel_sc["release"]["name"], "sky");
    {
        let msgs = recorder.elicit_messages.lock().unwrap();
        let last = msgs.last().unwrap();
        assert!(last.contains("https://sky.tun.zip"));
        assert!(last.contains("30 days"));
    }

    client.cancel().await.expect("client cancel");
    server_task.await.expect("server join");
}

#[tokio::test]
async fn elicitation_decline_and_no_elicitation_fallback_with_confirmed_override() {
    // Part A: Client supports elicitation and DECLINES -> zero mutations occur.
    let mock = Arc::new(MockService::new());
    let (client, _rec, server_task) =
        connect_duplex(mock.clone(), ElicitBehavior::Decline, McpLogBus::default()).await;

    let res = client
        .call_tool(call_params("tunzip_terms_accept", json!({})))
        .await
        .expect("terms_accept decline");
    let sc = res.structured_content.expect("structured");
    assert_eq!(sc["status"], "declined");
    assert!(!mock.terms().await.unwrap().accepted);

    client.cancel().await.expect("client cancel");
    server_task.await.expect("server join");

    // Part B: Client LACKS elicitation capability -> returns confirmation_required naming CLI command,
    // unless `confirmed: true` is passed.
    let mock2 = Arc::new(MockService::new());
    let (client2, _rec2, server_task2) = connect_duplex(
        mock2.clone(),
        ElicitBehavior::Unsupported,
        McpLogBus::default(),
    )
    .await;

    // terms_accept without confirmed -> confirmation_required
    let req_terms = client2
        .call_tool(call_params("tunzip_terms_accept", json!({})))
        .await
        .expect("terms_accept fallback");
    let sc_terms = req_terms.structured_content.expect("structured");
    assert_eq!(sc_terms["status"], "confirmation_required");
    assert_eq!(
        sc_terms["confirmation_required"]["command"],
        "tunzip terms --accept"
    );
    assert!(!mock2.terms().await.unwrap().accepted);

    // terms_accept WITH confirmed: true -> succeeds
    let ok_terms = client2
        .call_tool(call_params(
            "tunzip_terms_accept",
            json!({ "confirmed": true }),
        ))
        .await
        .expect("terms_accept confirmed");
    assert_eq!(ok_terms.structured_content.unwrap()["status"], "accepted");
    assert!(mock2.terms().await.unwrap().accepted);

    // name_reserve without confirmed -> confirmation_required with exact CLI command
    let req_res = client2
        .call_tool(call_params(
            "tunzip_name_reserve",
            json!({ "name": "demo" }),
        ))
        .await
        .expect("reserve fallback");
    let sc_res = req_res.structured_content.expect("structured");
    assert_eq!(sc_res["status"], "confirmation_required");
    assert_eq!(
        sc_res["confirmation_required"]["command"],
        "tunzip reserve demo"
    );
    assert!(mock2.name_list().await.unwrap().is_empty());

    // name_reserve WITH confirmed: true -> succeeds
    let ok_res = client2
        .call_tool(call_params(
            "tunzip_name_reserve",
            json!({ "name": "demo", "confirmed": true }),
        ))
        .await
        .expect("reserve confirmed");
    assert_eq!(ok_res.structured_content.unwrap()["status"], "reserved");

    // name_transfer without confirmed -> confirmation_required
    let req_xfer = client2
        .call_tool(call_params(
            "tunzip_name_transfer",
            json!({ "name": "demo", "to_mesh": "target-mesh-1" }),
        ))
        .await
        .expect("transfer fallback");
    let sc_xfer = req_xfer.structured_content.expect("structured");
    assert_eq!(sc_xfer["status"], "confirmation_required");
    assert_eq!(
        sc_xfer["confirmation_required"]["command"],
        "tunzip names transfer demo target-mesh-1"
    );

    // name_release without confirmed -> confirmation_required
    let req_rel = client2
        .call_tool(call_params(
            "tunzip_name_release",
            json!({ "name": "demo" }),
        ))
        .await
        .expect("release fallback");
    let sc_rel = req_rel.structured_content.expect("structured");
    assert_eq!(sc_rel["status"], "confirmation_required");
    assert_eq!(
        sc_rel["confirmation_required"]["command"],
        "tunzip names release demo"
    );

    client2.cancel().await.expect("client2 cancel");
    server_task2.await.expect("server2 join");
}

#[tokio::test]
async fn resources_read_templates_and_subscriptions_notify_on_core_events() {
    let mock = Arc::new(MockService::with_terms_accepted());
    let (client, recorder, server_task) = connect_duplex(
        mock.clone(),
        ElicitBehavior::Unsupported,
        McpLogBus::default(),
    )
    .await;

    // List static resources and templates
    let resources = client.list_all_resources().await.expect("list resources");
    let uris: BTreeSet<&str> = resources.iter().map(|r| r.uri.as_str()).collect();
    assert!(uris.contains("tunzip://status"));
    assert!(uris.contains("tunzip://shares"));
    assert!(uris.contains("tunzip://names"));

    let templates = client
        .list_all_resource_templates()
        .await
        .expect("list templates");
    assert!(
        templates
            .iter()
            .any(|t| t.uri_template == "tunzip://shares/{id}")
    );

    // Subscribe to tunzip://shares and tunzip://names
    client
        .subscribe(SubscribeRequestParams::new("tunzip://shares"))
        .await
        .expect("subscribe shares");
    client
        .subscribe(SubscribeRequestParams::new("tunzip://names"))
        .await
        .expect("subscribe names");

    // Reserve a name + start a share -> triggers CoreEvents -> notifications/resources/updated
    let _ = mock
        .name_reserve("alpha", ProgressSink::noop())
        .await
        .expect("reserve");
    let share = mock
        .share_start(
            ShareSpec {
                target: tunzip_core::ShareTarget::Port(8080),
                name: Some("alpha".into()),
                sub: None,
                path_prefix: None,
                expires: None,
                password: true,
                interstitial: None,
            },
            ProgressSink::noop(),
        )
        .await
        .expect("share_start");

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            {
                let updates = recorder.resource_updates.lock().unwrap();
                if updates.iter().any(|u| u == "tunzip://names")
                    && updates.iter().any(|u| u == "tunzip://shares")
                {
                    break;
                }
            }
            recorder.resource_notify.notified().await;
        }
    })
    .await
    .expect("timed out waiting for resource updated notifications");

    // Read all 4 resource URIs
    let share_uri = format!("tunzip://shares/{}", share.id);
    for (uri, expected_substring) in [
        ("tunzip://status", "\"domain\": \"tun.zip\""),
        ("tunzip://names", "\"fqdn\": \"alpha.tun.zip\""),
        ("tunzip://shares", "\"host\": \"alpha.tun.zip\""),
        (share_uri.as_str(), "\"id\": \"sh-0001\""),
    ] {
        let res = client
            .read_resource(ReadResourceRequestParams::new(uri))
            .await
            .unwrap_or_else(|e| panic!("read_resource {uri}: {e}"));
        let text = match &res.contents[0] {
            ResourceContents::TextResourceContents { text, .. } => text.as_str(),
            _ => panic!("expected text resource for {uri}"),
        };
        assert!(
            text.contains(expected_substring),
            "resource {uri} missing {expected_substring}: {text}"
        );
        assert!(
            !text.contains("mock-pass-"),
            "resource {uri} must redact passwords: {text}"
        );
    }

    // Missing share ID returns resource not found error
    let missing = client
        .read_resource(ReadResourceRequestParams::new("tunzip://shares/no-such-id"))
        .await;
    assert!(missing.is_err());

    // Unsubscribe from tunzip://shares and verify updates no longer arrive for it
    client
        .unsubscribe(rmcp::model::UnsubscribeRequestParams::new(
            "tunzip://shares",
        ))
        .await
        .expect("unsubscribe shares");
    recorder.resource_updates.lock().unwrap().clear();
    let _ = mock
        .share_stop(Target::Id(share.id.clone()))
        .await
        .expect("stop share");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !recorder
            .resource_updates
            .lock()
            .unwrap()
            .iter()
            .any(|u| u == "tunzip://shares"),
        "unsubscribed resource should not receive further updates"
    );

    client.cancel().await.expect("client cancel");
    server_task.await.expect("server join");
}

#[tokio::test]
async fn validation_and_terms_required_errors_return_caller_visible_tool_errors() {
    let mock = Arc::new(MockService::new());
    let (client, _rec, server_task) = connect_duplex(
        mock.clone(),
        ElicitBehavior::Unsupported,
        McpLogBus::default(),
    )
    .await;

    // Starting share before terms accepted -> caller-visible tool error with structured error code
    let terms_err = client
        .call_tool(call_params("tunzip_share_start", json!({ "port": 3000 })))
        .await
        .expect("tool error result");
    assert_eq!(terms_err.is_error, Some(true));
    assert_eq!(
        terms_err.structured_content.as_ref().unwrap()["error"],
        "terms_required"
    );

    // Invalid share_start specifying both port and dir
    let both_err = client
        .call_tool(call_params(
            "tunzip_share_start",
            json!({ "port": 3000, "dir": "/tmp" }),
        ))
        .await
        .expect("both error result");
    assert_eq!(both_err.is_error, Some(true));

    // Invalid share_stop specifying neither id, host, nor all
    let stop_err = client
        .call_tool(call_params("tunzip_share_stop", json!({})))
        .await
        .expect("stop error result");
    assert_eq!(stop_err.is_error, Some(true));

    // Unknown tool returns JSON-RPC error
    let unknown = client
        .call_tool(call_params("tunzip_nonexistent", json!({})))
        .await;
    assert!(unknown.is_err());

    client.cancel().await.expect("client cancel");
    server_task.await.expect("server join");
}

#[tokio::test]
async fn prompts_list_and_get() {
    let svc: Arc<dyn TunzipService> = Arc::new(MockService::with_terms_accepted());
    let (client, _rec, server_task) =
        connect_duplex(svc, ElicitBehavior::Unsupported, McpLogBus::default()).await;

    let prompts = client.list_all_prompts().await.expect("list prompts");
    let names: BTreeSet<&str> = prompts.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        BTreeSet::from(["share-local-app", "claim-reserved-name"])
    );

    let share_prompt = client
        .get_prompt(
            GetPromptRequestParams::new("share-local-app").with_arguments(
                json!({ "target": "3000", "password": "true" })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .expect("get share-local-app");
    assert_eq!(share_prompt.messages.len(), 1);
    let share_text = share_prompt.messages[0]
        .content
        .as_text()
        .expect("text prompt")
        .text
        .as_str();
    assert!(share_text.contains("3000"));
    assert!(share_text.contains("tunzip_share_start"));

    let claim_prompt = client
        .get_prompt(
            GetPromptRequestParams::new("claim-reserved-name")
                .with_arguments(json!({ "name": "my-app" }).as_object().unwrap().clone()),
        )
        .await
        .expect("get claim-reserved-name");
    assert_eq!(claim_prompt.messages.len(), 1);
    let claim_text = claim_prompt.messages[0]
        .content
        .as_text()
        .expect("text prompt")
        .text
        .as_str();
    assert!(claim_text.contains("my-app"));
    assert!(claim_text.contains("tunzip_name_reserve"));

    // Missing required `name` argument -> error
    let missing_arg = client
        .get_prompt(GetPromptRequestParams::new("claim-reserved-name"))
        .await;
    assert!(missing_arg.is_err());

    client.cancel().await.expect("client cancel");
    server_task.await.expect("server join");
}

struct DropSignal(Arc<AtomicBool>, Arc<Notify>);
impl Drop for DropSignal {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
        self.1.notify_waiters();
    }
}

struct BlockingShareService {
    inner: MockService,
    started: Arc<Notify>,
    dropped: Arc<AtomicBool>,
    drop_notify: Arc<Notify>,
}

#[async_trait]
impl TunzipService for BlockingShareService {
    async fn status(&self) -> Result<StatusSnapshot, TunzipError> {
        self.inner.status().await
    }
    async fn terms(&self) -> Result<TermsInfo, TunzipError> {
        self.inner.terms().await
    }
    async fn accept_terms(&self, edge: &str, rev: &str) -> Result<TermsInfo, TunzipError> {
        self.inner.accept_terms(edge, rev).await
    }
    async fn share_start(
        &self,
        _spec: ShareSpec,
        _progress: ProgressSink,
    ) -> Result<ShareRecord, TunzipError> {
        let _guard = DropSignal(Arc::clone(&self.dropped), Arc::clone(&self.drop_notify));
        self.started.notify_waiters();
        std::future::pending::<Result<ShareRecord, TunzipError>>().await
    }
    async fn share_stop(&self, target: Target) -> Result<Vec<ShareRecord>, TunzipError> {
        self.inner.share_stop(target).await
    }
    async fn share_list(&self) -> Result<Vec<ShareRecord>, TunzipError> {
        self.inner.share_list().await
    }
    async fn name_check(&self, name: &str) -> Result<NameAvailability, TunzipError> {
        self.inner.name_check(name).await
    }
    async fn name_reserve(
        &self,
        name: &str,
        progress: ProgressSink,
    ) -> Result<NameRecord, TunzipError> {
        self.inner.name_reserve(name, progress).await
    }
    async fn name_list(&self) -> Result<Vec<NameRecord>, TunzipError> {
        self.inner.name_list().await
    }
    async fn name_release(&self, name: &str) -> Result<NameReleaseResult, TunzipError> {
        self.inner.name_release(name).await
    }
    async fn name_primary(&self, name: &str) -> Result<NameRecord, TunzipError> {
        self.inner.name_primary(name).await
    }
    async fn name_rotate(
        &self,
        name: &str,
        compromised: bool,
        progress: ProgressSink,
    ) -> Result<NameRecord, TunzipError> {
        self.inner.name_rotate(name, compromised, progress).await
    }
    async fn name_transfer(
        &self,
        name: &str,
        to_mesh: &str,
    ) -> Result<NameTransferResult, TunzipError> {
        self.inner.name_transfer(name, to_mesh).await
    }
    fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.inner.subscribe()
    }
}

#[tokio::test]
async fn cancellation_drops_inflight_service_future() {
    let started = Arc::new(Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let drop_notify = Arc::new(Notify::new());

    let svc: Arc<dyn TunzipService> = Arc::new(BlockingShareService {
        inner: MockService::with_terms_accepted(),
        started: Arc::clone(&started),
        dropped: Arc::clone(&dropped),
        drop_notify: Arc::clone(&drop_notify),
    });

    let (client, _rec, server_task) =
        connect_duplex(svc, ElicitBehavior::Unsupported, McpLogBus::default()).await;

    let handle = client
        .peer()
        .send_cancellable_request(
            ClientRequest::CallToolRequest(CallToolRequest::new(call_params(
                "tunzip_share_start",
                json!({ "port": 3000 }),
            ))),
            PeerRequestOptions::no_options(),
        )
        .await
        .expect("send cancellable request");

    // Wait until the server is actually inside `svc.share_start`.
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("share_start did not start");

    // Send MCP notifications/cancelled for this request ID.
    let req_id = handle.id.clone();
    client
        .peer()
        .notify_cancelled(CancelledNotificationParam::new(
            Some(req_id),
            Some("user cancelled test".to_owned()),
        ))
        .await
        .expect("notify cancelled");

    // Verify the in-flight service future was dropped promptly.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !dropped.load(Ordering::SeqCst) {
            drop_notify.notified().await;
        }
    })
    .await
    .expect("in-flight share_start future was not cancelled/dropped");

    client.cancel().await.expect("client cancel");
    server_task.await.expect("server join");
}

#[tokio::test]
async fn logging_bridges_tracing_honours_set_level_and_redacts_secrets() {
    let svc: Arc<dyn TunzipService> = Arc::new(MockService::with_terms_accepted());
    let bus = McpLogBus::new(64);
    let (client, recorder, server_task) =
        connect_duplex(svc, ElicitBehavior::Unsupported, bus.clone()).await;

    let dispatch = tracing::Dispatch::new(McpTracingSubscriber::new(bus));

    // Raise minimum level to Warning -> Info/Debug should be suppressed, Warning forwarded.
    client
        .set_level(SetLevelRequestParams::new(LoggingLevel::Warning))
        .await
        .expect("set_level warning");

    tracing::dispatcher::with_default(&dispatch, || {
        tracing::debug!("hidden debug line");
        tracing::info!("hidden info line");
        tracing::warn!(
            password = "super-secret-password",
            "tunnel warning with Bearer tok-abc-999 and token=xyz123"
        );
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !recorder.logs.lock().unwrap().is_empty() {
                break;
            }
            recorder.log_notify.notified().await;
        }
    })
    .await
    .expect("timed out waiting for warning log notification");

    {
        let logs = recorder.logs.lock().unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].level, LoggingLevel::Warning);
        let msg = logs[0].data.as_str().expect("string log data");
        assert!(msg.contains("tunnel warning"));
        assert!(!msg.contains("super-secret-password"));
        assert!(!msg.contains("tok-abc-999"));
        assert!(!msg.contains("xyz123"));
        assert!(msg.contains("[REDACTED]"));
    }

    // Lower minimum level to Debug -> Debug events now arrive.
    client
        .set_level(SetLevelRequestParams::new(LoggingLevel::Debug))
        .await
        .expect("set_level debug");

    tracing::dispatcher::with_default(&dispatch, || {
        tracing::debug!("now visible debug line");
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if recorder.logs.lock().unwrap().len() >= 2 {
                break;
            }
            recorder.log_notify.notified().await;
        }
    })
    .await
    .expect("timed out waiting for debug log notification");

    {
        let logs = recorder.logs.lock().unwrap();
        assert!(logs.iter().any(|l| {
            l.level == LoggingLevel::Debug
                && l.data
                    .as_str()
                    .unwrap_or("")
                    .contains("now visible debug line")
        }));
    }

    client.cancel().await.expect("client cancel");
    server_task.await.expect("server join");
}

#[tokio::test]
async fn serve_http_rejects_non_loopback_address() {
    let svc: Arc<dyn TunzipService> = Arc::new(MockService::new());
    let addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
    let err = serve_http(svc, addr, None)
        .await
        .expect_err("non-loopback bind must be rejected");
    assert!(err.to_string().contains("non-loopback"));
}

async fn raw_http_post_status(
    addr: SocketAddr,
    path: &str,
    host: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> u16 {
    let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.expect("write req");

    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await.expect("read resp");
    let text = String::from_utf8_lossy(&buf);
    let status_line = text.lines().next().expect("HTTP status line");
    status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric HTTP status")
}

#[tokio::test]
async fn serve_http_enforces_bearer_auth_and_host_dns_rebinding_guard() {
    let svc: Arc<dyn TunzipService> = Arc::new(MockService::with_terms_accepted());
    let token = "secret-mcp-token-42".to_owned();

    // 1. Server WITH Bearer token on 127.0.0.1:0
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let bound = listener.local_addr().expect("local_addr");
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_svc = Arc::clone(&svc);
    let server_tok = token.clone();
    let http_task = tokio::spawn(async move {
        let _ = serve_http_listener(
            server_svc,
            listener,
            Some(server_tok),
            true,
            McpLogBus::default(),
            server_cancel,
        )
        .await;
    });

    let host_header = bound.to_string();
    let url = format!("http://{bound}{MCP_HTTP_PATH}");
    let auth_header = format!("Bearer {token}");

    // Missing bearer -> 401
    let status_no_auth = raw_http_post_status(bound, MCP_HTTP_PATH, &host_header, &[], "{}").await;
    assert_eq!(status_no_auth, 401);

    // Wrong bearer -> 401
    let status_bad_auth = raw_http_post_status(
        bound,
        MCP_HTTP_PATH,
        &host_header,
        &[("Authorization", "Bearer wrong-token")],
        "{}",
    )
    .await;
    assert_eq!(status_bad_auth, 401);

    // Valid bearer + bad Host header (DNS rebinding attack) -> 403 Forbidden
    let status_bad_host = raw_http_post_status(
        bound,
        MCP_HTTP_PATH,
        "evil.attacker.example",
        &[("Authorization", &auth_header)],
        "{}",
    )
    .await;
    assert_eq!(status_bad_host, 403);

    // Valid bearer + bad Origin header -> 403 Forbidden
    let status_bad_origin = raw_http_post_status(
        bound,
        MCP_HTTP_PATH,
        &host_header,
        &[
            ("Authorization", &auth_header),
            ("Origin", "https://evil.attacker.example"),
        ],
        "{}",
    )
    .await;
    assert_eq!(status_bad_origin, 403);

    // Valid bearer + real MCP Streamable HTTP client -> initialize + list_tools + call_tool succeeds
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(url.as_str()).auth_header(token.clone()),
    );
    let (mcp_client_handler, _rec) = TestClient::new(ElicitBehavior::Unsupported);
    let mcp_client = mcp_client_handler
        .serve(transport)
        .await
        .expect("MCP HTTP client init with bearer");
    let tools = mcp_client.list_all_tools().await.expect("HTTP list_tools");
    assert_eq!(tools.len(), 11);
    let status_res = mcp_client
        .call_tool(call_params("tunzip_status", json!({})))
        .await
        .expect("HTTP tunzip_status");
    let status: StatusSnapshot = status_res.into_typed().expect("typed status");
    assert_eq!(status.domain, "tun.zip");

    mcp_client.cancel().await.expect("mcp_client cancel");
    cancel.cancel();
    http_task.await.expect("http_task join");

    // 2. Server WITHOUT Bearer token (`token: None`) on 127.0.0.1:0
    let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
    let bound2 = listener2.local_addr().expect("local_addr2");
    let cancel2 = CancellationToken::new();
    let server_cancel2 = cancel2.clone();
    let http_task2 = tokio::spawn(async move {
        let _ = serve_http_listener(
            svc,
            listener2,
            None,
            true,
            McpLogBus::default(),
            server_cancel2,
        )
        .await;
    });

    let url2 = format!("http://{bound2}{MCP_HTTP_PATH}");

    // Bad Host still rejected with 403 even when token is None
    let status_bad_host2 =
        raw_http_post_status(bound2, MCP_HTTP_PATH, "evil.attacker.example", &[], "{}").await;
    assert_eq!(status_bad_host2, 403);

    // Valid loopback MCP client WITHOUT bearer succeeds
    let transport2 = StreamableHttpClientTransport::from_uri(url2.as_str());
    let (mcp_client_handler2, _rec2) = TestClient::new(ElicitBehavior::Unsupported);
    let mcp_client2 = mcp_client_handler2
        .serve(transport2)
        .await
        .expect("MCP HTTP client init without bearer");
    let tools2 = mcp_client2
        .list_all_tools()
        .await
        .expect("HTTP list_tools no-token");
    assert_eq!(tools2.len(), 11);

    mcp_client2.cancel().await.expect("mcp_client2 cancel");
    cancel2.cancel();
    http_task2.await.expect("http_task2 join");
}
