//! Tool definitions and dispatch for all 11 `tunzip` MCP tools.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use rmcp::ErrorData as McpError;
use rmcp::handler::server::tool::parse_json_object;
use rmcp::model::{
    CallToolRequestParams, CallToolResult, JsonObject, ProgressNotificationParam, ProtocolVersion,
    Tool, ToolAnnotations,
};
use rmcp::service::{ElicitationError, ElicitationMode, RequestContext, RoleServer};
use tunzip_core::{
    NameAvailability, NameRecord, ProgressSink, ShareRecord, ShareSpec, ShareTarget,
    StatusSnapshot, Target, TunzipError, TunzipService,
};

use crate::schema::{
    ConfirmationRequired, ConsentForm, EmptyArgs, NameCheckInput, NameListOutput, NameReleaseInput,
    NameReleaseOutput, NameReserveInput, NameReserveOutput, NameRotateCertInput, NameTransferInput,
    NameTransferOutput, ShareListOutput, ShareStartInput, ShareStopInput, ShareStopOutput,
    TermsAcceptInput, TermsAcceptOutput, service_error_result, structured_ok,
};

/// Returns all 11 `tunzip` MCP tool definitions with input/output schemas and annotations.
pub fn tool_definitions() -> Vec<Tool> {
    vec![
        Tool::new(
            "tunzip_status",
            "Inspect the local tunzip blind-edge tunnel status, attached edge domain, mesh/engine public IDs, terms acceptance, held names, and active public shares. Read-only: nothing is published or modified; private keys never leave this machine and share passwords are never returned here.",
            JsonObject::default(),
        )
        .with_title("Get tunzip Status")
        .with_input_schema::<EmptyArgs>()
        .with_output_schema::<StatusSnapshot>()
        .with_annotations(
            ToolAnnotations::with_title("Get tunzip Status")
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        ),
        Tool::new(
            "tunzip_terms_accept",
            "Accept the blind-edge Terms of Service revision for this mesh so names and TLS certificates can be issued. Sends only your terms revision acceptance to the edge; all private keys remain strictly local. Requests explicit user confirmation showing the terms URL and revision.",
            JsonObject::default(),
        )
        .with_title("Accept Edge Terms of Service")
        .with_input_schema::<TermsAcceptInput>()
        .with_output_schema::<TermsAcceptOutput>()
        .with_annotations(
            ToolAnnotations::with_title("Accept Edge Terms of Service")
                .read_only(false)
                .destructive(false)
                .idempotent(true)
                .open_world(true),
        ),
        Tool::new(
            "tunzip_share_start",
            "Publish a local loopback TCP port or local directory to the public internet over HTTPS via the blind edge. PUBLIC IMPACT: traffic to the returned https:// URL reaches the specified local port or directory until stopped or expired (default 8h). PRIVATE GUARANTEES: TLS terminates locally on this machine, private keys never leave this machine, and unexposed files/ports remain unreachable. Supports MCP progress notifications and cancellation.",
            JsonObject::default(),
        )
        .with_title("Start Public HTTPS Share")
        .with_input_schema::<ShareStartInput>()
        .with_output_schema::<ShareRecord>()
        .with_annotations(
            ToolAnnotations::with_title("Start Public HTTPS Share")
                .read_only(false)
                .destructive(false)
                .idempotent(false)
                .open_world(true),
        ),
        Tool::new(
            "tunzip_share_stop",
            "Immediately unpublish one active share (by share ID or routed hostname) or stop every active share across the mesh (`all: true`). Removes the public route from the blind edge so external visitors can no longer reach the local target; private keys remain local.",
            JsonObject::default(),
        )
        .with_title("Stop Public Share")
        .with_input_schema::<ShareStopInput>()
        .with_output_schema::<ShareStopOutput>()
        .with_annotations(
            ToolAnnotations::with_title("Stop Public Share")
                .read_only(false)
                .destructive(true)
                .idempotent(true)
                .open_world(true),
        ),
        Tool::new(
            "tunzip_share_list",
            "List all currently active public shares with their public URLs, local targets, expiry timestamps, and visitor traffic counters. Read-only: share passwords are always redacted and private keys never leave this machine.",
            JsonObject::default(),
        )
        .with_title("List Active Shares")
        .with_input_schema::<EmptyArgs>()
        .with_output_schema::<ShareListOutput>()
        .with_annotations(
            ToolAnnotations::with_title("List Active Shares")
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        ),
        Tool::new(
            "tunzip_name_check",
            "Check whether a reserved subdomain label ([a-z0-9-]{3,32}) is available to claim on the attached blind edge. Read-only: queries only the candidate name; nothing becomes public and private keys never leave this machine.",
            JsonObject::default(),
        )
        .with_title("Check Name Availability")
        .with_input_schema::<NameCheckInput>()
        .with_output_schema::<NameAvailability>()
        .with_annotations(
            ToolAnnotations::with_title("Check Name Availability")
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(true),
        ),
        Tool::new(
            "tunzip_name_reserve",
            "Claim a reserved subdomain (<name>.<domain>) on the blind edge, publish its public DNS CNAME records, and request a public Let's Encrypt TLS certificate (recorded in public Certificate Transparency logs). PRIVATE GUARANTEES: the P-256 TLS private key is generated locally and never leaves this machine (only the signed public CSR is sent). Requests user confirmation showing the public URL and streams MCP progress notifications.",
            JsonObject::default(),
        )
        .with_title("Reserve Subdomain Name")
        .with_input_schema::<NameReserveInput>()
        .with_output_schema::<NameReserveOutput>()
        .with_annotations(
            ToolAnnotations::with_title("Reserve Subdomain Name")
                .read_only(false)
                .destructive(false)
                .idempotent(false)
                .open_world(true),
        ),
        Tool::new(
            "tunzip_name_list",
            "List all random and reserved names currently held by this mesh, including primary selection, certificate state, expiration, queue status, and any pending transfer offer. Read-only: TLS private keys remain local and are never returned.",
            JsonObject::default(),
        )
        .with_title("List Held Names")
        .with_input_schema::<EmptyArgs>()
        .with_output_schema::<NameListOutput>()
        .with_annotations(
            ToolAnnotations::with_title("List Held Names")
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        ),
        Tool::new(
            "tunzip_name_release",
            "Release a held name on the blind edge, immediately revoking its public TLS certificate, deleting its public DNS records, and starting a cooldown period (at least 30 days or until certificate expiry). Destructive action; local private keys never leave this machine. Requests user confirmation showing the name and cooldown.",
            JsonObject::default(),
        )
        .with_title("Release Held Name")
        .with_input_schema::<NameReleaseInput>()
        .with_output_schema::<NameReleaseOutput>()
        .with_annotations(
            ToolAnnotations::with_title("Release Held Name")
                .read_only(false)
                .destructive(true)
                .idempotent(false)
                .open_world(true),
        ),
        Tool::new(
            "tunzip_name_rotate_cert",
            "Generate a fresh P-256 TLS keypair locally, submit a rotation PKCS#10 CSR to the blind edge for a new public certificate, and revoke the previous certificate (marking keyCompromise when compromised=true). Only the public CSR is sent; private keys never leave this machine. Streams MCP progress notifications.",
            JsonObject::default(),
        )
        .with_title("Rotate Name TLS Certificate")
        .with_input_schema::<NameRotateCertInput>()
        .with_output_schema::<NameRecord>()
        .with_annotations(
            ToolAnnotations::with_title("Rotate Name TLS Certificate")
                .read_only(false)
                .destructive(false)
                .idempotent(false)
                .open_world(true),
        ),
        Tool::new(
            "tunzip_name_transfer",
            "Offer a 7-day ownership transfer of a held name (<name>.<domain>) to another mesh public key ID (`to_mesh`). Once the recipient claims the name, public DNS/cert ownership moves to their mesh. PRIVATE GUARANTEES: your local identity and TLS private keys are never exported or transferred. Requests user confirmation showing the name, public URL, and recipient mesh ID.",
            JsonObject::default(),
        )
        .with_title("Transfer Held Name")
        .with_input_schema::<NameTransferInput>()
        .with_output_schema::<NameTransferOutput>()
        .with_annotations(
            ToolAnnotations::with_title("Transfer Held Name")
                .read_only(false)
                .destructive(true)
                .idempotent(true)
                .open_world(true),
        ),
    ]
}

/// Looks up one tool definition by exact name.
pub fn find_tool(name: &str) -> Option<Tool> {
    tool_definitions().into_iter().find(|t| t.name == name)
}

/// Dispatches an incoming `tools/call` request against [`TunzipService`].
pub async fn dispatch_tool(
    svc: &Arc<dyn TunzipService>,
    elicit_consent: bool,
    request: CallToolRequestParams,
    context: RequestContext<RoleServer>,
) -> Result<CallToolResult, McpError> {
    let args = request.arguments.unwrap_or_default();
    match request.name.as_ref() {
        "tunzip_status" => {
            let _: EmptyArgs = parse_json_object(args)?;
            handle_status(svc, &context).await
        }
        "tunzip_terms_accept" => {
            let input: TermsAcceptInput = parse_json_object(args)?;
            handle_terms_accept(svc, elicit_consent, input, &context).await
        }
        "tunzip_share_start" => {
            let input: ShareStartInput = parse_json_object(args)?;
            handle_share_start(svc, input, &context).await
        }
        "tunzip_share_stop" => {
            let input: ShareStopInput = parse_json_object(args)?;
            handle_share_stop(svc, input, &context).await
        }
        "tunzip_share_list" => {
            let _: EmptyArgs = parse_json_object(args)?;
            handle_share_list(svc, &context).await
        }
        "tunzip_name_check" => {
            let input: NameCheckInput = parse_json_object(args)?;
            handle_name_check(svc, input, &context).await
        }
        "tunzip_name_reserve" => {
            let input: NameReserveInput = parse_json_object(args)?;
            handle_name_reserve(svc, elicit_consent, input, &context).await
        }
        "tunzip_name_list" => {
            let _: EmptyArgs = parse_json_object(args)?;
            handle_name_list(svc, &context).await
        }
        "tunzip_name_release" => {
            let input: NameReleaseInput = parse_json_object(args)?;
            handle_name_release(svc, elicit_consent, input, &context).await
        }
        "tunzip_name_rotate_cert" => {
            let input: NameRotateCertInput = parse_json_object(args)?;
            handle_name_rotate_cert(svc, input, &context).await
        }
        "tunzip_name_transfer" => {
            let input: NameTransferInput = parse_json_object(args)?;
            handle_name_transfer(svc, elicit_consent, input, &context).await
        }
        unknown => Err(
            McpError::method_not_found::<rmcp::model::CallToolRequestMethod>()
                .with_message(format!("unknown tool: {unknown}")),
        ),
    }
}

trait ErrorDataExt {
    fn with_message(self, msg: String) -> Self;
}

impl ErrorDataExt for McpError {
    fn with_message(mut self, msg: String) -> Self {
        self.message = msg.into();
        self
    }
}

/// Runs a service future while selecting on the MCP request's cancellation token.
async fn run_cancellable<T, Fut>(
    context: &RequestContext<RoleServer>,
    fut: Fut,
) -> Result<T, TunzipError>
where
    Fut: Future<Output = Result<T, TunzipError>>,
{
    tokio::select! {
        biased;
        _ = context.ct.cancelled() => Err(TunzipError::Cancelled),
        res = fut => res,
    }
}

/// Runs a long-running service future with progress forwarding (when the client sent a
/// `progressToken`) and cancellation via `context.ct`.
async fn run_with_progress<T, Fut>(
    context: &RequestContext<RoleServer>,
    make_fut: impl FnOnce(ProgressSink) -> Fut,
) -> Result<T, TunzipError>
where
    Fut: Future<Output = Result<T, TunzipError>>,
{
    let Some(token) = context.meta.get_progress_token() else {
        return run_cancellable(context, make_fut(ProgressSink::noop())).await;
    };

    let (sink, mut rx) = ProgressSink::channel();
    let peer = context.peer.clone();
    let forwarder = tokio::spawn(async move {
        let mut fallback_step: u64 = 0;
        while let Some(update) = rx.recv().await {
            let progress_val = match update.progress {
                Some(p) => p as f64,
                None => {
                    fallback_step += 1;
                    fallback_step as f64
                }
            };
            let mut param = ProgressNotificationParam::new(token.clone(), progress_val)
                .with_message(format!("[{}] {}", update.stage, update.message));
            if let Some(total) = update.total {
                param = param.with_total(total as f64);
            }
            if peer.notify_progress(param).await.is_err() {
                break;
            }
        }
    });

    let result = {
        let fut = make_fut(sink);
        tokio::select! {
            biased;
            _ = context.ct.cancelled() => {
                forwarder.abort();
                return Err(TunzipError::Cancelled);
            }
            res = fut => res,
        }
    };
    // `fut` and its `ProgressSink` are now dropped, closing `rx` so `forwarder` flushes all
    // buffered `notifications/progress` messages before we return the tool result.
    let _ = forwarder.await;
    result
}

enum ConsentDecision {
    Approved,
    Declined(String),
    ConfirmationRequired(ConfirmationRequired),
    Cancelled,
}

async fn request_consent(
    elicit_consent: bool,
    confirmed: bool,
    what: impl Into<String>,
    command: impl Into<String>,
    details: impl Into<String>,
    context: &RequestContext<RoleServer>,
) -> ConsentDecision {
    if !elicit_consent || confirmed {
        return ConsentDecision::Approved;
    }

    let what = what.into();
    let command = command.into();
    let details = details.into();

    let protocol_allows_elicit = context
        .protocol_version()
        .is_none_or(|v| v < ProtocolVersion::V_2026_07_28);
    let client_supports_form = context
        .peer
        .supported_elicitation_modes()
        .contains(&ElicitationMode::Form);

    if !protocol_allows_elicit || !client_supports_form {
        return ConsentDecision::ConfirmationRequired(ConfirmationRequired {
            status: "confirmation_required".to_owned(),
            what,
            command,
            details,
        });
    }

    let prompt = format!("{details}\n\nConfirm to proceed?");
    let elicit_res = tokio::select! {
        biased;
        _ = context.ct.cancelled() => return ConsentDecision::Cancelled,
        res = context.peer.elicit::<ConsentForm>(prompt) => res,
    };

    match elicit_res {
        Ok(Some(ConsentForm { confirm: true })) => ConsentDecision::Approved,
        Ok(Some(ConsentForm { confirm: false })) => {
            ConsentDecision::Declined("User declined to confirm this action.".to_owned())
        }
        Ok(None) => ConsentDecision::Declined("No confirmation response was provided.".to_owned()),
        Err(ElicitationError::UserDeclined) => ConsentDecision::Declined(
            "User explicitly declined the confirmation prompt.".to_owned(),
        ),
        Err(ElicitationError::UserCancelled) => {
            ConsentDecision::Declined("User cancelled the confirmation dialog.".to_owned())
        }
        Err(ElicitationError::CapabilityNotSupported) => {
            ConsentDecision::ConfirmationRequired(ConfirmationRequired {
                status: "confirmation_required".to_owned(),
                what,
                command,
                details,
            })
        }
        Err(err) => ConsentDecision::Declined(format!("Confirmation failed: {err}")),
    }
}

async fn handle_status(
    svc: &Arc<dyn TunzipService>,
    context: &RequestContext<RoleServer>,
) -> Result<CallToolResult, McpError> {
    match run_cancellable(context, svc.status()).await {
        Ok(snapshot) => {
            let summary = format!(
                "Edge {:?} ({}): terms_ok={}, {} held name(s), {} active share(s).",
                snapshot.edge_state,
                snapshot.domain,
                snapshot.terms_ok,
                snapshot.names.len(),
                snapshot.shares.len()
            );
            structured_ok(summary, &snapshot)
        }
        Err(err) => Ok(service_error_result(err)),
    }
}

async fn handle_terms_accept(
    svc: &Arc<dyn TunzipService>,
    elicit_consent: bool,
    input: TermsAcceptInput,
    context: &RequestContext<RoleServer>,
) -> Result<CallToolResult, McpError> {
    let current = match run_cancellable(context, svc.terms()).await {
        Ok(t) => t,
        Err(err) => return Ok(service_error_result(err)),
    };

    let edge_id = input.edge_id.unwrap_or_else(|| current.edge_id.clone());
    let terms_rev = input.terms_rev.unwrap_or_else(|| current.terms_rev.clone());
    let details = format!(
        "Accept Terms of Service for {} (edge {}): revision {} at {} (abuse policy: {}). Private keys remain local on this machine.",
        current.domain, edge_id, terms_rev, current.terms_url, current.abuse_url
    );

    match request_consent(
        elicit_consent,
        input.confirmed,
        format!(
            "accepting terms revision {terms_rev} for {}",
            current.domain
        ),
        "tunzip terms --accept",
        &details,
        context,
    )
    .await
    {
        ConsentDecision::Approved => {}
        ConsentDecision::Cancelled => return Ok(service_error_result(TunzipError::Cancelled)),
        ConsentDecision::ConfirmationRequired(req) => {
            let summary = format!(
                "Confirmation required to accept terms rev {} ({}). Run `{}` or re-call with confirmed=true after user approval.",
                terms_rev, current.terms_url, req.command
            );
            let out = TermsAcceptOutput {
                status: "confirmation_required".to_owned(),
                terms: Some(current),
                confirmation_required: Some(req),
                reason: None,
            };
            return structured_ok(summary, &out);
        }
        ConsentDecision::Declined(reason) => {
            let out = TermsAcceptOutput {
                status: "declined".to_owned(),
                terms: Some(current),
                confirmation_required: None,
                reason: Some(reason.clone()),
            };
            return structured_ok(format!("Terms acceptance not completed: {reason}"), &out);
        }
    }

    match run_cancellable(context, svc.accept_terms(&edge_id, &terms_rev)).await {
        Ok(accepted) => {
            let summary = format!(
                "Accepted terms revision {} for {} ({}).",
                accepted.terms_rev, accepted.domain, accepted.terms_url
            );
            let out = TermsAcceptOutput {
                status: "accepted".to_owned(),
                terms: Some(accepted),
                confirmation_required: None,
                reason: None,
            };
            structured_ok(summary, &out)
        }
        Err(err) => Ok(service_error_result(err)),
    }
}

async fn handle_share_start(
    svc: &Arc<dyn TunzipService>,
    input: ShareStartInput,
    context: &RequestContext<RoleServer>,
) -> Result<CallToolResult, McpError> {
    let target = match (input.port, input.dir) {
        (Some(0), None) => {
            return Ok(service_error_result(TunzipError::InvalidInput(
                "port must be in 1..=65535".to_owned(),
            )));
        }
        (Some(port), None) => ShareTarget::Port(port),
        (None, Some(dir)) => {
            if dir.trim().is_empty() {
                return Ok(service_error_result(TunzipError::InvalidInput(
                    "dir path must not be empty".to_owned(),
                )));
            }
            ShareTarget::Dir(PathBuf::from(dir))
        }
        (Some(_), Some(_)) => {
            return Ok(service_error_result(TunzipError::InvalidInput(
                "specify either `port` or `dir`, not both".to_owned(),
            )));
        }
        (None, None) => {
            return Ok(service_error_result(TunzipError::InvalidInput(
                "must specify either `port` or `dir`".to_owned(),
            )));
        }
    };

    let spec = ShareSpec {
        target,
        name: input.name,
        sub: input.sub,
        path_prefix: input.path_prefix,
        expires: input.expires,
        password: input.password,
        interstitial: input.interstitial,
    };

    match run_with_progress(context, |sink| svc.share_start(spec, sink)).await {
        Ok(record) => {
            let summary = if let Some(pw) = &record.password {
                format!(
                    "Share {} is live at {} (password: {}; shown once). TLS terminates locally.",
                    record.id, record.url, pw
                )
            } else {
                format!(
                    "Share {} is live at {}. TLS terminates locally.",
                    record.id, record.url
                )
            };
            structured_ok(summary, &record)
        }
        Err(err) => Ok(service_error_result(err)),
    }
}

async fn handle_share_stop(
    svc: &Arc<dyn TunzipService>,
    input: ShareStopInput,
    context: &RequestContext<RoleServer>,
) -> Result<CallToolResult, McpError> {
    let chosen = usize::from(input.id.is_some())
        + usize::from(input.host.is_some())
        + usize::from(input.all);
    if chosen != 1 {
        return Ok(service_error_result(TunzipError::InvalidInput(
            "provide exactly one of `id`, `host`, or `all: true`".to_owned(),
        )));
    }

    let target = if input.all {
        Target::All
    } else if let Some(id) = input.id {
        Target::Id(id)
    } else {
        Target::Host(input.host.expect("checked count == 1"))
    };

    match run_cancellable(context, svc.share_stop(target)).await {
        Ok(stopped) => {
            let count = stopped.len();
            let summary = if count == 0 {
                "No active shares were running.".to_owned()
            } else {
                let hosts: Vec<&str> = stopped.iter().map(|s| s.host.as_str()).collect();
                format!("Stopped {count} share(s): {}.", hosts.join(", "))
            };
            let out = ShareStopOutput { stopped, count };
            structured_ok(summary, &out)
        }
        Err(err) => Ok(service_error_result(err)),
    }
}

async fn handle_share_list(
    svc: &Arc<dyn TunzipService>,
    context: &RequestContext<RoleServer>,
) -> Result<CallToolResult, McpError> {
    match run_cancellable(context, svc.share_list()).await {
        Ok(shares) => {
            let count = shares.len();
            let summary = if count == 0 {
                "No active shares.".to_owned()
            } else {
                let items: Vec<String> = shares
                    .iter()
                    .map(|s| format!("{} -> {}", s.id, s.url))
                    .collect();
                format!("{count} active share(s): {}.", items.join(", "))
            };
            let out = ShareListOutput { shares, count };
            structured_ok(summary, &out)
        }
        Err(err) => Ok(service_error_result(err)),
    }
}

async fn handle_name_check(
    svc: &Arc<dyn TunzipService>,
    input: NameCheckInput,
    context: &RequestContext<RoleServer>,
) -> Result<CallToolResult, McpError> {
    match run_cancellable(context, svc.name_check(&input.name)).await {
        Ok(avail) => {
            let summary = if avail.available {
                format!("Name '{}' is available to reserve.", avail.name)
            } else {
                format!(
                    "Name '{}' is unavailable ({}).",
                    avail.name,
                    avail.reason.as_deref().unwrap_or("unavailable")
                )
            };
            structured_ok(summary, &avail)
        }
        Err(err) => Ok(service_error_result(err)),
    }
}

async fn handle_name_reserve(
    svc: &Arc<dyn TunzipService>,
    elicit_consent: bool,
    input: NameReserveInput,
    context: &RequestContext<RoleServer>,
) -> Result<CallToolResult, McpError> {
    let domain = run_cancellable(context, svc.status())
        .await
        .map(|s| s.domain)
        .unwrap_or_else(|_| "tun.zip".to_owned());
    let public_url = format!("https://{}.{domain}", input.name);
    let command = format!("tunzip reserve {}", input.name);
    let details = format!(
        "Reserve public name {public_url}. This creates public DNS CNAME records and requests a public Let's Encrypt TLS certificate (logged in Certificate Transparency). Your P-256 TLS private key stays local on this machine."
    );

    match request_consent(
        elicit_consent,
        input.confirmed,
        format!("reserving {public_url}"),
        &command,
        &details,
        context,
    )
    .await
    {
        ConsentDecision::Approved => {}
        ConsentDecision::Cancelled => return Ok(service_error_result(TunzipError::Cancelled)),
        ConsentDecision::ConfirmationRequired(req) => {
            let summary = format!(
                "Confirmation required to reserve {public_url}. Run `{}` or re-call with confirmed=true after user approval.",
                req.command
            );
            let out = NameReserveOutput {
                status: "confirmation_required".to_owned(),
                name: None,
                confirmation_required: Some(req),
                reason: None,
            };
            return structured_ok(summary, &out);
        }
        ConsentDecision::Declined(reason) => {
            let out = NameReserveOutput {
                status: "declined".to_owned(),
                name: None,
                confirmation_required: None,
                reason: Some(reason.clone()),
            };
            return structured_ok(
                format!("Reservation of {public_url} not completed: {reason}"),
                &out,
            );
        }
    }

    match run_with_progress(context, |sink| svc.name_reserve(&input.name, sink)).await {
        Ok(rec) => {
            let summary = format!(
                "Reserved https://{} (cert_state={:?}). TLS private key stored locally.",
                rec.fqdn, rec.cert_state
            );
            let out = NameReserveOutput {
                status: "reserved".to_owned(),
                name: Some(rec),
                confirmation_required: None,
                reason: None,
            };
            structured_ok(summary, &out)
        }
        Err(err) => Ok(service_error_result(err)),
    }
}

async fn handle_name_list(
    svc: &Arc<dyn TunzipService>,
    context: &RequestContext<RoleServer>,
) -> Result<CallToolResult, McpError> {
    match run_cancellable(context, svc.name_list()).await {
        Ok(names) => {
            let count = names.len();
            let summary = if count == 0 {
                "No names held by this mesh.".to_owned()
            } else {
                let items: Vec<String> = names
                    .iter()
                    .map(|n| format!("{} ({:?})", n.fqdn, n.cert_state))
                    .collect();
                format!("{count} held name(s): {}.", items.join(", "))
            };
            let out = NameListOutput { names, count };
            structured_ok(summary, &out)
        }
        Err(err) => Ok(service_error_result(err)),
    }
}

async fn handle_name_release(
    svc: &Arc<dyn TunzipService>,
    elicit_consent: bool,
    input: NameReleaseInput,
    context: &RequestContext<RoleServer>,
) -> Result<CallToolResult, McpError> {
    let status = run_cancellable(context, svc.status()).await.ok();
    let domain = status
        .as_ref()
        .map(|s| s.domain.as_str())
        .unwrap_or("tun.zip");
    let public_url = format!("https://{}.{domain}", input.name);
    let cert_note = status
        .as_ref()
        .and_then(|s| s.names.iter().find(|n| n.name == input.name))
        .and_then(|n| n.not_after_ms)
        .map(|ms| format!(" (current cert expires at epoch {ms} ms)"))
        .unwrap_or_default();
    let command = format!("tunzip names release {}", input.name);
    let details = format!(
        "Release held name {public_url}{cert_note}. This revokes its TLS certificate, deletes public DNS records, and places the name in cooldown for at least 30 days (or until certificate expiry, whichever is later)."
    );

    match request_consent(
        elicit_consent,
        input.confirmed,
        format!("releasing {public_url}"),
        &command,
        &details,
        context,
    )
    .await
    {
        ConsentDecision::Approved => {}
        ConsentDecision::Cancelled => return Ok(service_error_result(TunzipError::Cancelled)),
        ConsentDecision::ConfirmationRequired(req) => {
            let summary = format!(
                "Confirmation required to release {public_url} (revokes cert and starts >=30-day cooldown). Run `{}` or re-call with confirmed=true after user approval.",
                req.command
            );
            let out = NameReleaseOutput {
                status: "confirmation_required".to_owned(),
                release: None,
                confirmation_required: Some(req),
                reason: None,
            };
            return structured_ok(summary, &out);
        }
        ConsentDecision::Declined(reason) => {
            let out = NameReleaseOutput {
                status: "declined".to_owned(),
                release: None,
                confirmation_required: None,
                reason: Some(reason.clone()),
            };
            return structured_ok(
                format!("Release of {public_url} not completed: {reason}"),
                &out,
            );
        }
    }

    match run_cancellable(context, svc.name_release(&input.name)).await {
        Ok(res) => {
            let summary = format!(
                "Released '{}'; cooldown until epoch {} ms.",
                res.name, res.reclaim_after_ms
            );
            let out = NameReleaseOutput {
                status: "released".to_owned(),
                release: Some(res),
                confirmation_required: None,
                reason: None,
            };
            structured_ok(summary, &out)
        }
        Err(err) => Ok(service_error_result(err)),
    }
}

async fn handle_name_rotate_cert(
    svc: &Arc<dyn TunzipService>,
    input: NameRotateCertInput,
    context: &RequestContext<RoleServer>,
) -> Result<CallToolResult, McpError> {
    match run_with_progress(context, |sink| {
        svc.name_rotate(&input.name, input.compromised, sink)
    })
    .await
    {
        Ok(rec) => {
            let summary = format!(
                "Rotated TLS certificate for https://{} (compromised={}, cert_state={:?}). New private key stays local.",
                rec.fqdn, input.compromised, rec.cert_state
            );
            structured_ok(summary, &rec)
        }
        Err(err) => Ok(service_error_result(err)),
    }
}

async fn handle_name_transfer(
    svc: &Arc<dyn TunzipService>,
    elicit_consent: bool,
    input: NameTransferInput,
    context: &RequestContext<RoleServer>,
) -> Result<CallToolResult, McpError> {
    if input.to_mesh.trim().is_empty() {
        return Ok(service_error_result(TunzipError::InvalidInput(
            "to_mesh must not be empty".to_owned(),
        )));
    }

    let domain = run_cancellable(context, svc.status())
        .await
        .map(|s| s.domain)
        .unwrap_or_else(|_| "tun.zip".to_owned());
    let public_url = format!("https://{}.{domain}", input.name);
    let command = format!("tunzip names transfer {} {}", input.name, input.to_mesh);
    let details = format!(
        "Offer a 7-day transfer of {public_url} to recipient mesh {}. Ownership transfers permanently once the recipient claims it; your local private keys never leave this machine.",
        input.to_mesh
    );

    match request_consent(
        elicit_consent,
        input.confirmed,
        format!("transferring {public_url} to {}", input.to_mesh),
        &command,
        &details,
        context,
    )
    .await
    {
        ConsentDecision::Approved => {}
        ConsentDecision::Cancelled => return Ok(service_error_result(TunzipError::Cancelled)),
        ConsentDecision::ConfirmationRequired(req) => {
            let summary = format!(
                "Confirmation required to transfer {public_url} to {}. Run `{}` or re-call with confirmed=true after user approval.",
                input.to_mesh, req.command
            );
            let out = NameTransferOutput {
                status: "confirmation_required".to_owned(),
                transfer: None,
                confirmation_required: Some(req),
                reason: None,
            };
            return structured_ok(summary, &out);
        }
        ConsentDecision::Declined(reason) => {
            let out = NameTransferOutput {
                status: "declined".to_owned(),
                transfer: None,
                confirmation_required: None,
                reason: Some(reason.clone()),
            };
            return structured_ok(
                format!("Transfer of {public_url} not completed: {reason}"),
                &out,
            );
        }
    }

    match run_cancellable(context, svc.name_transfer(&input.name, &input.to_mesh)).await {
        Ok(res) => {
            let summary = format!(
                "Transfer offer created for '{}' -> {} (valid until epoch {} ms).",
                res.name, res.to_mesh, res.transfer_until_ms
            );
            let out = NameTransferOutput {
                status: "offered".to_owned(),
                transfer: Some(res),
                confirmation_required: None,
                reason: None,
            };
            structured_ok(summary, &out)
        }
        Err(err) => Ok(service_error_result(err)),
    }
}
