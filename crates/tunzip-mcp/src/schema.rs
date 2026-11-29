//! Typed JSON-Schema input/output DTOs and result helpers for all `tunzip` MCP tools.

use rmcp::model::{CallToolResult, ContentBlock};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tunzip_core::{
    Expiry, NameRecord, NameReleaseResult, NameTransferResult, ShareRecord, TermsInfo, TunzipError,
};

/// Empty parameter object for zero-argument tools.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct EmptyArgs {}

/// Input parameters for `tunzip_terms_accept`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct TermsAcceptInput {
    /// Edge endpoint ID to accept terms for. Defaults to the currently attached edge if omitted.
    #[serde(default)]
    pub edge_id: Option<String>,
    /// Terms revision identifier to accept. Defaults to the edge's required revision if omitted.
    #[serde(default)]
    pub terms_rev: Option<String>,
    /// Explicitly confirm acceptance when the MCP client does not support interactive elicitation.
    #[serde(default)]
    pub confirmed: bool,
}

/// Input parameters for `tunzip_share_start`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct ShareStartInput {
    /// Local loopback TCP port (`127.0.0.1:<port>`) to expose publicly over HTTPS. Mutually exclusive with `dir`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Local directory path to serve publicly as static files over HTTPS. Mutually exclusive with `port`.
    #[serde(default)]
    pub dir: Option<String>,
    /// Optional held name to publish under (uses primary/default or allocates a random 6-char name if omitted).
    #[serde(default)]
    pub name: Option<String>,
    /// Optional subdomain label under `<name>.<domain>` (e.g. `"api"` -> `api.<name>.tun.zip`).
    #[serde(default)]
    pub sub: Option<String>,
    /// Optional URL path prefix (e.g. `"/app"`).
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// Lifetime preset for this public share: `"1h"`, `"8h"` (default), `"24h"`, or `"7d"`.
    #[serde(default)]
    pub expires: Option<Expiry>,
    /// Protect visitor access with a freshly generated password (returned once in this tool's output).
    #[serde(default)]
    pub password: bool,
    /// Optional visitor interstitial page override (forced `true` on open-admission edges).
    #[serde(default)]
    pub interstitial: Option<bool>,
}

/// Input parameters for `tunzip_share_stop`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct ShareStopInput {
    /// Local share ID to stop (e.g. `"sh-0001"`). Provide exactly one of `id`, `host`, or `all: true`.
    #[serde(default)]
    pub id: Option<String>,
    /// Public routed hostname to stop (e.g. `"api.sky.tun.zip"`). Provide exactly one of `id`, `host`, or `all: true`.
    #[serde(default)]
    pub host: Option<String>,
    /// When `true`, stops every active share across the mesh (`POST /v1/mesh/stop`).
    #[serde(default)]
    pub all: bool,
}

/// Input parameters for `tunzip_name_check`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct NameCheckInput {
    /// Candidate reserved label (`[a-z0-9-]{3,32}`, no leading/trailing `-`, no `xn--`).
    pub name: String,
}

/// Input parameters for `tunzip_name_reserve`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct NameReserveInput {
    /// Reserved label to claim (`[a-z0-9-]{3,32}`).
    pub name: String,
    /// Explicitly confirm reservation when the MCP client does not support interactive elicitation.
    #[serde(default)]
    pub confirmed: bool,
}

/// Input parameters for `tunzip_name_release`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct NameReleaseInput {
    /// Held name to release on the edge (revokes its certificate and starts a >=30-day cooldown).
    pub name: String,
    /// Explicitly confirm release when the MCP client does not support interactive elicitation.
    #[serde(default)]
    pub confirmed: bool,
}

/// Input parameters for `tunzip_name_rotate_cert`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct NameRotateCertInput {
    /// Held name whose local TLS keypair and certificate should be rotated.
    pub name: String,
    /// Mark the previous certificate revocation reason as `keyCompromise` instead of `superseded`.
    #[serde(default)]
    pub compromised: bool,
}

/// Input parameters for `tunzip_name_transfer`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct NameTransferInput {
    /// Held name to offer for ownership transfer.
    pub name: String,
    /// Recipient mesh public key ID that may claim this name within 7 days.
    pub to_mesh: String,
    /// Explicitly confirm transfer when the MCP client does not support interactive elicitation.
    #[serde(default)]
    pub confirmed: bool,
}

/// Structured confirmation fallback returned when the MCP client lacks elicitation support
/// and `confirmed: true` was not supplied.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConfirmationRequired {
    /// Always `"confirmation_required"`.
    pub status: String,
    /// Short description of the action requiring explicit user confirmation.
    pub what: String,
    /// Exact CLI command the user can run directly to confirm and perform this action.
    pub command: String,
    /// Summary of impact shown to the user (terms URL/rev, cooldown, target, public URL).
    pub details: String,
}

/// Output schema for `tunzip_terms_accept`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TermsAcceptOutput {
    /// Outcome: `"accepted"`, `"confirmation_required"`, or `"declined"`.
    pub status: String,
    /// Terms metadata after acceptance, or the current edge terms when confirmation is needed/declined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms: Option<TermsInfo>,
    /// Structured CLI fallback when client elicitation is unavailable and `confirmed` was false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_required: Option<ConfirmationRequired>,
    /// Reason when user declined or cancelled the confirmation prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Output schema for `tunzip_share_stop`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShareStopOutput {
    /// Shares that were unpublished and stopped.
    pub stopped: Vec<ShareRecord>,
    /// Number of stopped shares.
    pub count: usize,
}

/// Output schema for `tunzip_share_list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShareListOutput {
    /// Currently active shares (passwords are always redacted to `None`).
    pub shares: Vec<ShareRecord>,
    /// Number of active shares.
    pub count: usize,
}

/// Output schema for `tunzip_name_list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NameListOutput {
    /// Names currently held by this mesh and their certificate states.
    pub names: Vec<NameRecord>,
    /// Number of held names.
    pub count: usize,
}

/// Output schema for `tunzip_name_reserve`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NameReserveOutput {
    /// Outcome: `"reserved"`, `"confirmation_required"`, or `"declined"`.
    pub status: String,
    /// Reserved name record once claimed and issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<NameRecord>,
    /// Structured CLI fallback when client elicitation is unavailable and `confirmed` was false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_required: Option<ConfirmationRequired>,
    /// Reason when user declined or cancelled the confirmation prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Output schema for `tunzip_name_release`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NameReleaseOutput {
    /// Outcome: `"released"`, `"confirmation_required"`, or `"declined"`.
    pub status: String,
    /// Release confirmation and cooldown timestamp once released.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<NameReleaseResult>,
    /// Structured CLI fallback when client elicitation is unavailable and `confirmed` was false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_required: Option<ConfirmationRequired>,
    /// Reason when user declined or cancelled the confirmation prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Output schema for `tunzip_name_transfer`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NameTransferOutput {
    /// Outcome: `"offered"`, `"confirmation_required"`, or `"declined"`.
    pub status: String,
    /// Transfer offer metadata once created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer: Option<NameTransferResult>,
    /// Structured CLI fallback when client elicitation is unavailable and `confirmed` was false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_required: Option<ConfirmationRequired>,
    /// Reason when user declined or cancelled the confirmation prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Form schema sent via MCP elicitation for explicit user consent.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ConsentForm {
    /// Set to `true` to confirm and proceed with this action.
    #[schemars(description = "Set to true to confirm and proceed with this action.")]
    pub confirm: bool,
}

rmcp::elicit_safe!(ConsentForm);

/// Builds a successful `CallToolResult` with concise agent-readable text AND typed `structured_content`.
pub fn structured_ok<T: Serialize>(
    summary: impl Into<String>,
    payload: &T,
) -> Result<CallToolResult, rmcp::ErrorData> {
    let value = serde_json::to_value(payload).map_err(|e| {
        rmcp::ErrorData::internal_error(format!("failed to serialize tool result: {e}"), None)
    })?;
    let mut res = CallToolResult::structured(value);
    res.content = vec![ContentBlock::text(summary.into())];
    Ok(res)
}

/// Converts a [`TunzipError`] into a caller-visible tool error result with structured metadata.
pub fn service_error_result(err: TunzipError) -> CallToolResult {
    let (summary, extra) = match &err {
        TunzipError::EdgeCode {
            code,
            message,
            retry_after_s,
            reclaim_after_ms,
            reason,
        } => (
            format!("Edge refused request ({code}): {message}"),
            serde_json::json!({
                "error": code.as_str(),
                "message": message,
                "retry_after_s": retry_after_s,
                "reclaim_after_ms": reclaim_after_ms,
                "reason": reason,
            }),
        ),
        TunzipError::ConfirmationRequired { what, command } => (
            format!("Confirmation required for {what}; run `{command}`."),
            serde_json::json!({
                "status": "confirmation_required",
                "what": what,
                "command": command,
            }),
        ),
        TunzipError::InvalidInput(msg) => (
            format!("Invalid input: {msg}"),
            serde_json::json!({ "error": "invalid_input", "message": msg }),
        ),
        TunzipError::NotFound(msg) => (
            format!("Not found: {msg}"),
            serde_json::json!({ "error": "not_found", "message": msg }),
        ),
        TunzipError::Cancelled => (
            "Operation cancelled before completion.".to_owned(),
            serde_json::json!({ "error": "cancelled", "message": "operation cancelled" }),
        ),
        TunzipError::Config(msg) => (
            format!("Configuration error: {msg}"),
            serde_json::json!({ "error": "config_error", "message": msg }),
        ),
        TunzipError::Edge(msg) => (
            format!("Edge transport error: {msg}"),
            serde_json::json!({ "error": "edge_error", "message": msg }),
        ),
        TunzipError::Io(io_err) => (
            format!("Local I/O error: {io_err}"),
            serde_json::json!({ "error": "io_error", "message": io_err.to_string() }),
        ),
    };
    let mut res = CallToolResult::structured_error(extra);
    res.content = vec![ContentBlock::text(summary)];
    res
}
