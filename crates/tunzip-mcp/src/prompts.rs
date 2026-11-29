//! MCP prompt definitions (`share-local-app`, `claim-reserved-name`).

use rmcp::ErrorData as McpError;
use rmcp::model::{
    GetPromptRequestParams, GetPromptResult, Prompt, PromptArgument, PromptMessage, Role,
};

/// Prompt name for guided local port/directory sharing.
pub const PROMPT_SHARE_LOCAL_APP: &str = "share-local-app";
/// Prompt name for guided reserved subdomain claiming.
pub const PROMPT_CLAIM_RESERVED_NAME: &str = "claim-reserved-name";

/// Returns the list of MCP prompts exposed by `tunzip-mcp`.
pub fn list_prompts() -> Vec<Prompt> {
    vec![
        Prompt::new(
            PROMPT_SHARE_LOCAL_APP,
            Some(
                "Guided workflow to safely expose a local port or directory over HTTPS via tunzip without leaking private keys.",
            ),
            Some(vec![
                PromptArgument::new("target")
                    .with_title("Local Target")
                    .with_description(
                        "Local loopback TCP port (e.g. \"3000\") or directory path (e.g. \"./dist\") to share.",
                    )
                    .with_required(false),
                PromptArgument::new("name")
                    .with_title("Preferred Name")
                    .with_description("Optional held name under tun.zip (e.g. \"sky\").")
                    .with_required(false),
                PromptArgument::new("expires")
                    .with_title("Expiry")
                    .with_description("Share lifetime preset: 1h, 8h (default), 24h, or 7d.")
                    .with_required(false),
                PromptArgument::new("password")
                    .with_title("Password Gate")
                    .with_description("Set to \"true\" to protect visitor access with a generated password.")
                    .with_required(false),
            ]),
        )
        .with_title("Share a Local App or Directory"),
        Prompt::new(
            PROMPT_CLAIM_RESERVED_NAME,
            Some(
                "Guided workflow to check availability, accept edge terms if required, claim a reserved subdomain, and wait for local-key TLS certificate issuance.",
            ),
            Some(vec![
                PromptArgument::new("name")
                    .with_title("Desired Name")
                    .with_description(
                        "Reserved label to claim ([a-z0-9-]{3,32}, no leading/trailing hyphen, no xn--).",
                    )
                    .with_required(true),
            ]),
        )
        .with_title("Claim a Reserved tun.zip Name"),
    ]
}

/// Renders one prompt by name and arguments.
pub fn get_prompt(params: GetPromptRequestParams) -> Result<GetPromptResult, McpError> {
    let args = params.arguments.unwrap_or_default();
    let str_arg = |key: &str| -> Option<String> {
        args.get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };

    match params.name.as_str() {
        PROMPT_SHARE_LOCAL_APP => {
            let target = str_arg("target").unwrap_or_else(|| "<port or directory>".to_owned());
            let name_hint = str_arg("name")
                .map(|n| format!(" Use held name `{n}` if available."))
                .unwrap_or_default();
            let expiry_hint = str_arg("expires")
                .map(|e| format!(" Set expiry to `{e}`."))
                .unwrap_or_else(|| " Default to a short expiry (e.g. `1h` or `8h`).".to_owned());
            let pw_hint = if str_arg("password")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
            {
                " Enable `password: true` so visitors must enter the one-time generated password."
            } else {
                " Consider `password: true` if the local app contains private or unauthenticated views."
            };

            let text = format!(
                "Help the user expose local target `{target}` over HTTPS using `tunzip`.\n\
                 1. Call `tunzip_status` (or read `tunzip://status`) to check edge connectivity, `terms_ok`, held names, and active shares.\n\
                 2. If `terms_ok` is false, call `tunzip_terms_accept` first so the user can review and confirm the edge Terms of Service.\n\
                 3. Verify that `{target}` is safe to expose publicly (never share `$HOME`, dotfiles, credential directories, or sensitive local admin services).{name_hint}{expiry_hint}{pw_hint}\n\
                 4. Call `tunzip_share_start` with a progress token so certificate and route setup progress is streamed. Remind the user that TLS terminates locally and private keys never leave this machine.\n\
                 5. Return the exact public `https://` URL (and the one-time generated password if enabled), and explain how to stop the share with `tunzip_share_stop` when finished."
            );

            Ok(
                GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
                    .with_description(
                        "Guided steps to safely publish a local port or directory via tunzip.",
                    ),
            )
        }
        PROMPT_CLAIM_RESERVED_NAME => {
            let Some(name) = str_arg("name") else {
                return Err(McpError::invalid_params(
                    "claim-reserved-name requires a non-empty `name` argument",
                    None,
                ));
            };

            let text = format!(
                "Help the user claim the reserved `tun.zip` name `{name}`.\n\
                 1. Call `tunzip_name_check` with `name: \"{name}\"` to confirm availability (and report any `reason` or cooldown timestamp if unavailable).\n\
                 2. Call `tunzip_status` to verify `terms_ok`. If terms are not yet accepted, call `tunzip_terms_accept` so the user can confirm the terms URL and revision.\n\
                 3. Call `tunzip_name_reserve` with `name: \"{name}\"` and a progress token to monitor CSR submission and ACME DNS-01 issuance. Note that public DNS records and a Certificate Transparency entry will be created for `{name}.tun.zip`, while the P-256 TLS private key is generated locally and never leaves this machine.\n\
                 4. Once reserved, confirm certificate readiness via `tunzip_name_list` (or `tunzip://names`) and report `https://{name}.tun.zip`."
            );

            Ok(
                GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
                    .with_description(format!(
                        "Guided steps to check, confirm, and reserve `{name}` on tun.zip."
                    )),
            )
        }
        unknown => Err(McpError::invalid_params(
            format!("unknown prompt: {unknown}"),
            None,
        )),
    }
}
