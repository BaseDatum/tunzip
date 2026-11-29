//! MCP resources (`tunzip://status`, `tunzip://shares`, `tunzip://shares/{id}`, `tunzip://names`)
//! and [`CoreEvent`] -> resource URI mapping for `notifications/resources/updated`.

use std::sync::Arc;

use rmcp::ErrorData as McpError;
use rmcp::model::{ReadResourceResult, Resource, ResourceContents, ResourceTemplate};
use tunzip_core::{CoreEvent, TunzipService};

/// Resource URI for the full engine/edge/names/shares status snapshot.
pub const URI_STATUS: &str = "tunzip://status";
/// Resource URI for the active shares list.
pub const URI_SHARES: &str = "tunzip://shares";
/// Resource URI for the held names list.
pub const URI_NAMES: &str = "tunzip://names";
/// URI prefix for individual share resources (`tunzip://shares/{id}`).
pub const URI_SHARE_PREFIX: &str = "tunzip://shares/";
/// RFC 6570 URI template for individual active shares.
pub const URI_SHARE_TEMPLATE: &str = "tunzip://shares/{id}";

/// Lists static resources plus any currently active individual share resources.
pub async fn list_resources(svc: &Arc<dyn TunzipService>) -> Result<Vec<Resource>, McpError> {
    let mut resources = vec![
        Resource::new(URI_STATUS, "status")
            .with_title("tunzip Status")
            .with_description(
                "Current blind-edge connection state, domain, mesh/engine IDs, terms status, held names, and active shares (passwords redacted; private keys never included).",
            )
            .with_mime_type("application/json"),
        Resource::new(URI_SHARES, "shares")
            .with_title("Active Shares")
            .with_description(
                "List of active public HTTPS shares with URLs, local targets, expiry, and traffic counters (passwords always redacted).",
            )
            .with_mime_type("application/json"),
        Resource::new(URI_NAMES, "names")
            .with_title("Held Names")
            .with_description(
                "List of random and reserved names held by this mesh with TLS certificate state and expiration (private keys stay local).",
            )
            .with_mime_type("application/json"),
    ];

    if let Ok(shares) = svc.share_list().await {
        for share in shares {
            resources.push(
                Resource::new(
                    format!("{URI_SHARE_PREFIX}{}", share.id),
                    format!("share-{}", share.id),
                )
                .with_title(format!("Share {} ({})", share.id, share.host))
                .with_description(format!(
                    "Live share {} published at {} (password redacted).",
                    share.id, share.url
                ))
                .with_mime_type("application/json"),
            );
        }
    }

    Ok(resources)
}

/// Lists resource templates supported by the server.
pub fn list_resource_templates() -> Vec<ResourceTemplate> {
    vec![
        ResourceTemplate::new(URI_SHARE_TEMPLATE, "share")
            .with_title("Active Share by ID")
            .with_description(
                "Read metadata and traffic counters for a single active share by its local ID (passwords redacted).",
            )
            .with_mime_type("application/json"),
    ]
}

/// Validates whether `uri` is a known subscribable `tunzip://` resource URI.
pub fn is_valid_resource_uri(uri: &str) -> bool {
    if matches!(uri, URI_STATUS | URI_SHARES | URI_NAMES) {
        return true;
    }
    if let Some(id) = uri.strip_prefix(URI_SHARE_PREFIX) {
        return !id.is_empty() && !id.contains('/');
    }
    false
}

/// Reads the JSON payload for one `tunzip://` resource URI.
pub async fn read_resource(
    svc: &Arc<dyn TunzipService>,
    uri: &str,
) -> Result<ReadResourceResult, McpError> {
    match uri {
        URI_STATUS => {
            let mut status = svc
                .status()
                .await
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            for s in &mut status.shares {
                s.password = None;
            }
            json_resource(uri, &status)
        }
        URI_SHARES => {
            let mut shares = svc
                .share_list()
                .await
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            for s in &mut shares {
                s.password = None;
            }
            json_resource(uri, &shares)
        }
        URI_NAMES => {
            let names = svc
                .name_list()
                .await
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            json_resource(uri, &names)
        }
        other => {
            if let Some(id) = other.strip_prefix(URI_SHARE_PREFIX)
                && !id.is_empty()
                && !id.contains('/')
            {
                let shares = svc
                    .share_list()
                    .await
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                if let Some(mut found) = shares.into_iter().find(|s| s.id == id) {
                    found.password = None;
                    return json_resource(uri, &found);
                }
                return Err(McpError::resource_not_found(
                    format!("active share not found: {id}"),
                    None,
                ));
            }
            Err(McpError::resource_not_found(
                format!("unknown resource URI: {uri}"),
                None,
            ))
        }
    }
}

/// Maps a [`CoreEvent`] from [`TunzipService::subscribe`] to the resource URIs whose content changed.
pub fn core_event_uris(event: &CoreEvent) -> Vec<String> {
    match event {
        CoreEvent::EdgeStateChanged { .. }
        | CoreEvent::Throttled { .. }
        | CoreEvent::Draining { .. }
        | CoreEvent::Killed { .. } => vec![URI_STATUS.to_owned()],
        CoreEvent::ShareUpdated { share } => vec![
            URI_STATUS.to_owned(),
            URI_SHARES.to_owned(),
            format!("{URI_SHARE_PREFIX}{}", share.id),
        ],
        CoreEvent::ShareStopped { id, .. } | CoreEvent::ShareStats { id, .. } => vec![
            URI_STATUS.to_owned(),
            URI_SHARES.to_owned(),
            format!("{URI_SHARE_PREFIX}{id}"),
        ],
        CoreEvent::NameUpdated { .. }
        | CoreEvent::CertQueued { .. }
        | CoreEvent::CertReady { .. } => vec![URI_STATUS.to_owned(), URI_NAMES.to_owned()],
    }
}

fn json_resource<T: serde::Serialize>(
    uri: &str,
    value: &T,
) -> Result<ReadResourceResult, McpError> {
    let text = serde_json::to_string_pretty(value).map_err(|e| {
        McpError::internal_error(format!("failed to serialize resource {uri}: {e}"), None)
    })?;
    Ok(ReadResourceResult::new(vec![
        ResourceContents::text(text, uri).with_mime_type("application/json"),
    ]))
}
