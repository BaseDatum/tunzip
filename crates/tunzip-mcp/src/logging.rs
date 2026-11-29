//! Tracing -> MCP `notifications/message` bridge with `logging/setLevel` filtering
//! and strict secret redaction.

#![allow(deprecated)]

use std::fmt::Write as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use rmcp::model::LoggingLevel;
use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};
use tunzip_core::CoreEvent;

/// Redacted log event forwarded to MCP sessions as `notifications/message`.
#[derive(Clone, Debug, PartialEq)]
pub struct LogEvent {
    /// MCP logging severity level.
    pub level: LoggingLevel,
    /// Logger/target name (e.g. `"tunzip_core::edge"`).
    pub logger: String,
    /// Secret-redacted log message.
    pub message: String,
}

/// Broadcast bus carrying redacted [`LogEvent`]s from tracing layers to active MCP sessions.
#[derive(Clone, Debug)]
pub struct McpLogBus {
    tx: broadcast::Sender<LogEvent>,
}

impl Default for McpLogBus {
    fn default() -> Self {
        Self::new(256)
    }
}

impl McpLogBus {
    /// Creates a new log bus with the given ring-buffer capacity.
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    /// Publishes a [`LogEvent`] after redacting any secrets in `message`.
    pub fn publish(&self, mut event: LogEvent) {
        event.message = redact_secrets(&event.message);
        let _ = self.tx.send(event);
    }

    /// Subscribes to live [`LogEvent`]s published on this bus.
    pub fn subscribe(&self) -> broadcast::Receiver<LogEvent> {
        self.tx.subscribe()
    }
}

/// Returns the process-wide [`McpLogBus`] shared by default between [`McpTracingSubscriber`]
/// and [`crate::TunzipMcpServer`].
pub fn global_log_bus() -> &'static McpLogBus {
    static BUS: OnceLock<McpLogBus> = OnceLock::new();
    BUS.get_or_init(McpLogBus::default)
}

/// `tracing::Subscriber` that redacts secrets and forwards tracing events to an [`McpLogBus`].
///
/// Can be installed globally or per-thread (`tracing::subscriber::set_default` /
/// `tracing::subscriber::with_default`), or wrapped alongside another subscriber via
/// `tracing::Dispatch`.
#[derive(Debug)]
pub struct McpTracingSubscriber {
    bus: McpLogBus,
    next_span_id: AtomicU64,
}

impl Clone for McpTracingSubscriber {
    fn clone(&self) -> Self {
        Self::new(self.bus.clone())
    }
}

impl McpTracingSubscriber {
    /// Creates a tracing subscriber connected to the given [`McpLogBus`].
    pub fn new(bus: McpLogBus) -> Self {
        Self {
            bus,
            next_span_id: AtomicU64::new(1),
        }
    }

    /// Creates a tracing subscriber connected to [`global_log_bus`].
    pub fn global() -> Self {
        Self::new(global_log_bus().clone())
    }

    /// Records a `tracing::Event` directly into this subscriber's [`McpLogBus`].
    pub fn record_event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        let mut visitor = RedactingVisitor::default();
        event.record(&mut visitor);

        let message = visitor.finish();
        if message.is_empty() {
            return;
        }

        self.bus.publish(LogEvent {
            level: tracing_to_mcp_level(*meta.level()),
            logger: meta.target().to_owned(),
            message,
        });
    }
}

impl Subscriber for McpTracingSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        let raw = self.next_span_id.fetch_add(1, Ordering::Relaxed).max(1);
        Id::from_u64(raw)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        self.record_event(event);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[derive(Default)]
struct RedactingVisitor {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl RedactingVisitor {
    fn record_pair(&mut self, field: &Field, value: String) {
        let name = field.name();
        if name == "message" {
            self.message = Some(redact_secrets(&value));
        } else if is_sensitive_field(name) {
            self.fields.push((name.to_owned(), "[REDACTED]".to_owned()));
        } else {
            self.fields.push((name.to_owned(), redact_secrets(&value)));
        }
    }

    fn finish(self) -> String {
        let mut out = self.message.unwrap_or_default();
        for (k, v) in self.fields {
            if !out.is_empty() {
                out.push(' ');
            }
            let _ = write!(out, "{k}={v}");
        }
        out
    }
}

impl Visit for RedactingVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.record_pair(field, format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_pair(field, value.to_owned());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_pair(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_pair(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_pair(field, value.to_string());
    }
}

/// Maps a `tracing::Level` to the corresponding MCP [`LoggingLevel`].
pub fn tracing_to_mcp_level(level: Level) -> LoggingLevel {
    match level {
        Level::TRACE | Level::DEBUG => LoggingLevel::Debug,
        Level::INFO => LoggingLevel::Info,
        Level::WARN => LoggingLevel::Warning,
        Level::ERROR => LoggingLevel::Error,
    }
}

/// Numeric severity rank matching RFC 5424 ordering (`Debug` lowest, `Emergency` highest).
pub fn level_severity(level: LoggingLevel) -> u8 {
    match level {
        LoggingLevel::Debug => 0,
        LoggingLevel::Info => 1,
        LoggingLevel::Notice => 2,
        LoggingLevel::Warning => 3,
        LoggingLevel::Error => 4,
        LoggingLevel::Critical => 5,
        LoggingLevel::Alert => 6,
        LoggingLevel::Emergency => 7,
    }
}

/// Returns `true` if a log event at `event_level` meets or exceeds the configured `min_level`.
pub fn should_emit(event_level: LoggingLevel, min_level: LoggingLevel) -> bool {
    level_severity(event_level) >= level_severity(min_level)
}

/// Converts selected [`CoreEvent`]s into redacted MCP [`LogEvent`]s for `notifications/message`.
pub fn core_event_log(event: &CoreEvent) -> Option<LogEvent> {
    let (level, msg) = match event {
        CoreEvent::EdgeStateChanged { state, detail } => {
            let suffix = detail
                .as_deref()
                .map(|d| format!(": {}", redact_secrets(d)))
                .unwrap_or_default();
            (
                LoggingLevel::Info,
                format!("edge state -> {state:?}{suffix}"),
            )
        }
        CoreEvent::Draining { secs } => (
            LoggingLevel::Warning,
            format!("edge announced drain; reconnecting within {secs}s"),
        ),
        CoreEvent::Throttled { throttled, mbit } => (
            if *throttled {
                LoggingLevel::Warning
            } else {
                LoggingLevel::Info
            },
            format!("tunnel throttle={throttled} limit={mbit} Mbit/s"),
        ),
        CoreEvent::Killed { host, reason } => {
            let scope = host.as_deref().unwrap_or("tunnel");
            (
                LoggingLevel::Error,
                format!("edge terminated {scope}: {}", redact_secrets(reason)),
            )
        }
        CoreEvent::CertQueued {
            name,
            position,
            eta_s,
        } => (
            LoggingLevel::Info,
            format!("certificate queued for {name} (position {position}, eta {eta_s}s)"),
        ),
        CoreEvent::CertReady { name, not_after_ms } => (
            LoggingLevel::Notice,
            format!("certificate installed for {name} (not_after_ms={not_after_ms})"),
        ),
        CoreEvent::ShareUpdated { .. }
        | CoreEvent::ShareStopped { .. }
        | CoreEvent::ShareStats { .. }
        | CoreEvent::NameUpdated { .. } => return None,
    };

    Some(LogEvent {
        level,
        logger: "tunzip.edge".to_owned(),
        message: msg,
    })
}

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "bearer_token",
    "authorization",
    "private_key",
    "key_pem",
    "cookie_key",
    "mesh_key",
    "engine_key",
];

fn is_sensitive_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_KEYS
        .iter()
        .any(|k| lower == *k || lower.ends_with(k))
}

/// Redacts private key PEM blocks, Bearer tokens, and secret key/value pairs from `input`.
pub fn redact_secrets(input: &str) -> String {
    let pem_scrubbed = redact_pem_blocks(input);
    let bearer_scrubbed = redact_bearer_tokens(&pem_scrubbed);
    redact_kv_secrets(&bearer_scrubbed)
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..start]);
        let after_begin = &rest[start..];
        let Some(header_end) = after_begin.find("-----") else {
            out.push_str(after_begin);
            return out;
        };
        let header_line_end = after_begin[header_end + 5..]
            .find("-----")
            .map(|idx| header_end + 5 + idx + 5)
            .unwrap_or(after_begin.len());
        let header = &after_begin[..header_line_end];
        if header.contains("PRIVATE KEY") {
            out.push_str("[REDACTED_PRIVATE_KEY]");
            if let Some(end_marker) = after_begin.find("-----END ") {
                let tail = &after_begin[end_marker + 9..];
                if let Some(close_idx) = tail.find("-----") {
                    rest = &tail[close_idx + 5..];
                    continue;
                }
            }
            return out;
        }
        out.push_str(header);
        rest = &after_begin[header_line_end..];
    }
    out.push_str(rest);
    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if lower[i..].starts_with("bearer ") {
            out.push_str("Bearer [REDACTED]");
            i += 7;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b',' | b';' | b'"' | b'\'' | b')' | b'}' | b']')
            {
                i += 1;
            }
        } else {
            let ch = input[i..].chars().next().expect("valid utf8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_kv_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let mut matched = false;
        // Only match sensitive keys at a word boundary (or opening quote).
        let at_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_';
        if at_boundary {
            for key in SENSITIVE_KEYS {
                if lower[i..].starts_with(key) {
                    let after_key = i + key.len();
                    let mut j = after_key;
                    // Optional closing quote around JSON key: `"password": "..."`
                    if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                        j += 1;
                    }
                    while j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                    if j < bytes.len() && matches!(bytes[j], b'=' | b':') {
                        let sep_end = j + 1;
                        let mut v = sep_end;
                        while v < bytes.len() && bytes[v] == b' ' {
                            v += 1;
                        }
                        out.push_str(&input[i..v]);
                        if input[v..].starts_with("Bearer [REDACTED]") {
                            out.push_str("Bearer [REDACTED]");
                            v += "Bearer [REDACTED]".len();
                        } else if v < bytes.len() && matches!(bytes[v], b'"' | b'\'') {
                            let quote = bytes[v];
                            out.push(quote as char);
                            out.push_str("[REDACTED]");
                            v += 1;
                            while v < bytes.len() && bytes[v] != quote {
                                if bytes[v] == b'\\' && v + 1 < bytes.len() {
                                    v += 2;
                                } else {
                                    v += 1;
                                }
                            }
                            if v < bytes.len() {
                                out.push(quote as char);
                                v += 1;
                            }
                        } else {
                            out.push_str("[REDACTED]");
                            while v < bytes.len()
                                && !bytes[v].is_ascii_whitespace()
                                && !matches!(bytes[v], b',' | b';' | b')' | b'}' | b']')
                            {
                                v += 1;
                            }
                        }
                        i = v;
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched {
            let ch = input[i..].chars().next().expect("valid utf8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_pem_bearer_and_kv_secrets() {
        let pem = "failed key: -----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEG\n-----END PRIVATE KEY----- done";
        assert_eq!(
            redact_secrets(pem),
            "failed key: [REDACTED_PRIVATE_KEY] done"
        );

        let auth = "Authorization: Bearer super-secret-tok-123 failed";
        assert_eq!(
            redact_secrets(auth),
            "Authorization: Bearer [REDACTED] failed"
        );
        // Plain Bearer without Authorization key prefix:
        assert_eq!(
            redact_secrets("header had Bearer abc.def.ghi ok"),
            "header had Bearer [REDACTED] ok"
        );

        let kv = r#"share started password="my-secret-pw" token=tok123 ok"#;
        assert_eq!(
            redact_secrets(kv),
            r#"share started password="[REDACTED]" token=[REDACTED] ok"#
        );
    }

    #[test]
    fn level_filtering_honours_severity_order() {
        assert!(!should_emit(LoggingLevel::Debug, LoggingLevel::Info));
        assert!(should_emit(LoggingLevel::Info, LoggingLevel::Info));
        assert!(should_emit(LoggingLevel::Warning, LoggingLevel::Info));
        assert!(!should_emit(LoggingLevel::Warning, LoggingLevel::Error));
        assert!(should_emit(LoggingLevel::Error, LoggingLevel::Error));
        assert!(should_emit(LoggingLevel::Emergency, LoggingLevel::Error));
    }
}
