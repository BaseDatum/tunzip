//! Self-contained visitor HTML pages served by the local engine: interstitial, password prompt,
//! and navigation error pages. Inline CSS, light/dark via `prefers-color-scheme`, no scripts,
//! and no external requests.

use http::header::{self, HeaderMap, HeaderValue};
use http::{Response, StatusCode};

use crate::proxy::{Body, full, text};

const CSS: &str = "\
:root{color-scheme:light dark;\
--bg-page:#f5f4f0;--bg-layer-1:#ffffff;--fg-primary:#18181b;--fg-secondary:#52525b;\
--fg-tertiary:#a1a1aa;--accent:#0f766e;--accent-hover:#115e59;--on-accent:#f8fafc;--link:#0f766e;\
--border-default:#e4e4e7;--border-strong:#d4d4d8;--warn:#b45309;--warn-bg:#b453091a;\
--danger:#b91c1c;--danger-bg:#b91c1c1a;\
--shadow:0 1px 2px #0000000d,0 18px 40px -18px #0000002e;\
--font-sans:-apple-system-body,ui-sans-serif,-apple-system,system-ui,\"Segoe UI\",Helvetica,Arial,sans-serif;\
--font-mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,\"Liberation Mono\",\"Courier New\",monospace}\
html{background:#f5f4f0}\
@media (prefers-color-scheme:dark){\
:root{--bg-page:#0f1115;--bg-layer-1:#171a21;--fg-primary:#f4f4f5;--fg-secondary:#a1a1aa;\
--fg-tertiary:#71717a;--accent:#14b8a6;--accent-hover:#2dd4bf;--on-accent:#042f2e;--link:#2dd4bf;\
--border-default:#272a34;--border-strong:#353947;--warn:#f59e0b;--warn-bg:#f59e0b1f;\
--danger:#f87171;--danger-bg:#f8717126;\
--shadow:0 1px 2px #00000040,0 18px 40px -18px #000000b0}\
html{background:#0f1115}}\
*,*::before,*::after{box-sizing:border-box}\
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}\
body{margin:0;min-height:100vh;min-height:100dvh;display:flex;align-items:center;justify-content:center;\
padding:24px 16px;background:var(--bg-page);color:var(--fg-primary);font-family:var(--font-sans);\
font-size:15px;line-height:1.55;-webkit-font-smoothing:antialiased}\
main{width:100%;max-width:440px;background:var(--bg-layer-1);border:1px solid var(--border-default);\
border-radius:16px;box-shadow:var(--shadow);padding:clamp(24px,7vw,36px)}\
.brand{display:flex;align-items:center;gap:8px;margin:0 0 28px;color:var(--fg-primary);font-weight:600;\
font-size:15px;letter-spacing:-.01em}\
.brand svg{width:22px;height:22px;color:var(--accent);flex:none}\
.eyebrow{margin:0 0 6px;color:var(--fg-secondary);font-size:13px;font-weight:500;letter-spacing:.02em}\
h1{margin:0 0 16px;font-family:var(--font-mono);font-size:19px;font-weight:600;line-height:1.35;\
letter-spacing:-.01em;overflow-wrap:anywhere}\
p{margin:0 0 14px;color:var(--fg-secondary)}\
h1.title{font-family:var(--font-sans);font-size:21px;letter-spacing:-.015em;overflow-wrap:normal}\
.eyebrow.host{font-family:var(--font-mono);overflow-wrap:anywhere}\
.note{margin:0 0 24px;padding:10px 12px;border-left:3px solid var(--warn);border-radius:6px;\
background:var(--warn-bg);color:var(--fg-primary)}\
.note.error{border-left-color:var(--danger);background:var(--danger-bg)}\
.detail{margin:0 0 20px;font-family:var(--font-mono);font-size:12.5px;color:var(--fg-secondary);\
overflow-wrap:anywhere}\
form{margin:0}\
label{display:block;margin:0 0 6px;font-size:13px;font-weight:500;color:var(--fg-secondary)}\
input{display:block;width:100%;margin:0 0 14px;padding:11px 13px;font:inherit;font-size:16px;\
color:var(--fg-primary);background:var(--bg-page);border:1px solid var(--fg-tertiary);border-radius:10px}\
input:focus-visible{outline:2px solid var(--accent);outline-offset:1px;border-color:var(--accent)}\
button{display:block;width:100%;margin:0;padding:12px 16px;font:inherit;font-weight:600;\
line-height:1.35;color:var(--on-accent);background:var(--accent);border:0;border-radius:10px;\
cursor:pointer;overflow-wrap:anywhere;transition:background-color .12s ease}\
button:hover{background:var(--accent-hover)}\
button:focus-visible{outline:2px solid var(--accent);outline-offset:3px}\
footer{margin-top:20px;text-align:center;font-size:13px}\
a{color:var(--link);text-underline-offset:3px;text-decoration-thickness:1px}\
footer a{color:var(--fg-secondary)}\
a:hover{color:var(--link);text-decoration-thickness:2px}\
a:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:3px}\
@media (prefers-reduced-motion:reduce){button{transition:none}}";

const MARK: &str = "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" \
stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\" focusable=\"false\">\
<path d=\"M4 17V9a8 8 0 0 1 16 0v8\"/><path d=\"M8 17v-5a4 4 0 0 1 8 0v5\"/>\
<line x1=\"2\" y1=\"17\" x2=\"22\" y2=\"17\"/></svg>";

/// HTML-escape text or a double-quoted attribute value.
pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn document(title: &str, body: &str) -> String {
    let mut s = String::with_capacity(CSS.len() + MARK.len() + body.len() + 512);
    s.push_str("<!doctype html><html lang=en><head><meta charset=utf-8>");
    s.push_str("<meta name=viewport content=\"width=device-width,initial-scale=1\">");
    s.push_str("<meta name=color-scheme content=\"light dark\">");
    s.push_str("<meta name=robots content=\"noindex,nofollow\">");
    s.push_str("<meta name=referrer content=no-referrer>");
    s.push_str("<title>");
    s.push_str(&escape(title));
    s.push_str("</title><style>");
    s.push_str(CSS);
    s.push_str("</style></head><body><main><div class=brand>");
    s.push_str(MARK);
    s.push_str("<span>tunzip</span></div>");
    s.push_str(body);
    s.push_str("</main></body></html>");
    s
}

/// Render the interstitial warning page.
pub fn interstitial(host: &str, action: &str, operator: &str, abuse_url: &str) -> String {
    let operator = if operator.is_empty() {
        "the edge operator".into()
    } else {
        escape(operator)
    };
    let host = escape(host);
    let report = if abuse_url.is_empty() {
        String::new()
    } else {
        format!(
            "<footer><a href=\"{}\" rel=\"noopener\">Report abuse ↗</a></footer>",
            escape(abuse_url)
        )
    };
    document(
        "Shared with tunzip",
        &format!(
            "<p class=eyebrow>A shared app</p><h1>{host}</h1>\
             <p>This app is being shared directly from someone's computer via tunzip. Neither tunzip \
             nor {operator} checked it.</p>\
             <p class=note>Don't enter passwords you use elsewhere.</p>\
             <form method=post action=\"{}\"><button>Continue to {host}</button></form>{report}",
            escape(action)
        ),
    )
}

/// Render the password gate page (`wrong == true` after a failed attempt).
pub fn password(host: &str, action: &str, wrong: bool) -> String {
    let message = if wrong {
        "<p class=\"note error\" role=alert>Wrong password.</p>"
    } else {
        "<p>This share requires a password.</p>"
    };
    document(
        "Password required · tunzip",
        &format!(
            "<p class=eyebrow>Password required</p><h1>{}</h1>{message}\
             <form method=post action=\"{}\"><label for=password>Password</label>\
             <input type=password id=password name=password autofocus autocomplete=off>\
             <button>Open</button></form>",
            escape(host),
            escape(action)
        ),
    )
}

fn error_copy(status: StatusCode) -> (&'static str, &'static str) {
    match status {
        StatusCode::MISDIRECTED_REQUEST => (
            "Nothing is shared here",
            "This computer isn't sharing anything at this address right now. The share may have \
             been stopped, or the link may be wrong.",
        ),
        StatusCode::NOT_FOUND => ("Not found", "There's nothing at this address."),
        StatusCode::BAD_GATEWAY => (
            "The app isn't answering",
            "The shared app isn't reachable on its computer right now. It may have been closed; \
             try again in a moment.",
        ),
        StatusCode::GATEWAY_TIMEOUT => (
            "The app did not answer in time",
            "The shared app took too long to respond. Try again in a moment.",
        ),
        StatusCode::FORBIDDEN => (
            "Request refused",
            "This form was sent from another site, so it was refused. Go back and try again.",
        ),
        StatusCode::TOO_MANY_REQUESTS => (
            "Slow down",
            "Too many attempts from your network. Wait a minute, then try again.",
        ),
        StatusCode::UNAUTHORIZED => ("Password required", "This share requires a password."),
        _ => (
            "Something went wrong",
            "This request could not be answered.",
        ),
    }
}

/// Render an error page for browser navigations.
pub fn error(status: StatusCode, host: Option<&str>, detail: &str) -> String {
    let (heading, copy) = error_copy(status);
    let eyebrow = match host {
        Some(h) if !h.is_empty() => format!("<p class=\"eyebrow host\">{}</p>", escape(h)),
        _ => String::new(),
    };
    document(
        &format!("{heading} · tunzip"),
        &format!(
            "{eyebrow}<h1 class=title>{heading}</h1><p>{copy}</p><p class=detail>{} · {}</p>",
            status.as_u16(),
            escape(detail)
        ),
    )
}

/// Returns `true` when the request is a top-level HTML browser navigation.
pub fn wants_html(h: &HeaderMap) -> bool {
    h.get("sec-fetch-mode").and_then(|v| v.to_str().ok()) == Some("navigate")
        && h.get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("text/html"))
}

/// Build an uncached, unframeable HTML response.
pub fn html(status: StatusCode, body: String) -> Response<Body> {
    let mut r = Response::new(full(body));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    r
}

/// Return a styled HTML error page for browser navigations, else plain text.
pub fn fail(status: StatusCode, msg: &str, nav: bool, host: Option<&str>) -> Response<Body> {
    if nav {
        html(status, error(status, host, msg))
    } else {
        text(status, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_are_self_contained_and_escaped() {
        let evil = "x\"><script>alert(1)</script>.sky.tun.zip";
        let p = interstitial(
            evil,
            "/.tunzip/continue",
            "<b>tun.zip</b>",
            "https://tun.zip/abuse",
        );
        assert!(!p.contains("<script>"));
        assert!(p.contains("x&quot;&gt;&lt;script&gt;"));
        assert!(p.contains("&lt;b&gt;tun.zip&lt;/b&gt;"));
        assert!(p.contains("action=\"/.tunzip/continue\""));
        assert!(p.contains("href=\"https://tun.zip/abuse\""));
    }
}
