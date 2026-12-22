//! Local visitor gates: interstitial warning and argon2id password protection using signed
//! `__Host-` cookies. Gate endpoints live under `/.tunzip/*` and are never forwarded upstream.

#[cfg(feature = "password-gate")]
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
#[cfg(feature = "password-gate")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "password-gate")]
use std::time::{Duration, Instant};

#[cfg(feature = "password-gate")]
use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString};
use bytes::Bytes;
use cookie::{Cookie, CookieJar, Key, SameSite};
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode};
#[cfg(feature = "password-gate")]
use http_body_util::{BodyExt as _, Limited};
use parking_lot::Mutex;
#[cfg(feature = "password-gate")]
use tokio::sync::Semaphore;

use crate::files;
use crate::page::{self, fail, html, wants_html};
use crate::proxy::{Body, BoxError, full, text};
use crate::routes::{Access, Mount, normalize_host};

/// Interstitial continue form target below a mount (never forwarded upstream).
pub const CONTINUE_PATH: &str = "/.tunzip/continue";
/// Password login form target below a mount (never forwarded upstream).
#[cfg(feature = "password-gate")]
pub const LOGIN_PATH: &str = "/.tunzip/login";
/// Password attempts per visitor IP (/64 for IPv6) per minute.
#[cfg(feature = "password-gate")]
pub const ATTEMPTS_PER_MIN: u32 = 10;
/// Concurrent argon2id verifications per engine.
#[cfg(feature = "password-gate")]
pub const HASHING: usize = 2;
/// Waiting verifications beyond which the gate responds `429`.
#[cfg(feature = "password-gate")]
pub const HASH_QUEUE: usize = 16;

/// Gate decision for an incoming request.
pub enum Step {
    /// Forward request to the share's source.
    Pass,
    /// Respond directly (interstitial, password form, or error).
    Respond(Response<Body>),
    /// `POST /.tunzip/continue`: issue interstitial cookie.
    Continue,
    /// `POST /.tunzip/login`: verify password and issue session cookie.
    Login,
}

/// Operator metadata shown on the interstitial page.
#[derive(Clone, Debug, Default)]
pub struct Operator {
    /// Edge domain or operator name.
    pub name: String,
    /// Abuse reporting URL.
    pub abuse_url: String,
}

/// Interstitial and password gate state for a local engine.
pub struct Gate {
    key: Key,
    #[cfg(feature = "password-gate")]
    passwords: Mutex<HashMap<String, (String, String)>>,
    #[cfg(feature = "password-gate")]
    attempts: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    #[cfg(feature = "password-gate")]
    hashing: Semaphore,
    #[cfg(feature = "password-gate")]
    waiting: AtomicUsize,
    operator: Mutex<Operator>,
}

/// Load or create the 64-byte cookie signing key (`<data_dir>/keys/cookie.key`, `0600`).
pub fn load_key(path: &Path) -> anyhow::Result<Key> {
    if let Ok(b) = std::fs::read(path)
        && b.len() >= 64
    {
        return Ok(Key::from(&b[..64]));
    }
    let key = Key::generate();
    files::write_private(path, key.master())?;
    Ok(key)
}

/// Generate a fresh random 20-char base32 password for a password-protected share.
#[cfg(feature = "password-gate")]
pub fn generate_password() -> String {
    random_base32()[..20].to_ascii_lowercase()
}

#[cfg(feature = "password-gate")]
fn random_base32() -> String {
    let mut b = uuid::Uuid::new_v4().into_bytes().to_vec();
    b.extend(uuid::Uuid::new_v4().into_bytes());
    data_encoding::BASE32_NOPAD.encode(&b)
}

#[cfg(feature = "password-gate")]
fn limiter_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        },
        v4 => v4,
    }
}

/// Hash `password` into an argon2id PHC string.
#[cfg(feature = "password-gate")]
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt_bytes = uuid::Uuid::new_v4().into_bytes();
    let salt =
        SaltString::encode_b64(&salt_bytes).map_err(|e| anyhow::anyhow!("argon2 salt: {e}"))?;
    Ok(argon2::Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("argon2: {e}"))?
        .to_string())
}

#[cfg(feature = "password-gate")]
fn verify(password: &str, phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    argon2::Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn seen_cookie(share: &str) -> String {
    format!("__Host-tunzip-seen-{share}")
}

#[cfg(feature = "password-gate")]
fn pass_cookie(share: &str) -> String {
    format!("__Host-tunzip-{share}")
}

impl Gate {
    /// Construct a new gate with signing `key`.
    pub fn new(key: Key) -> Self {
        Self {
            key,
            #[cfg(feature = "password-gate")]
            passwords: Mutex::new(HashMap::new()),
            #[cfg(feature = "password-gate")]
            attempts: Mutex::new(HashMap::new()),
            #[cfg(feature = "password-gate")]
            hashing: Semaphore::new(HASHING),
            #[cfg(feature = "password-gate")]
            waiting: AtomicUsize::new(0),
            operator: Mutex::new(Operator::default()),
        }
    }

    /// Update the interstitial operator metadata.
    pub fn set_operator(&self, op: Operator) {
        *self.operator.lock() = op;
    }

    /// Install or remove a share's argon2id password hash.
    pub fn set_password(&self, share: &str, phc: Option<String>) {
        #[cfg(feature = "password-gate")]
        {
            let mut p = self.passwords.lock();
            match phc {
                Some(h) => {
                    if p.get(share).is_none_or(|(old, _)| *old != h) {
                        p.insert(share.to_owned(), (h, random_base32()));
                    }
                }
                None => {
                    p.remove(share);
                }
            }
        }
        #[cfg(not(feature = "password-gate"))]
        {
            let _ = (share, phc);
        }
    }

    fn jar(headers: &HeaderMap) -> CookieJar {
        let mut jar = CookieJar::new();
        for v in headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
        {
            for c in Cookie::split_parse(v.to_owned()).flatten() {
                jar.add_original(c);
            }
        }
        jar
    }

    fn signed(&self, headers: &HeaderMap, name: &str) -> Option<String> {
        Self::jar(headers)
            .signed(&self.key)
            .get(name)
            .map(|c| c.value().to_owned())
    }

    fn set_cookie(&self, name: String, value: String) -> HeaderValue {
        let mut jar = CookieJar::new();
        jar.signed_mut(&self.key).add(
            Cookie::build((name, value))
                .secure(true)
                .http_only(true)
                .path("/")
                .same_site(SameSite::Lax),
        );
        let c = jar
            .delta()
            .next()
            .map(|c| c.to_string())
            .unwrap_or_default();
        HeaderValue::from_str(&c).unwrap_or_else(|_| HeaderValue::from_static(""))
    }

    #[cfg(feature = "password-gate")]
    fn pass_value(&self, share: &str) -> Option<String> {
        let p = self.passwords.lock();
        p.get(share).map(|(_, token)| format!("{share}.{token}"))
    }

    /// Inspect an incoming request before forwarding to the local source.
    pub fn step(&self, m: &Mount, rest: &str, method: &Method, headers: &HeaderMap) -> Step {
        if rest == CONTINUE_PATH && method == Method::POST {
            return Step::Continue;
        }
        #[cfg(feature = "password-gate")]
        if rest == LOGIN_PATH && method == Method::POST {
            return Step::Login;
        }
        let navigate = method == Method::GET
            && headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok()) == Some("navigate");
        #[cfg(feature = "password-gate")]
        if m.access == Access::Password {
            let ok = match self.pass_value(&m.share) {
                Some(want) => {
                    self.signed(headers, &pass_cookie(&m.share)).as_deref() == Some(&want)
                }
                None => false,
            };
            if !ok {
                return Step::Respond(if navigate {
                    html(StatusCode::UNAUTHORIZED, password_page(m, false))
                } else {
                    text(StatusCode::UNAUTHORIZED, "password required")
                });
            }
        }
        #[cfg(not(feature = "password-gate"))]
        if m.access == Access::Password {
            return Step::Respond(text(
                StatusCode::FORBIDDEN,
                "password-gate feature disabled",
            ));
        }
        if m.interstitial
            && navigate
            && headers
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|a| a.contains("text/html"))
            && self.signed(headers, &seen_cookie(&m.share)).as_deref() != Some(m.share.as_str())
        {
            return Step::Respond(html(StatusCode::OK, self.interstitial_page(m)));
        }
        Step::Pass
    }

    /// Handle `POST /.tunzip/continue`.
    pub fn proceed(&self, m: &Mount, headers: &HeaderMap) -> Response<Body> {
        if !same_origin(headers) {
            let nav = wants_html(headers);
            return fail(
                StatusCode::FORBIDDEN,
                "cross-site request refused",
                nav,
                Some(&shown(m)),
            );
        }
        let mut r = redirect(&format!("{}/", m.prefix));
        r.headers_mut().append(
            header::SET_COOKIE,
            self.set_cookie(seen_cookie(&m.share), m.share.clone()),
        );
        r
    }

    /// Handle `POST /.tunzip/login` with per-IP rate limiting and bounded argon2id verification.
    #[cfg(feature = "password-gate")]
    pub async fn login<B>(&self, m: &Mount, ip: IpAddr, req: Request<B>) -> Response<Body>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let nav = wants_html(req.headers());
        let host = shown(m);
        let fail = |status, msg| fail(status, msg, nav, Some(&host));
        if !same_origin(req.headers()) {
            return fail(StatusCode::FORBIDDEN, "cross-site request refused");
        }
        {
            let mut a = self.attempts.lock();
            let now = Instant::now();
            a.retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(60));
            let e = a.entry(limiter_key(ip)).or_insert((now, 0));
            e.1 += 1;
            if e.1 > ATTEMPTS_PER_MIN {
                return fail(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many attempts, wait a minute",
                );
            }
        }
        let Some(phc) = self.passwords.lock().get(&m.share).map(|(h, _)| h.clone()) else {
            return fail(StatusCode::UNAUTHORIZED, "password required");
        };
        let Ok(body) = Limited::new(req.into_body(), 4096).collect().await else {
            return fail(StatusCode::PAYLOAD_TOO_LARGE, "too large");
        };
        let body = body.to_bytes();
        let password = form_field(&body, "password").unwrap_or_default();
        if self.waiting.fetch_add(1, Ordering::SeqCst) >= HASH_QUEUE + HASHING {
            self.waiting.fetch_sub(1, Ordering::SeqCst);
            return fail(StatusCode::TOO_MANY_REQUESTS, "busy, try again");
        }
        let ok = {
            let _permit = self.hashing.acquire().await;
            tokio::task::spawn_blocking(move || verify(&password, &phc))
                .await
                .unwrap_or(false)
        };
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        if !ok {
            return html(StatusCode::UNAUTHORIZED, password_page(m, true));
        }
        let mut r = redirect(&format!("{}/", m.prefix));
        if let Some(v) = self.pass_value(&m.share) {
            r.headers_mut().append(
                header::SET_COOKIE,
                self.set_cookie(pass_cookie(&m.share), v),
            );
        }
        r
    }

    /// Handle `POST /.tunzip/login` when the `password-gate` feature is disabled.
    #[cfg(not(feature = "password-gate"))]
    pub async fn login<B>(&self, m: &Mount, _ip: IpAddr, req: Request<B>) -> Response<Body>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let nav = wants_html(req.headers());
        let host = shown(m);
        fail(
            StatusCode::NOT_FOUND,
            "password-gate feature disabled",
            nav,
            Some(&host),
        )
    }

    fn interstitial_page(&self, m: &Mount) -> String {
        let op = self.operator.lock().clone();
        page::interstitial(
            &shown(m),
            &format!("{}{CONTINUE_PATH}", m.prefix),
            &op.name,
            &op.abuse_url,
        )
    }
}

fn shown(m: &Mount) -> String {
    format!("{}{}", normalize_host(&m.host), m.prefix)
}

#[cfg(feature = "password-gate")]
fn password_page(m: &Mount, wrong: bool) -> String {
    page::password(&shown(m), &format!("{}{LOGIN_PATH}", m.prefix), wrong)
}

fn redirect(to: &str) -> Response<Body> {
    let mut r = Response::new(full(Bytes::new()));
    *r.status_mut() = StatusCode::SEE_OTHER;
    if let Ok(v) = HeaderValue::from_str(to) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

fn same_origin(h: &HeaderMap) -> bool {
    h.get("sec-fetch-site").and_then(|v| v.to_str().ok()) == Some("same-origin")
}

#[cfg(feature = "password-gate")]
fn form_field(body: &[u8], name: &str) -> Option<String> {
    let s = std::str::from_utf8(body).ok()?;
    s.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == name).then(|| {
            let v = v.replace('+', " ");
            let b = v.as_bytes();
            let mut out = Vec::with_capacity(b.len());
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'%'
                    && let Some(x) = b
                        .get(i + 1..i + 3)
                        .and_then(|h| std::str::from_utf8(h).ok())
                        .and_then(|h| u8::from_str_radix(h, 16).ok())
                {
                    out.push(x);
                    i += 3;
                    continue;
                }
                out.push(b[i]);
                i += 1;
            }
            String::from_utf8_lossy(&out).into_owned()
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::ShareTarget;
    #[cfg(feature = "password-gate")]
    use http_body_util::Full;

    fn m(access: Access) -> Mount {
        Mount {
            share: "s1".into(),
            host: "app.sky.tun.zip".into(),
            prefix: String::new(),
            target: ShareTarget::Port(1),
            access,
            interstitial: true,
            domain: "tun.zip".into(),
            dir: None,
        }
    }

    fn nav() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
        h.insert("accept", HeaderValue::from_static("text/html"));
        h
    }

    #[tokio::test]
    async fn interstitial_and_password_flow() {
        let g = Gate::new(Key::generate());
        let mount = m(Access::Public);
        assert!(matches!(
            g.step(&mount, "/", &Method::GET, &nav()),
            Step::Respond(_)
        ));
        assert!(matches!(
            g.step(&mount, "/app.js", &Method::GET, &HeaderMap::new()),
            Step::Pass
        ));

        let mut h = nav();
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        let r = g.proceed(&mount, &h);
        let set = r.headers()[header::SET_COOKIE].to_str().unwrap().to_owned();
        assert!(set.starts_with("__Host-tunzip-seen-s1="));
        let pair = set.split(';').next().unwrap().to_owned();
        let mut h = nav();
        h.insert(header::COOKIE, HeaderValue::from_str(&pair).unwrap());
        assert!(matches!(g.step(&mount, "/", &Method::GET, &h), Step::Pass));

        #[cfg(feature = "password-gate")]
        {
            let pm = Mount {
                interstitial: false,
                ..m(Access::Password)
            };
            g.set_password("s1", Some(hash_password("hunter22").unwrap()));
            let req = |pw: &str, site: &'static str| {
                Request::builder()
                    .method(Method::POST)
                    .uri(LOGIN_PATH)
                    .header("sec-fetch-site", site)
                    .body(Full::new(Bytes::from(format!("password={pw}"))))
                    .unwrap()
            };
            let ip: IpAddr = "198.51.100.1".parse().unwrap();
            assert_eq!(
                g.login(&pm, ip, req("hunter22", "cross-site"))
                    .await
                    .status(),
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                g.login(&pm, ip, req("nope", "same-origin")).await.status(),
                StatusCode::UNAUTHORIZED
            );
            let ok = g.login(&pm, ip, req("hunter22", "same-origin")).await;
            assert_eq!(ok.status(), StatusCode::SEE_OTHER);
            let pair = ok.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let mut h = nav();
            h.insert(header::COOKIE, HeaderValue::from_str(&pair).unwrap());
            assert!(matches!(g.step(&pm, "/", &Method::GET, &h), Step::Pass));
        }
    }

    #[test]
    fn cookie_key_file_is_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("keys").join("cookie.key");
        let _k1 = load_key(&p).unwrap();
        let _k2 = load_key(&p).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
