//! Visitor stream path on the local engine: parses the edge's PROXY v2 preamble (`ppp`),
//! terminates TLS locally with `tokio-rustls` (`aws-lc-rs`, ALPN `h2`/`http/1.1`), and serves
//! HTTP/1.1 + HTTP/2 via `hyper-util` into [`crate::proxy::Proxy`].

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use share_proto::proxy::{TLV_AUTHORITY, TLV_CONN_ID, conn_id_from};
use tokio::io::{AsyncRead, AsyncReadExt as _};

use crate::proxy::Proxy;

/// Largest PROXY v2 payload accepted.
pub const PREAMBLE_MAX: usize = 1024;
/// Timeout for reading the PROXY v2 preamble and TLS handshake.
pub const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(5);
/// Slowloris head timeout for HTTP/1.1 and HTTP/2 connections.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum HTTP request head size.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Maximum concurrent HTTP/2 streams per visitor connection.
pub const MAX_STREAMS: u32 = 100;
/// Grace period after graceful shutdown before forcibly dropping an idle connection.
pub const CLOSE_GRACE: Duration = Duration::from_secs(2);

/// Parsed PROXY v2 preamble metadata sent by the edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preamble {
    /// Original visitor socket address.
    pub visitor: SocketAddr,
    /// SNI carried in `PP2_TYPE_AUTHORITY`.
    pub sni: Option<String>,
    /// Edge connection identifier from custom TLV `0xE0`.
    pub conn_id: Option<u64>,
}

/// Read one PROXY v2 preamble from `s`, leaving the following TLS ClientHello bytes unread.
pub async fn read_preamble<S: AsyncRead + Unpin>(s: &mut S) -> anyhow::Result<Preamble> {
    let mut head = [0u8; 16];
    s.read_exact(&mut head).await?;
    if head[..12] != ppp::v2::PROTOCOL_PREFIX[..] {
        anyhow::bail!("not a PROXY v2 preamble");
    }
    let len = u16::from_be_bytes([head[14], head[15]]) as usize;
    if len > PREAMBLE_MAX {
        anyhow::bail!("PROXY v2 preamble too long ({len})");
    }
    let mut buf = head.to_vec();
    buf.resize(16 + len, 0);
    s.read_exact(&mut buf[16..]).await?;
    let h = ppp::v2::Header::try_from(&buf[..]).map_err(|e| anyhow::anyhow!("PROXY v2: {e:?}"))?;
    let visitor = match h.addresses {
        ppp::v2::Addresses::IPv4(a) => SocketAddr::from((a.source_address, a.source_port)),
        ppp::v2::Addresses::IPv6(a) => {
            SocketAddr::new(IpAddr::V6(a.source_address).to_canonical(), a.source_port)
        }
        _ => SocketAddr::from((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
    };
    let (mut sni, mut conn_id) = (None, None);
    for tlv in h.tlvs() {
        let tlv = tlv.map_err(|e| anyhow::anyhow!("PROXY v2 TLV: {e:?}"))?;
        match tlv.kind {
            TLV_AUTHORITY => sni = std::str::from_utf8(&tlv.value).ok().map(str::to_owned),
            TLV_CONN_ID => conn_id = conn_id_from(&tlv.value),
            _ => {}
        }
    }
    Ok(Preamble {
        visitor,
        sni,
        conn_id,
    })
}

/// Atomically-swappable TLS certificates keyed by `<name>.<domain>`.
#[derive(Default)]
pub struct Certs {
    by_name: ArcSwap<HashMap<String, Arc<CertifiedKey>>>,
}

impl fmt::Debug for Certs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certs")
            .field("names", &self.by_name.load().keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Certs {
    /// Validate that `chain_pem` matches `key_pem` and atomically install it for `name_host`.
    pub fn install(&self, name_host: &str, chain_pem: &str, key_pem: &str) -> anyhow::Result<()> {
        let ck = certified_key(chain_pem, key_pem)?;
        let host = name_host.to_ascii_lowercase();
        self.by_name.rcu(|cur| {
            let mut next = (**cur).clone();
            next.insert(host.clone(), Arc::new(ck.clone()));
            next
        });
        Ok(())
    }

    /// Remove a name's certificate.
    pub fn remove(&self, name_host: &str) {
        let host = name_host.to_ascii_lowercase();
        self.by_name.rcu(|cur| {
            let mut next = (**cur).clone();
            next.remove(&host);
            next
        });
    }

    /// Resolve exact `<name>.D`, or strip one subdomain label (`app.<name>.D` → `<name>.D`).
    pub fn lookup(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        let sni = sni.trim_end_matches('.').to_ascii_lowercase();
        let map = self.by_name.load();
        map.get(&sni)
            .or_else(|| sni.split_once('.').and_then(|(_, parent)| map.get(parent)))
            .cloned()
    }
}

impl ResolvesServerCert for Certs {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.lookup(hello.server_name()?)
    }
}

/// Build a [`CertifiedKey`] from PEM chain + PEM private key, verifying the leaf key matches.
pub fn certified_key(chain_pem: &str, key_pem: &str) -> anyhow::Result<CertifiedKey> {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let chain =
        CertificateDer::pem_slice_iter(chain_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    anyhow::ensure!(!chain.is_empty(), "empty certificate chain");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)?;
    let ck = CertifiedKey::new(chain, signing);
    ck.keys_match()
        .map_err(|e| anyhow::anyhow!("certificate chain does not match local private key: {e}"))?;
    Ok(ck)
}

/// Build a `tokio-rustls` [`tokio_rustls::TlsAcceptor`] using `certs` and ALPN `h2`/`http/1.1`.
pub fn acceptor(certs: Arc<Certs>) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(certs);
    cfg.alpn_protocols = share_proto::proxy::VISITOR_ALPNS
        .iter()
        .map(|a| a.to_vec())
        .collect();
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

/// Configure `hyper-util` auto HTTP/1.1 + HTTP/2 server builder with slowloris/stream limits.
pub fn http_server() -> hyper_util::server::conn::auto::Builder<TokioExecutor> {
    let mut b = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .max_buf_size(MAX_HEADER_BYTES);
    b.http2()
        .timer(TokioTimer::new())
        .max_header_list_size(MAX_HEADER_BYTES as u32)
        .max_concurrent_streams(MAX_STREAMS);
    b
}

#[derive(Default)]
struct InFlight {
    n: std::sync::atomic::AtomicUsize,
    changed: tokio::sync::Notify,
}

struct InFlightGuard(Arc<InFlight>);

impl InFlight {
    fn enter(self: &Arc<Self>) -> InFlightGuard {
        self.n.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.changed.notify_one();
        InFlightGuard(self.clone())
    }

    fn idle(&self) -> bool {
        self.n.load(std::sync::atomic::Ordering::Acquire) == 0
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.n.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        self.0.changed.notify_one();
    }
}

/// Serve HTTP/1.1 + HTTP/2 on one TLS visitor connection with head-read deadline enforcement.
pub async fn serve_http<I, H, F>(io: I, handler: H) -> anyhow::Result<()>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    H: Fn(http::Request<hyper::body::Incoming>) -> F + Send + Sync + 'static,
    F: Future<Output = http::Response<crate::proxy::Body>> + Send + 'static,
{
    use http_body_util::BodyExt as _;
    let busy = Arc::new(InFlight::default());
    let svc = {
        let busy = busy.clone();
        hyper::service::service_fn(move |req| {
            let guard = busy.enter();
            let res = handler(req);
            async move {
                let res = res.await.map(move |b| {
                    b.map_frame(move |f| {
                        let _ = &guard;
                        f
                    })
                });
                Ok::<_, std::convert::Infallible>(res)
            }
        })
    };
    let server = http_server();
    let conn = server.serve_connection_with_upgrades(TokioIo::new(io), svc);
    tokio::pin!(conn);
    let mut closing = false;
    loop {
        let wait = if !busy.idle() {
            None
        } else if closing {
            Some(CLOSE_GRACE)
        } else {
            Some(HEADER_READ_TIMEOUT)
        };
        let deadline = async {
            match wait {
                Some(d) => tokio::time::sleep(d).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            r = conn.as_mut() => return r.map_err(|e| anyhow::anyhow!("visitor connection: {e}")),
            () = busy.changed.notified() => {}
            () = deadline => {
                if closing {
                    anyhow::bail!("visitor connection: no request head within deadline");
                }
                conn.as_mut().graceful_shutdown();
                closing = true;
            }
        }
    }
}

/// Handle a single edge-opened visitor bi-stream to completion.
pub async fn serve<S>(
    mut stream: S,
    tls: tokio_rustls::TlsAcceptor,
    proxy: Arc<Proxy>,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let pre = tokio::time::timeout(PREAMBLE_TIMEOUT, read_preamble(&mut stream)).await??;
    let tls = tokio::time::timeout(PREAMBLE_TIMEOUT, tls.accept(stream)).await??;
    let visitor = pre.visitor;
    let sni: Arc<str> = tls
        .get_ref()
        .1
        .server_name()
        .map(str::to_owned)
        .or(pre.sni)
        .unwrap_or_default()
        .into();
    serve_http(tls, move |req| {
        let (proxy, sni) = (proxy.clone(), sni.clone());
        async move { proxy.handle(req, visitor, &sni).await }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn preamble_roundtrip_leaves_tls_bytes() {
        use ppp::v2::{Builder, Command, IPv4, Protocol, Version};
        let addrs: ppp::v2::Addresses =
            IPv4::new([198, 51, 100, 7], [203, 0, 113, 1], 40000, 443).into();
        let mut hdr =
            Builder::with_addresses(Version::Two | Command::Proxy, Protocol::Stream, addrs)
                .write_tlv(TLV_AUTHORITY, b"app.sky.tun.zip")
                .unwrap()
                .write_tlv(TLV_CONN_ID, &share_proto::proxy::conn_id_bytes(42))
                .unwrap()
                .build()
                .unwrap();
        hdr.extend_from_slice(b"\x16\x03\x01rest");
        let mut r = &hdr[..];
        let p = read_preamble(&mut r).await.unwrap();
        assert_eq!(p.visitor, "198.51.100.7:40000".parse().unwrap());
        assert_eq!(p.sni.as_deref(), Some("app.sky.tun.zip"));
        assert_eq!(p.conn_id, Some(42));
        assert_eq!(r, b"\x16\x03\x01rest");
    }

    #[tokio::test]
    async fn preamble_v4_mapped_visitor_is_ipv4() {
        use ppp::v2::{Builder, Command, IPv6, Protocol, Version};
        let mapped = std::net::Ipv4Addr::new(188, 251, 216, 205).to_ipv6_mapped();
        let addrs: ppp::v2::Addresses =
            IPv6::new(mapped, std::net::Ipv6Addr::LOCALHOST, 40000, 443).into();
        let hdr = Builder::with_addresses(Version::Two | Command::Proxy, Protocol::Stream, addrs)
            .build()
            .unwrap();
        let p = read_preamble(&mut &hdr[..]).await.unwrap();
        assert_eq!(p.visitor, "188.251.216.205:40000".parse().unwrap());
    }

    #[test]
    fn cert_resolver_strips_one_label_and_checks_key() {
        let (key_pem, _csr) = crate::keys::name_key("sky", "tun.zip").unwrap();
        let key = rcgen::KeyPair::from_pem(&key_pem).unwrap();
        let params = rcgen::CertificateParams::new(crate::keys::sans("sky", "tun.zip")).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let certs = Certs::default();
        certs.install("sky.tun.zip", &cert.pem(), &key_pem).unwrap();
        assert!(certs.lookup("sky.tun.zip").is_some());
        assert!(certs.lookup("APP.sky.tun.zip.").is_some());
        assert!(certs.lookup("a.b.sky.tun.zip").is_none());
        let (other, _) = crate::keys::name_key("sky", "tun.zip").unwrap();
        assert!(certs.install("sky.tun.zip", &cert.pem(), &other).is_err());
    }
}
