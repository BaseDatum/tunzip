//! End-to-end test against a minimal in-process fake blind edge over real local `iroh` QUIC
//! (`presets::Minimal`, `RelayMode::Disabled`):
//!
//! Proves:
//! 1. Terms enforcement (`403 terms_required`) → `accept_terms` persists to `config.yaml` and re-hellos.
//! 2. `name_reserve` → local P-256 key + CSR → fake edge verifies CSR with `share_proto::check_csr`,
//!    issues a leaf cert signed by a test CA, pushes SSE `event: cert` → client fetches & installs cert.
//! 3. `share_start` → `PUT /v1/routes` publishes host on the fake edge.
//! 4. Fake edge opens a visitor bi-stream with PROXY v2 preamble + real `tokio-rustls` TLS ClientHello
//!    (trusting the test CA) → HTTPS GET reaches local `axum` server with `X-Forwarded-For` from PROXY v2.
//! 5. `share_stop` → `PUT /v1/routes` removes host → subsequent visitor request gets `421 Misdirected Request`.
//! 6. Standby failover after `standby_after` + `welcome.retire` updates `state.json` pins.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::HeaderMap;
use axum::routing::get;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full, StreamBody};
use hyper::body::Frame;
use hyper_util::rt::TokioIo;
use iroh::endpoint::presets;
use iroh::{Endpoint, RelayMode};
use parking_lot::Mutex;
use ppp::v2::{Builder, Command, IPv4, Protocol, Version};
use rustls::pki_types::{CertificateDer, ServerName};
use share_proto::proxy::{TLV_AUTHORITY, TLV_CONN_ID, conn_id_bytes};
use share_proto::{
    ALPN, Admission, CertChain, CertPending, Delegation, EdgeIdentity, ErrorBody, ErrorCode, Event,
    Hello, Info, InterstitialRule, NameAvailability, NameGranted, NameInfo, NameKind, NameState,
    PROTOCOL_MAJOR, RoutesPut, SecretKey, ShareEdgeTicket, Signed, Welcome, WelcomeLimits, limits,
    paths,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::broadcast;
use tunzip_core::edge::Timing;
use tunzip_core::sources::{AllowExternalPorts, NoOwnPorts, PortGuard};
use tunzip_core::state::LocalState;
use tunzip_core::{
    Config, CoreOptions, EdgeState, ProgressSink, ShareSpec, ShareTarget, Target, TunzipCore,
    TunzipService,
};

struct FakeEdgeState {
    domain: String,
    edge_key: SecretKey,
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    terms_rev: String,
    terms_url: String,
    terms_ok: Mutex<bool>,
    names: Mutex<HashMap<String, (NameInfo, Option<CertChain>)>>,
    routes: Mutex<Vec<String>>,
    active_conn: Mutex<Option<iroh::endpoint::Connection>>,
    sse_tx: broadcast::Sender<Event>,
    retire: Option<Signed>,
}

struct FakeEdge {
    endpoint: Endpoint,
    ticket: ShareEdgeTicket,
    state: Arc<FakeEdgeState>,
    task: tokio::task::JoinHandle<()>,
}

impl FakeEdge {
    async fn start(edge_key: SecretKey, retire: Option<Signed>) -> Self {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_cert_pem = ca_cert.pem();
        let ca_cert_der = ca_cert.der().clone().into_owned();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(edge_key.clone())
            .alpns(vec![ALPN.to_vec()])
            .relay_mode(RelayMode::Disabled)
            .bind_addr(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .unwrap()
            .bind()
            .await
            .unwrap();

        let mut addr = share_proto::EndpointAddr::new(endpoint.id());
        for sock in endpoint.bound_sockets() {
            addr = addr.with_ip_addr(sock);
        }
        let ticket = ShareEdgeTicket { addr, invite: None };

        let (sse_tx, _) = broadcast::channel(64);
        let state = Arc::new(FakeEdgeState {
            domain: "tun.zip".into(),
            edge_key,
            ca_cert_pem,
            ca_cert_der,
            issuer,
            terms_rev: "2026-11-01".into(),
            terms_url: "https://tun.zip/terms".into(),
            terms_ok: Mutex::new(false),
            names: Mutex::new(HashMap::new()),
            routes: Mutex::new(Vec::new()),
            active_conn: Mutex::new(None),
            sse_tx,
            retire,
        });

        let ep = endpoint.clone();
        let st = state.clone();
        let task = tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                let st = st.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    *st.active_conn.lock() = Some(conn.clone());
                    let remote = conn.remote_id();
                    while let Ok((send, recv)) = conn.accept_bi().await {
                        let st = st.clone();
                        let io = TokioIo::new(tokio::io::join(recv, send));
                        tokio::spawn(async move {
                            let svc = hyper::service::service_fn(move |req| {
                                let st = st.clone();
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        handle_control(st, remote, req).await,
                                    )
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .keep_alive(false)
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                });
            }
        });

        Self {
            endpoint,
            ticket,
            state,
            task,
        }
    }

    async fn shutdown(self) {
        self.task.abort();
        self.endpoint.close().await;
    }
}

type EdgeBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

fn json_resp<T: serde::Serialize>(status: StatusCode, val: &T) -> Response<EdgeBody> {
    let bytes = serde_json::to_vec(val).unwrap();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(
            Full::new(Bytes::from(bytes))
                .map_err(|e| match e {})
                .boxed(),
        )
        .unwrap()
}

fn empty_resp(status: StatusCode) -> Response<EdgeBody> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap()
}

struct RawP256Pub(Vec<u8>);

impl rcgen::PublicKeyData for RawP256Pub {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

fn error_body(code: ErrorCode, msg: impl Into<String>) -> ErrorBody {
    ErrorBody {
        message: Some(msg.into()),
        ..ErrorBody::new(code)
    }
}

async fn handle_control(
    st: Arc<FakeEdgeState>,
    remote: share_proto::PublicKey,
    req: Request<hyper::body::Incoming>,
) -> Response<EdgeBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let now = tunzip_core::files::now_ms();

    if method == Method::GET && path == paths::INFO {
        let info = Info {
            v: PROTOCOL_MAJOR,
            edge: "theuth-share-edge/0.1.0-test".into(),
            domain: st.domain.clone(),
            edge_id: st.edge_key.public(),
            now_ms: now,
            min_client: "0.0.0".into(),
            admission: Admission::Invite,
            terms_url: st.terms_url.clone(),
            terms_rev: st.terms_rev.clone(),
            abuse_url: "https://tun.zip/abuse".into(),
            full: false,
        };
        return json_resp(StatusCode::OK, &info);
    }

    if method == Method::POST && path == paths::HELLO {
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let hello: Hello = serde_json::from_slice(&body).unwrap();
        let eid = EdgeIdentity {
            edge: st.edge_key.public(),
            domain: st.domain.clone(),
        };
        let d = match Delegation::verify(
            &hello.delegation,
            &remote,
            &eid,
            now,
            limits::DELEGATION_MAX_TTL_MS,
        ) {
            Ok(d) => d,
            Err(_) => {
                return json_resp(
                    StatusCode::FORBIDDEN,
                    &ErrorBody::new(ErrorCode::BadDelegation),
                );
            }
        };
        if d.mesh == d.engine {
            return json_resp(
                StatusCode::FORBIDDEN,
                &ErrorBody::new(ErrorCode::BadDelegation),
            );
        }
        let terms_ok = hello.terms_rev.as_deref() == Some(st.terms_rev.as_str());
        *st.terms_ok.lock() = terms_ok;
        let names: Vec<NameInfo> = st
            .names
            .lock()
            .values()
            .map(|(info, _)| info.clone())
            .collect();
        let welcome = Welcome {
            v: PROTOCOL_MAJOR,
            now_ms: now,
            min_client: "0.0.0".into(),
            mesh: d.mesh,
            names,
            routes: Vec::new(),
            revoked: Vec::new(),
            stop_all_ms: None,
            domain: st.domain.clone(),
            limits: WelcomeLimits {
                interstitial: InterstitialRule::Optional,
                ..WelcomeLimits::default()
            },
            terms_url: st.terms_url.clone(),
            abuse_url: "https://tun.zip/abuse".into(),
            terms_rev: st.terms_rev.clone(),
            terms_ok,
            full: false,
            retire: st.retire.clone(),
            throttled: false,
        };
        return json_resp(StatusCode::OK, &welcome);
    }

    if method == Method::GET && path == paths::EVENTS {
        let mut rx = st.sse_tx.subscribe();
        let (tx, mut mrx) = tokio::sync::mpsc::channel::<Bytes>(32);
        let _ = tx.send(Bytes::from_static(b": keepalive\n\n")).await;
        tokio::spawn(async move {
            while let Ok(ev) = rx.recv().await {
                let payload = format!("event: {}\ndata: {}\n\n", ev.name(), ev.data());
                if tx.send(Bytes::from(payload)).await.is_err() {
                    break;
                }
            }
        });
        let body_stream = futures::stream::poll_fn(move |cx| {
            mrx.poll_recv(cx)
                .map(|opt| opt.map(|b| Ok::<_, std::io::Error>(Frame::data(b))))
        });
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(StreamBody::new(body_stream).boxed())
            .unwrap();
    }

    if method == Method::PUT && path == paths::ROUTES {
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let put: RoutesPut = serde_json::from_slice(&body).unwrap();
        *st.routes.lock() = put.hosts;
        return empty_resp(StatusCode::NO_CONTENT);
    }

    if method == Method::POST && path == paths::MESH_STOP {
        st.routes.lock().clear();
        return json_resp(StatusCode::OK, &share_proto::StopAll { stop_all_ms: now });
    }

    if let Some(rest) = path.strip_prefix("/v1/names/") {
        if let Some(name) = rest.strip_suffix("/csr")
            && method == Method::POST
        {
            if !*st.terms_ok.lock() {
                return json_resp(
                    StatusCode::FORBIDDEN,
                    &error_body(ErrorCode::TermsRequired, st.terms_url.clone()),
                );
            }
            let der = req.into_body().collect().await.unwrap().to_bytes();
            let csr_info = match share_proto::check_csr(&der, name, &st.domain) {
                Ok(i) => i,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &error_body(ErrorCode::Invalid, e.to_string()),
                    );
                }
            };
            use x509_parser::prelude::FromDer as _;
            let (_, parsed_csr) =
                x509_parser::certification_request::X509CertificationRequest::from_der(&der)
                    .unwrap();
            let pub_bytes = parsed_csr
                .certification_request_info
                .subject_pki
                .subject_public_key
                .data
                .to_vec();
            let leaf_params = rcgen::CertificateParams::new(
                share_proto::expected_sans(name, &st.domain).to_vec(),
            )
            .unwrap();
            let leaf = leaf_params
                .signed_by(&RawP256Pub(pub_bytes), &st.issuer)
                .unwrap();
            let chain_pem = format!("{}\n{}", leaf.pem(), st.ca_cert_pem);
            let not_after = now + 90 * 86_400_000;
            {
                let mut map = st.names.lock();
                if let Some((info, cert)) = map.get_mut(name) {
                    info.state = NameState::Valid;
                    info.ca = Some("test-ca".into());
                    info.spki = Some(csr_info.spki);
                    info.not_after = Some(not_after);
                    *cert = Some(CertChain {
                        chain_pem,
                        not_after,
                    });
                }
            }
            let tx = st.sse_tx.clone();
            let n = name.to_owned();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = tx.send(Event::Cert(share_proto::events::CertEvent { name: n }));
            });
            return json_resp(
                StatusCode::ACCEPTED,
                &CertPending {
                    eta_s: 1,
                    queue_pos: Some(1),
                },
            );
        }

        if let Some(name) = rest.strip_suffix("/cert")
            && method == Method::GET
        {
            let chain = st.names.lock().get(name).and_then(|(_, c)| c.clone());
            return match chain {
                Some(c) => json_resp(StatusCode::OK, &c),
                None => json_resp(StatusCode::NOT_FOUND, &ErrorBody::new(ErrorCode::Unknown)),
            };
        }

        if !rest.contains('/') {
            let name = rest;
            if method == Method::GET {
                let taken = st.names.lock().contains_key(name);
                return json_resp(
                    StatusCode::OK,
                    &NameAvailability {
                        available: !taken,
                        reason: taken.then(|| "taken".into()),
                        reclaim_after_ms: None,
                    },
                );
            }
            if method == Method::PUT {
                if !*st.terms_ok.lock() {
                    return json_resp(
                        StatusCode::FORBIDDEN,
                        &error_body(ErrorCode::TermsRequired, st.terms_url.clone()),
                    );
                }
                let mut map = st.names.lock();
                map.entry(name.to_owned()).or_insert_with(|| {
                    (
                        NameInfo {
                            name: name.to_owned(),
                            kind: NameKind::Reserved,
                            state: NameState::Allocated,
                            ca: None,
                            spki: None,
                            not_after: None,
                            queue: None,
                            transfer_to: None,
                            transfer_until_ms: None,
                        },
                        None,
                    )
                });
                return json_resp(
                    StatusCode::OK,
                    &NameGranted {
                        name: name.to_owned(),
                    },
                );
            }
        }
    }

    json_resp(StatusCode::NOT_FOUND, &ErrorBody::new(ErrorCode::Unknown))
}

async fn send_visitor_https_get(
    edge_conn: &iroh::endpoint::Connection,
    ca_cert_der: CertificateDer<'static>,
    sni: &str,
    visitor_ip: [u8; 4],
    path: &str,
) -> String {
    let (mut send, recv) = edge_conn.open_bi().await.unwrap();
    let addrs: ppp::v2::Addresses = IPv4::new(visitor_ip, [127, 0, 0, 1], 54321, 443).into();
    let preamble = Builder::with_addresses(Version::Two | Command::Proxy, Protocol::Stream, addrs)
        .write_tlv(TLV_AUTHORITY, sni.as_bytes())
        .unwrap()
        .write_tlv(TLV_CONN_ID, &conn_id_bytes(7))
        .unwrap()
        .build()
        .unwrap();
    send.write_all(&preamble).await.unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert_der).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));

    let stream = tokio::io::join(recv, send);
    let server_name = ServerName::try_from(sni.to_owned()).unwrap();
    let mut tls = connector.connect(server_name, stream).await.unwrap();

    let req = format!("GET {path} HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn e2e_reserve_cert_share_https_get_and_stop() {
    // 1. Start local axum upstream server.
    let app = Router::new().route(
        "/hello",
        get(|headers: HeaderMap| async move {
            let xff = headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("missing");
            let host = headers
                .get("host")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("missing");
            format!("hello from axum|xff={xff}|host={host}")
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let axum_port = listener.local_addr().unwrap().port();
    let axum_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 2. Start in-process fake blind edge over real local iroh QUIC.
    let edge = FakeEdge::start(SecretKey::generate(), None).await;

    // 3. Configure TunzipCore against the fake edge.
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("config.yaml");
    let data_dir = tmp.path().join("data");
    let cfg = Config {
        edge: edge.ticket.to_string(),
        data_dir: data_dir.clone(),
        interstitial: false,
        ..Config::default()
    };
    cfg.save(&cfg_path).unwrap();

    let core = TunzipCore::with_options(
        cfg,
        Some(cfg_path.clone()),
        CoreOptions {
            port_guard: Some(PortGuard {
                own: Arc::new(NoOwnPorts),
                process: Arc::new(AllowExternalPorts),
            }),
            attach_timeout: Duration::from_secs(10),
            cert_timeout: Duration::from_secs(10),
            ..CoreOptions::default()
        },
    )
    .unwrap();

    // 4. Verify terms_required enforcement before acceptance.
    let terms = core.terms().await.unwrap();
    assert!(!terms.accepted);
    assert_eq!(terms.terms_rev, "2026-11-01");

    let err = core
        .name_reserve("demo", ProgressSink::noop())
        .await
        .unwrap_err();
    assert_eq!(err.error_code(), Some(ErrorCode::TermsRequired));

    // Accept terms and verify persistence in config.yaml + re-hello.
    let accepted = core
        .accept_terms(&terms.edge_id, &terms.terms_rev)
        .await
        .unwrap();
    assert!(accepted.accepted);
    let reloaded_cfg = Config::load(Some(&cfg_path)).unwrap();
    assert_eq!(
        reloaded_cfg
            .accepted_terms
            .get(&terms.edge_id)
            .map(String::as_str),
        Some("2026-11-01")
    );

    // 5. Reserve "demo" → CSR → 202 → SSE cert → GET /cert → install.
    let (sink, mut prog_rx) = ProgressSink::channel();
    let reserved = core.name_reserve("demo", sink).await.unwrap();
    assert_eq!(reserved.name, "demo");
    assert_eq!(reserved.fqdn, "demo.tun.zip");
    assert_eq!(reserved.cert_state, tunzip_core::CertState::Valid);
    assert!(prog_rx.try_recv().is_ok());

    // 6. Start share exposing the local axum server at app.demo.tun.zip.
    let share = core
        .share_start(
            ShareSpec {
                target: ShareTarget::Port(axum_port),
                name: Some("demo".into()),
                sub: Some("app".into()),
                path_prefix: None,
                expires: None,
                password: false,
                interstitial: Some(false),
            },
            ProgressSink::noop(),
        )
        .await
        .unwrap();
    assert_eq!(share.url, "https://app.demo.tun.zip/");
    assert_eq!(
        edge.state.routes.lock().clone(),
        vec!["app.demo.tun.zip".to_owned()]
    );

    // 7. Fake edge opens a visitor bi-stream (PROXY v2 + real TLS ClientHello) → reaches axum!
    let edge_conn = edge.state.active_conn.lock().clone().unwrap();
    let resp = send_visitor_https_get(
        &edge_conn,
        edge.state.ca_cert_der.clone(),
        "app.demo.tun.zip",
        [198, 51, 100, 42],
        "/hello",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "unexpected response: {resp}"
    );
    assert!(
        resp.contains(&format!(
            "hello from axum|xff=198.51.100.42|host=localhost:{axum_port}"
        )),
        "body mismatch: {resp}"
    );

    // 8. Stop share → route removed on fake edge → subsequent visitor request gets 421.
    let stopped = core.share_stop(Target::Id(share.id)).await.unwrap();
    assert_eq!(stopped.len(), 1);
    assert!(edge.state.routes.lock().is_empty());

    let resp_after = send_visitor_https_get(
        &edge_conn,
        edge.state.ca_cert_der.clone(),
        "app.demo.tun.zip",
        [198, 51, 100, 42],
        "/hello",
    )
    .await;
    assert!(
        resp_after.starts_with("HTTP/1.1 421"),
        "expected 421 after stop, got: {resp_after}"
    );

    core.shutdown().await;
    edge.shutdown().await;
    axum_task.abort();
}

#[tokio::test]
async fn e2e_standby_failover_and_welcome_retire_pin_update() {
    let dead_live_key = SecretKey::generate();
    let standby_key = SecretKey::generate();

    // Sign a Retire notice from standby retiring the dead live key.
    let retire = share_proto::Retire {
        v: share_proto::Retire::VERSION,
        edge: standby_key.public(),
        retired: dead_live_key.public(),
        issued_ms: tunzip_core::files::now_ms(),
    }
    .sign(&standby_key)
    .unwrap();

    // Only the standby edge is running; the primary key is unreachable.
    let standby_edge = FakeEdge::start(standby_key.clone(), Some(retire)).await;

    // Build an unreachable primary ticket pointing to a closed loopback UDP port.
    let dead_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_sock.local_addr().unwrap();
    drop(dead_sock);
    let dead_ticket = ShareEdgeTicket {
        addr: share_proto::EndpointAddr::new(dead_live_key.public()).with_ip_addr(dead_addr),
        invite: None,
    };

    // Use a fast-fail custom dialer that rejects the dead primary immediately and delegates
    // the standby to real IrohDialer.
    struct FailPrimaryDialer {
        dead: share_proto::PublicKey,
        real: tunzip_core::edge::IrohDialer,
    }
    #[async_trait::async_trait]
    impl tunzip_core::edge::EdgeDialer for FailPrimaryDialer {
        async fn dial(
            &self,
            addr: share_proto::EndpointAddr,
            alpns: &[&[u8]],
        ) -> anyhow::Result<Arc<dyn tunzip_core::edge::EdgeConn>> {
            if addr.id == self.dead {
                anyhow::bail!("simulated unreachable live edge");
            }
            self.real.dial(addr, alpns).await
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let id = tunzip_core::Identity::load_or_create(&data_dir).unwrap();

    // Pre-seed state.json with [dead_live, standby] pins and configure the standby ticket as edge?
    // Actually we need Client to know both tickets; let's test Client directly via edge::Client
    // OR seed state.json with pins where tickets = [dead_ticket, standby_edge.ticket].
    let tickets = vec![dead_ticket.clone(), standby_edge.ticket.clone()];
    let pins = Arc::new(Mutex::new(share_proto::EdgePins::new(
        dead_live_key.public(),
        Some(standby_key.public()),
    )));
    let dialer = Arc::new(FailPrimaryDialer {
        dead: dead_live_key.public(),
        real: tunzip_core::edge::IrohDialer::new(id.engine_key.clone(), &tickets),
    });

    let updated_pins = Arc::new(Mutex::new(None::<share_proto::EdgePins>));
    let attached_notify = Arc::new(tokio::sync::Notify::new());

    struct TestAtt {
        data_dir: std::path::PathBuf,
        updated_pins: Arc<Mutex<Option<share_proto::EdgePins>>>,
        attached_notify: Arc<tokio::sync::Notify>,
        last_state: Mutex<EdgeState>,
    }
    #[async_trait::async_trait]
    impl tunzip_core::edge::Attachment for TestAtt {
        async fn routes(&self) -> RoutesPut {
            RoutesPut::default()
        }
        async fn welcome(
            &self,
            _control: &tunzip_core::edge::Control,
            _info: &Info,
            _welcome: &Welcome,
            _standby: bool,
        ) {
        }
        async fn pins_updated(&self, pins: share_proto::EdgePins) {
            let st = LocalState {
                pins: Some(pins.clone()),
                ..LocalState::default()
            };
            st.save(&self.data_dir).unwrap();
            *self.updated_pins.lock() = Some(pins);
        }
        async fn event(&self, _control: &tunzip_core::edge::Control, _event: Event) {}
        fn visitor(&self, _stream: tunzip_core::edge::Stream) {}
        fn lost(&self) {}
        fn state(&self, state: EdgeState, _detail: Option<String>) {
            *self.last_state.lock() = state;
            if state == EdgeState::Attached {
                self.attached_notify.notify_waiters();
            }
        }
    }

    let att = Arc::new(TestAtt {
        data_dir: data_dir.clone(),
        updated_pins: updated_pins.clone(),
        attached_notify: attached_notify.clone(),
        last_state: Mutex::new(EdgeState::Disconnected),
    });

    let (terms_tx, terms_rx) = tokio::sync::watch::channel(None);
    let (need_tx, need_rx) = tokio::sync::watch::channel(true);
    let engine_id = id.engine_id();
    let client = tunzip_core::edge::Client {
        dialer,
        delegation: Arc::new(tunzip_core::edge::SelfHolder {
            mesh_key: id.mesh_key,
            engine: engine_id,
        }),
        tickets,
        pins: pins.clone(),
        terms_rev: terms_rx,
        attachment: att.clone(),
        timing: Timing {
            backoff: |_| Duration::from_millis(50),
            standby_after: Duration::from_millis(120),
            ..Timing::default()
        },
    };

    let task = tokio::spawn(client.run(need_rx));
    tokio::time::timeout(Duration::from_secs(10), attached_notify.notified())
        .await
        .expect("timed out waiting for standby failover + retire promotion");

    // Verify standby promoted to live and persisted to state.json!
    let persisted = LocalState::load(&data_dir).unwrap();
    let p = persisted.pins.expect("pins persisted to state.json");
    assert_eq!(p.live, standby_key.public());
    assert_eq!(p.standby, None);
    assert_eq!(p.retired, vec![dead_live_key.public()]);
    assert_eq!(*att.last_state.lock(), EdgeState::Attached);

    let _ = need_tx.send(false);
    drop(terms_tx);
    task.abort();
    standby_edge.shutdown().await;
}
