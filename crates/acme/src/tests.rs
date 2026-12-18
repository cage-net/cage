use super::*;
use crate::http01::handle_http_request;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use outbound::{BoxStream, Connecting, Exit, Outbound, Target};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use tempfile::tempdir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{self, RootCertStore},
};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer;

#[test]
fn host_validation_accepts_public_hosts_and_rejects_private_ips() {
    assert_eq!(
        HostId::parse("Example.COM.").unwrap(),
        HostId::Dns("example.com".into())
    );
    assert_eq!(
        HostId::parse("198.51.100.10").unwrap(),
        HostId::Ip("198.51.100.10".parse().unwrap())
    );
    assert_eq!(
        HostId::parse("[2001:db8::1]").unwrap(),
        HostId::Ip("2001:db8::1".parse().unwrap())
    );
    assert_eq!(
        HostId::parse("2001:db8::1").unwrap(),
        HostId::Ip("2001:db8::1".parse().unwrap())
    );

    for invalid in [
        "",
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.1.1",
        "100.64.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:192.0.2.1",
        "localhost",
        "bad:host",
        "bad host.com",
    ] {
        assert!(HostId::parse(invalid).is_err(), "should reject host '{invalid}'");
    }

    let wildcard = HostId::parse("*.example.com").unwrap();
    assert!(wildcard.is_wildcard());

    let dir = tempdir().unwrap();
    let cfg = ManagerConfig::new(
        dir.path().to_path_buf(),
        vec![OrderSpec {
            account_ref: None,
            id: "wild".into(),
            directory_url: "letsencrypt".into(),
            email: None,
            eab: None,
            profile: None,
            hosts: vec![wildcard],
            challenge: ChallengeSpec::Http01 {
                listen: vec!["127.0.0.1:80".parse().unwrap()],
                mode: Http01Mode::OnDemand,
                redirect_to_https: false,
                webroot: None,
            },
            renew_before_days: None,
            exit: Exit::default(),
        }],
    );
    let err = match Manager::new(cfg) {
        Ok(_) => panic!("HTTP-01 must reject wildcard certificates"),
        Err(error) => error,
    };
    assert!(err.contains("DNS-01"), "unexpected error message: {err}");
}

#[test]
fn renewal_window_supports_domain_and_shortlived_ip_certs() {
    // 90-day domain certificate: defaults to renewing with 1/3 remaining (day 60).
    let nb = 1_700_000_000i64;
    let na_90d = nb + 90 * 86_400;
    assert_eq!(schedule::renew_at_unix(nb, na_90d, None), nb + 60 * 86_400);
    assert!(!schedule::should_renew(nb, na_90d, nb + 59 * 86_400, None));
    assert!(schedule::should_renew(nb, na_90d, nb + 60 * 86_400, None));

    // 160-hour (~6.67-day) short-lived IP certificate: defaults to renewing with 1/3 remaining; even renewBeforeDays=30 is clamped to 2/3.
    let na_160h = nb + 160 * 3600;
    let default_ip_renew = schedule::renew_at_unix(nb, na_160h, None);
    assert!(default_ip_renew > nb && default_ip_renew < na_160h);

    let clamped = schedule::renew_at_unix(nb, na_160h, Some(30));
    let expected_clamped = na_160h - (160 * 3600 * 2 / 3);
    assert_eq!(clamped, expected_clamped);
    assert!(!schedule::should_renew(nb, na_160h, nb + 100, Some(30)));
}

#[test]
fn http01_handler_serves_challenges_and_safe_redirects() {
    let mut tokens = HashMap::new();
    tokens.insert("tok_ABC-123".to_owned(), "tok_ABC-123.thumb".to_owned());
    let mut allowed = HashSet::new();
    allowed.insert("example.com".to_owned());
    allowed.insert("2001:db8::1".to_owned());

    // 1. Valid HTTP-01 GET / HEAD challenge requests
    let req = Request::builder()
        .method("GET")
        .uri("/.well-known/acme-challenge/tok_ABC-123")
        .header(header::HOST, "unknown.test")
        .body(())
        .unwrap();
    let resp = handle_http_request(req, &tokens, &allowed, true);
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    assert_eq!(
        resp.into_body()
            .collect()
            .now_or_never()
            .unwrap()
            .unwrap()
            .to_bytes(),
        Bytes::from_static(b"tok_ABC-123.thumb")
    );

    let req_head = Request::builder()
        .method("HEAD")
        .uri("/.well-known/acme-challenge/tok_ABC-123")
        .body(())
        .unwrap();
    let resp_head = handle_http_request(req_head, &tokens, &allowed, true);
    assert_eq!(resp_head.status(), StatusCode::OK);

    // 2. Illegal path-traversal token returns 404
    let req_trav = Request::builder()
        .method("GET")
        .uri("/.well-known/acme-challenge/../../etc/passwd")
        .body(())
        .unwrap();
    assert_eq!(
        handle_http_request(req_trav, &tokens, &allowed, true).status(),
        StatusCode::NOT_FOUND
    );

    // 3. Allowlisted domain redirects 301 to HTTPS (preserving path and query string)
    let req_redir = Request::builder()
        .method("GET")
        .uri("/hello?a=1&b=2")
        .header(header::HOST, "Example.COM.:80")
        .body(())
        .unwrap();
    let resp_redir = handle_http_request(req_redir, &tokens, &allowed, true);
    assert_eq!(resp_redir.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        resp_redir
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("https://example.com/hello?a=1&b=2")
    );

    // 4. Allowlisted IPv6 address redirects with brackets
    let req_v6 = Request::builder()
        .method("GET")
        .uri("/v6")
        .header(header::HOST, "[2001:db8::1]:80")
        .body(())
        .unwrap();
    let resp_v6 = handle_http_request(req_v6, &tokens, &allowed, true);
    assert_eq!(resp_v6.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        resp_v6
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("https://[2001:db8::1]/v6")
    );

    // 5. Unauthorized Host does not open-redirect
    let req_evil = Request::builder()
        .method("GET")
        .uri("/phish")
        .header(header::HOST, "evil.example")
        .body(())
        .unwrap();
    assert_eq!(
        handle_http_request(req_evil, &tokens, &allowed, true).status(),
        StatusCode::NOT_FOUND
    );

    // 6. Non-challenge requests return 404 when redirectToHttps = false
    let req_plain = Request::builder()
        .method("GET")
        .uri("/")
        .header(header::HOST, "example.com")
        .body(())
        .unwrap();
    assert_eq!(
        handle_http_request(req_plain, &tokens, &allowed, false).status(),
        StatusCode::NOT_FOUND
    );
}

trait FutureNowExt: std::future::Future + Sized {
    fn now_or_never(self) -> Option<Self::Output> {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut pinned = std::pin::pin!(self);
        match pinned.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(val) => Some(val),
            std::task::Poll::Pending => None,
        }
    }
}
impl<T: std::future::Future + Sized> FutureNowExt for T {}

struct MockAcmeOutbound {
    addr: SocketAddr,
}

impl Outbound for MockAcmeOutbound {
    fn connect_tcp<'a>(&'a self, _target: &'a Target, _exit: Exit) -> Connecting<'a> {
        let addr = self.addr;
        Box::pin(async move {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(outbound::Error::Connect)?;
            Ok(Box::new(stream) as BoxStream)
        })
    }
}

struct MockOrder {
    hosts: Vec<HostId>,
    status: String,
    token: String,
    key_auth_expected: Option<String>,
    cert_pem: Option<Vec<u8>>,
}

struct MockCaState {
    base_url: String,
    http01_port: Mutex<u16>,
    fail_challenges: AtomicBool,
    directory_calls: AtomicUsize,
    account_calls: AtomicUsize,
    persist_txt: Option<Mutex<Vec<String>>>,
    issued_serial: AtomicUsize,
    expected_eab_kid: Option<String>,
    expected_eab_hmac: Option<String>,
    thumbprints: Mutex<HashMap<String, String>>,
    last_order_profiles: Mutex<Vec<Option<String>>>,
    orders: Mutex<HashMap<String, MockOrder>>,
    issuer_pem: String,
    ca_issuer: Issuer<'static, KeyPair>,
}

struct MockAcmeServer {
    addr: SocketAddr,
    ca_cert_der: Vec<u8>,
    state: Arc<MockCaState>,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl MockAcmeServer {
    async fn start(
        expected_eab_kid: Option<&str>,
        expected_eab_hmac: Option<&str>,
    ) -> Self {
        Self::start_with_persistent_dns(expected_eab_kid, expected_eab_hmac, false).await
    }

    async fn start_with_persistent_dns(
        expected_eab_kid: Option<&str>,
        expected_eab_hmac: Option<&str>,
        enable_persistent_dns: bool,
    ) -> Self {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Cage Mock ACME Root");
        ca_params.distinguished_name = dn;
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_key);
        let issuer_pem = ca_cert.pem();
        let ca_cert_der = ca_cert.der().to_vec();

        let dns_name = if enable_persistent_dns {
            "dv.acme-v02.api.pki.goog"
        } else {
            "acme.test"
        };
        let mut srv_params = CertificateParams::new(vec![dns_name.to_owned()]).unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_key = KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![srv_cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(
                srv_key.serialize_der(),
            )),
        )
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = if enable_persistent_dns {
            format!("https://{dns_name}")
        } else {
            format!("https://{dns_name}:{}", addr.port())
        };

        let state = Arc::new(MockCaState {
            base_url,
            http01_port: Mutex::new(0),
            fail_challenges: AtomicBool::new(false),
            directory_calls: AtomicUsize::new(0),
            account_calls: AtomicUsize::new(0),
            persist_txt: enable_persistent_dns.then(|| Mutex::new(Vec::new())),
            issued_serial: AtomicUsize::new(1),
            expected_eab_kid: expected_eab_kid.map(str::to_owned),
            expected_eab_hmac: expected_eab_hmac.map(str::to_owned),
            thumbprints: Mutex::new(HashMap::new()),
            last_order_profiles: Mutex::new(Vec::new()),
            orders: Mutex::new(HashMap::new()),
            issuer_pem,
            ca_issuer,
        });

        let (stop_tx, mut stop_rx) = oneshot::channel();
        let srv_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let acceptor = acceptor.clone();
                        let state = srv_state.clone();
                        tokio::spawn(async move {
                            let Ok(tls_stream) = acceptor.accept(stream).await else {
                                return;
                            };
                            let service = service_fn(move |req| {
                                let state = state.clone();
                                async move { Ok::<_, std::convert::Infallible>(handle_mock_acme(req, state).await) }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .keep_alive(false)
                                .serve_connection(TokioIo::new(tls_stream), service)
                                .await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            ca_cert_der,
            state,
            stop_tx: Some(stop_tx),
        }
    }

    fn client_tls_config(&self) -> Arc<rustls::ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                self.ca_cert_der.clone(),
            ))
            .unwrap();
        let mut cfg = rustls::ClientConfig::builder_with_provider(tls::default_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }
}

impl Drop for MockAcmeServer {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_mock_acme(req: Request<Incoming>, state: Arc<MockCaState>) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    let body_bytes = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();

    let nonce = format!("nonce-{}", state.issued_serial.fetch_add(1, Ordering::Relaxed));
    let json_resp = |status: StatusCode, location: Option<String>, val: serde_json::Value| {
        let mut builder = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .header("Replay-Nonce", &nonce)
            .header(header::CONNECTION, "close");
        if let Some(loc) = location {
            builder = builder.header(header::LOCATION, loc);
        }
        builder
            .body(Full::new(Bytes::from(serde_json::to_vec(&val).unwrap())))
            .unwrap()
    };

    if method == http::Method::GET && path == "/directory" {
        state.directory_calls.fetch_add(1, Ordering::Relaxed);
        return json_resp(
            StatusCode::OK,
            None,
            serde_json::json!({
                "newNonce": format!("{}/new-nonce", state.base_url),
                "newAccount": format!("{}/new-account", state.base_url),
                "newOrder": format!("{}/new-order", state.base_url),
                "meta": {
                    "profiles": {
                        "classic": "Default 90d cert",
                        "shortlived": "Short-lived 6d IP/domain cert"
                    }
                }
            }),
        );
    }

    if path == "/new-nonce" {
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header("Replay-Nonce", &nonce)
            .header(header::CONNECTION, "close")
            .body(Full::new(Bytes::new()))
            .unwrap();
    }

    // Parse the JWS payload and protected header.
    let envelope: serde_json::Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => {
            return json_resp(
                StatusCode::BAD_REQUEST,
                None,
                serde_json::json!({ "type": "malformed", "detail": "invalid jws" }),
            );
        }
    };
    let protected_bytes = URL_SAFE_NO_PAD
        .decode(envelope["protected"].as_str().unwrap_or_default())
        .unwrap_or_default();
    let protected: serde_json::Value =
        serde_json::from_slice(&protected_bytes).unwrap_or_default();
    let payload_str = envelope["payload"].as_str().unwrap_or_default();
    let payload: serde_json::Value = if payload_str.is_empty() {
        serde_json::Value::Null
    } else {
        let bytes = URL_SAFE_NO_PAD.decode(payload_str).unwrap_or_default();
        serde_json::from_slice(&bytes).unwrap_or_default()
    };

    if path == "/new-account" {
        state.account_calls.fetch_add(1, Ordering::Relaxed);
        let jwk = &protected["jwk"];
        assert_eq!(protected["alg"], "ES384");
        assert_eq!(jwk["crv"], "P-384");
        let mut point = vec![0x04];
        for coordinate in ["x", "y"] {
            let bytes = URL_SAFE_NO_PAD
                .decode(jwk[coordinate].as_str().unwrap())
                .unwrap();
            assert_eq!(bytes.len(), 48);
            point.extend(bytes);
        }
        let signed = format!("{}.{payload_str}", envelope["protected"].as_str().unwrap());
        let signature = URL_SAFE_NO_PAD
            .decode(envelope["signature"].as_str().unwrap())
            .unwrap();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P384_SHA384_FIXED, point)
            .verify(signed.as_bytes(), &signature)
            .unwrap();
        let canonical = format!(
            r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
            jwk["crv"].as_str().unwrap_or_default(),
            jwk["kty"].as_str().unwrap_or_default(),
            jwk["x"].as_str().unwrap_or_default(),
            jwk["y"].as_str().unwrap_or_default(),
        );
        let thumb = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
        let acc_num = state.issued_serial.fetch_add(1, Ordering::Relaxed);
        let account_url = format!("{}/account/{acc_num}", state.base_url);
        state.thumbprints.lock().unwrap().insert(account_url.clone(), thumb);

        if let (Some(exp_kid), Some(_)) = (&state.expected_eab_kid, &state.expected_eab_hmac) {
            let eab_prot_b64 = payload["externalAccountBinding"]["protected"]
                .as_str()
                .unwrap_or_default();
            let eab_prot: serde_json::Value = URL_SAFE_NO_PAD
                .decode(eab_prot_b64)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            if eab_prot["kid"].as_str() != Some(exp_kid.as_str()) {
                return json_resp(
                    StatusCode::FORBIDDEN,
                    None,
                    serde_json::json!({ "type": "unauthorized", "detail": "bad eab kid" }),
                );
            }
        }
        return json_resp(
            StatusCode::CREATED,
            Some(account_url),
            serde_json::json!({ "status": "valid" }),
        );
    }

    if path == "/new-order" {
        if state.persist_txt.is_some() && !state.thumbprints.lock().unwrap()
            .contains_key(protected["kid"].as_str().unwrap_or_default())
        {
            return json_resp(
                StatusCode::BAD_REQUEST,
                None,
                serde_json::json!({"type":"urn:ietf:params:acme:error:accountDoesNotExist"}),
            );
        }
        let id = format!("ord-{}", state.issued_serial.fetch_add(1, Ordering::Relaxed));
        let profile = payload["profile"].as_str().map(str::to_owned);
        state.last_order_profiles.lock().unwrap().push(profile.clone());

        let mut hosts = Vec::new();
        for item in payload["identifiers"].as_array().into_iter().flatten() {
            let kind = item["type"].as_str().unwrap_or_default();
            let val = item["value"].as_str().unwrap_or_default();
            match kind {
                "dns" => hosts.push(HostId::Dns(val.to_owned())),
                "ip" => hosts.push(HostId::Ip(val.parse().unwrap())),
                _ => {}
            }
        }
        let token = format!("tok-{id}");
        let kid = protected["kid"].as_str().unwrap_or_default();
        let thumb = state
            .thumbprints
            .lock()
            .unwrap()
            .get(kid)
            .cloned()
            .unwrap_or_default();
        let expected_auth = format!("{token}.{thumb}");
        state.orders.lock().unwrap().insert(
            id.clone(),
            MockOrder {
                hosts,
                status: "pending".into(),
                token,
                key_auth_expected: Some(expected_auth),
                cert_pem: None,
            },
        );
        return json_resp(
            StatusCode::CREATED,
            Some(format!("{}/order/{id}", state.base_url)),
            serde_json::json!({
                "status": "pending",
                "authorizations": [format!("{}/authz/{id}", state.base_url)],
                "finalize": format!("{}/finalize/{id}", state.base_url),
            }),
        );
    }

    if let Some(id) = path.strip_prefix("/authz/") {
        let guard = state.orders.lock().unwrap();
        let order = guard.get(id).unwrap();
        let status = if order.status == "pending" { "pending" } else { "valid" };
        let (identifier, wildcard) = match &order.hosts[0] {
            HostId::Dns(d) => {
                let base = d.strip_prefix("*.");
                (serde_json::json!({"type":"dns","value":base.unwrap_or(d)}), base.is_some())
            }
            HostId::Ip(ip) => (serde_json::json!({"type":"ip","value":ip.to_string()}), false),
        };
        let challenge = if state.persist_txt.is_some() {
            serde_json::json!({
                "type": "dns-persist-01",
                "url": format!("{}/chall/{id}", state.base_url),
                "status": status,
                "accounturi": protected["kid"],
                "issuer-domain-names": ["pki.goog"]
            })
        } else {
            serde_json::json!({
                "type": "http-01",
                "url": format!("{}/chall/{id}", state.base_url),
                "token": order.token,
                "status": status,
            })
        };
        return json_resp(
            StatusCode::OK,
            None,
            serde_json::json!({
                "status": status,
                "identifier": identifier,
                "wildcard": wildcard,
                "challenges": [challenge]
            }),
        );
    }

    if let Some(id) = path.strip_prefix("/chall/") {
        if state.fail_challenges.load(Ordering::Relaxed) {
            return json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
                serde_json::json!({ "type": "serverInternal", "detail": "mock challenge validation error" }),
            );
        }
        if let Some(records) = &state.persist_txt {
            let mut orders = state.orders.lock().unwrap();
            let order = orders.get_mut(id).unwrap();
            let host = order.hosts[0].to_string();
            let base = host.strip_prefix("*.").unwrap_or(&host);
            let account = protected["kid"].as_str().unwrap_or_default();
            let expected_owner = format!("_validation-persist.{base}.");
            let authorized = records.lock().unwrap().iter().any(|record| {
                record.starts_with(&expected_owner)
                    && record.contains(&format!("accounturi={account}; policy=wildcard"))
            });
            if payload != serde_json::json!({}) || !authorized {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    None,
                    serde_json::json!({"type":"incorrectResponse","detail":"missing persistent TXT"}),
                );
            }
            order.status = "ready".into();
            return json_resp(StatusCode::OK, None, serde_json::json!({"status":"valid"}));
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let (token, expected, port) = loop {
            let port = *state.http01_port.lock().unwrap();
            if port != 0 || tokio::time::Instant::now() >= deadline {
                let guard = state.orders.lock().unwrap();
                let order = guard.get(id).unwrap();
                break (
                    order.token.clone(),
                    order.key_auth_expected.clone().unwrap(),
                    port,
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        // Connect over real TCP to the local HTTP-01 server to verify the challenge response.
        let ok = verify_http01_challenge(port, &token, &expected).await;
        if !ok {
            return json_resp(
                StatusCode::BAD_REQUEST,
                None,
                serde_json::json!({ "type": "connection", "detail": "http-01 validation failed" }),
            );
        }
        let mut guard = state.orders.lock().unwrap();
        if let Some(order) = guard.get_mut(id) {
            order.status = "ready".into();
        }
        return json_resp(
            StatusCode::OK,
            None,
            serde_json::json!({
                "type": "http-01",
                "url": format!("{}/chall/{id}", state.base_url),
                "token": token,
                "status": "valid",
            }),
        );
    }

    if let Some(id) = path.strip_prefix("/order/") {
        let guard = state.orders.lock().unwrap();
        let order = guard.get(id).unwrap();
        let mut body = serde_json::json!({
            "status": order.status,
            "authorizations": [format!("{}/authz/{id}", state.base_url)],
            "finalize": format!("{}/finalize/{id}", state.base_url),
        });
        if order.cert_pem.is_some() {
            body["certificate"] = serde_json::Value::String(format!("{}/cert/{id}", state.base_url));
        }
        return json_resp(StatusCode::OK, None, body);
    }

    if let Some(id) = path.strip_prefix("/finalize/") {
        let csr_b64 = payload["csr"].as_str().unwrap_or_default();
        let csr_der = URL_SAFE_NO_PAD.decode(csr_b64).unwrap();
        let (_, csr) = X509CertificationRequest::from_der(&csr_der).expect("valid PKCS#10 CSR");
        let algorithm = &csr.certification_request_info.subject_pki.algorithm;
        let curve = algorithm.parameters.as_ref().unwrap().as_oid().unwrap();
        assert_eq!(curve.to_id_string(), "1.3.132.0.34"); // secp384r1
        if csr
            .certification_request_info
            .subject
            .iter_common_name()
            .any(|cn| {
                cn.as_str()
                    .map(|s| s.parse::<std::net::IpAddr>().is_ok())
                    .unwrap_or(false)
            })
        {
            return json_resp(
                StatusCode::BAD_REQUEST,
                None,
                serde_json::json!({
                    "type": "urn:ietf:params:acme:error:badCSR",
                    "detail": "CSR contains IP address in Common Name"
                }),
            );
        }

        let csr_der_ref =
            rustls::pki_types::CertificateSigningRequestDer::from(csr_der.as_slice());
        let csr_params = rcgen::CertificateSigningRequestParams::from_der(&csr_der_ref).unwrap();
        let mut cert_params = csr_params.params;
        let now = time::OffsetDateTime::now_utc();
        cert_params.not_before = now - time::Duration::minutes(5);
        // Simulate 6-day validity for IP certificates and 90-day validity for domain certificates.
        let mut guard = state.orders.lock().unwrap();
        let order = guard.get_mut(id).unwrap();
        let is_ip = order.hosts.iter().any(|h| matches!(h, HostId::Ip(_)));
        cert_params.not_after = now + if is_ip {
            time::Duration::hours(160)
        } else {
            time::Duration::days(90)
        };
        cert_params.subject_alt_names = order
            .hosts
            .iter()
            .map(|host| match host {
                HostId::Dns(d) => SanType::DnsName(d.clone().try_into().unwrap()),
                HostId::Ip(ip) => SanType::IpAddress(*ip),
            })
            .collect();
        let leaf = cert_params
            .signed_by(&csr_params.public_key, &state.ca_issuer)
            .unwrap();
        let chain = format!("{}{}", leaf.pem(), state.issuer_pem);
        order.cert_pem = Some(chain.into_bytes());
        order.status = "valid".into();

        return json_resp(
            StatusCode::OK,
            None,
            serde_json::json!({
                "status": "valid",
                "authorizations": [format!("{}/authz/{id}", state.base_url)],
                "finalize": format!("{}/finalize/{id}", state.base_url),
                "certificate": format!("{}/cert/{id}", state.base_url),
            }),
        );
    }

    if let Some(id) = path.strip_prefix("/cert/") {
        let guard = state.orders.lock().unwrap();
        let chain = guard.get(id).unwrap().cert_pem.clone().unwrap();
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/pem-certificate-chain")
            .header("Replay-Nonce", &nonce)
            .header(header::CONNECTION, "close")
            .body(Full::new(Bytes::from(chain)))
            .unwrap();
    }

    json_resp(
        StatusCode::NOT_FOUND,
        None,
        serde_json::json!({ "type": "notFound", "detail": path }),
    )
}

async fn verify_http01_challenge(port: u16, token: &str, expected: &str) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await else {
        return false;
    };
    let req = format!(
        "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let mut raw = Vec::new();
    if stream.read_to_end(&mut raw).await.is_err() {
        return false;
    }
    let text = String::from_utf8_lossy(&raw);
    let Some((_, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    text.starts_with("HTTP/1.1 200") && body == expected
}

async fn send_raw_http(port: u16, request: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream.write_all(request.as_bytes()).await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[tokio::test]
async fn dns_persist_prepares_and_renews_with_a_saved_account_and_no_token() {
    let mock = MockAcmeServer::start_with_persistent_dns(Some("gts-key"), Some("c2VjcmV0"), true).await;
    let transport = Arc::new(MockAcmeOutbound { addr: mock.addr });
    let tls = mock.client_tls_config();
    let storage = tempdir().unwrap();
    let hosts = vec![
        HostId::parse("*.proxy.example.com").unwrap(),
        HostId::parse("proxy.example.com").unwrap(),
    ];
    let mut options = ClientOptions {
        account_ref: Some("google".into()),
        directory_url: "google".into(),
        email: None,
        eab: None,
        profile: None,
        challenge_kind: ChallengeKind::DnsPersist01,
        exit: Exit::default(),
    };
    let runtime = AcmeClient::with_transport(options.clone(), transport.clone(), tls.clone());
    let Err(error) = runtime.issue(storage.path(), &hosts, None).await else {
        panic!("issuance accepted an uninitialized account");
    };
    assert!(error.contains("not initialized"), "{error}");
    assert_eq!(mock.state.directory_calls.load(Ordering::Relaxed), 0);

    options.eab = Some(EabCredentials { kid: "gts-key".into(), hmac_key: "c2VjcmV0".into() });
    let prep = AcmeClient::with_transport(options, transport.clone(), tls.clone());
    let records = prep.prepare_dns_persist(storage.path(), &hosts).await.unwrap();
    let account = mock.state.thumbprints.lock().unwrap().keys().next().unwrap().clone();
    assert_eq!(records, vec![format!(
        "_validation-persist.proxy.example.com. 300 IN TXT \"pki.goog; accounturi={account}; policy=wildcard\""
    )]);
    assert_eq!(runtime.prepare_dns_persist(storage.path(), &hosts).await.unwrap(), records);
    *mock.state.persist_txt.as_ref().unwrap().lock().unwrap() = records;

    let order = OrderSpec {
        id: "certs:edge".into(),
        account_ref: Some("google".into()),
        directory_url: GOOGLE_DIRECTORY.into(),
        email: None,
        eab: None,
        profile: None,
        hosts,
        challenge: ChallengeSpec::DnsPersist01,
        renew_before_days: None,
        exit: Exit::default(),
    };
    let mut config = ManagerConfig::new(storage.path().to_owned(), vec![order]);
    config.test_transport = Some((transport, tls));
    let manager = Manager::new(config).unwrap();
    let resolver = manager.resolver_for("certs:edge").unwrap();
    let handle = manager.start(true).await.unwrap();
    assert!(resolver.is_ready());
    let first = resolver.material().unwrap();
    handle.renew_now(Some("edge")).await.unwrap();
    let renewed = resolver.material().unwrap();
    assert_ne!(renewed.chain()[0], first.chain()[0]);

    mock.state.thumbprints.lock().unwrap().remove(&account);
    let error = handle.renew_now(Some("edge")).await.unwrap_err();
    assert!(error.contains("no longer valid"), "{error}");
    assert_eq!(resolver.material().unwrap().chain()[0], renewed.chain()[0]);
    assert_eq!(mock.state.account_calls.load(Ordering::Relaxed), 1);
    handle.shutdown().await;
}

#[tokio::test]
async fn end_to_end_persistent_redirect_ip_shortlived_cache_and_fail_safe_renewal() {
    let mock = MockAcmeServer::start(Some("eab-key-1"), Some("c2VjcmV0")).await;
    let outbound: Arc<dyn Outbound> = Arc::new(MockAcmeOutbound { addr: mock.addr });
    let client_tls = mock.client_tls_config();

    // Reserve a concrete port for verifying OnDemand HTTP-01 shutdown; another group uses Persistent:0 to test persistent redirects.
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let on_demand_port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir = tempdir().unwrap();
    let directory = format!("{}/directory", mock.state.base_url);

    // Scenario A: persistent port 80 (127.0.0.1:0) + redirectToHttps=true, issuing domain + public IPv4 + public IPv6
    let orders_a = vec![
        OrderSpec {
            account_ref: None,
            id: "inbound-domain".into(),
            directory_url: directory.clone(),
            email: Some("ops@example.com".into()),
            eab: Some(EabCredentials {
                kid: "eab-key-1".into(),
                hmac_key: "c2VjcmV0".into(),
            }),
            profile: None,
            hosts: vec![HostId::Dns("proxy.example.com".into())],
            challenge: ChallengeSpec::Http01 {
                listen: vec!["127.0.0.1:0".parse().unwrap()],
                mode: Http01Mode::Persistent,
                redirect_to_https: true,
                webroot: None,
            },
            renew_before_days: None,
            exit: Exit::default(),
        },
        OrderSpec {
            account_ref: None,
            id: "inbound-ip".into(),
            directory_url: directory.clone(),
            email: Some("ops@example.com".into()),
            eab: Some(EabCredentials {
                kid: "eab-key-1".into(),
                hmac_key: "c2VjcmV0".into(),
            }),
            profile: None,
            hosts: vec![
                HostId::Ip("198.51.100.20".parse().unwrap()),
                HostId::Ip("2001:db8::20".parse().unwrap()),
            ],
            challenge: ChallengeSpec::Http01 {
                listen: vec!["127.0.0.1:0".parse().unwrap()],
                mode: Http01Mode::Persistent,
                redirect_to_https: true,
                webroot: None,
            },
            renew_before_days: None,
            exit: Exit::default(),
        },
    ];

    let mut mgr_cfg = ManagerConfig::new(dir.path().to_path_buf(), orders_a.clone());
    mgr_cfg.test_transport = Some((outbound.clone(), client_tls.clone()));
    let mgr = Manager::new(mgr_cfg).unwrap();
    let domain_resolver = mgr.resolver_for("inbound-domain").unwrap();
    let ip_resolver = mgr.resolver_for("inbound-ip").unwrap();
    assert!(!domain_resolver.is_ready());

    // Start the Persistent port non-blockingly first, read the actual bound port, then let issuance run so the mock CA can connect to it.
    let handle = mgr.start(false).await.unwrap();
    let persistent_port = handle.status().http01_listen[0].port();
    *mock.state.http01_port.lock().unwrap() = persistent_port;

    // Test redirectToHttps on the persistent port 80 (available both before and after certificate renewal).
    let redir_domain = send_raw_http(
        persistent_port,
        "GET /sub?x=1 HTTP/1.1\r\nHost: proxy.example.com\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(
        redir_domain.starts_with("HTTP/1.1 301")
            && redir_domain.contains("https://proxy.example.com/sub?x=1"),
        "unexpected 301 redirect response for domain: {redir_domain}"
    );

    let redir_ipv6 = send_raw_http(
        persistent_port,
        "GET /ip HTTP/1.1\r\nHost: [2001:db8::20]\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(
        redir_ipv6.starts_with("HTTP/1.1 301")
            && redir_ipv6.contains("https://[2001:db8::20]/ip"),
        "unexpected 301 redirect response for IPv6: {redir_ipv6}"
    );

    // Wait for async initial issuance to complete.
    if tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !domain_resolver.is_ready() || !ip_resolver.is_ready() {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .is_err()
    {
        panic!("both domain and IP certificates should complete initial issuance, status={:?}", handle.status());
    }

    // Verify that the IP certificate automatically selected the CA's shortlived profile, while the domain certificate did not.
    let profiles = mock.state.last_order_profiles.lock().unwrap().clone();
    assert!(
        profiles.iter().any(|p| p.as_deref() == Some("shortlived")),
        "IP certificate should automatically select the shortlived profile, got={profiles:?}"
    );
    let status = handle.status();
    assert!(status.configured);
    assert_eq!(status.certs.len(), 2);
    assert!(status.certs.iter().all(|c| c.ready && c.last_error.is_none()));

    // Scenario B: failed renewal must preserve the existing valid certificate and record lastError.
    mock.state.fail_challenges.store(true, Ordering::Relaxed);
    let err = handle.renew_now(Some("inbound-domain")).await.unwrap_err();
    assert!(!err.is_empty());
    assert!(domain_resolver.is_ready(), "failed renewal must not clear an existing valid certificate");
    let after_fail = handle.status();
    let domain_st = after_fail
        .certs
        .iter()
        .find(|c| c.inbounds.contains(&"inbound-domain".to_owned()))
        .unwrap();
    assert!(domain_st.ready);
    assert!(domain_st.last_error.is_some());

    handle.shutdown().await;
    // Persistent listener port is closed after shutdown.
    assert!(TcpStream::connect(("127.0.0.1", persistent_port)).await.is_err());

    // Scenario C: restarting with the same storage directory hits local cache with zero network calls, and OnDemand port stays closed outside challenges.
    let dir_calls_before = mock.state.directory_calls.load(Ordering::Relaxed);
    let orders_c = vec![OrderSpec {
        account_ref: None,
        id: "inbound-domain".into(),
        directory_url: directory.clone(),
        email: Some("ops@example.com".into()),
        eab: Some(EabCredentials {
            kid: "eab-key-1".into(),
            hmac_key: "c2VjcmV0".into(),
        }),
        profile: None,
        hosts: vec![HostId::Dns("proxy.example.com".into())],
        challenge: ChallengeSpec::Http01 {
            listen: vec![SocketAddr::from(([127, 0, 0, 1], on_demand_port))],
            mode: Http01Mode::OnDemand,
            redirect_to_https: false,
            webroot: None,
        },
        renew_before_days: None,
        exit: Exit::default(),
    }];
    let mut mgr_cfg2 = ManagerConfig::new(dir.path().to_path_buf(), orders_c);
    mgr_cfg2.test_transport = Some((outbound.clone(), client_tls.clone()));
    let mgr2 = Manager::new(mgr_cfg2).unwrap();
    let cached_resolver = mgr2.resolver_for("inbound-domain").unwrap();
    let handle2 = mgr2.start(true).await.unwrap();
    assert!(cached_resolver.is_ready());
    assert_eq!(
        mock.state.directory_calls.load(Ordering::Relaxed),
        dir_calls_before,
        "startup with a valid cache should not initiate ACME issuance requests"
    );
    assert!(
        TcpStream::connect(("127.0.0.1", on_demand_port))
            .await
            .is_err(),
        "OnDemand mode should not hold the port open outside challenges"
    );

    // Scenario D: manual renewal in OnDemand mode releases the port again after completion.
    mock.state.fail_challenges.store(false, Ordering::Relaxed);
    *mock.state.http01_port.lock().unwrap() = on_demand_port;
    handle2.renew_now(None).await.unwrap();
    assert!(
        TcpStream::connect(("127.0.0.1", on_demand_port))
            .await
            .is_err(),
        "OnDemand mode should close the temporary listener port after issuance completes"
    );
    handle2.shutdown().await;
}
