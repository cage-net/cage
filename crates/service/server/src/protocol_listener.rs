//! Assembly of remote protocol listeners; authentication and decoding live in protocol crates, while target routing uses the common handler.
use engine::{CongestionController, InboundConfig, InboundKind};
use std::sync::Arc;

pub fn cable_admission(
    config: &InboundConfig,
) -> Option<Arc<cage_cable::server::ConnectionAdmission>> {
    (config.kind == InboundKind::CageCable).then(|| {
        use cage_cable::server::{ConnectionAdmission, DEFAULT_MAX_CONNECTIONS};
        Arc::new(ConnectionAdmission::new(
            config.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS),
            config.access.direct,
        ))
    })
}

pub(crate) fn cable_server_config(
    config: &InboundConfig,
    default_service_id: Option<&str>,
    admission: Option<Arc<cage_cable::server::ConnectionAdmission>>,
) -> Result<cage_cable::server::ServerConfig, String> {
    use cage_cable::server::{ServerAccess, ServerConfig};
    let service_id = config
        .service_id
        .as_deref()
        .or(default_service_id)
        .ok_or_else(|| {
            format!(
                "Inbound '{}' is missing Cage Cable serviceId (must match client serviceId / domain)",
                config.name
            )
        })?;
    cage_cable::validate_service_id(service_id)?;
    if !config.h2.is_valid() || !(1..=128).contains(&config.record_size_kib) {
        return Err("invalid Cable H2 or record size".into());
    }
    let defaults = ServerConfig::default();
    Ok(ServerConfig {
        service_id: service_id.to_owned(),
        access: ServerAccess {
            direct: config.access.direct,
            cdn: config.access.cdn,
        },
        path: config.path.clone().unwrap_or(defaults.path),
        auth_header: config.auth_header.clone().unwrap_or(defaults.auth_header),
        proof_header: config.proof_header.clone().unwrap_or(defaults.proof_header),
        allow_inner_aes_gcm: config
            .allow_inner_aes_gcm
            .unwrap_or(defaults.allow_inner_aes_gcm),
        allow_udp_multi_target: config
            .allow_udp_multi_target
            .unwrap_or(defaults.allow_udp_multi_target),
        h2: config.h2,
        record_size_kib: config.record_size_kib,
        h3_datagram: config.h3_datagram.unwrap_or(defaults.h3_datagram),
        fallback: config.fallback.clone(),
        alt_svc: config.alt_svc.clone(),
        admission: admission.or_else(|| cable_admission(config)),
        ..defaults
    })
}

pub(crate) fn wire_handler(
    config: &InboundConfig,
    registry: inbound::DynamicUserRegistry,
    flows: Option<Arc<super::flow_admission::FlowAdmission>>,
) -> Result<cage_wire::server::Handler, String> {
    let handler = cage_wire::server::Handler::new(config.cage_wire_server_config()?, registry)?;
    Ok(if let Some(flows) = flows {
        handler.with_flow_admission(Arc::new(move |user, auth| {
            flows
                .admit(Some(user), Some(auth))
                .map(|permit| Box::new(permit) as Box<dyn std::any::Any + Send>)
        }))
    } else {
        handler
    })
}

fn configured_alpn(
    config: &InboundConfig,
    quic: bool,
    override_alpn: Option<&[Vec<u8>]>,
) -> Vec<Vec<u8>> {
    if let Some(alpn) = override_alpn {
        return alpn.to_vec();
    }
    let Some(settings) = &config.tls else {
        return Vec::new();
    };
    if settings.alpn.is_empty() && quic {
        vec![b"h3".to_vec()]
    } else {
        settings
            .alpn
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect()
    }
}

#[derive(Clone, Copy)]
enum ServerTlsMode {
    Tcp,
    Quic,
    Wire,
}

fn rustls_server_config_from_tls(
    label: &str,
    settings: &engine::InboundTls,
    mode: ServerTlsMode,
    alpn: &[Vec<u8>],
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
) -> Result<Arc<quinn::rustls::ServerConfig>, String> {
    let tls_error = |error| format!("{label}: TLS configuration failed: {error}");
    let resolver = match certificate_resolver {
        Some(resolver) => resolver,
        None => {
            let files = settings
                .cert
                .file
                .as_ref()
                .ok_or_else(|| format!("{label}: missing certificate source"))?;
            let certificate = std::fs::read(&files.certificate)
                .map_err(|error| format!("Invalid TLS certificate: {label}: failed to read certificate: {error}"))?;
            let private_key = std::fs::read(&files.private_key)
                .map_err(|error| format!("Invalid TLS certificate: {label}: failed to read private key: {error}"))?;
            let key = tls::parse_certified_key(&certificate, &private_key).map_err(tls_error)?;
            let resolver = Arc::new(tls::DynamicCertResolver::new());
            resolver.update(key);
            resolver
        }
    };
    match mode {
        ServerTlsMode::Wire => tls::wire_server_config_with_resolver(resolver, alpn),
        ServerTlsMode::Tcp | ServerTlsMode::Quic => tls::server_config_with_resolver(
            resolver,
            alpn,
            matches!(mode, ServerTlsMode::Quic),
            settings.zero_rtt,
        ),
    }
    .map(Arc::new)
    .map_err(tls_error)
}

#[cfg(feature = "ech")]
fn ech_server_config_from_tls(
    label: &str,
    tls: &engine::InboundTls,
    resolver: Option<Arc<tls::DynamicCertResolver>>,
) -> Result<Option<transport::ech::ServerConfig>, String> {
    use transport::ech::{Certificate, ServerCertificate, ServerConfig, ServerKey};

    let Some(ech) = tls.active_ech() else {
        return Ok(None);
    };
    let read =
        |path: &str| std::fs::read(path).map_err(|error| format!("Failed to read {path}: {error}"));
    let parse_certificate =
        |certificate: &str, key: &str| Certificate::from_pem(&read(certificate)?, &read(key)?);
    let build = || {
        let keys = ech
            .keys
            .iter()
            .map(|key| Ok((read(&key.config)?, read(&key.private_key)?, key.retry)))
            .collect::<Result<Vec<_>, String>>()?;
        let keys: Vec<_> = keys
            .iter()
            .map(|(config, private_key, retry)| ServerKey {
                config,
                private_key,
                retry: *retry,
            })
            .collect();
        let public = parse_certificate(&ech.public_certificate, &ech.public_private_key)?;
        let inner = if let Some(resolver) = resolver {
            ServerCertificate::Dynamic(resolver)
        } else {
            let files = tls.cert.file.as_ref().ok_or("ECH server is missing certificate source")?;
            ServerCertificate::Static(parse_certificate(&files.certificate, &files.private_key)?)
        };
        ServerConfig::new(&keys, public, inner)
    };
    build()
        .map(Some)
        .map_err(|error| format!("{label}: ECH configuration failed: {error}"))
}

/// Builds a server TCP TLS acceptor (Rustls or BoringSSL ECH), shared by standalone inbounds and `ingress`.
pub(crate) fn build_tcp_tls_acceptor(
    label: &str,
    settings: &engine::InboundTls,
    alpn: &[Vec<u8>],
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
) -> Result<transport::server::TlsAcceptor, String> {
    build_tcp_tls_acceptor_with_alpn_by_sni(label, settings, alpn, &[], None, certificate_resolver)
}

pub(crate) fn build_tcp_tls_acceptor_with_alpn_by_sni(
    label: &str,
    settings: &engine::InboundTls,
    alpn: &[Vec<u8>],
    alpn_by_sni: &[(String, Vec<Vec<u8>>)],
    _policy: Option<(Vec<(String, bool)>, Vec<Vec<u8>>)>,
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
) -> Result<transport::server::TlsAcceptor, String> {
    build_tcp_tls_acceptor_with_mode(
        label,
        settings,
        alpn,
        alpn_by_sni,
        _policy,
        certificate_resolver,
        ServerTlsMode::Tcp,
    )
}

fn build_tcp_tls_acceptor_with_mode(
    label: &str,
    settings: &engine::InboundTls,
    alpn: &[Vec<u8>],
    alpn_by_sni: &[(String, Vec<Vec<u8>>)],
    _policy: Option<(Vec<(String, bool)>, Vec<Vec<u8>>)>,
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
    mode: ServerTlsMode,
) -> Result<transport::server::TlsAcceptor, String> {
    let tls13_only = matches!(mode, ServerTlsMode::Wire);
    if tls13_only && settings.zero_rtt {
        return Err(format!("{label}: TLS 0-RTT is not supported"));
    }
    if settings.active_ech().is_some() {
        #[cfg(feature = "ech")]
        {
            let mut ech = ech_server_config_from_tls(label, settings, certificate_resolver)?
                .expect("checked settings.active_ech().is_some()");
            if let Some((rules, public_alpn)) = _policy {
                ech.set_ingress_policy(rules, Some(public_alpn));
            }
            return transport::server::TlsAcceptor::from_ech_with_alpn_by_sni(
                &ech,
                alpn,
                alpn_by_sni,
                tls13_only,
            )
            .map_err(|error| format!("{label}: ECH configuration failed: {error}"));
        }
        #[cfg(not(feature = "ech"))]
        {
            return Err(format!("ECH is not supported in this build for {label}"));
        }
    }
    let tls = rustls_server_config_from_tls(label, settings, mode, alpn, certificate_resolver)?;
    Ok(transport::server::TlsAcceptor::from_rustls_with_alpn_by_sni(tls, alpn_by_sni))
}

/// Builds a server TCP TLS acceptor (Rustls or BoringSSL ECH) with carrier-specified ALPNs.
fn tcp_tls_acceptor(
    config: &InboundConfig,
    override_alpn: Option<&[Vec<u8>]>,
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
) -> Result<Option<transport::server::TlsAcceptor>, String> {
    let Some(settings) = &config.tls else {
        return Ok(None);
    };
    let alpn = configured_alpn(config, false, override_alpn);
    build_tcp_tls_acceptor(
        &format!("Inbound '{}'", config.name),
        settings,
        &alpn,
        certificate_resolver,
    )
    .map(Some)
}

/// Builds a server QUIC TLS crypto backend (Rustls or BoringSSL ECH) with carrier-specified ALPNs.
fn quic_server_crypto(
    config: &InboundConfig,
    override_alpn: Option<&[Vec<u8>]>,
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
) -> Result<Arc<dyn quinn::crypto::ServerConfig>, String> {
    let label = format!("Inbound '{}'", config.name);
    let settings = config
        .tls
        .as_ref()
        .ok_or_else(|| format!("{label}: missing TLS configuration"))?;
    let alpn = configured_alpn(config, true, override_alpn);
    build_quic_server_crypto(&label, settings, &alpn, certificate_resolver, None)
}

fn build_quic_server_crypto(
    label: &str,
    settings: &engine::InboundTls,
    alpn: &[Vec<u8>],
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
    _ingress: Option<&engine::IngressConfig>,
) -> Result<Arc<dyn quinn::crypto::ServerConfig>, String> {
    if settings.active_ech().is_some() {
        if settings.zero_rtt {
            return Err(format!("{label}: QUIC 0-RTT is not supported when ECH is enabled"));
        }
        #[cfg(feature = "ech")]
        {
            let mut ech = ech_server_config_from_tls(label, settings, certificate_resolver)?
                .expect("checked settings.active_ech().is_some()");
            if let Some(ingress) = _ingress {
                ech.set_ingress_policy(ingress.ech_sni_rules()?, None);
            }
            let crypto = transport::quic_fingerprint::ServerConfig::with_ech(&ech, alpn)
                .map_err(|error| format!("{label}: ECH configuration failed: {error}"))?;
            return Ok(Arc::new(crypto));
        }
        #[cfg(not(feature = "ech"))]
        {
            return Err(format!("ECH is not supported in this build for {label}"));
        }
    }
    let tls = rustls_server_config_from_tls(
        label,
        settings,
        ServerTlsMode::Quic,
        alpn,
        certificate_resolver,
    )?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|error| error.to_string())?;
    Ok(Arc::new(crypto))
}

pub(crate) fn bind_ingress_h3(
    config: &engine::IngressConfig,
    address: std::net::SocketAddr,
    transmit: outbound::QuicTransmit,
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
) -> Result<quinn::Endpoint, String> {
    let label = format!("Ingress '{}'", config.name);
    let crypto =
        build_quic_server_crypto(&label, &config.tls, &[b"h3".to_vec()], certificate_resolver, Some(config))?;
    build_quic_endpoint(
        &label,
        address,
        config
            .congestion_controller
            .unwrap_or_else(CongestionController::quic_default),
        transmit,
        crypto,
        outbound::quic::server_udp_socket,
        |transport| {
            transport.max_concurrent_bidi_streams(256u32.into());
            transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
            transport.datagram_send_buffer_size(2 * 1024 * 1024);
        },
    )
}

pub(crate) fn bind_doq(
    label: &str,
    address: std::net::SocketAddr,
    settings: &engine::InboundTls,
    resolver: Arc<tls::DynamicCertResolver>,
    transmit: outbound::QuicTransmit,
) -> Result<quinn::Endpoint, String> {
    let crypto = build_quic_server_crypto(label, settings, &[b"doq".to_vec()], Some(resolver), None)?;
    build_quic_endpoint(
        label,
        address,
        CongestionController::default(),
        transmit,
        crypto,
        outbound::quic::server_udp_socket,
        |transport| {
            transport.max_concurrent_bidi_streams(64u32.into());
            transport.max_concurrent_uni_streams(0u32.into());
            transport.stream_receive_window(65537u32.into());
            transport.receive_window((512 * 1024u32).into());
            transport.send_window(512 * 1024);
            transport.pad_to_mtu(true);
            transport.datagram_receive_buffer_size(None);
        },
    )
}

/// Shared QUIC server endpoint: loads standard TLS or ECH, applies inbound congestion control, and lets `tune` adjust protocol-specific transport parameters.
fn quic_endpoint(
    config: &InboundConfig,
    transmit: outbound::QuicTransmit,
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
    socket: fn(std::net::SocketAddr) -> std::io::Result<std::net::UdpSocket>,
    tune: fn(&mut quinn::TransportConfig),
) -> Result<quinn::Endpoint, String> {
    let fixed_h3 = matches!(
        config.kind,
        InboundKind::CageCable | InboundKind::Adaptive | InboundKind::Http
    )
    .then(|| vec![b"h3".to_vec()]);
    let crypto = quic_server_crypto(config, fixed_h3.as_deref(), certificate_resolver)?;
    quic_endpoint_with_crypto(config, transmit, crypto, socket, tune)
}

fn quic_endpoint_with_crypto(
    config: &InboundConfig,
    transmit: outbound::QuicTransmit,
    crypto: Arc<dyn quinn::crypto::ServerConfig>,
    socket: fn(std::net::SocketAddr) -> std::io::Result<std::net::UdpSocket>,
    tune: fn(&mut quinn::TransportConfig),
) -> Result<quinn::Endpoint, String> {
    build_quic_endpoint(
        &format!("Inbound '{}'", config.name),
        config.address(),
        config.effective_congestion_controller(),
        transmit,
        crypto,
        socket,
        tune,
    )
}

fn build_quic_endpoint(
    label: &str,
    address: std::net::SocketAddr,
    congestion: CongestionController,
    transmit: outbound::QuicTransmit,
    crypto: Arc<dyn quinn::crypto::ServerConfig>,
    socket: fn(std::net::SocketAddr) -> std::io::Result<std::net::UdpSocket>,
    tune: fn(&mut quinn::TransportConfig),
) -> Result<quinn::Endpoint, String> {
    let mut server = quinn::ServerConfig::with_crypto(crypto);
    transport::diagnostics::observe_quic(&mut server);
    let mut transport = outbound::quic::transport_config();
    transport.congestion_controller_factory(controller(congestion));
    transport
        .stream_receive_window((8 * 1024 * 1024u32).into())
        .receive_window((16 * 1024 * 1024u32).into())
        .send_window(16 * 1024 * 1024);
    outbound::quic::apply_transmit(&mut transport, transmit);
    tune(&mut transport);
    server.transport_config(Arc::new(transport));
    socket(address)
        .and_then(|socket| {
            outbound::quic::server_endpoint_with_transmit(
                quinn::EndpointConfig::default(),
                server,
                socket,
                transmit,
            )
        })
        .map_err(|error| format!("Failed to bind {address}: {label}: {error}"))
}

fn controller(
    congestion: CongestionController,
) -> Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> {
    match congestion {
        CongestionController::Cubic => Arc::new(quinn::congestion::CubicConfig::default()),
        CongestionController::Bbr => Arc::new(quinn::congestion::BbrConfig::default()),
        CongestionController::BbrQuiche => Arc::new(quinn::congestion::QuicheBbrConfig::default()),
        CongestionController::Bbr2 => Arc::new(quinn::congestion::QuicheBbr2Config::default()),
        CongestionController::NewReno => Arc::new(quinn::congestion::NewRenoConfig::default()),
        CongestionController::Taut => Arc::new(taut::TautConfig::default()),
    }
}

fn grpc_alpn_override(config: &InboundConfig) -> Option<Vec<Vec<u8>>> {
    if config.network != engine::Network::Grpc {
        return None;
    }
    let tls = config.tls.as_ref()?;
    if tls.alpn.is_empty() {
        Some(vec![b"h2".to_vec()])
    } else {
        None
    }
}

/// User UUIDs and passwords for QUIC inbounds.
fn quic_users(config: &InboundConfig) -> Result<Vec<([u8; 16], String)>, String> {
    config
        .users
        .iter()
        .map(|user| {
            Ok((
                outbound::parse_uuid(&user.uuid)
                    .map_err(|_| format!("Inbound '{}': invalid user UUID", config.name))?,
                user.password
                    .clone()
                    .ok_or_else(|| format!("Inbound '{}': user is missing password", config.name))?,
            ))
        })
        .collect()
}

pub(crate) fn build_static_user_registry(
    config: &InboundConfig,
) -> Result<inbound::DynamicUserRegistry, String> {
    let registry = if matches!(config.kind, InboundKind::Socks5 | InboundKind::CageWire) {
        inbound::DynamicUserRegistry::named_users()
    } else {
        inbound::DynamicUserRegistry::default()
    };
    let users = config
        .users
        .iter()
        .enumerate()
        .map(|(index, user)| {
            let id = static_user_id(&config.name, index, user);
            let uuid = if user.uuid.is_empty() {
                let mut uuid = [0; 16];
                uuid[8..].copy_from_slice(&(index as u64).to_be_bytes());
                uuid
            } else {
                outbound::parse_uuid(&user.uuid).map_err(|_| "Invalid user UUID".to_owned())?
            };
            let rate_limit = user
                .rate_limit
                .as_ref()
                .map(|limit| limit.resolve())
                .transpose()
                .map_err(|error| format!("User '{id}': {error}"))?;
            Ok(inbound::UserEntry {
                user_id: id.into(),
                uuid,
                password: user
                    .password
                    .clone()
                    .unwrap_or_else(|| format!("vless-{}", user.uuid))
                    .into(),
                previous_password: user.previous_psk.as_deref().map(Arc::from),
                vless_vision: user.flow.as_deref() == Some(vless::VISION),
                rate_limit,
                max_connections: user.max_connections,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    registry.sync(1, users).map_err(|error| error.to_string())?;
    Ok(registry)
}

async fn tcp_listener(
    config: &InboundConfig,
    socket: Option<tokio::net::TcpListener>,
) -> Result<tokio::net::TcpListener, String> {
    if let Some(socket) = socket {
        return Ok(socket);
    }
    tokio::net::TcpListener::bind(config.address()).await.map_err(|error| {
        format!("Failed to bind {}: inbound '{}': {error}", config.address(), config.name)
    })
}

/// `transmit` applies only to QUIC-based inbounds.
pub async fn bind(
    config: &InboundConfig,
    transmit: outbound::QuicTransmit,
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
    admission: Option<Arc<cage_cable::server::ConnectionAdmission>>,
) -> Result<Box<dyn inbound::Listener>, String> {
    bind_with_wire(config, transmit, certificate_resolver, admission, None).await
}
pub(crate) async fn bind_with_wire(
    config: &InboundConfig,
    transmit: outbound::QuicTransmit,
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
    admission: Option<Arc<cage_cable::server::ConnectionAdmission>>,
    wire: Option<Arc<cage_wire::server::Handler>>,
) -> Result<Box<dyn inbound::Listener>, String> {
    bind_prebound(config, transmit, certificate_resolver, admission, wire, None).await
}

pub(crate) async fn bind_prebound(
    config: &InboundConfig,
    transmit: outbound::QuicTransmit,
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
    admission: Option<Arc<cage_cable::server::ConnectionAdmission>>,
    wire: Option<Arc<cage_wire::server::Handler>>,
    socket: Option<tokio::net::TcpListener>,
) -> Result<Box<dyn inbound::Listener>, String> {
    if config.kind == InboundKind::Socks5 {
        let registry = build_static_user_registry(config)?;
        let users: std::collections::HashMap<_, _> = config
            .users
            .iter()
            .enumerate()
            .map(|(index, user)| {
                Ok((
                    user.username.clone().ok_or("Missing SOCKS5 username")?,
                    static_user_id(&config.name, index, user),
                ))
            })
            .collect::<Result<_, &str>>()?;
        let auth = (!users.is_empty()).then(|| {
            let authenticate = move |username: &[u8], password: &[u8]| {
                use subtle::ConstantTimeEq;
                let id = users.get(std::str::from_utf8(username).ok()?)?;
                let snapshot = registry.snapshot();
                let user = snapshot.by_id.get(id.as_str())?;
                if !bool::from(user.password.as_bytes().ct_eq(password)) {
                    return None;
                }
                Some(socks5::server::Identity {
                    user_id: id.clone(),
                    authorization: Some(snapshot.authorization_for(id)?),
                })
            };
            Arc::new(authenticate) as Arc<socks5::server::Authenticator<'static>>
        });
        let tls = tcp_tls_acceptor(config, None, certificate_resolver)?;
        let udp = config.udp.unwrap_or(tls.is_none());
        let socket = tcp_listener(config, socket).await?;
        let transport =
            transport::server::Listener::with_tls(socket, tls, transport::Transport::Tcp)
                .map_err(|error| format!("Inbound '{}' configuration failed: {error}", config.name))?;
        return Ok(Box::new(socks5::server::Listener::new(
            transport,
            auth,
            udp,
        )));
    }
    let registry = build_static_user_registry(config)?;
    bind_protocol(
        config,
        transmit,
        certificate_resolver,
        Some(registry),
        admission,
        wire,
        socket,
    )
    .await
}

pub(crate) fn static_user_id(inbound: &str, index: usize, user: &engine::InboundUser) -> String {
    user.id.clone().unwrap_or_else(|| {
        if user.uuid.is_empty() {
            format!("{inbound}/{index}")
        } else {
            user.uuid.clone()
        }
    })
}

/// Injects a dynamic user registry for managed mode so user updates do not rebuild listeners.
pub async fn bind_with_user_registry(
    config: &InboundConfig,
    transmit: outbound::QuicTransmit,
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
    registry: Option<inbound::DynamicUserRegistry>,
    admission: Option<Arc<cage_cable::server::ConnectionAdmission>>,
) -> Result<Box<dyn inbound::Listener>, String> {
    bind_with_user_registry_and_wire(
        config,
        transmit,
        certificate_resolver,
        registry,
        admission,
        None,
    )
    .await
}
pub(crate) async fn bind_with_user_registry_and_wire(
    config: &InboundConfig,
    transmit: outbound::QuicTransmit,
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
    registry: Option<inbound::DynamicUserRegistry>,
    admission: Option<Arc<cage_cable::server::ConnectionAdmission>>,
    wire: Option<Arc<cage_wire::server::Handler>>,
) -> Result<Box<dyn inbound::Listener>, String> {
    bind_protocol(config, transmit, certificate_resolver, registry, admission, wire, None).await
}

pub(crate) async fn bind_protocol(
    config: &InboundConfig,
    transmit: outbound::QuicTransmit,
    certificate_resolver: Option<Arc<tls::DynamicCertResolver>>,
    registry: Option<inbound::DynamicUserRegistry>,
    admission: Option<Arc<cage_cable::server::ConnectionAdmission>>,
    wire: Option<Arc<cage_wire::server::Handler>>,
    socket: Option<tokio::net::TcpListener>,
) -> Result<Box<dyn inbound::Listener>, String> {
    let dynamic_config;
    let config = if registry.is_some() {
        dynamic_config = {
            let mut config = config.clone();
            config.users.clear();
            config
        };
        &dynamic_config
    } else {
        config
    };
    let h2_http1 = [b"h2".to_vec(), b"http/1.1".to_vec()];
    match config.kind {
        InboundKind::Vless => {
            let users = config
                .users
                .iter()
                .map(|user| {
                    outbound::parse_uuid(&user.uuid)
                        .map(|uuid| vless::server::User {
                            uuid,
                            vision: user.flow.as_deref() == Some(vless::VISION),
                        })
                        .map_err(|_| format!("Inbound '{}': invalid user UUID", config.name))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let transport = engine::network_transport(
                config.network,
                &config.ws_path,
                None,
                config.grpc_service_name.as_deref(),
            );
            let alpn = grpc_alpn_override(config);
            let tls = tcp_tls_acceptor(config, alpn.as_deref(), certificate_resolver)?;
            if tls
                .as_ref()
                .is_some_and(transport::server::TlsAcceptor::is_ech)
                && registry
                    .as_ref()
                    .is_some_and(|r| r.snapshot().by_id.values().any(|u| u.vless_vision))
            {
                return Err(format!(
                    "Inbound '{}': VLESS Vision does not support ECH yet",
                    config.name
                ));
            }
            let listener = tcp_listener(config, socket).await?;
            vless::server::Listener::new_with_tls(listener, users, tls, transport)
                .map(|listener| {
                    let listener = match registry.clone() {
                        Some(registry) => listener.with_user_registry(registry),
                        None => listener,
                    };
                    Box::new(listener)
                        as Box<dyn inbound::Listener>
                })
                .map_err(|error| format!("Inbound '{}' configuration failed: {error}", config.name))
        }
        InboundKind::AnyTls => {
            let passwords = config
                .users
                .iter()
                .map(|user| {
                    user.password
                        .clone()
                        .ok_or_else(|| format!("Inbound '{}': user is missing password", config.name))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let tls = tcp_tls_acceptor(config, None, certificate_resolver)?
                .ok_or_else(|| format!("Inbound '{}' is missing TLS configuration", config.name))?;
            let socket = tcp_listener(config, socket).await?;
            let listener = anytls::server::Listener::new_with_tls(socket, passwords, tls)
                .map_err(|error| format!("Inbound '{}' configuration failed: {error}", config.name))?;
            let listener = match registry {
                Some(registry) => listener.with_user_registry(registry),
                None => listener,
            };
            Ok(Box::new(listener))
        }
        InboundKind::Trojan => {
            let passwords = config
                .users
                .iter()
                .map(|user| {
                    user.password
                        .clone()
                        .ok_or_else(|| format!("Inbound '{}': user is missing password", config.name))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let alpn = grpc_alpn_override(config);
            let tls = tcp_tls_acceptor(config, alpn.as_deref(), certificate_resolver)?
                .ok_or_else(|| format!("Inbound '{}' is missing TLS configuration", config.name))?;
            let transport = engine::network_transport(
                config.network,
                &config.ws_path,
                None,
                config.grpc_service_name.as_deref(),
            );
            let listener = tcp_listener(config, socket).await?;
            trojan::server::Listener::new_with_tls(listener, passwords, tls, transport)
                .map(|listener| {
                    let listener = match registry.clone() {
                        Some(registry) => listener.with_user_registry(registry),
                        None => listener,
                    };
                    Box::new(listener)
                        as Box<dyn inbound::Listener>
                })
                .map_err(|error| format!("Inbound '{}' configuration failed: {error}", config.name))
        }
        InboundKind::Hysteria2 => {
            let crypto = quic_server_crypto(config, None, certificate_resolver)?;
            let endpoint = hysteria2::server::endpoint_with_controller(
                config.address(),
                crypto,
                config.obfs_password.clone(),
                transmit,
                controller(config.effective_congestion_controller()),
            )
            .map_err(|e| e.to_string())?;
            let passwords = config
                .users
                .iter()
                .map(|u| u.password.clone().ok_or_else(|| "User is missing password".to_owned()))
                .collect::<Result<Vec<_>, _>>()?;
            let page = config
                .masquerade
                .as_ref()
                .map(|p| hysteria2::server::Masquerade {
                    status: p.status,
                    content_type: p.content_type.clone(),
                    body: p.body.clone(),
                })
                .unwrap_or_default();
            hysteria2::server::Listener::new(endpoint, passwords, page)
                .map(|l| {
                    let l = match registry.clone() {
                        Some(registry) => l.with_user_registry(registry),
                        None => l,
                    };
                    Box::new(l) as Box<dyn inbound::Listener>
                })
                .map_err(|e| e.to_string())
        }
        InboundKind::Tuic => {
            let endpoint = quic_endpoint(
                config,
                transmit,
                certificate_resolver,
                tuic::server::socket,
                tuic::server::tune_transport,
            )?;
            let users = quic_users(config)?
                .into_iter()
                .map(|(uuid, password)| tuic::server::User { uuid, password })
                .collect();
            tuic::server::Listener::new(endpoint, users)
                .map(|listener| {
                    let listener = match registry.clone() {
                        Some(registry) => listener.with_user_registry(registry),
                        None => listener,
                    };
                    Box::new(listener)
                        as Box<dyn inbound::Listener>
                })
                .map_err(|error| format!("Inbound '{}' configuration failed: {error}", config.name))
        }
        InboundKind::CageWire => {
            let handler = match wire {
                Some(handler) => handler,
                None => {
                    let registry = match registry {
                        Some(registry) => registry,
                        None => build_static_user_registry(config)?,
                    };
                    Arc::new(wire_handler(config, registry, None)?)
                }
            };
            let settings = config.tls.as_ref().ok_or("Cage Wire is missing TLS configuration")?;
            let tls = build_tcp_tls_acceptor_with_mode(
                &config.name,
                settings,
                &[b"http/1.1".to_vec()],
                &[],
                None,
                certificate_resolver,
                ServerTlsMode::Wire,
            )?;
            let socket = tokio::net::TcpListener::bind(config.address())
                .await
                .map_err(|e| e.to_string())?;
            Ok(Box::new(cage_wire::server::Listener::from_shared(
                socket, tls, handler,
            )?))
        }
        InboundKind::CageCable => {
            let acme_host = config
                .tls
                .as_ref()
                .and_then(|tls| crate::certificates::acme_service_id(&tls.cert));
            let mut server_cfg = cable_server_config(config, acme_host, admission)?;
            let transmit = transmit.or(cage_cable::TRANSMIT);
            let tune = |tcfg: &mut quinn::TransportConfig| {
                tcfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
                tcfg.datagram_send_buffer_size(2 * 1024 * 1024);
            };
            let endpoint = if server_cfg.access.direct {
                Some(quic_endpoint(
                    config,
                    transmit,
                    certificate_resolver.clone(),
                    outbound::quic::server_udp_socket,
                    tune,
                )?)
            } else {
                None
            };
            let users = config
                .users
                .iter()
                .map(|user| {
                    let uuid = outbound::parse_uuid(&user.uuid)
                        .map_err(|_| format!("Inbound '{}': invalid user UUID", config.name))?;
                    let password = user.password.as_deref().ok_or_else(|| {
                        format!("Inbound '{}': user is missing password", config.name)
                    })?;
                    let psk = cage_cable::parse_psk(password)
                        .map_err(|e| format!("Inbound '{}': invalid user PSK: {e}", config.name))?;
                    let previous_psk = match user.previous_psk.as_deref() {
                        Some(prev) => {
                            let parsed = cage_cable::parse_psk(prev).map_err(|e| {
                                format!("Inbound '{}': invalid user previousPsk: {e}", config.name)
                            })?;
                            if parsed == psk {
                                return Err(format!(
                                    "Inbound '{}' has a duplicate rotation PSK for a user",
                                    config.name
                                ));
                            }
                            Some(parsed)
                        }
                        None => None,
                    };
                    Ok(cage_cable::server::User {
                        uuid,
                        psk,
                        previous_psk,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            let listen_addr = endpoint
                .as_ref()
                .and_then(|ep| ep.local_addr().ok())
                .unwrap_or_else(|| config.address());
            let tcp = tokio::net::TcpListener::bind(listen_addr)
                .await
                .map_err(|error| {
                    format!("Failed to bind {listen_addr}: inbound '{}': {error}", config.name)
                })?;
            let local_addr = tcp
                .local_addr()
                .map_err(|error| {
                    format!("Inbound '{}': failed to query listen address: {error}", config.name)
                })?;
            if server_cfg.access.direct && server_cfg.alt_svc.is_none() {
                server_cfg.alt_svc = Some(format!("h3=\":{}\"; ma=86400", local_addr.port()));
            }
            let listener = match tcp_tls_acceptor(config, Some(&h2_http1), certificate_resolver)? {
                Some(tls) => Ok(cage_cable::server::Listener::new_with_tls(
                    tcp, endpoint, tls, users, server_cfg,
                )),
                None => cage_cable::server::Listener::new_cleartext(tcp, users, server_cfg),
            };
            let listener = listener.map_err(|error| {
                format!("Inbound '{}' configuration failed: {error}", config.name)
            })?;
            let listener = match registry.clone() {
                Some(registry) => listener.with_user_registry(registry),
                None => listener,
            };
            Ok(Box::new(listener) as Box<dyn inbound::Listener>)
        }
        InboundKind::Http => {
            let tune = |tcfg: &mut quinn::TransportConfig| {
                tcfg.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
                tcfg.datagram_send_buffer_size(2 * 1024 * 1024);
            };
            let endpoint = quic_endpoint(
                config,
                transmit,
                certificate_resolver.clone(),
                outbound::quic::server_udp_socket,
                tune,
            )?;
            let bind_addr = endpoint.local_addr().map_err(|error| error.to_string())?;
            let tcp = tokio::net::TcpListener::bind(bind_addr)
                .await
                .map_err(|error| {
                    format!("Failed to bind {bind_addr}: inbound '{}': {error}", config.name)
                })?;
            let tls = tcp_tls_acceptor(config, Some(&h2_http1), certificate_resolver)?
                .ok_or_else(|| format!("Inbound '{}' is missing TLS configuration", config.name))?;
            let users = quic_users(config)?
                .into_iter()
                .map(|(uuid, password)| http_proxy::server::User { uuid, password })
                .collect();
            let server_cfg = http_proxy::server::ServerConfig {
                fallback: config.fallback.clone(),
                max_connections: config.max_connections.map(std::num::NonZeroUsize::get),
            };
            http_proxy::server::Listener::new_with_tls(tcp, Some(endpoint), tls, users, server_cfg)
                .map(|listener| {
                    let listener = match registry.clone() {
                        Some(registry) => listener.with_user_registry(registry),
                        None => listener,
                    };
                    Box::new(listener) as Box<dyn inbound::Listener>
                })
                .map_err(|error| format!("Inbound '{}' configuration failed: {error}", config.name))
        }
        InboundKind::Adaptive => {
            let endpoint = quic_endpoint(
                config,
                transmit.or(crate::adaptive::TRANSMIT),
                certificate_resolver.clone(),
                outbound::quic::server_udp_socket,
                crate::adaptive::tune_transport,
            )?;
            let bind_addr = endpoint.local_addr().map_err(|error| error.to_string())?;
            let tcp = tokio::net::TcpListener::bind(bind_addr)
                .await
                .map_err(|error| {
                    format!("Failed to bind {bind_addr}: inbound '{}': {error}", config.name)
                })?;
            let tls = tcp_tls_acceptor(config, Some(&h2_http1), certificate_resolver)?
                .ok_or_else(|| format!("Inbound '{}' is missing TLS configuration", config.name))?;
            crate::adaptive::Listener::new(tcp, endpoint, tls, config).map(|listener| {
                let listener = match registry.clone() {
                    Some(registry) => listener.with_user_registry(registry),
                    None => listener,
                };
                Box::new(listener) as Box<dyn inbound::Listener>
            })
        }
        _ => Err("Not a remote protocol inbound".into()),
    }
}
