//! Builds protocol clients from proxy node configurations and applies outbound limits.
use crate::config::{
    congestion_to_cage_cable, congestion_to_tuic, hysteria2_endpoint, network_transport, warp_l4,
};
use crate::{ProxyKind, ProxyNode, Tweak, UdpRelayMode};
use config_model::HttpCarrier;
use outbound::{Outbound, Target};
use socks5::Client as Socks5;
use std::sync::Arc;

pub(crate) fn build_proxy_outbound(
    proxy: &ProxyNode,
    dialer: Option<Arc<dyn Outbound>>,
    tweak: &Tweak,
    ech_dns: Option<dns::https::EchResolver>,
    node_resolver: Option<dns::NodeResolver>,
) -> Result<Arc<dyn Outbound>, String> {
    let ech = transport::Ech::from_parts(
        proxy
            .ech
            .as_ref()
            .and_then(config_model::ProxyEch::active_config_list),
        ech_dns,
    )
    .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
    let verify_name = proxy
        .tls_verify_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    let outbound: Arc<dyn Outbound> = match &proxy.kind {
        ProxyKind::WarpL4(config) => {
            if ech.is_some() {
                return Err(format!(
                    "Proxy '{}' requires TLS to configure ECH",
                    proxy.name
                ));
            }
            if verify_name.is_some() {
                return Err(format!(
                    "Proxy '{}' requires TLS to configure tlsVerifyName",
                    proxy.name
                ));
            }
            Arc::new(
                warp_l4::client(config, &proxy.name, dialer)?.with_node_resolver(node_resolver),
            )
        }
        ProxyKind::Socks5(socks) => {
            let credentials = socks
                .username
                .clone()
                .zip(socks.password.clone())
                .map(|(username, password)| socks5::Credentials::new(username, password))
                .transpose()
                .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
            let mut client = Socks5::with_dialer(
                Target {
                    host: socks.server.clone(),
                    port: socks.port,
                },
                dialer,
            )
            .with_node_resolver(node_resolver)
            .with_credentials(credentials);
            if socks.tls {
                client = client
                    .with_tls(transport::Tls {
                        server_name: socks.sni.clone(),
                        alpn: proxy
                            .tls_alpn
                            .as_deref()
                            .unwrap_or_default()
                            .iter()
                            .map(|protocol| protocol.as_bytes().to_vec())
                            .collect(),
                        verify_name,
                        skip_cert_verify: socks.skip_cert_verify,
                        client_fingerprint: proxy.client_fingerprint.clone(),
                        ech,
                        ..Default::default()
                    })
                    .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
            }
            Arc::new(client.with_udp(socks.udp.unwrap_or(!socks.tls)))
        }
        ProxyKind::Http(http) => {
            if ech.is_some() && !http.uses_tls() {
                return Err(format!(
                    "Proxy '{}' requires TLS to configure ECH",
                    proxy.name
                ));
            }
            if verify_name.is_some() && !http.uses_tls() {
                return Err(format!(
                    "Proxy '{}' requires TLS to configure tlsVerifyName",
                    proxy.name
                ));
            }
            let carrier = match http.carrier {
                HttpCarrier::H1 => http_proxy::Carrier::H1,
                HttpCarrier::H2 => http_proxy::Carrier::H2,
                HttpCarrier::H3 => http_proxy::Carrier::H3,
            };
            let tls = http.uses_tls().then(|| transport::Tls {
                server_name: http.sni.clone(),
                verify_name,
                skip_cert_verify: http.skip_cert_verify,
                client_fingerprint: proxy.client_fingerprint.clone(),
                ech,
                ..Default::default()
            });
            let credentials =
                http.username
                    .as_ref()
                    .zip(http.password.as_ref())
                    .map(|(username, password)| http_proxy::Credentials {
                        username: username.clone(),
                        password: password.clone(),
                    });
            Arc::new(
                http_proxy::Client::with_node_resolver(
                    http_proxy::Config {
                        server: Target {
                            host: http.server.clone(),
                            port: http.port,
                        },
                        carrier,
                        tls,
                        credentials,
                        quic_version: proxy.quic_version,
                    },
                    dialer,
                    node_resolver,
                )
                .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?,
            )
        }
        ProxyKind::Hysteria2 {
            server,
            port,
            hop_interval,
            password,
            sni,
            skip_cert_verify,
            obfs_password,
        } => {
            let (target, hop) = hysteria2_endpoint(server, port, *hop_interval)
                .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
            Arc::new(
                hysteria2::Hysteria2::with_node_resolver(
                    hysteria2::Config {
                        client_fingerprint: proxy.client_fingerprint.clone(),
                        quic_version: proxy.quic_version,
                        server: target,
                        hop,
                        password: password.clone(),
                        server_name: sni.clone(),
                        verify_name,
                        skip_cert_verify: *skip_cert_verify,
                        ech,
                        obfs_password: obfs_password.clone(),
                        windows: tweak.quic_windows(),
                        transmit: tweak.quic_transmit(),
                    },
                    dialer,
                    node_resolver,
                )
                .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?,
            )
        }
        ProxyKind::Tuic {
            server,
            port,
            uuid,
            password,
            sni,
            alpn,
            skip_cert_verify,
            congestion_controller,
            udp_relay_mode,
            zero_rtt,
        } => {
            let mut config = tuic::Config::new(
                Target {
                    host: server.clone(),
                    port: *port,
                },
                tuic::parse_uuid(uuid)
                    .map_err(|_| format!("Proxy '{}' has an invalid UUID", proxy.name))?,
                password.clone(),
            );
            config.windows = tweak.quic_windows();
            config.transmit = tweak.quic_transmit();
            config.pool = tweak.tuic_pool();
            config.dedicated_drivers = tweak.quic.dedicated_drivers.unwrap_or(false);
            config.server_name = sni.clone();
            config.verify_name = verify_name;
            config.alpn = alpn
                .iter()
                .map(|protocol| protocol.as_bytes().to_vec())
                .collect();
            config.zero_rtt = *zero_rtt;
            config.skip_cert_verify = *skip_cert_verify;
            config.client_fingerprint = proxy.client_fingerprint.clone();
            config.quic_version = proxy.quic_version;
            config.ech = ech;
            config.congestion = congestion_to_tuic(*congestion_controller);
            config.udp_mode = match udp_relay_mode {
                UdpRelayMode::Native => tuic::UdpMode::Native,
                UdpRelayMode::Quic => tuic::UdpMode::Quic,
            };
            Arc::new(
                tuic::Tuic::with_node_resolver(config, dialer, node_resolver)
                    .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?,
            )
        }
        ProxyKind::CageCable {
            access,
            carrier,
            server,
            port,
            uuid,
            psk,
            service_id,
            path,
            auth_header,
            proof_header,
            sni,
            skip_cert_verify,
            congestion_controller,
            inner_cipher,
            udp_multi_target,
            h2,
            record_size_kib,
            h3_datagram,
        } => {
            let mut config = cage_cable::Config::new(
                Target {
                    host: server.clone(),
                    port: *port,
                },
                cage_cable::parse_uuid(uuid)
                    .map_err(|_| format!("Proxy '{}' has an invalid UUID", proxy.name))?,
                cage_cable::parse_psk(psk).map_err(|e| format!("Proxy '{}': {e}", proxy.name))?,
            );
            config.windows = tweak.quic_windows();
            config.transmit = tweak.quic_transmit();
            config.quic_version = proxy.quic_version;
            config.mode = match access {
                config_model::CageCableAccess::Direct => cage_cable::Mode::Direct,
                config_model::CageCableAccess::Cdn => cage_cable::Mode::Cdn,
            };
            config.carrier = *carrier;
            config.service_id = crate::config::effective_client_service_id(
                service_id.as_deref(),
                sni.as_deref(),
                server,
            )
            .to_owned();
            if let Some(p) = path {
                config.path = p.clone();
            }
            if let Some(h) = auth_header {
                config.auth_header = h.clone();
            }
            if let Some(h) = proof_header {
                config.proof_header = h.clone();
            }
            config.server_name = sni.clone();
            config.verify_name = verify_name;
            let (ech_config_list, ech_resolver) = match ech {
                Some(transport::Ech::ConfigList(list)) => (Some(list), None),
                Some(transport::Ech::Dns(resolver)) => (None, Some(resolver)),
                Some(transport::Ech::Shared(_)) | None => (None, None),
            };
            config.ech_config_list = ech_config_list;
            config.skip_cert_verify = *skip_cert_verify;
            config.client_fingerprint = proxy.client_fingerprint.clone();
            config.congestion = congestion_to_cage_cable(*congestion_controller);
            config.inner_cipher = *inner_cipher;
            config.udp_multi_target = *udp_multi_target;
            config.h2 = *h2;
            config.record_size_kib = *record_size_kib;
            config.h3_datagram = h3_datagram.unwrap_or(true);
            Arc::new(
                cage_cable::Client::with_node_resolver(config, dialer, ech_resolver, node_resolver)
                    .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?,
            )
        }
        ProxyKind::CageWire {
            server,
            port,
            uuid,
            psk,
            service_id,
            tls,
            path,
            auth_header,
            tcp,
            reuse,
            prewarm,
            open_timeout_secs,
            recycle_confirm_timeout_secs,
            ktls,
        } => {
            use cage_wire::{
                client::{Client, Config},
                wire::{DEFAULT_AUTH_HEADER, DEFAULT_HANDSHAKE_PATH, Mode},
            };
            let config = Config {
                path: path
                    .clone()
                    .unwrap_or_else(|| DEFAULT_HANDSHAKE_PATH.into()),
                auth_header: auth_header
                    .clone()
                    .unwrap_or_else(|| DEFAULT_AUTH_HEADER.into()),
                mode: match tcp.mode {
                    config_model::CageWireMode::Raw => Mode::Tcp,
                    config_model::CageWireMode::Chunked => Mode::TcpChunked,
                },
                reuse: reuse.enabled,
                flow_trailer: tcp.flow_trailer,
                initial_padding: match tcp.initial_padding {
                    config_model::CageWireInitialPadding::Off => {
                        cage_wire::client::InitialPadding::Off
                    }
                    config_model::CageWireInitialPadding::Auto => {
                        cage_wire::client::InitialPadding::Auto
                    }
                    config_model::CageWireInitialPadding::Always => {
                        cage_wire::client::InitialPadding::Always
                    }
                },
                raw_threshold: tcp.raw_escalation_bytes,
                ktls_pipe_size: ktls.pipe_size(),
                open_timeout: std::time::Duration::from_secs(*open_timeout_secs),
                confirm_timeout: std::time::Duration::from_secs(*recycle_confirm_timeout_secs),
                min_idle: if prewarm.enabled { prewarm.min_idle } else { 0 },
                max_idle: prewarm.max_idle,
                max_recycled: reuse.max_idle_per_user,
                idle_ttl: std::time::Duration::from_secs(prewarm.idle_ttl_secs),
                deactivate_after: std::time::Duration::from_secs(prewarm.deactivate_after_secs),
            };
            Arc::new(Client::new(
                Target {
                    host: server.clone(),
                    port: *port,
                },
                crate::config::effective_client_service_id(
                    service_id.as_deref(),
                    tls.sni.as_deref(),
                    server,
                )
                .to_owned(),
                outbound::parse_uuid(uuid).map_err(|_| "Invalid Cage Wire UUID".to_owned())?,
                cage_wire::parse_psk(psk)?,
                transport::Tls {
                    server_name: tls.sni.clone(),
                    verify_name,
                    alpn: tls.alpn.iter().map(|p| p.as_bytes().to_vec()).collect(),
                    skip_cert_verify: tls.skip_cert_verify,
                    client_fingerprint: tls
                        .fingerprint
                        .clone()
                        .or_else(|| proxy.client_fingerprint.clone()),
                    ech,
                },
                tls.session_resumption,
                dialer,
                node_resolver,
                config,
            )?)
        }
        ProxyKind::Vless {
            prewarm,
            server,
            port,
            uuid,
            tls,
            sni,
            alpn,
            skip_cert_verify,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
            flow,
        } => {
            if ech.is_some() && !*tls {
                return Err(format!(
                    "Proxy '{}' requires TLS to configure ECH",
                    proxy.name
                ));
            }
            if verify_name.is_some() && !*tls {
                return Err(format!(
                    "Proxy '{}' requires TLS to configure tlsVerifyName",
                    proxy.name
                ));
            }
            let config = vless::Config {
                flow: flow.clone(),
                server: Target {
                    host: server.clone(),
                    port: *port,
                },
                uuid: outbound::parse_uuid(uuid)
                    .map_err(|_| format!("Proxy '{}' has an invalid UUID", proxy.name))?,
                tls: tls.then(|| transport::Tls {
                    client_fingerprint: proxy.client_fingerprint.clone(),
                    server_name: sni.clone(),
                    verify_name,
                    alpn: alpn
                        .iter()
                        .map(|protocol| protocol.as_bytes().to_vec())
                        .collect(),
                    skip_cert_verify: *skip_cert_verify,
                    ech,
                }),
                transport: network_transport(
                    *network,
                    ws_path,
                    ws_host.as_deref(),
                    grpc_service_name.as_deref(),
                ),
            };
            let mut client = vless::Vless::with_node_resolver(config, dialer, node_resolver)
                .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
            if let Some(prewarm) = prewarm.as_ref().filter(|prewarm| prewarm.enabled) {
                client = client
                    .with_prewarm(prewarm.clone())
                    .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?;
            }
            Arc::new(client)
        }
        ProxyKind::AnyTls {
            multiplex,
            server,
            port,
            password,
            sni,
            alpn,
            skip_cert_verify,
        } => {
            let config = anytls::Config {
                server: Target {
                    host: server.clone(),
                    port: *port,
                },
                password: password.clone(),
                tls: transport::Tls {
                    client_fingerprint: proxy.client_fingerprint.clone(),
                    server_name: sni.clone(),
                    verify_name,
                    alpn: alpn
                        .iter()
                        .map(|protocol| protocol.as_bytes().to_vec())
                        .collect(),
                    skip_cert_verify: *skip_cert_verify,
                    ech,
                },
            };
            Arc::new(
                anytls::AnyTls::with_node_resolver(config, dialer, node_resolver)
                    .and_then(|client| match multiplex {
                        Some(options) if options.enabled => client.with_max_streams(
                            options.max_streams.map_or(4, |value| value.get() as usize),
                        ),
                        _ => Ok(client),
                    })
                    .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?,
            )
        }
        ProxyKind::Trojan {
            server,
            port,
            password,
            sni,
            alpn,
            skip_cert_verify,
            network,
            ws_path,
            ws_host,
            grpc_service_name,
        } => {
            let config = trojan::Config {
                server: Target {
                    host: server.clone(),
                    port: *port,
                },
                password: password.clone(),
                tls: transport::Tls {
                    client_fingerprint: proxy.client_fingerprint.clone(),
                    server_name: sni.clone(),
                    verify_name,
                    alpn: alpn
                        .iter()
                        .map(|protocol| protocol.as_bytes().to_vec())
                        .collect(),
                    skip_cert_verify: *skip_cert_verify,
                    ech,
                },
                transport: network_transport(
                    *network,
                    ws_path,
                    ws_host.as_deref(),
                    grpc_service_name.as_deref(),
                ),
            };
            Arc::new(
                trojan::Trojan::with_node_resolver(config, dialer, node_resolver)
                    .map_err(|error| format!("Proxy '{}': {error}", proxy.name))?,
            )
        }
    };
    let outbound =
        crate::target_family::restrict(outbound, proxy.target_family.unwrap_or_default());
    if let Some(limit) = &proxy.rate_limit {
        let limit = limit.resolve()?;
        if limit.enabled() {
            return Ok(Arc::new(crate::rate_limit::Limited::new(outbound, limit)));
        }
    }
    Ok(outbound)
}
