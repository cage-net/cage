//! Local direct-egress network probing and IP geolocation/ASN lookup.
#[cfg(feature = "network-diagnostics")]
use crate::diagnostics::{Params, Report};
use crate::{ProxyConfig, speedtest::NetworkInfo};
use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use outbound::{Exit, Outbound, Target};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time::Instant;
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Family {
    #[default]
    Auto,
    Ipv4,
    Ipv6,
}

impl Family {
    pub fn allows(self, ip: IpAddr) -> bool {
        self == Self::Auto || (self == Self::Ipv4) == ip.is_ipv4()
    }
}

const CLOUDFLARE_HOST: &str = "speed.cloudflare.com";
const FALLBACK_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
const FALLBACK_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
const MAX_BODY: usize = 64 * 1024;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LocalInterface {
    pub configured_interface: Option<String>,
    pub interface: Option<String>,
    pub service: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EgressStack {
    pub family: String,
    pub status: String,
    pub public_ip: Option<String>,
    pub local_ip: Option<String>,
    pub interface: Option<String>,
    pub service: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub asn: Option<u32>,
    pub organization: Option<String>,
    pub network: Option<String>,
    pub server_location: Option<String>,
    pub provider: Option<String>,
    pub latency_ms: Option<f64>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IpLookupResult {
    pub ip: String,
    pub family: String,
    pub lan: bool,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub organization: Option<String>,
    pub network: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EgressReport {
    pub mode: String,
    pub local: Option<LocalInterface>,
    pub ipv4: Option<EgressStack>,
    pub ipv6: Option<EgressStack>,
    pub lookup: Option<IpLookupResult>,
    pub network_identity: Option<String>,
}

struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(feature = "network-diagnostics")]
pub(crate) async fn run(
    config: Option<&ProxyConfig>,
    params: &Params,
    report: &mut Report,
    progress: &impl Fn(&Report),
) {
    let target = params.target.trim();
    if !target.is_empty() {
        let ip: IpAddr = target.parse().expect("validated IP address");
        report.addresses = vec![ip];
        report.selected_ip = Some(ip);
        let lookup = lookup_ip(ip, Some(&ip_database(config)));
        report.egress = Some(EgressReport {
            mode: "lookup".into(),
            lookup: Some(lookup),
            ..Default::default()
        });
        progress(report);
        return;
    }

    report.stage = "probingEgress".into();
    progress(report);
    report.egress = Some(
        probe_local(
            config,
            params.family,
            Duration::from_millis(params.timeout_ms),
        )
        .await,
    );
    progress(report);
}

/// Probe local direct-egress network information (dual-stack or a specific address family), bypassing routing rules.
pub async fn probe_local(
    config: Option<&ProxyConfig>,
    family: Family,
    timeout: Duration,
) -> EgressReport {
    let (configured_interface, exit) = match resolve_exit(config) {
        Ok(value) => value,
        Err(message) => {
            let mut failed = EgressStack {
                family: "ipv4".into(),
                status: "failed".into(),
                error: Some(message),
                ..Default::default()
            };
            let ipv4 = (family != Family::Ipv6).then(|| failed.clone());
            failed.family = "ipv6".into();
            let ipv6 = (family != Family::Ipv4).then_some(failed);
            return EgressReport {
                mode: "local".into(),
                local: Some(LocalInterface {
                    configured_interface: configured_bypass_interface(config),
                    ..Default::default()
                }),
                ipv4,
                ipv6,
                ..Default::default()
            };
        }
    };

    let geo = Some(ip_database(config));
    let (ipv4, ipv6) = match family {
        Family::Auto => {
            let (v4, v6) = tokio::join!(
                probe_stack(false, exit, timeout, geo.as_ref()),
                probe_stack(true, exit, timeout, geo.as_ref()),
            );
            (Some(v4), Some(v6))
        }
        Family::Ipv4 => (
            Some(probe_stack(false, exit, timeout, geo.as_ref()).await),
            None,
        ),
        Family::Ipv6 => (
            None,
            Some(probe_stack(true, exit, timeout, geo.as_ref()).await),
        ),
    };

    let primary_binding = ipv4
        .as_ref()
        .and_then(|s| s.interface.as_ref().map(|i| (i.clone(), s.service.clone())))
        .or_else(|| {
            ipv6.as_ref()
                .and_then(|s| s.interface.as_ref().map(|i| (i.clone(), s.service.clone())))
        });

    let local = LocalInterface {
        configured_interface,
        interface: primary_binding.as_ref().map(|(iface, _)| iface.clone()),
        service: primary_binding.and_then(|(_, service)| service),
        ipv4: ipv4.as_ref().and_then(|s| s.local_ip.clone()),
        ipv6: ipv6.as_ref().and_then(|s| s.local_ip.clone()),
    };

    EgressReport {
        mode: "local".into(),
        local: Some(local),
        ipv4,
        ipv6,
        ..Default::default()
    }
}

/// Digest of bypass interface and DSCP settings that affect direct egress.
pub fn exit_revision(config: Option<&ProxyConfig>) -> String {
    use sha2::{Digest, Sha256};
    let summary = match config {
        None => serde_json::json!({"interfaces":[],"dscp":0,"egress":null}),
        Some(config) => {
            let effective = config.effective();
            let config = effective.as_deref().unwrap_or(config);
            let interfaces=config.inbounds.iter().filter(|inbound|inbound.bypass_interface.is_some()||inbound.bypass_mark.is_some()).map(|inbound|serde_json::json!({"interface":inbound.bypass_interface,"mark":inbound.bypass_mark})).collect::<Vec<_>>();
            serde_json::json!({"interfaces":interfaces,"dscp":config.bypass_dscp,"egress":config.egress})
        }
    };
    Sha256::digest(serde_json::to_vec(&summary).unwrap_or_default())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn configured_bypass_interface(config: Option<&ProxyConfig>) -> Option<String> {
    let config = config?.effective().ok()?;
    config
        .inbounds
        .iter()
        .find_map(|inbound| inbound.bypass_interface.clone())
        .or_else(|| config.egress.as_ref().and_then(|e| e.interface.clone()))
}

fn resolve_exit(config: Option<&ProxyConfig>) -> Result<(Option<String>, Exit), String> {
    let Some(config) = config else {
        return Ok((None, Exit::default()));
    };
    let effective = config.effective()?;
    let configured = effective
        .inbounds
        .iter()
        .find_map(|inbound| inbound.bypass_interface.clone())
        .or_else(|| effective.egress.as_ref().and_then(|e| e.interface.clone()));
    let mut exit = effective.dns_exit()?;
    exit.dscp = (effective.bypass_dscp != 0).then_some(effective.bypass_dscp);
    Ok((configured, exit))
}

fn ip_database(config: Option<&ProxyConfig>) -> geo::IpLookup {
    let files = config
        .and_then(|config| crate::providers::geo_data_files(config).ok())
        .unwrap_or_default();
    geo::IpLookup::from_files(&files)
}

pub(crate) fn lookup_ip(ip: IpAddr, geo: Option<&geo::IpLookup>) -> IpLookupResult {
    let info = geo
        .map(|lookup| lookup.lookup(ip))
        .unwrap_or_else(|| geo::IpInfo {
            lan: geo::is_lan(ip),
            ..Default::default()
        });
    IpLookupResult {
        ip: ip.to_string(),
        family: if ip.is_ipv6() { "ipv6" } else { "ipv4" }.into(),
        lan: info.lan,
        country: info.country,
        asn: info.asn,
        organization: info.organization,
        network: info.network,
    }
}

fn resolve_binding(
    exit: Exit,
    local_ip: Option<IpAddr>,
) -> Option<outbound::interfaces::InterfaceBinding> {
    exit.interface_index
        .and_then(outbound::interfaces::interface_of_index)
        .or_else(|| local_ip.and_then(outbound::interfaces::interface_for_ip))
}

/// Query the OS-selected local source address via a packetless UDP `connect`, distinguishing unavailable address families from remote probe failures.
async fn local_route_ip(exit: Exit, is_ipv6: bool) -> Result<IpAddr, std::io::Error> {
    let socket = outbound::bind_udp(exit, is_ipv6)?;
    let target = SocketAddr::new(if is_ipv6 { FALLBACK_V6 } else { FALLBACK_V4 }, 443);
    socket.connect(target).await?;
    socket.local_addr().map(|addr| addr.ip())
}

async fn probe_stack(
    is_ipv6: bool,
    exit: Exit,
    timeout: Duration,
    geo: Option<&geo::IpLookup>,
) -> EgressStack {
    let family = if is_ipv6 { "ipv6" } else { "ipv4" }.to_owned();
    let route_probe = local_route_ip(exit, is_ipv6).await;
    let route_unavailable = route_probe
        .as_ref()
        .err()
        .is_some_and(outbound::is_route_unavailable);
    let mut local_ip = route_probe.ok();

    if route_unavailable && local_ip.is_none() {
        let binding = resolve_binding(exit, None);
        return EgressStack {
            family,
            status: "unavailable".into(),
            interface: binding.as_ref().map(|b| b.device.clone()),
            service: binding.and_then(|b| b.service),
            error: Some(
                if is_ipv6 {
                    "No usable IPv6 route on the current network"
                } else {
                    "No usable IPv4 route on the current network"
                }
                .into(),
            ),
            ..Default::default()
        };
    }

    let primary = probe_cloudflare_meta(is_ipv6, exit, timeout).await;
    let outcome = match primary {
        Ok(ok) => Ok(ok),
        Err(primary_err) => match probe_cloudflare_trace(is_ipv6, exit, timeout).await {
            Ok(ok) => Ok(ok),
            Err(_) => Err(primary_err),
        },
    };

    match outcome {
        Ok(mut result) => {
            if result.local_ip.is_some() {
                local_ip = result.local_ip.as_deref().and_then(|s| s.parse().ok());
            } else if let Some(ip) = local_ip {
                result.local_ip = Some(ip.to_string());
            }
            let binding = resolve_binding(exit, local_ip);
            result.interface = binding.as_ref().map(|b| b.device.clone());
            result.service = binding.and_then(|b| b.service);
            if let Some(ip) = result
                .public_ip
                .as_deref()
                .and_then(|s| s.parse::<IpAddr>().ok())
            {
                let offline = lookup_ip(ip, geo);
                if result.country.is_none() {
                    result.country = offline.country;
                }
                if result.asn.is_none() {
                    result.asn = offline.asn;
                }
                if result.organization.is_none() {
                    result.organization = offline.organization;
                }
                result.network = offline.network;
            }
            result
        }
        Err((unavailable, error)) => {
            let binding = resolve_binding(exit, local_ip);
            EgressStack {
                family,
                status: if unavailable && local_ip.is_none() {
                    "unavailable"
                } else {
                    "failed"
                }
                .into(),
                local_ip: local_ip.map(|ip| ip.to_string()),
                interface: binding.as_ref().map(|b| b.device.clone()),
                service: binding.and_then(|b| b.service),
                error: Some(error),
                ..Default::default()
            }
        }
    }
}

async fn probe_cloudflare_meta(
    is_ipv6: bool,
    exit: Exit,
    timeout: Duration,
) -> Result<EgressStack, (bool, String)> {
    let family = if is_ipv6 { "ipv6" } else { "ipv4" }.to_owned();
    tokio::time::timeout(timeout, async {
        let addresses = tokio::net::lookup_host((CLOUDFLARE_HOST, 443))
            .await
            .map_err(|_| (false, "Failed to resolve probe host".to_owned()))?;
        let target_ip = addresses
            .map(|addr| addr.ip())
            .find(|ip| ip.is_ipv6() == is_ipv6)
            .ok_or_else(|| {
                (
                    false,
                    "No probe endpoint resolved for the requested address family".to_owned(),
                )
            })?;

        let started = Instant::now();
        let (local_ip, body) = https_get_direct(
            target_ip,
            443,
            CLOUDFLARE_HOST,
            "/meta",
            "application/json",
            Some("https://speed.cloudflare.com/"),
            exit,
        )
        .await?;
        let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
        let info = parse_meta_response(&body).map_err(|e| (false, e))?;
        let server_location = info.colo.as_ref().and_then(|colo| {
            let parts: Vec<_> = [colo.city.as_deref(), colo.iata.as_deref()]
                .into_iter()
                .flatten()
                .filter(|s| !s.is_empty())
                .collect();
            (!parts.is_empty()).then(|| parts.join(" · "))
        });
        Ok(EgressStack {
            family,
            status: "ok".into(),
            public_ip: info.client_ip,
            local_ip: local_ip.map(|ip| ip.to_string()),
            country: info.country.map(|c| c.to_ascii_uppercase()),
            region: info.region.filter(|s| !s.is_empty()),
            city: info.city.filter(|s| !s.is_empty()),
            asn: info.asn,
            organization: info.as_organization.filter(|s| !s.is_empty()),
            server_location,
            provider: Some(CLOUDFLARE_HOST.into()),
            latency_ms: Some(latency_ms),
            ..Default::default()
        })
    })
    .await
    .map_err(|_| (false, "Public egress probe timed out".to_owned()))?
}

async fn probe_cloudflare_trace(
    is_ipv6: bool,
    exit: Exit,
    timeout: Duration,
) -> Result<EgressStack, (bool, String)> {
    let family = if is_ipv6 { "ipv6" } else { "ipv4" }.to_owned();
    let target_ip = if is_ipv6 { FALLBACK_V6 } else { FALLBACK_V4 };
    let host_header = if is_ipv6 {
        format!("[{target_ip}]")
    } else {
        target_ip.to_string()
    };
    tokio::time::timeout(timeout, async {
        let started = Instant::now();
        let (local_ip, body) = https_get_direct(
            target_ip,
            443,
            &host_header,
            "/cdn-cgi/trace",
            "text/plain",
            None,
            exit,
        )
        .await?;
        let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
        let parsed = parse_trace_response(&body).map_err(|e| (false, e))?;
        Ok(EgressStack {
            family,
            status: "ok".into(),
            public_ip: Some(parsed.ip),
            local_ip: local_ip.map(|ip| ip.to_string()),
            country: parsed.country,
            server_location: parsed.colo,
            provider: Some(host_header),
            latency_ms: Some(latency_ms),
            ..Default::default()
        })
    })
    .await
    .map_err(|_| (false, "Public egress probe timed out".to_owned()))?
}

async fn https_get_direct(
    target_ip: IpAddr,
    port: u16,
    host_header: &str,
    path: &str,
    accept: &str,
    referer: Option<&str>,
    exit: Exit,
) -> Result<(Option<IpAddr>, Vec<u8>), (bool, String)> {
    let stream = outbound::Direct
        .connect_tcp(
            &Target {
                host: target_ip.to_string(),
                port,
            },
            exit,
        )
        .await
        .map_err(|error| match error {
            outbound::Error::Connect(io_err) => (
                outbound::is_route_unavailable(&io_err),
                if outbound::is_route_unavailable(&io_err) {
                    "Current network is unavailable".to_owned()
                } else {
                    "Failed to connect to egress probe".to_owned()
                },
            ),
            _ => (false, "Failed to connect to egress probe".to_owned()),
        })?;
    let tcp = outbound::into_tcp(stream).map_err(|_| (false, "Unexpected connection type".to_owned()))?;
    let local_ip = tcp.local_addr().ok().map(|addr| addr.ip());
    let tls_config = tls::client_config(&[b"http/1.1".to_vec()], false, false)
        .map_err(|_| (false, "Failed to configure TLS".to_owned()))?;
    let sni_host = host_header.trim_matches(['[', ']']);
    let server = ServerName::try_from(sni_host.to_owned())
        .map_err(|_| (false, "Invalid probe address".to_owned()))?;
    let stream = TlsConnector::from(Arc::new(tls_config))
        .connect(server, tcp)
        .await
        .map_err(|_| (false, "TLS handshake failed".to_owned()))?;
    let body = send_http_get(stream, host_header, path, accept, referer).await?;
    Ok((local_ip, body))
}

async fn send_http_get<S>(
    stream: S,
    host_header: &str,
    path: &str,
    accept: &str,
    referer: Option<&str>,
) -> Result<Vec<u8>, (bool, String)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(64 * 1024)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| (false, "HTTP connection failed".to_owned()))?;
    let _driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let mut builder = Request::builder()
        .method("GET")
        .uri(path)
        .header(header::HOST, host_header)
        .header(header::ACCEPT, accept)
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::USER_AGENT, "Mozilla/5.0 Cage/0.1")
        .header(header::CONNECTION, "close");
    if let Some(referer) = referer {
        builder = builder.header(header::REFERER, referer);
    }
    let request = builder
        .body(Empty::<Bytes>::new())
        .map_err(|_| (false, "Failed to build HTTP request".to_owned()))?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| (false, "Egress probe request failed".to_owned()))?;
    if !response.status().is_success() {
        return Err((
            false,
            format!("Probe service returned HTTP {}", response.status().as_u16()),
        ));
    }
    let mut body = Vec::new();
    let mut incoming = response.into_body();
    while let Some(frame) = incoming.frame().await {
        let frame = frame.map_err(|_| (false, "Failed to read response body".to_owned()))?;
        if let Ok(data) = frame.into_data() {
            if body.len() + data.len() > MAX_BODY {
                return Err((false, "Probe response exceeded size limit".to_owned()));
            }
            body.extend_from_slice(&data);
        }
    }
    Ok(body)
}

fn parse_meta_response(body: &[u8]) -> Result<NetworkInfo, String> {
    let info: NetworkInfo =
        serde_json::from_slice(body).map_err(|_| "Invalid egress response format".to_owned())?;
    let valid_ip = info
        .client_ip
        .as_deref()
        .and_then(|ip| ip.parse::<IpAddr>().ok())
        .is_some();
    if !valid_ip {
        return Err("Egress response missing valid IP".to_owned());
    }
    Ok(info)
}

struct TraceInfo {
    ip: String,
    country: Option<String>,
    colo: Option<String>,
}

fn parse_trace_response(body: &[u8]) -> Result<TraceInfo, String> {
    let text =
        std::str::from_utf8(body).map_err(|_| "Invalid egress response format".to_owned())?;
    let mut ip = None;
    let mut country = None;
    let mut colo = None;
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            match key.trim() {
                "ip" => {
                    if value.parse::<IpAddr>().is_ok() {
                        ip = Some(value.to_owned());
                    }
                }
                "loc" if value.len() == 2 && value.bytes().all(|b| b.is_ascii_alphabetic()) => {
                    country = Some(value.to_ascii_uppercase());
                }
                "colo" => {
                    colo = Some(value.chars().take(32).collect());
                }
                _ => {}
            }
        }
    }
    let ip = ip.ok_or_else(|| "Egress response missing valid IP".to_owned())?;
    Ok(TraceInfo { ip, country, colo })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cloudflare_meta_and_rejects_invalid_payloads() {
        let body = br#"{"clientIp":"203.0.113.5","asn":4134,"asOrganization":"Chinanet","country":"cn","region":"Shanghai","city":"Shanghai","colo":{"iata":"HKG","city":"Hong Kong"}}"#;
        let parsed = parse_meta_response(body).unwrap();
        assert_eq!(parsed.client_ip.as_deref(), Some("203.0.113.5"));
        assert_eq!(parsed.asn, Some(4134));
        assert_eq!(parsed.as_organization.as_deref(), Some("Chinanet"));
        assert!(parse_meta_response(br#"{"clientIp":"not-an-ip"}"#).is_err());
        assert!(parse_meta_response(b"invalid json").is_err());
    }

    #[test]
    fn parses_cloudflare_trace_and_rejects_missing_ip() {
        let trace = b"fl=12f34\nip=2001:db8::42\nloc=sg\ncolo=SIN\n";
        let parsed = parse_trace_response(trace).unwrap();
        assert_eq!(parsed.ip, "2001:db8::42");
        assert_eq!(parsed.country.as_deref(), Some("SG"));
        assert_eq!(parsed.colo.as_deref(), Some("SIN"));
        assert!(parse_trace_response(b"loc=CN\ncolo=HKG\n").is_err());
    }

    #[test]
    fn lookup_ip_detects_lan_and_public_addresses() {
        let Some(dir) = std::env::var_os("CAGE_GEO_DIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
        else {
            return;
        };
        if !dir.join("asn.mmdb").is_file() {
            return;
        }
        let geo = geo::IpLookup::from_dir(&dir);
        let lan = lookup_ip("192.168.1.1".parse().unwrap(), Some(&geo));
        assert!(lan.lan);
        assert_eq!(lan.family, "ipv4");
        assert!(lan.country.is_none());

        let pub_v4 = lookup_ip("1.1.1.1".parse().unwrap(), Some(&geo));
        assert!(!pub_v4.lan);
        assert_eq!(pub_v4.family, "ipv4");
        assert_eq!(pub_v4.asn, Some(13335));
        assert!(pub_v4.network.is_some());

        let pub_v6 = lookup_ip("2606:4700:4700::1111".parse().unwrap(), Some(&geo));
        assert!(!pub_v6.lan);
        assert_eq!(pub_v6.family, "ipv6");
        assert_eq!(pub_v6.asn, Some(13335));
    }

    #[cfg(feature = "network-diagnostics")]
    #[tokio::test]
    async fn lookup_mode_runs_without_network_and_populates_report() {
        let params = Params {
            tool: crate::diagnostics::Tool::Egress,
            iperf3: Default::default(),
            dns_scope: Default::default(),
            max_hops: 30,
            max_mtu: traceroute::DEFAULT_MAX_MTU,
            target: "192.168.1.1".into(),
            port: None,
            family: Family::Auto,
            proxy_id: None,
            timeout_ms: 5000,
            attempts: 1,
            method: "GET".into(),
        };
        let mut report = Report::default();
        run(None, &params, &mut report, &|_| {}).await;
        let egress = report.egress.unwrap();
        assert_eq!(egress.mode, "lookup");
        let lookup = egress.lookup.unwrap();
        assert_eq!(lookup.ip, "192.168.1.1");
        assert!(lookup.lan);
        assert_eq!(report.selected_ip, Some("192.168.1.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn send_http_get_enforces_status_and_size_bounds() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (client, mut server) = tokio::io::duplex(4096);
        let payload = br#"{"clientIp":"198.51.100.7","asn":64500,"asOrganization":"ExampleNet","country":"CN"}"#;
        tokio::spawn(async move {
            let mut reader = BufReader::new(&mut server);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "GET /meta HTTP/1.1\r\n");
            let mut saw_referer = false;
            loop {
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" {
                    break;
                }
                if line.eq_ignore_ascii_case("referer: https://speed.cloudflare.com/\r\n") {
                    saw_referer = true;
                }
            }
            assert!(saw_referer);
            server
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        payload.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            server.write_all(payload).await.unwrap();
        });
        let body = send_http_get(
            client,
            "speed.cloudflare.com",
            "/meta",
            "application/json",
            Some("https://speed.cloudflare.com/"),
        )
        .await
        .unwrap();
        let meta = parse_meta_response(&body).unwrap();
        assert_eq!(meta.client_ip.as_deref(), Some("198.51.100.7"));

        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut reader = BufReader::new(&mut server);
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            server
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let err = send_http_get(
            client,
            "speed.cloudflare.com",
            "/meta",
            "application/json",
            None,
        )
        .await
        .unwrap_err();
        assert!(err.1.contains("503"));
    }
}
