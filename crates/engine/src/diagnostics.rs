//! One-shot active diagnostics without registering traffic sessions; target addresses remain fixed within a task.
use crate::ProxyConfig;
use bytes::Bytes;
use http::{Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use outbound::{Outbound, Target};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Tool {
    Traceroute,
    Ping,
    PathMtu,
    Dns,
    Tcp,
    Http,
    Stun,
    Nat,
    DnsLeak,
    Iperf3,
    Egress,
    Ech,
}
pub use crate::egress::Family;
fn default_timeout() -> u64 {
    5000
}
fn default_attempts() -> usize {
    3
}
fn default_hops() -> u8 {
    30
}
fn default_max_mtu() -> u16 {
    traceroute::DEFAULT_MAX_MTU
}
fn default_method() -> String {
    "GET".into()
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Params {
    pub tool: Tool,
    #[serde(default)]
    pub iperf3: iperf3::Options,
    #[serde(default)]
    pub dns_scope: crate::diagnostics_dns::Scope,
    #[serde(default = "default_hops")]
    pub max_hops: u8,
    #[serde(default = "default_max_mtu")]
    pub max_mtu: u16,
    pub target: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub family: Family,
    #[serde(default)]
    pub proxy_id: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_attempts")]
    pub attempts: usize,
    #[serde(default = "default_method")]
    pub method: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    pub sequence: usize,
    pub elapsed_ms: f64,
    pub connect_ms: Option<f64>,
    pub tls_ms: Option<f64>,
    /// Elapsed time from request start (before outbound dial) until complete response headers are received; not TTFB.
    pub response_head_ms: Option<f64>,
    pub status_code: Option<u16>,
    pub tls_version: Option<String>,
    pub body_bytes: usize,
    pub body_truncated: bool,
    pub system_error: Option<i32>,
    pub error_kind: Option<String>,
    pub error: Option<String>,
}
impl Sample {
    pub(crate) fn new(sequence: usize) -> Self {
        Self {
            sequence,
            elapsed_ms: 0.,
            connect_ms: None,
            tls_ms: None,
            response_head_ms: None,
            status_code: None,
            tls_version: None,
            body_bytes: 0,
            body_truncated: false,
            system_error: None,
            error_kind: None,
            error: None,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsAddress {
    pub ip: IpAddr,
    pub fake_ip: bool,
    pub lan: bool,
    pub country: Option<String>,
    pub geo_ip_network: Option<String>,
    pub geo_ip_tags: Vec<String>,
    pub asn: Option<u32>,
    pub organization: Option<String>,
    pub network: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsReport {
    pub geo_ip_build_epoch: Option<u64>,
    pub site_categories: Option<Vec<String>>,
    pub addresses: Vec<DnsAddress>,
}

fn dns_attribution(
    host: &str,
    addresses: Vec<IpAddr>,
    fake_ips: &dns::FakeIp,
    files: &geo::DataFiles,
) -> DnsReport {
    let lookup = geo::IpLookup::from_files(files);
    let geo_ip_build_epoch = lookup.geo_ip_build_epoch();
    let site_categories = if host.parse::<IpAddr>().is_ok() {
        None
    } else {
        geo::matching_site_categories_with(host, files).ok()
    };
    let addresses = addresses
        .into_iter()
        .map(|ip| {
            let fake_ip = fake_ips.contains(ip);
            let geo = (!fake_ip).then_some(&lookup);
            let info = crate::egress::lookup_ip(ip, geo);
            let entry = geo
                .filter(|_| !info.lan)
                .map(|lookup| lookup.geo_ip_entry(ip))
                .unwrap_or_default();
            DnsAddress {
                ip,
                fake_ip,
                lan: !fake_ip && info.lan,
                country: info.country,
                geo_ip_network: entry.network,
                geo_ip_tags: entry.tags,
                asn: info.asn,
                organization: info.organization,
                network: info.network,
            }
        })
        .collect();
    DnsReport {
        geo_ip_build_epoch,
        site_categories,
        addresses,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    #[serde(default)]
    pub iperf3: Option<iperf3::Report>,
    #[serde(default)]
    pub stun: Option<stun::Report>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsReport>,
    #[serde(default)]
    pub dns_exit: Option<crate::diagnostics_dns::Observation>,
    #[serde(default)]
    pub egress: Option<crate::egress::EgressReport>,
    #[cfg(feature = "ech")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech: Option<crate::ech_check::Report>,
    #[serde(default)]
    pub ping: Option<PingSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_mtu: Option<PathMtuReport>,
    pub hops: Vec<Hop>,
    pub trace_method: Option<String>,
    pub trace_outcome: Option<String>,
    pub stage: String,
    pub addresses: Vec<IpAddr>,
    pub selected_ip: Option<IpAddr>,
    pub resolve_ms: Option<f64>,
    pub samples: Vec<Sample>,
}
impl Default for Report {
    fn default() -> Self {
        Self {
            iperf3: None,
            stun: None,
            dns: None,
            dns_exit: None,
            egress: None,
            #[cfg(feature = "ech")]
            ech: None,
            ping: None,
            path_mtu: None,
            hops: vec![],
            trace_method: None,
            trace_outcome: None,
            stage: "resolving".into(),
            addresses: vec![],
            selected_ip: None,
            resolve_ms: None,
            samples: vec![],
        }
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingSummary {
    pub sent: usize,
    pub received: usize,
    pub failed: usize,
    pub pending: usize,
    pub loss_percent: Option<f64>,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub stddev_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
}
impl PingSummary {
    pub(crate) fn update(&mut self, samples: &[Sample]) {
        let rtts: Vec<f64> = samples
            .iter()
            .filter(|s| s.error.is_none())
            .map(|s| s.elapsed_ms)
            .collect();
        self.received = rtts.len();
        self.failed = samples.len() - self.received;
        self.pending = self.sent.saturating_sub(samples.len());
        self.loss_percent =
            (!samples.is_empty()).then(|| self.failed as f64 * 100. / samples.len() as f64);
        self.min_ms = rtts.iter().copied().reduce(f64::min);
        self.max_ms = rtts.iter().copied().reduce(f64::max);
        self.avg_ms = (!rtts.is_empty()).then(|| rtts.iter().sum::<f64>() / rtts.len() as f64);
        self.stddev_ms = self.avg_ms.map(|avg| {
            (rtts.iter().map(|v| (v - avg).powi(2)).sum::<f64>() / rtts.len() as f64).sqrt()
        });
        let differences: Vec<f64> = samples
            .windows(2)
            .filter(|s| s[0].error.is_none() && s[1].error.is_none())
            .map(|s| (s[1].elapsed_ms - s[0].elapsed_ms).abs())
            .collect();
        self.jitter_ms = (!differences.is_empty())
            .then(|| differences.iter().sum::<f64>() / differences.len() as f64);
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathMtuProbeRecord {
    pub sequence: usize,
    pub mtu: u16,
    pub payload_bytes: u16,
    pub attempts: u8,
    pub address: Option<IpAddr>,
    pub rtt_ms: Option<f64>,
    pub outcome: String,
    pub reported_mtu: Option<u16>,
    pub error: Option<String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathMtuReport {
    pub min_mtu: u16,
    pub max_mtu: u16,
    pub header_bytes: u16,
    pub current_mtu: Option<u16>,
    pub mtu: Option<u16>,
    pub payload_bytes: Option<u16>,
    pub reported_mtu: Option<u16>,
    pub limiting_router: Option<IpAddr>,
    pub limit: Option<String>,
    pub outcome: Option<String>,
    pub probes: Vec<PathMtuProbeRecord>,
}
fn elapsed(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.
}
fn safe_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or_else(
            || !ip.is_unspecified() && !ip.is_multicast() && !ip.is_unicast_link_local(),
            |mapped| safe_ip(IpAddr::V4(mapped)),
        ),
    }
}
fn host_valid(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return safe_ip(ip);
    }
    !host.contains(':')
        && host.trim_end_matches('.').split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
fn uri(params: &Params) -> Result<Uri, String> {
    let uri: Uri = params
        .target
        .parse()
        .map_err(|_| "Please enter a valid HTTP or HTTPS URL")?;
    if params.target.len() > 2048
        || params.target.contains('#')
        || !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri.authority().is_none_or(|a| a.as_str().contains('@'))
        || !uri
            .host()
            .is_some_and(|host| host_valid(host.trim_matches(['[', ']'])))
        || uri.port_u16() == Some(0)
    {
        return Err("Please enter an HTTP or HTTPS URL without credentials or fragments".into());
    }
    Ok(uri)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HopProbe {
    pub ip: Option<IpAddr>,
    pub rtt_ms: Option<f64>,
    pub upper_bound: bool,
    pub note: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hop {
    pub ttl: u8,
    pub probes: Vec<HopProbe>,
    pub reached: bool,
}

pub fn validate(params: &Params, config: Option<&ProxyConfig>) -> Result<(), String> {
    if !(200..=15000).contains(&params.timeout_ms) || !(1..=10).contains(&params.attempts) {
        return Err(
            "Attempts must be between 1 and 10, and timeout must be between 200 and 15000 ms"
                .into(),
        );
    }
    if params.tool == Tool::Iperf3 {
        params
            .iperf3
            .validate()
            .map_err(|_| "Speed test duration must be 1 to 30 seconds with 1 to 8 streams".to_owned())?;
        if params.port == Some(0) {
            return Err("Please enter a port between 1 and 65535".into());
        }
    }
    if params.tool == Tool::Ping && params.timeout_ms > 10000 {
        return Err("Ping timeout must be between 200 and 10000 ms".into());
    }
    if params.tool == Tool::PathMtu {
        if params.timeout_ms > 10000 {
            return Err("Path MTU timeout must be between 200 and 10000 ms".into());
        }
        let min_mtu = if params.family == Family::Ipv6
            || params.target.parse::<std::net::Ipv6Addr>().is_ok()
        {
            traceroute::IPV6_MIN_MTU
        } else {
            traceroute::IPV4_MIN_MTU
        };
        if !(min_mtu..=traceroute::MAX_MTU_LIMIT).contains(&params.max_mtu) {
            return Err(format!(
                "Probe upper bound must be between {min_mtu} and {} bytes",
                traceroute::MAX_MTU_LIMIT
            ));
        }
    }
    if params.tool == Tool::Traceroute
        && (!(1..=64).contains(&params.max_hops)
            || params.timeout_ms > 3000
            || params.timeout_ms < 1000
            || params.timeout_ms % 1000 != 0)
    {
        return Err(
            "Max hops must be between 1 and 64, and timeout must be 1000, 2000, or 3000 ms".into(),
        );
    }
    if params.tool == Tool::Nat && params.family == Family::Ipv6 {
        return Err("NAT type detection only supports IPv4".into());
    }
    if matches!(params.tool, Tool::Stun | Tool::Nat) && params.port == Some(0) {
        return Err("Please enter a port between 1 and 65535".into());
    }
    if params.tool == Tool::DnsLeak {
        if params.target != "dnsleak.dev" {
            return Err("Invalid DNS leak test service".into());
        }
        if params.dns_scope == crate::diagnostics_dns::Scope::Cage
            && !config.is_some_and(|c| c.dns.is_some())
        {
            return Err("Please configure Cage DNS first".into());
        }
    }
    match params.tool {
        Tool::Http => {
            uri(params)?;
            if !matches!(params.method.as_str(), "GET" | "HEAD") {
                return Err("Only GET and HEAD methods are supported".into());
            }
        }
        Tool::Egress => {
            let target = params.target.trim();
            if !target.is_empty() && target.parse::<IpAddr>().is_err() {
                return Err(
                    "Leave empty to probe local egress, or enter a valid IP address".into(),
                );
            }
        }
        Tool::Ech => {
            #[cfg(not(feature = "ech"))]
            return Err(crate::feature_disabled("ech"));
            #[cfg(feature = "ech")]
            crate::ech_check::validate_target(&params.target)?;
        }
        _ if !host_valid(&params.target) => {
            return Err("Please enter a valid IP address or domain name".into());
        }
        Tool::Tcp if params.port.is_none_or(|p| p == 0) => {
            return Err("Please enter a port between 1 and 65535".into());
        }
        _ => {}
    }
    if params.proxy_id.is_some() && !matches!(params.tool, Tool::Http | Tool::Iperf3) {
        return Err("This diagnostic does not support routing through a proxy".into());
    }
    if let Some(id) = &params.proxy_id {
        if !config.is_some_and(|c| c.proxies.iter().any(|p| p.id.as_ref() == Some(id))) {
            return Err("Selected proxy no longer exists; please choose another".into());
        }
    }
    Ok(())
}
fn classify(error: &std::io::Error) -> (&'static str, &'static str) {
    use std::io::ErrorKind::*;
    match error.kind() {
        ConnectionRefused => ("refused", "Connection refused"),
        TimedOut => ("timeout", "Connection timed out"),
        NetworkUnreachable | NetworkDown | NotConnected | AddrNotAvailable => {
            ("networkUnavailable", "Network unavailable")
        }
        _ => ("connect", "Connection failed"),
    }
}
struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn run(
    config: Option<ProxyConfig>,
    params: Params,
    progress: impl Fn(&Report) + Send,
) -> Report {
    let mut report = Report::default();
    if params.tool == Tool::DnsLeak {
        crate::diagnostics_dns::run(
            config
                .as_ref()
                .expect("DNS diagnostics require saved config"),
            &params,
            &mut report,
            &progress,
        )
        .await;
        report.stage = "finished".into();
        progress(&report);
        return report;
    }
    if params.tool == Tool::Egress {
        crate::egress::run(config.as_ref(), &params, &mut report, &progress).await;
        report.stage = "finished".into();
        progress(&report);
        return report;
    }
    #[cfg(feature = "ech")]
    if params.tool == Tool::Ech {
        report.stage = "probingEch".into();
        progress(&report);
        let exit = config.as_ref().map(ProxyConfig::dns_exit).transpose();
        let result = match exit {
            Ok(exit) => crate::ech_check::run(&params.target, exit.unwrap_or_default(), None).await,
            Err(error) => Err(error),
        };
        match result {
            Ok(ech) => {
                report.selected_ip = ech.endpoint.map(|address| address.ip());
                report.ech = Some(ech);
            }
            Err(error) => {
                let mut sample = Sample::new(1);
                sample.error = Some(error);
                report.samples.push(sample);
            }
        }
        report.stage = "finished".into();
        progress(&report);
        return report;
    }
    let parsed = (params.tool == Tool::Http).then(|| uri(&params).expect("validated URL"));
    let host = parsed
        .as_ref()
        .and_then(Uri::host)
        .map(|h| h.trim_matches(['[', ']']))
        .unwrap_or(&params.target)
        .to_owned();
    let started = Instant::now();
    let resolved = match host.parse::<IpAddr>() {
        Ok(ip) => Ok(vec![ip]),
        Err(_) => match tokio::time::timeout(
            Duration::from_millis(params.timeout_ms),
            tokio::net::lookup_host((host.as_str(), 0)),
        )
        .await
        {
            Ok(Ok(addresses)) => Ok(addresses.map(|a| a.ip()).collect::<Vec<_>>()),
            Ok(Err(_)) => Err(("resolve", "System DNS resolution failed")),
            Err(_) => Err(("timeout", "System DNS resolution timed out")),
        },
    };
    report.resolve_ms = host.parse::<IpAddr>().is_err().then(|| elapsed(started));
    match resolved {
        Ok(addresses) => {
            for ip in addresses.into_iter().filter(|ip| {
                safe_ip(*ip)
                    && params.family.allows(*ip)
                    && (params.tool != Tool::Nat || ip.is_ipv4())
            }) {
                if !report.addresses.contains(&ip) && report.addresses.len() < 64 {
                    report.addresses.push(ip);
                }
            }
        }
        Err((kind, message)) => {
            let mut sample = Sample::new(1);
            sample.error_kind = Some(kind.into());
            sample.error = Some(message.into());
            sample.elapsed_ms = elapsed(started);
            report.samples.push(sample);
        }
    }
    if report.addresses.is_empty() && report.samples.is_empty() {
        let mut sample = Sample::new(1);
        sample.error_kind = Some("noAddress".into());
        sample.error = Some("No valid address found for the selected address family".into());
        report.samples.push(sample);
    }
    if report.addresses.is_empty() || params.tool == Tool::Dns {
        if params.tool == Tool::Dns {
            let addresses = report.addresses.clone();
            let files = config
                .as_ref()
                .and_then(|config| crate::providers::geo_data_files(config).ok())
                .unwrap_or_default();
            report.stage = "dnsAttribution".into();
            progress(&report);
            report.dns = tokio::task::spawn_blocking(move || {
                dns_attribution(&host, addresses, dns::FakeIp::global(), &files)
            })
            .await
            .ok();
        }
        report.stage = "finished".into();
        progress(&report);
        return report;
    }
    let ip = report.addresses[0];
    report.selected_ip = Some(ip);
    report.stage = "connecting".into();
    progress(&report);
    if matches!(params.tool, Tool::Traceroute | Tool::Ping | Tool::PathMtu) {
        crate::diagnostics_trace::run(config.as_ref(), &params, &mut report, &progress).await;
        report.stage = "finished".into();
        progress(&report);
        return report;
    }
    if matches!(params.tool, Tool::Stun | Tool::Nat) {
        crate::diagnostics_stun::run(config.as_ref(), &params, &mut report, &progress).await;
        report.stage = "finished".into();
        progress(&report);
        return report;
    }
    let config = config
        .expect("connection diagnostics require saved config")
        .effective()
        .expect("validated config")
        .into_owned();
    let mut exit = config.dns_exit().expect("validated exit");
    exit.dscp = (config.bypass_dscp != 0).then_some(config.bypass_dscp);
    let out: Arc<dyn Outbound> = if let Some(id) = &params.proxy_id {
        let name = &config
            .proxies
            .iter()
            .find(|p| p.id.as_ref() == Some(id))
            .expect("validated proxy")
            .name;
        match config.proxy_outbound(name) {
            Ok(out) => out,
            Err(_) => {
                let mut sample = Sample::new(1);
                sample.error_kind = Some("proxyUnavailable".into());
                sample.error = Some("Proxy outbound is unavailable".into());
                report.samples.push(sample);
                report.stage = "finished".into();
                progress(&report);
                return report;
            }
        }
    } else {
        Arc::new(outbound::Direct)
    };
    let port = parsed
        .as_ref()
        .map(|u| {
            u.port_u16().unwrap_or(if u.scheme_str() == Some("https") {
                443
            } else {
                80
            })
        })
        .unwrap_or(params.port.unwrap_or(443));
    let target = Target {
        host: ip.to_string(),
        port,
    };
    if params.tool == Tool::Iperf3 {
        let target = Target {
            host: ip.to_string(),
            port: params.port.unwrap_or(iperf3::DEFAULT_PORT),
        };
        report.iperf3 = Some(iperf3::Report::default());
        report.stage = "connecting".into();
        progress(&report);
        let result = iperf3::run(
            params.iperf3.clone(),
            Duration::from_millis(params.timeout_ms),
            || async {
                out.connect_tcp(&target, exit).await.map_err(|e| match e {
                    outbound::Error::Connect(e) => e,
                    _ => std::io::Error::other("Outbound connection failed"),
                })
            },
            |snapshot| {
                report.stage = if snapshot.elapsed_secs >= params.iperf3.duration_secs as f64 {
                    "speedExchanging"
                } else {
                    "speedTesting"
                }
                .into();
                report.iperf3 = Some(snapshot.clone());
                progress(&report);
            },
        )
        .await;
        match result {
            Ok(snapshot) => report.iperf3 = Some(snapshot),
            Err(error) => {
                let mut sample = Sample::new(1);
                sample.error_kind = Some("iperf3".into());
                sample.error = Some(
                    match error.kind() {
                        std::io::ErrorKind::WouldBlock => {
                            "Speed test server is busy; please try again later"
                        }
                        std::io::ErrorKind::TimedOut => {
                            "Speed test connection timed out; check server address and port"
                        }
                        _ => {
                            "Speed test failed; ensure the target runs a compatible iperf3 TCP service"
                        }
                    }
                    .into(),
                );
                report.samples.push(sample);
            }
        }
        report.stage = "finished".into();
        progress(&report);
        return report;
    }
    let count = if params.tool == Tool::Http {
        1
    } else {
        params.attempts
    };
    for sequence in 1..=count {
        let mut sample = Sample::new(sequence);
        let start = Instant::now();
        let operation = async {
            let stream = out.connect_tcp(&target, exit).await.map_err(|e| match e {
                outbound::Error::Connect(e) => classify(&e),
                _ => ("connect", "Outbound connection failed"),
            })?;
            sample.connect_ms = Some(elapsed(start));
            if let Some(uri) = &parsed {
                let stream: outbound::BoxStream = if uri.scheme_str() == Some("https") {
                    report.stage = "tls".into();
                    progress(&report);
                    let tls_start = Instant::now();
                    let tls = tls::client_config(&[b"http/1.1".to_vec()], false, false)
                        .map_err(|_| ("tls", "Failed to configure TLS"))?;
                    let server = tls::server_name(&host)
                        .map_err(|_| ("tls", "Invalid TLS certificate hostname"))?;
                    let stream = TlsConnector::from(Arc::new(tls))
                        .connect(server, stream)
                        .await
                        .map_err(|_| {
                            (
                                "tls",
                                "TLS handshake failed; check the certificate and target service",
                            )
                        })?;
                    sample.tls_ms = Some(elapsed(tls_start));
                    sample.tls_version = stream
                        .get_ref()
                        .1
                        .protocol_version()
                        .map(|v| format!("{v:?}"));
                    Box::new(stream)
                } else {
                    stream
                };
                report.stage = "response".into();
                progress(&report);
                let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
                    .max_buf_size(64 * 1024)
                    .handshake(TokioIo::new(stream))
                    .await
                    .map_err(|_| ("http", "HTTP connection failed"))?;
                let _driver = Driver(tokio::spawn(async move {
                    let _ = connection.await;
                }));
                let request = http::Request::builder()
                    .method(params.method.as_str())
                    .uri(uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"))
                    .header(header::HOST, uri.authority().unwrap().as_str())
                    .header(header::CONNECTION, "close")
                    .header(header::CACHE_CONTROL, "no-cache")
                    .body(Empty::<Bytes>::new())
                    .map_err(|_| ("http", "Invalid HTTP request"))?;
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|_| ("http", "No valid HTTP response received"))?;
                sample.status_code = Some(response.status().as_u16());
                sample.response_head_ms = Some(elapsed(start));
                let mut body = response.into_body();
                while let Some(frame) = body.frame().await {
                    let frame = frame.map_err(|_| ("body", "Failed to read response body"))?;
                    if let Ok(data) = frame.into_data() {
                        let available = 65536 - sample.body_bytes;
                        sample.body_bytes += data.len().min(available);
                        if data.len() >= available {
                            sample.body_truncated = true;
                            break;
                        }
                    }
                }
            }
            Ok::<(), (&str, &str)>(())
        };
        let result =
            tokio::time::timeout(Duration::from_millis(params.timeout_ms), operation).await;
        let error = match result {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(e),
            Err(_) => Some(("timeout", "Probe timed out")),
        };
        if let Some((kind, message)) = error {
            sample.error_kind = Some(kind.into());
            sample.error = Some(message.into());
        }
        sample.elapsed_ms = elapsed(start);
        report.samples.push(sample);
        report.stage = if sequence == count {
            "finished"
        } else {
            "waiting"
        }
        .into();
        progress(&report);
        if sequence < count {
            tokio::time::sleep(Duration::from_secs(1)).await;
            report.stage = "connecting".into();
            progress(&report);
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    fn config() -> ProxyConfig {
        serde_json::from_str("{}").unwrap()
    }
    fn params(tool: Tool, target: String) -> Params {
        Params {
            tool,
            iperf3: Default::default(),
            dns_scope: Default::default(),
            max_hops: 30,
            max_mtu: traceroute::DEFAULT_MAX_MTU,
            target,
            port: Some(443),
            family: Family::Auto,
            proxy_id: None,
            timeout_ms: 1000,
            attempts: 1,
            method: "GET".into(),
        }
    }
    #[test]
    fn ping_statistics_exclude_pending_and_do_not_bridge_missing_replies() {
        let mut summary = PingSummary {
            sent: 5,
            ..Default::default()
        };
        let mut samples: Vec<Sample> = [10., 20., 999., 40.]
            .into_iter()
            .enumerate()
            .map(|(i, rtt)| {
                let mut s = Sample::new(i + 1);
                s.elapsed_ms = rtt;
                s
            })
            .collect();
        samples[2].error = Some("No response".into());
        summary.update(&samples);
        assert_eq!(
            (summary.received, summary.failed, summary.pending),
            (3, 1, 1)
        );
        assert_eq!(summary.loss_percent, Some(25.));
        assert_eq!(summary.min_ms, Some(10.));
        assert_eq!(summary.max_ms, Some(40.));
        assert!((summary.avg_ms.unwrap() - 70. / 3.).abs() < 1e-9);
        assert!((summary.stddev_ms.unwrap() - (1400_f64 / 9.).sqrt()).abs() < 1e-9);
        assert_eq!(summary.jitter_ms, Some(10.));
        summary.update(&[]);
        assert_eq!(summary.loss_percent, None);
        assert_eq!(summary.avg_ms, None);
        assert_eq!(summary.jitter_ms, None);
        summary.update(&samples[2..3]);
        assert_eq!(summary.loss_percent, Some(100.));
        assert_eq!(summary.min_ms, None);
    }

    #[tokio::test]
    #[ignore = "requires local ICMP privileges"]
    async fn ping_native_backend_loopback() {
        for target in ["127.0.0.1", "::1"] {
            let mut p = params(Tool::Ping, target.into());
            p.attempts = 2;
            let report = run(None, p, |_| {}).await;
            assert_eq!(report.samples.len(), 2);
            assert!(report.samples.iter().all(|s| s.error.is_none()));
            let summary = report.ping.unwrap();
            assert_eq!((summary.sent, summary.received, summary.pending), (2, 2, 0));
            assert_eq!(summary.loss_percent, Some(0.));
        }
    }

    #[test]
    fn validates_targets_and_rejects_unsupported_paths_before_probing() {
        for target in [
            "https://user:pass@example.com",
            "file:///etc/passwd",
            "https://example.com/#x",
            "https://224.0.0.1/",
            "https://[fe80::1]/",
        ] {
            assert!(
                validate(&params(Tool::Http, target.into()), None).is_err(),
                "{target}"
            );
        }
        for target in ["127.0.0.1", "example.com", "::1"] {
            assert!(validate(&params(Tool::Tcp, target.into()), None).is_ok());
        }
        let mut p = params(Tool::Tcp, "localhost".into());
        p.proxy_id = Some("missing".into());
        assert!(validate(&p, Some(&config())).is_err());
        p.proxy_id = None;
        p.port = Some(0);
        assert!(validate(&p, None).is_err());
        let mut p = params(Tool::Dns, "example.com; touch /tmp/x".into());
        assert!(validate(&p, None).is_err());
        p.target = "localhost".into();
        p.timeout_ms = 1;
        assert!(validate(&p, None).is_err());
        assert!(validate(&params(Tool::Egress, "".into()), None).is_ok());
        assert!(validate(&params(Tool::Egress, "1.1.1.1".into()), None).is_ok());
        assert!(validate(&params(Tool::Egress, "192.168.1.1".into()), None).is_ok());
        assert!(validate(&params(Tool::Egress, "example.com".into()), None).is_err());
        let mut p = params(Tool::Egress, "".into());
        p.proxy_id = Some("proxy".into());
        assert!(validate(&p, Some(&config())).is_err());

        assert!(validate(&params(Tool::PathMtu, "1.1.1.1".into()), None).is_ok());
        assert!(validate(&params(Tool::PathMtu, "example.com".into()), None).is_ok());
        assert!(validate(&params(Tool::PathMtu, "2001:db8::1".into()), None).is_ok());
        let mut p = params(Tool::PathMtu, "1.1.1.1".into());
        p.max_mtu = 9000;
        assert!(validate(&p, None).is_ok());
        p.max_mtu = 9001;
        assert!(validate(&p, None).is_err());
        p.max_mtu = 67;
        assert!(validate(&p, None).is_err());
        p.max_mtu = 1200;
        assert!(validate(&p, None).is_ok());
        p.family = Family::Ipv6;
        assert!(validate(&p, None).is_err());
        let mut p6 = params(Tool::PathMtu, "2001:db8::1".into());
        p6.max_mtu = 1279;
        assert!(validate(&p6, None).is_err());
        p6.max_mtu = 1280;
        assert!(validate(&p6, None).is_ok());
        p6.timeout_ms = 10001;
        assert!(validate(&p6, None).is_err());
        p6.timeout_ms = 1500;
        p6.proxy_id = Some("proxy".into());
        assert!(validate(&p6, Some(&config())).is_err());
    }

    #[tokio::test]
    async fn path_mtu_params_deserialize_and_handle_family_mismatch_without_probing() {
        let parsed: Params =
            serde_json::from_value(serde_json::json!({"tool": "pathMtu", "target": "127.0.0.1"}))
                .unwrap();
        assert_eq!(parsed.tool, Tool::PathMtu);
        assert_eq!(parsed.max_mtu, traceroute::DEFAULT_MAX_MTU);

        let mut p = params(Tool::PathMtu, "127.0.0.1".into());
        p.family = Family::Ipv6;
        let report = run(None, p, |_| {}).await;
        assert_eq!(report.stage, "finished");
        assert!(report.path_mtu.is_none());
        assert_eq!(report.samples[0].error_kind.as_deref(), Some("noAddress"));

        // Under auto address family, resolving to IPv6 with max_mtu below 1280 must fail immediately without sending probes.
        let mut low_v6 = params(Tool::PathMtu, "::1".into());
        low_v6.max_mtu = 1000;
        let report = run(None, low_v6, |_| {}).await;
        assert_eq!(report.trace_outcome.as_deref(), Some("executionFailed"));
        assert_eq!(
            report.path_mtu.as_ref().and_then(|r| r.outcome.as_deref()),
            Some("executionFailed")
        );
        assert_eq!(
            report.samples[0].error_kind.as_deref(),
            Some("invalidInput")
        );
    }

    #[tokio::test]
    #[ignore = "requires local ICMP privileges"]
    async fn path_mtu_native_backend_loopback() {
        for target in ["127.0.0.1", "::1"] {
            let p = params(Tool::PathMtu, target.into());
            let report = run(None, p, |_| {}).await;
            assert!(report.samples.is_empty(), "{:?}", report.samples);
            let pmtu = report.path_mtu.expect("path_mtu report");
            assert_eq!(pmtu.mtu, Some(traceroute::DEFAULT_MAX_MTU));
            assert_eq!(pmtu.outcome.as_deref(), Some("found"));
            assert_eq!(pmtu.limit.as_deref(), Some("reachedMax"));
        }
    }
    #[tokio::test]
    async fn stun_uses_custom_udp_server_and_preserves_binding_when_nat_is_unsupported() {
        use tokio::net::UdpSocket;
        for tool in [Tool::Stun, Tool::Nat] {
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut p = params(tool, "127.0.0.1".into());
            p.port = Some(server.local_addr().unwrap().port());
            p.family = Family::Ipv4;
            assert!(validate(&p, Some(&config())).is_ok());
            let worker = tokio::spawn(async move {
                let mut buffer = [0; 100];
                let (length, client) = server.recv_from(&mut buffer).await.unwrap();
                assert_eq!(length, 20);
                let mut reply = buffer[..20].to_vec();
                reply[0..2].copy_from_slice(&0x0101_u16.to_be_bytes());
                reply[2..4].copy_from_slice(&12_u16.to_be_bytes());
                // A valid MAPPED-ADDRESS without discovery extensions.
                reply.extend_from_slice(&[0, 1, 0, 8, 0, 1]);
                reply.extend_from_slice(&client.port().to_be_bytes());
                let IpAddr::V4(ip) = client.ip() else {
                    panic!("IPv4 client")
                };
                reply.extend_from_slice(&ip.octets());
                server.send_to(&reply, client).await.unwrap();
            });
            let report = run(Some(config()), p.clone(), |_| {}).await;
            worker.await.unwrap();
            assert_eq!(report.stage, "finished");
            assert!(report.samples.is_empty());
            let result = report.stun.unwrap();
            assert_eq!(result.server.port(), p.port.unwrap());
            assert_eq!(result.probes[0].outcome, stun::Outcome::Success);
            assert!(result.mapped_address.is_some());
            assert!(result.nat_type.is_none());
            assert_eq!(
                result.support,
                if tool == Tool::Nat {
                    stun::Support::Unsupported
                } else {
                    stun::Support::NotTested
                }
            );
            p.proxy_id = Some("proxy".into());
            assert!(validate(&p, Some(&config())).is_err());
            p.proxy_id = None;
            p.port = Some(0);
            assert!(validate(&p, Some(&config())).is_err());
            if tool == Tool::Nat {
                p.port = Some(3478);
                p.family = Family::Ipv6;
                assert!(validate(&p, Some(&config())).is_err());
            }
        }
    }

    #[test]
    fn dns_exit_requires_a_known_provider_and_configured_cage_scope() {
        let mut p = params(Tool::DnsLeak, "dnsleak.dev".into());
        assert!(validate(&p, Some(&config())).is_ok());
        p.dns_scope = crate::diagnostics_dns::Scope::Cage;
        assert!(validate(&p, Some(&config())).is_err());
        let configured: ProxyConfig =
            serde_json::from_str(r#"{"dns":{"upstreams":[{"name":"system","type":"system"}]}}"#)
                .unwrap();
        assert!(validate(&p, Some(&configured)).is_ok());
        p.target = "untrusted.example".into();
        assert!(validate(&p, Some(&configured)).is_err());
    }

    #[tokio::test]
    async fn system_resolution_filters_family_without_fabricating_records() {
        let mut p = params(Tool::Dns, "127.0.0.1".into());
        p.family = Family::Ipv6;
        let r = run(None, p, |_| {}).await;
        assert!(r.addresses.is_empty());
        assert_eq!(r.samples[0].error_kind.as_deref(), Some("noAddress"));
        let r = run(None, params(Tool::Dns, "localhost".into()), |_| {}).await;
        assert!(!r.addresses.is_empty());
        assert!(r.samples.is_empty());
        assert!(r.selected_ip.is_none());
        assert!(r.dns.unwrap().addresses.iter().all(|address| address.lan));
    }

    #[test]
    fn dns_attribution_reports_rule_data_and_keeps_fake_ips_separate() {
        let addresses = ["1.1.1.1", "2001:4860:4860::8888", "198.18.0.1"]
            .into_iter()
            .map(|address| address.parse().unwrap())
            .collect();
        let fake_ips = dns::FakeIp::default();
        let settings = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
        fake_ips.configure(Some(&settings), &[]);
        let files = geo::DataFiles::default();
        let report = dns_attribution("WWW.GOOGLE.COM.", addresses, &fake_ips, &files);
        if geo::IpLookup::regions().is_ok() {
            assert!(report.geo_ip_build_epoch.is_some());
            assert_eq!(report.addresses[0].country.as_deref(), Some("AU"));
            assert!(
                report.addresses[0]
                    .geo_ip_tags
                    .iter()
                    .any(|tag| tag == "cloudflare")
            );
            assert_eq!(report.addresses[1].country.as_deref(), Some("US"));
        } else {
            assert!(report.geo_ip_build_epoch.is_none());
            assert!(report.addresses[0].country.is_none());
            assert!(report.addresses[1].country.is_none());
        }
        if files.path(geo::DataFile::Asn).is_ok() {
            assert_eq!(report.addresses[0].asn, Some(13335));
        } else {
            assert_eq!(report.addresses[0].asn, None);
        }
        if geo::site_categories().is_ok() {
            assert!(
                report
                    .site_categories
                    .unwrap()
                    .iter()
                    .any(|code| code == "GOOGLE")
            );
        } else {
            assert!(report.site_categories.is_none());
        }
        assert!(report.addresses[2].fake_ip);
        assert!(report.addresses[2].country.is_none());
    }
    #[tokio::test]
    async fn tcp_connects_without_sending_application_data_and_reports_refusal() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut byte = [0];
            assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
        });
        let mut p = params(Tool::Tcp, "127.0.0.1".into());
        p.port = Some(port);
        let r = run(Some(config()), p.clone(), |_| {}).await;
        assert!(r.samples[0].error.is_none());
        assert!(r.samples[0].connect_ms.is_some());
        server.await.unwrap();
        let r = run(Some(config()), p, |_| {}).await;
        assert_eq!(r.samples[0].error_kind.as_deref(), Some("refused"));
    }
    async fn http_reply(status: u16, length: usize) -> Report {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 4096];
            let count = socket.read(&mut buffer).await.unwrap();
            let request = std::str::from_utf8(&buffer[..count]).unwrap();
            assert!(request.contains("GET /test?token=secret HTTP/1.1"));
            assert!(
                request
                    .to_lowercase()
                    .contains(&format!("host: 127.0.0.1:{port}"))
            );
            socket.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: /next\r\nContent-Length: {length}\r\n\r\n").as_bytes()).await.unwrap();
            let _ = socket.write_all(&vec![b'x'; length]).await;
        });
        let r = run(
            Some(config()),
            params(
                Tool::Http,
                format!("http://127.0.0.1:{port}/test?token=secret"),
            ),
            |_| {},
        )
        .await;
        server.await.unwrap();
        r
    }
    #[tokio::test]
    async fn http_status_is_evidence_not_transport_failure_and_body_is_bounded() {
        let r = http_reply(503, 5).await;
        let s = &r.samples[0];
        assert_eq!(s.status_code, Some(503));
        assert!(s.error.is_none());
        assert_eq!(s.body_bytes, 5);
        assert!(!s.body_truncated);
        assert!(s.response_head_ms.unwrap() >= s.connect_ms.unwrap());
        let r = http_reply(302, 100000).await;
        assert_eq!(r.samples.len(), 1);
        assert_eq!(r.samples[0].status_code, Some(302));
        assert_eq!(r.samples[0].body_bytes, 65536);
        assert!(r.samples[0].body_truncated);
    }
    #[tokio::test]
    async fn timeout_retains_partial_connection_evidence() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let mut p = params(Tool::Http, format!("http://127.0.0.1:{port}/"));
        p.timeout_ms = 200;
        let r = run(Some(config()), p, |_| {}).await;
        assert_eq!(r.samples[0].error_kind.as_deref(), Some("timeout"));
        assert!(r.samples[0].connect_ms.is_some());
        assert!(r.samples[0].status_code.is_none());
        server.abort();
    }
    #[tokio::test]
    async fn http_proxy_uses_selected_node_and_keeps_original_host() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            socket.write_all(&[5, 0]).await.unwrap();
            let mut target = [0; 10];
            socket.read_exact(&mut target).await.unwrap();
            assert_eq!(target, [5, 1, 0, 1, 192, 0, 2, 1, 0, 80]);
            socket
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                .await
                .unwrap();
            let mut buffer = [0; 4096];
            let count = socket.read(&mut buffer).await.unwrap();
            let request = std::str::from_utf8(&buffer[..count]).unwrap();
            assert!(request.to_lowercase().contains("host: 192.0.2.1"));
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let config:ProxyConfig=crate::fixtures::parse(serde_json::json!({"proxies":[{"id":"selected","name":"proxy","type":"socks5","server":"127.0.0.1","port":port}]})).unwrap();
        let mut p = params(Tool::Http, "http://192.0.2.1/check".into());
        p.proxy_id = Some("selected".into());
        validate(&p, Some(&config)).unwrap();
        let r = run(Some(config), p, |_| {}).await;
        assert_eq!(r.samples[0].status_code, Some(204));
        assert!(r.samples[0].error.is_none());
        server.await.unwrap();
    }
    #[tokio::test]
    #[ignore = "requires official iperf3"]
    async fn iperf3_uses_selected_proxy_for_control_and_all_streams() {
        struct Server(std::process::Child);
        impl Drop for Server {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = listener.local_addr().unwrap().port();
        drop(listener);
        let _server = Server(
            std::process::Command::new("iperf3")
                .args(["-s", "-B", "127.0.0.1", "-p", &server_port.to_string()])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("install official iperf3"),
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        for direction in [
            iperf3::Direction::Upload,
            iperf3::Direction::Download,
            iperf3::Direction::Bidirectional,
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let relay = tokio::spawn(async move {
                let mut workers = tokio::task::JoinSet::new();
                for _ in 0..if direction == iperf3::Direction::Bidirectional {
                    5
                } else {
                    3
                } {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    workers.spawn(async move {
                        let mut greeting = [0; 3];
                        socket.read_exact(&mut greeting).await.unwrap();
                        assert_eq!(greeting, [5, 1, 0]);
                        socket.write_all(&[5, 0]).await.unwrap();
                        let mut target = [0; 10];
                        socket.read_exact(&mut target).await.unwrap();
                        assert_eq!(&target[..8], &[5, 1, 0, 1, 192, 0, 2, 1]);
                        assert_eq!(u16::from_be_bytes([target[8], target[9]]), server_port);
                        let mut upstream =
                            tokio::net::TcpStream::connect(("127.0.0.1", server_port))
                                .await
                                .unwrap();
                        socket
                            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                            .await
                            .unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
                    });
                }
                while let Some(result) = workers.join_next().await {
                    result.unwrap();
                }
            });
            let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"proxies":[{"id":"selected","name":"proxy","type":"socks5","server":"127.0.0.1","port":port}]})).unwrap();
            let mut p = params(Tool::Iperf3, "192.0.2.1".into());
            p.port = Some(server_port);
            p.proxy_id = Some("selected".into());
            p.iperf3 = iperf3::Options {
                direction,
                streams: 2,
                duration_secs: 1,
            };
            validate(&p, Some(&config)).unwrap();
            let r = run(Some(config), p, |_| {}).await;
            assert!(r.samples.is_empty(), "{:?}", r.samples);
            let result = r.iperf3.unwrap();
            for transfer in result.upload.iter().chain(&result.download) {
                assert!(transfer.bytes > 0 && transfer.peer_bytes.unwrap() > 0);
            }
            tokio::time::timeout(Duration::from_secs(3), relay)
                .await
                .unwrap()
                .unwrap();
        }
    }
}
