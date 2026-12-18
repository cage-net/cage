//! Tests ECH over TCP using the direct outbound for both DNS discovery and TLS.

use dns::https::{EchEndpoint, EchResolver, HttpsTransport};
use outbound::{Direct, Exit, Outbound, Target};
use serde::Serialize;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use transport::{
    Tls, TlsClient,
    ech::{Attempt, ClientConfig},
};

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ADDRESSES: usize = 4;
const RESOLVERS: [(&str, IpAddr); 4] = [
    ("cloudflare-dns.com", IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
    (
        "cloudflare-dns.com",
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    ),
    ("dns.google", IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
    (
        "dns.google",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
    ),
];

#[derive(Clone, Debug, serde::Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub target: String,
    pub interface: Option<String>,
    pub endpoint: Option<SocketAddr>,
    pub baseline: Option<Outcome>,
    pub ech: Outcome,
    /// Interface binding can coexist with a system transparent proxy.
    pub transparent_proxy_verified: bool,
}

#[derive(Clone, Debug, serde::Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum Outcome {
    Success,
    Failed { stage: Stage, message: String },
}

impl Outcome {
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success)
    }
}

#[derive(Clone, Debug, serde::Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    Discovery,
    Connect,
    Handshake,
}

pub(super) fn validate_target(target: &str) -> Result<&str, String> {
    let target = target.trim();
    let target = target.strip_suffix('.').unwrap_or(target);
    if !matches!(
        tls::server_name(target),
        Ok(tokio_rustls::rustls::pki_types::ServerName::DnsName(_))
    ) {
        return Err("Please enter a valid domain name".into());
    }
    Ok(target)
}

pub async fn run(
    target: &str,
    exit: Exit,
    manual: Option<(SocketAddr, &str)>,
) -> Result<Report, String> {
    let target = validate_target(target)?;
    let interface = exit
        .interface_index
        .and_then(outbound::interfaces::interface_of_index)
        .map(|binding| binding.device);
    let mut report = Report {
        target: target.into(),
        interface,
        endpoint: None,
        baseline: None,
        ech: failed(Stage::Discovery, "No usable ECH configuration found"),
        transparent_proxy_verified: false,
    };
    let candidates = if let Some((address, encoded)) = manual {
        if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() {
            return Err("Please enter a valid probe address and port".into());
        }
        vec![(ClientConfig::from_base64(encoded, target)?, vec![address])]
    } else {
        let (endpoints, prefer_ipv6) = match discover_endpoints(target, exit).await {
            Ok(discovered) => discovered,
            Err(error) => {
                report.ech = failed(Stage::Discovery, error);
                return Ok(report);
            }
        };
        endpoints
            .into_iter()
            .filter_map(|mut endpoint| {
                let config = ClientConfig::from_wire(&endpoint.config_list, target).ok()?;
                endpoint
                    .addresses
                    .sort_by_key(|address| address.is_ipv6() != prefer_ipv6);
                Some((config, endpoint.addresses))
            })
            .collect()
    };
    let options = Tls {
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ..Tls::default()
    };
    let ech = TlsClient::with_ech(&options)?;
    let baseline = ech.clone().without_ech_grease();
    let candidates = candidates
        .into_iter()
        .flat_map(|(config, addresses)| {
            let config = Arc::new(config);
            addresses
                .into_iter()
                .map(move |address| (config.clone(), address))
        })
        .take(MAX_ADDRESSES);
    for (config, address) in candidates {
        let deadline = Instant::now() + TIMEOUT;
        let (plain_result, ech_result) = tokio::join!(
            probe(&baseline, target, address, exit, None, deadline),
            probe_ech(&ech, target, address, exit, &config, deadline),
        );
        let accepted = ech_result.is_success();
        if accepted
            || report.baseline.is_none()
            || (plain_result.is_success()
                && report
                    .baseline
                    .as_ref()
                    .is_some_and(|result| !result.is_success()))
        {
            report.endpoint = Some(address);
            report.baseline = Some(plain_result);
            report.ech = ech_result;
        }
        if accepted {
            break;
        }
    }
    Ok(report)
}

async fn discover_endpoints(target: &str, exit: Exit) -> Result<(Vec<EchEndpoint>, bool), String> {
    let mut queries = JoinSet::new();
    for (host, address) in RESOLVERS {
        let target = target.to_owned();
        queries.spawn(async move { (address, discover(&target, exit, host, address).await) });
    }
    let mut errors = Vec::new();
    while let Some(query) = queries.join_next().await {
        match query {
            Ok((address, Ok(endpoints))) => return Ok((endpoints, address.is_ipv6())),
            Ok((address, Err(error))) => errors.push(format!("{address}: {error}")),
            Err(error) => errors.push(error.to_string()),
        }
    }
    errors.sort();
    Err(errors.join("; "))
}

async fn discover(
    target: &str,
    exit: Exit,
    host: &str,
    bootstrap: IpAddr,
) -> Result<Vec<EchEndpoint>, String> {
    let upstream = dns::Upstream {
        name: host.into(),
        kind: dns::Protocol::Doh,
        url: Some(format!("https://{host}/dns-query")),
        server: None,
        port: None,
        server_name: None,
        bootstrap: vec![bootstrap],
        outbound: None,
        zero_rtt: None,
    };
    let dns_config = dns::Config {
        upstream: vec![upstream.clone()],
        routing: None,
        listen: Vec::new(),
        hijack: Vec::new(),
        timeout_ms: TIMEOUT.as_millis() as u64,
        max_inflight: 4,
        cache_capacity: None,
        fake_ip: None,
    };
    let resolver = EchResolver::new(&dns_config, &upstream, Arc::new(Direct))?;
    timeout(
        TIMEOUT,
        resolver.discover(target, 443, HttpsTransport::Tcp, exit),
    )
    .await
    .map_err(|_| "DNS query timed out".to_owned())?
    .map_err(|error| error.to_string())
}

async fn probe_ech(
    client: &TlsClient,
    domain: &str,
    address: SocketAddr,
    exit: Exit,
    config: &ClientConfig,
    deadline: Instant,
) -> Outcome {
    let attempt = config.attempt(Some(address));
    let result = probe(client, domain, address, exit, Some(&attempt), deadline).await;
    match attempt.retry() {
        Some(retry) => probe(client, domain, address, exit, Some(&retry), deadline).await,
        None => result,
    }
}

async fn probe(
    client: &TlsClient,
    domain: &str,
    address: SocketAddr,
    exit: Exit,
    attempt: Option<&Attempt>,
    deadline: Instant,
) -> Outcome {
    let target = Target {
        host: address.ip().to_string(),
        port: address.port(),
    };
    let stream = match timeout_at(deadline, Direct.connect_tcp(&target, exit)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return failed(Stage::Connect, error.to_string()),
        Err(_) => return failed(Stage::Connect, "Connection timed out"),
    };
    let handshake = async {
        match attempt {
            Some(attempt) => client.connect_ech(domain, stream, None, attempt).await,
            None => client.connect(domain, stream, None).await,
        }
    };
    match timeout_at(deadline, handshake).await {
        Ok(Ok(_)) => Outcome::Success,
        Ok(Err(error)) => failed(Stage::Handshake, error.to_string()),
        Err(_) => failed(Stage::Handshake, "Handshake timed out"),
    }
}

fn failed(stage: Stage, message: impl Into<String>) -> Outcome {
    Outcome::Failed {
        stage,
        message: message.into(),
    }
}
