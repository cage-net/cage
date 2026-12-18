//! DNS egress observations. Provider verdicts are deliberately excluded from the report.
use crate::{
    ProxyConfig,
    diagnostics::{Params, Report},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use outbound::{Outbound, Target};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr, sync::Arc, time::Duration};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

const HOST: &str = "dnsleak.dev";
const MAX_QUERIES: usize = 32;
const MAX_RESOLVERS: usize = 128;
const MAX_BODY: usize = 256 * 1024;
const INTERMEDIATE_POLL_INTERVAL: Duration = Duration::from_millis(1500);
const MAX_INTERMEDIATE_POLLS: usize = 12;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Scope {
    #[default]
    System,
    Cage,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Issue {
    ServiceUnavailable,
    RateLimited,
    InvalidResponse,
    NoObservations,
    PartialResults,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Query {
    pub hostname: String,
    pub record_type: String,
    pub elapsed_ms: f64,
    pub error: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Resolver {
    pub ip: IpAddr,
    pub operator: Option<String>,
    pub org: Option<String>,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub ecs: Option<String>,
    pub role: String,
    pub count: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub provider: String,
    pub scope: Scope,
    pub test_id: Option<String>,
    pub expected_queries: usize,
    pub observed_queries: usize,
    pub queries: Vec<Query>,
    pub resolvers: Vec<Resolver>,
    pub truncated: bool,
    pub issue: Option<Issue>,
}
impl Observation {
    fn new(scope: Scope) -> Self {
        Self {
            provider: HOST.into(),
            scope,
            test_id: None,
            expected_queries: 0,
            observed_queries: 0,
            queries: vec![],
            resolvers: vec![],
            truncated: false,
            issue: None,
        }
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Session {
    test_id: String,
    hostnames: Vec<String>,
}
impl Session {
    fn validate(&self) -> Result<(), Issue> {
        if !(4..=64).contains(&self.test_id.len())
            || !self
                .test_id
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            || self.hostnames.is_empty()
            || self.hostnames.len() > MAX_QUERIES
        {
            return Err(Issue::InvalidResponse);
        }
        let mut seen = HashSet::new();
        for host in &self.hostnames {
            let suffix = host
                .strip_prefix(&format!("{}-", self.test_id))
                .and_then(|v| v.strip_suffix(".t.dnsleak.dev"))
                .ok_or(Issue::InvalidResponse)?;
            if suffix.len() != 3
                || !matches!(suffix.as_bytes()[0], b'a' | b'q')
                || !suffix.as_bytes()[1..].iter().all(u8::is_ascii_digit)
                || !seen.insert(host)
            {
                return Err(Issue::InvalidResponse);
            }
        }
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProviderResult {
    test_id: String,
    lookups: usize,
    #[serde(default)]
    resolvers: Vec<ProviderResolver>,
    #[serde(default)]
    truncated: bool,
}
#[derive(Deserialize)]
struct ProviderResolver {
    ip: IpAddr,
    operator: Option<String>,
    org: Option<String>,
    country: Option<String>,
    asn: Option<u32>,
    ecs: Option<String>,
    role: Option<String>,
    #[serde(default)]
    count: u64,
}
fn short(value: Option<String>) -> Option<String> {
    value.map(|text| text.chars().filter(|c| !c.is_control()).take(256).collect())
}
fn apply_result(report: &mut Observation, value: ProviderResult) -> Result<(), Issue> {
    if Some(&value.test_id) != report.test_id.as_ref() || value.lookups > report.expected_queries {
        return Err(Issue::InvalidResponse);
    }
    report.observed_queries = value.lookups;
    report.truncated = value.truncated || value.resolvers.len() > MAX_RESOLVERS;
    report.resolvers = value
        .resolvers
        .into_iter()
        .take(MAX_RESOLVERS)
        .map(|r| Resolver {
            ip: r.ip,
            operator: short(r.operator),
            org: short(r.org),
            country: short(r.country),
            asn: r.asn,
            ecs: r.ecs.and_then(|value| {
                value
                    .parse::<ipnet::IpNet>()
                    .ok()
                    .map(|net| net.to_string())
            }),
            role: match r.role.as_deref() {
                Some("resolver") => "resolver",
                Some("observer") => "observer",
                _ => "unknown",
            }
            .into(),
            count: r.count,
        })
        .collect();
    Ok(())
}

struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn get_json(
    path: &str,
    exit: outbound::Exit,
    timeout: Duration,
) -> Result<serde_json::Value, Issue> {
    tokio::time::timeout(timeout, async {
        let stream = outbound::Direct
            .connect_tcp(
                &Target {
                    host: HOST.into(),
                    port: 443,
                },
                exit,
            )
            .await
            .map_err(|_| Issue::ServiceUnavailable)?;
        let tls = tls::client_config(&[b"http/1.1".to_vec()], false, false)
            .map_err(|_| Issue::ServiceUnavailable)?;
        let stream = TlsConnector::from(Arc::new(tls))
            .connect(
                tls::server_name(HOST).map_err(|_| Issue::ServiceUnavailable)?,
                stream,
            )
            .await
            .map_err(|_| Issue::ServiceUnavailable)?;
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(64 * 1024)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| Issue::ServiceUnavailable)?;
        let _driver = Driver(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let request = http::Request::builder()
            .uri(path)
            .header("Host", HOST)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-cache")
            .header("Connection", "close")
            .body(Empty::<Bytes>::new())
            .map_err(|_| Issue::InvalidResponse)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| Issue::ServiceUnavailable)?;
        if response.status() == http::StatusCode::TOO_MANY_REQUESTS {
            return Err(Issue::RateLimited);
        }
        if !response.status().is_success() {
            return Err(Issue::ServiceUnavailable);
        }
        let mut bytes = Vec::new();
        let mut body = response.into_body();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| Issue::ServiceUnavailable)?;
            if let Ok(data) = frame.into_data() {
                if bytes.len() + data.len() > MAX_BODY {
                    return Err(Issue::InvalidResponse);
                }
                bytes.extend_from_slice(&data);
            }
        }
        serde_json::from_slice(&bytes).map_err(|_| Issue::InvalidResponse)
    })
    .await
    .map_err(|_| Issue::ServiceUnavailable)?
}

fn service(config: &ProxyConfig) -> Result<Arc<dns::Service>, String> {
    let effective = config.effective()?;
    let config = effective.as_ref();
    let settings = config.dns.clone().ok_or("Cage DNS is not configured")?;
    let outbounds = config.outbounds()?;
    let direct = Arc::new(
        outbound::Marked::with_exit(Arc::new(outbound::Direct), config.egress_exit()?)
            .map_err(|e| e.to_string())?,
    ) as Arc<dyn Outbound>;
    // Isolated cache-free service; does not write to runtime DNS cache, logs, or quality stats.
    dns::Service::with_local(settings, None, Some(0), |name| {
        crate::dns_group::resolve(config, &outbounds, &direct, name)
    })
}

pub(crate) async fn run(
    config: &ProxyConfig,
    params: &Params,
    report: &mut Report,
    progress: &impl Fn(&Report),
) {
    let mut result = Observation::new(params.dns_scope);
    report.stage = "dnsLeakCreating".into();
    report.dns_exit = Some(result.clone());
    progress(report);
    let operation = async {
        let config = config
            .effective()
            .map_err(|_| Issue::InvalidResponse)?
            .into_owned();
        let mut exit = config.dns_exit().map_err(|_| Issue::ServiceUnavailable)?;
        exit.dscp = (config.bypass_dscp != 0).then_some(config.bypass_dscp);
        let dns = if params.dns_scope == Scope::Cage {
            Some(service(&config).map_err(|_| Issue::InvalidResponse)?)
        } else {
            None
        };
        let timeout = Duration::from_millis(params.timeout_ms);
        let session: Session = serde_json::from_value(get_json("/api/new", exit, timeout).await?)
            .map_err(|_| Issue::InvalidResponse)?;
        session.validate()?;
        result.test_id = Some(session.test_id.clone());
        result.expected_queries = session.hostnames.len();
        report.stage = "dnsLeakResolving".into();
        report.dns_exit = Some(result.clone());
        progress(report);
        // Sequential, bounded lookups follow the selected resolver path, not a fixed public resolver.
        let mut last_poll = Instant::now();
        let mut intermediate_polls = 0usize;
        let mut intermediate_enabled = true;
        for host in session.hostnames {
            let started = Instant::now();
            let kind = if host.split('.').next().is_some_and(|s| s.contains("-q")) {
                "AAAA"
            } else {
                "A"
            };
            let query = async {
                if let Some(dns) = &dns {
                    let request = dns::lookup::request(&host, Some(kind)).map_err(|_| ())?;
                    let reply = dns
                        .exchange_diagnostic(
                            dns::QueryContext {
                                transport: flow::Transport::Tcp,
                                exit,
                            },
                            &request,
                        )
                        .await
                        .map_err(|_| ())?;
                    // Keep successful execution distinct from a DNS error response.
                    dns::lookup::addresses(&reply).map_err(|_| ())?;
                } else {
                    let _addresses = tokio::net::lookup_host((host.as_str(), 0))
                        .await
                        .map_err(|_| ())?;
                }
                Ok::<(), ()>(())
            };
            let error = match tokio::time::timeout(timeout, query).await {
                Ok(Ok(())) => None,
                Ok(Err(())) => Some("Resolution failed".into()),
                Err(_) => Some("Resolution timed out".into()),
            };
            result.queries.push(Query {
                hostname: host,
                record_type: if dns.is_some() {
                    kind
                } else {
                    "System resolver"
                }
                .into(),
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.,
                error,
            });
            if intermediate_enabled
                && intermediate_polls < MAX_INTERMEDIATE_POLLS
                && last_poll.elapsed() >= INTERMEDIATE_POLL_INTERVAL
            {
                last_poll = Instant::now();
                intermediate_polls += 1;
                let poll_timeout = timeout.min(Duration::from_secs(3));
                match get_json(
                    &format!("/api/result/{}", session.test_id),
                    exit,
                    poll_timeout,
                )
                .await
                {
                    Ok(raw) => {
                        if let Ok(value) = serde_json::from_value::<ProviderResult>(raw) {
                            let _ = apply_result(&mut result, value);
                        }
                    }
                    Err(Issue::RateLimited) => {
                        intermediate_enabled = false;
                    }
                    Err(_) => {}
                }
            }
            report.dns_exit = Some(result.clone());
            progress(report);
        }
        if result.observed_queries < result.expected_queries {
            report.stage = "dnsLeakCollecting".into();
            progress(report);
            for attempt in 0..3 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let value: ProviderResult = serde_json::from_value(
                    get_json(&format!("/api/result/{}", session.test_id), exit, timeout).await?,
                )
                .map_err(|_| Issue::InvalidResponse)?;
                apply_result(&mut result, value)?;
                report.dns_exit = Some(result.clone());
                progress(report);
                if result.observed_queries == result.expected_queries {
                    break;
                }
                if attempt == 2 {
                    result.issue = Some(if result.observed_queries == 0 {
                        Issue::NoObservations
                    } else {
                        Issue::PartialResults
                    });
                }
            }
        }
        Ok::<(), Issue>(())
    }
    .await;
    if let Err(issue) = operation {
        result.issue = Some(issue);
    }
    report.dns_exit = Some(result);
    progress(report);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn provider_sessions_cannot_redirect_queries_or_result_requests() {
        let valid = || Session {
            test_id: "abc123def0".into(),
            hostnames: vec![
                "abc123def0-a01.t.dnsleak.dev".into(),
                "abc123def0-q01.t.dnsleak.dev".into(),
            ],
        };
        assert!(valid().validate().is_ok());
        for host in [
            "localhost",
            "abc123def0-a01.evil.test",
            "other-a01.t.dnsleak.dev",
            "abc123def0-a01.t.dnsleak.dev.evil.test",
        ] {
            let mut session = valid();
            session.hostnames = vec![host.into()];
            assert!(session.validate().is_err());
        }
        let mut duplicate = valid();
        duplicate.hostnames.push(duplicate.hostnames[0].clone());
        assert!(duplicate.validate().is_err());
        let mut oversized = valid();
        oversized.hostnames = vec!["x".repeat(1000); MAX_QUERIES + 1];
        assert!(oversized.validate().is_err());
    }

    #[test]
    fn observations_preserve_roles_and_ecs_without_adopting_provider_verdicts() {
        let mut report = Observation::new(Scope::System);
        report.test_id = Some("abc123def0".into());
        report.expected_queries = 12;
        let value = json!({"testId":"abc123def0","lookups":11,"resolvers":[
            {"ip":"192.0.2.1","operator":"Example\nResolver","org":"Example","country":"Example","asn":64500,"ecs":"198.51.100.0/24","role":"resolver","count":13},
            {"ip":"192.0.2.2","ecs":"invalid","role":"observer","count":2}
        ],"verdict":{"status":"no_leak","leaking":false}});
        apply_result(&mut report, serde_json::from_value(value).unwrap()).unwrap();
        assert_eq!(report.observed_queries, 11);
        assert_eq!(report.resolvers[0].ecs.as_deref(), Some("198.51.100.0/24"));
        assert_eq!(
            report.resolvers[0].operator.as_deref(),
            Some("ExampleResolver")
        );
        assert_eq!(report.resolvers[1].role, "observer");
        assert!(report.resolvers[1].ecs.is_none());
        let exported = serde_json::to_value(&report).unwrap();
        assert!(exported.get("verdict").is_none());
        assert!(exported.get("leaking").is_none());
        assert!(
            apply_result(
                &mut report,
                serde_json::from_value(json!({"testId":"stale","lookups":12})).unwrap()
            )
            .is_err()
        );
        assert!(
            apply_result(
                &mut report,
                serde_json::from_value(json!({"testId":"abc123def0","lookups":13})).unwrap()
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn configured_dns_uses_its_upstream_without_sharing_cache_or_quality_records() {
        use tokio::net::UdpSocket;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config: ProxyConfig = crate::fixtures::parse(json!({"dns":{"upstreams":[{"name":"local","type":"udp","server":"127.0.0.1","port":socket.local_addr().unwrap().port()}]}})).unwrap();
        let dns = service(&config).unwrap();
        let worker = tokio::spawn(async move {
            let mut kinds = Vec::new();
            for _ in 0..3 {
                let mut packet = [0; 512];
                let (len, peer) = socket.recv_from(&mut packet).await.unwrap();
                kinds.push(u16::from_be_bytes([packet[len - 4], packet[len - 3]]));
                packet[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
                packet[6..8].copy_from_slice(&1_u16.to_be_bytes());
                let kind = *kinds.last().unwrap();
                let mut reply = packet[..len].to_vec();
                reply.extend_from_slice(&[0xc0, 0x0c]);
                reply.extend_from_slice(&kind.to_be_bytes());
                reply.extend_from_slice(&1_u16.to_be_bytes());
                reply.extend_from_slice(&60_u32.to_be_bytes());
                let data = if kind == 1 {
                    vec![192, 0, 2, 1]
                } else {
                    "2001:db8::1"
                        .parse::<std::net::Ipv6Addr>()
                        .unwrap()
                        .octets()
                        .to_vec()
                };
                reply.extend_from_slice(&(data.len() as u16).to_be_bytes());
                reply.extend(data);
                socket.send_to(&reply, peer).await.unwrap();
            }
            kinds
        });
        for kind in ["A", "AAAA", "A"] {
            let wire = dns::lookup::request("unique-test.t.dnsleak.dev", Some(kind)).unwrap();
            let reply = dns
                .exchange_diagnostic(dns::QueryContext::default(), &wire)
                .await
                .unwrap();
            assert_eq!(dns::lookup::addresses(&reply).unwrap().len(), 1);
        }
        // Repeating A still reaches the upstream: the diagnostic cache has zero capacity.
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), worker)
                .await
                .unwrap()
                .unwrap(),
            [1, 28, 1]
        );
    }
}
