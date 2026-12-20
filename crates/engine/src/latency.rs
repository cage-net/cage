//! Measures Cloudflare HTTPS response latency through each proxy and endpoint outbound, bypassing routing rules.
use crate::ProxyConfig;
use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use outbound::{BoxStream, Exit, Outbound, Target};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use tokio::{task::JoinSet, time::Instant};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};

const HOST: &str = "www.cloudflare.com";
const CONCURRENCY: usize = 6;
const TIMEOUT: Duration = Duration::from_secs(10);
const BODY_LIMIT: usize = 16 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LatencyResult {
    pub name: String,
    pub latency_ms: Option<u64>,
    pub country: Option<String>,
    pub error: Option<String>,
}

/// Overlap the target ClientHello with relay OPEN. Neither the HTTP request
/// nor a success notification may escape before both handshakes succeed.
pub(crate) async fn probe_tls(
    outbound: &dyn Outbound,
    target: &Target,
    exit: Exit,
    host: &'static str,
) -> Result<BoxStream, String> {
    let config = tls::client_config(&[b"http/1.1".to_vec()], false, false)?;
    let connected = outbound::confirmation::scope(
        outbound::confirmation::Policy::PipelinedPending,
        outbound.connect_tcp_with_info(target, exit),
    )
    .await
    .map_err(|_| "Connection failed".to_owned())?;
    let confirmation = connected.info.take_remote_confirm();
    let handshake = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(host).unwrap(), connected.io);
    let stream = confirm_handshake(confirmation, handshake).await?;
    connected.info.mark_flow_complete();
    Ok(Box::new(stream))
}

async fn confirm_handshake<T>(
    confirmation: Option<outbound::RemoteConfirm>,
    handshake: impl std::future::Future<Output = std::io::Result<T>>,
) -> Result<T, String> {
    let confirm = async {
        if let Some(rx) = confirmation {
            rx.await
                .map_err(|_| "Connection confirmation lost".to_owned())?
                .map_err(|_| "Connection failed".to_owned())?;
        }
        Ok::<_, String>(())
    };
    let tls = async {
        handshake
            .await
            .map_err(|_| "TLS handshake failed".to_owned())
    };
    tokio::try_join!(confirm, tls).map(|(_, stream)| stream)
}

async fn probe(
    outbound: Arc<dyn Outbound>,
    target: Target,
    exit: Exit,
) -> Result<(u64, Option<String>), String> {
    let started = Instant::now();
    tokio::time::timeout(TIMEOUT, async {
        let stream = probe_tls(outbound.as_ref(), &target, exit, HOST).await?;
        request(stream, started).await
    })
    .await
    .map_err(|_| "Probe timed out".to_owned())?
}

async fn request(stream: BoxStream, started: Instant) -> Result<(u64, Option<String>), String> {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| "Connection failed")?;
    // Abort the connection driver task on timeout or error.
    struct Driver(tokio::task::JoinHandle<()>);
    impl Drop for Driver {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let request = Request::builder()
        .uri("/cdn-cgi/trace")
        .header(header::HOST, HOST)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::ACCEPT_ENCODING, "identity")
        .body(Empty::<Bytes>::new())
        .map_err(|_| "Request failed")?;
    let mut response = sender
        .send_request(request)
        .await
        .map_err(|_| "Request failed")?;
    if response.status() != http::StatusCode::OK {
        return Err("Unexpected probe response status".into());
    }
    // Latency is measured up to response headers, excluding body read time for region info.
    let latency = started.elapsed().as_millis().max(1) as u64;
    let mut body = Vec::new();
    while let Some(frame) = response.body_mut().frame().await {
        let frame = frame.map_err(|_| "Failed to read response")?;
        if let Some(data) = frame.data_ref() {
            if body.len() + data.len() > BODY_LIMIT {
                return Err("Invalid response".into());
            }
            body.extend_from_slice(data);
        }
    }
    let text = std::str::from_utf8(&body).map_err(|_| "Invalid response")?;
    // Reject non-trace responses such as captive portals; keep valid latency even if region is missing.
    if !text.lines().any(|line| {
        line.strip_prefix("ip=")
            .is_some_and(|ip| ip.trim().parse::<std::net::IpAddr>().is_ok())
    }) {
        return Err("Invalid response".into());
    }
    let country = text
        .lines()
        .find_map(|line| line.strip_prefix("loc="))
        .map(str::trim)
        .filter(|code| {
            code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase()) && *code != "XX"
        })
        .map(str::to_owned);
    Ok((latency, country))
}

pub async fn detect(config: ProxyConfig) -> Result<Vec<LatencyResult>, String> {
    detect_with(config, probe, |_| {}).await
}

/// Invokes the callback as each proxy probe finishes (in completion order); the returned list remains in config order.
pub async fn detect_each(
    config: ProxyConfig,
    report: impl FnMut(&LatencyResult),
) -> Result<Vec<LatencyResult>, String> {
    detect_with(config, probe, report).await
}

async fn detect_with<F, Fut>(
    config: ProxyConfig,
    probe: F,
    mut report: impl FnMut(&LatencyResult),
) -> Result<Vec<LatencyResult>, String>
where
    F: Fn(Arc<dyn Outbound>, Target, Exit) -> Fut + Copy + Send + 'static,
    Fut: std::future::Future<Output = Result<(u64, Option<String>), String>> + Send,
{
    let config = config.effective()?.into_owned();
    let outbounds = config.outbounds()?;
    let mut exit = config.dns_exit()?;
    exit.dscp = (config.bypass_dscp != 0).then_some(config.bypass_dscp);
    let names: Vec<String> = config.outbound_names().map(str::to_owned).collect();
    let mut pending = names.into_iter().zip(outbounds).enumerate();
    let mut tasks = JoinSet::new();
    let mut results = Vec::new();
    loop {
        while tasks.len() < CONCURRENCY {
            let Some((index, (name, outbound))) = pending.next() else {
                break;
            };
            tasks.spawn(async move {
                let target = Target {
                    host: HOST.into(),
                    port: 443,
                };
                let result = probe(outbound, target, exit).await;
                (
                    index,
                    LatencyResult {
                        name,
                        latency_ms: result.as_ref().ok().map(|(ms, _)| *ms),
                        country: result
                            .as_ref()
                            .ok()
                            .and_then(|(_, country)| country.clone()),
                        error: result.err(),
                    },
                )
            });
        }
        let Some(result) = tasks.join_next().await else {
            break;
        };
        let result = result.map_err(|_| "Latency detection task aborted".to_owned())?;
        report(&result.1);
        results.push(result);
    }
    results.sort_by_key(|(index, _)| *index);
    Ok(results.into_iter().map(|(_, result)| result).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use outbound::Connecting;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn relay_confirmation_and_tls_must_both_succeed() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let result = confirm_handshake(Some(rx), async move {
            tx.send(Ok(())).unwrap();
            Ok(42)
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), result)
                .await
                .unwrap()
                .unwrap(),
            42
        );
        let (tx, rx) = tokio::sync::oneshot::channel();
        tx.send(Err(std::io::ErrorKind::PermissionDenied.into()))
            .unwrap();
        assert!(confirm_handshake(Some(rx), async { Ok(()) }).await.is_err());
        let (tx, rx) = tokio::sync::oneshot::channel();
        drop(tx);
        assert!(confirm_handshake(Some(rx), async { Ok(()) }).await.is_err());
        assert!(
            confirm_handshake::<()>(None, async { Err(std::io::ErrorKind::InvalidData.into()) })
                .await
                .is_err()
        );
    }
    struct Reply(&'static [u8], Duration);
    impl Outbound for Reply {
        fn connect_tcp<'a>(&'a self, target: &'a Target, _exit: Exit) -> Connecting<'a> {
            Box::pin(async move {
                assert_eq!(target.host, "test.invalid");
                let (client, mut server) = tokio::io::duplex(4096);
                let reply = self.0;
                let delay = self.1;
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut server);
                    let mut request = String::new();
                    loop {
                        request.clear();
                        reader.read_line(&mut request).await.unwrap();
                        if request == "\r\n" {
                            break;
                        }
                    }
                    tokio::time::sleep(delay).await;
                    let _ = server.write_all(reply).await;
                });
                Ok(Box::new(client) as BoxStream)
            })
        }
    }
    async fn check(
        reply: &'static [u8],
        delay: Duration,
        timeout: Duration,
    ) -> Result<(u64, Option<String>), String> {
        let stream = Arc::new(Reply(reply, delay))
            .connect_tcp(
                &Target {
                    host: "test.invalid".into(),
                    port: 443,
                },
                Exit::default(),
            )
            .await
            .unwrap();
        tokio::time::timeout(timeout, request(stream, Instant::now()))
            .await
            .map_err(|_| "Probe timed out".to_owned())?
    }

    #[tokio::test]
    async fn waits_for_response_and_rejects_portals_empty_replies_and_timeouts() {
        let delay = Duration::from_millis(25);
        let timeout = Duration::from_secs(1);
        assert!(
            check(
                b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\nip=203.0.113.1\nloc=JP\n",
                delay,
                timeout
            )
            .await
            .unwrap()
            .0 >= 25
        );
        for reply in [b"HTTP/1.1 200 OK\r\n".as_slice(), b"", b"garbage\n"] {
            assert!(check(reply, Duration::ZERO, timeout).await.is_err());
        }
        assert_eq!(
            check(b"HTTP/1.1 204 No Content\r\n", timeout, delay)
                .await
                .unwrap_err(),
            "Probe timed out"
        );
    }
    #[tokio::test]
    async fn trace_country_is_optional_and_chunked_responses_are_supported() {
        for body in [
            "ip=203.0.113.1\n",
            "ip=203.0.113.1\nloc=XX\n",
            "ip=203.0.113.1\nloc=T1\n",
        ] {
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let (client, mut server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut server);
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).await.unwrap();
                    if line == "\r\n" {
                        break;
                    }
                }
                server.write_all(reply.as_bytes()).await.unwrap();
            });
            assert_eq!(
                request(Box::new(client), Instant::now()).await.unwrap().1,
                None
            );
        }
        let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nf\r\nip=203.0.113.1\n\r\n4\r\nloc=\r\n3\r\nDE\n\r\n0\r\n\r\n";
        assert_eq!(
            check(reply, Duration::ZERO, TIMEOUT)
                .await
                .unwrap()
                .1
                .as_deref(),
            Some("DE")
        );
    }

    #[tokio::test]
    async fn rejects_html_non_success_and_oversized_bodies() {
        for reply in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n<html></html>".as_slice(),
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\n\r\n",
        ] {
            assert!(check(reply, Duration::ZERO, TIMEOUT).await.is_err());
        }
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut reader = BufReader::new(&mut server);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            server
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        BODY_LIMIT + 1
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let _ = server.write_all(&vec![b'x'; BODY_LIMIT + 1]).await;
        });
        assert_eq!(
            request(Box::new(client), Instant::now()).await.unwrap_err(),
            "Invalid response"
        );
    }

    #[tokio::test]
    #[ignore = "requires external network access"]
    async fn live_cloudflare_https_trace() {
        let (latency, country) = probe(
            Arc::new(outbound::Direct),
            Target {
                host: HOST.into(),
                port: 443,
            },
            Exit::default(),
        )
        .await
        .unwrap();
        assert!(latency > 0);
        assert!(country.is_some());
        eprintln!("Cloudflare HTTPS: {latency} ms, country={country:?}");
    }

    #[tokio::test]
    async fn platform_proxies_and_exit_are_used_for_detection() {
        let mut config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"egress":{"dscp":12},"proxies":[{"name":"common","type":"socks5","server":"127.0.0.1","port":1080}]})).unwrap();
        config.platforms.insert(std::env::consts::OS.into(), serde_json::json!({"egress":{"dscp":0},"proxies":[{"name":"platform","type":"socks5","server":"127.0.0.1","port":1081}]}));
        assert!(config.proxy_outbound("platform").is_ok());
        assert!(config.proxy_outbound("common").is_err());
        let results = detect_with(
            config,
            |_, _, exit| async move {
                assert_eq!(exit.dscp, None);
                Ok((7, None))
            },
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "platform");
        assert_eq!(results[0].latency_ms, Some(7));
    }

    #[tokio::test]
    async fn empty_list_and_invalid_dependencies() {
        let config = |value| serde_json::from_value(value).unwrap();
        assert!(
            detect(config(serde_json::json!({})))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            detect(config(serde_json::json!({ "proxies": [
            {"name":"a", "type":"socks5", "server":"127.0.0.1", "port":1080, "dialer":"missing"}
        ] })))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn detects_all_proxies_with_bounded_concurrency_and_preserves_failures() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::{io::AsyncReadExt, net::TcpListener};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let seen_maximum = maximum.clone();
        // A closed loopback port may take seconds to fail on Windows. Hold
        // successful replies until the failure callback has actually run.
        let (release, released) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(async move {
            let mut replies = JoinSet::new();
            for _ in 0..7 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let active = active.clone();
                let maximum = maximum.clone();
                let mut released = released.clone();
                replies.spawn(async move {
                    let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                    maximum.fetch_max(count, Ordering::SeqCst);
                    let mut greeting = [0; 3];
                    stream.read_exact(&mut greeting).await.unwrap();
                    assert_eq!(greeting, [5, 1, 0]);
                    stream.write_all(&[5, 0]).await.unwrap();
                    let mut head = [0; 5];
                    stream.read_exact(&mut head).await.unwrap();
                    assert_eq!(head[..4], [5, 1, 0, 3]);
                    let mut address = vec![0; head[4] as usize + 2];
                    stream.read_exact(&mut address).await.unwrap();
                    assert_eq!(&address[..address.len() - 2], HOST.as_bytes());
                    assert_eq!(&address[address.len() - 2..], &[1, 187]);
                    stream
                        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                        .await
                        .unwrap();
                    let mut reader = BufReader::new(&mut stream);
                    let mut request = String::new();
                    reader.read_line(&mut request).await.unwrap();
                    assert_eq!(request, "GET /cdn-cgi/trace HTTP/1.1\r\n");
                    loop {
                        request.clear();
                        reader.read_line(&mut request).await.unwrap();
                        if request == "\r\n" {
                            break;
                        }
                    }
                    tokio::time::timeout(
                        Duration::from_secs(10),
                        released.wait_for(|ready| *ready),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\nip=203.0.113.1\nloc=JP\n")
                        .await
                        .unwrap();
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            while let Some(reply) = replies.join_next().await {
                reply.unwrap();
            }
        });
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let proxies: Vec<_> = (0..8)
            .map(|i| {
                serde_json::json!({
                    "name": format!("node-{i}"), "type": "socks5", "server": "127.0.0.1",
                    "port": if i == 2 { closed_port } else { port }
                })
            })
            .collect();
        let config = serde_json::from_value(serde_json::json!({"proxies": proxies})).unwrap();
        let mut reported = Vec::new();
        let results = detect_with(
            config,
            |outbound, target, exit| async move {
                let started = Instant::now();
                let stream = outbound
                    .connect_tcp(&target, exit)
                    .await
                    .map_err(|_| "Connection failed".to_owned())?;
                request(stream, started).await
            },
            |result| {
                reported.push(result.name.clone());
                if result.error.is_some() {
                    release.send_replace(true);
                }
            },
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert_eq!(results.len(), 8);
        // Failed probes finish first; callbacks fire in completion order.
        assert_eq!(reported[0], "node-2");
        reported.sort();
        assert_eq!(
            reported,
            results.iter().map(|r| r.name.clone()).collect::<Vec<_>>()
        );
        for (i, result) in results.iter().enumerate() {
            assert_eq!(result.name, format!("node-{i}"));
            if i == 2 {
                assert_eq!(result.error.as_deref(), Some("Connection failed"));
                assert!(result.latency_ms.is_none());
            } else {
                assert!(result.latency_ms.unwrap() >= 25);
                assert!(result.error.is_none());
                assert_eq!(result.country.as_deref(), Some("JP"));
            }
        }
        assert!((2..=CONCURRENCY).contains(&seen_maximum.load(Ordering::SeqCst)));
    }
}
