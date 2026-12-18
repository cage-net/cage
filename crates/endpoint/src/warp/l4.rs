//! WARP L4: uses an independent HTTP/3 CONNECT stream per TCP target without going through an IP stack.
use super::{QuicGuard, Storage, api, h3, registration, tls};
use crate::network::{dns_query, parse_dns};
use outbound::{BoxStream, Connecting, Direct, Error, Exit, Outbound, Target};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const SNI: &str = "consumer-masque-proxy.cloudflareclient.com";
const DNS_TTL: Duration = Duration::from_secs(120);

pub enum Account<'a> {
    Manual {
        private_key: &'a str,
        peer_public_key: &'a str,
    },
    Registered {
        key: String,
        storage: Storage,
        license: Option<String>,
    },
}

enum Source {
    Manual(tls::Credentials),
    Registered(registration::Registration),
}

pub struct L4 {
    server: String,
    port: u16,
    source: Source,
    dialer: Option<Arc<dyn Outbound>>,
    node_resolver: Option<dns::NodeResolver>,
    session: tokio::sync::Mutex<Option<Arc<Session>>>,
}

struct Session {
    guard: QuicGuard,
    _control: quinn::SendStream,
    drain: tokio::task::AbortHandle,
    cache: Mutex<HashMap<String, (IpAddr, Instant)>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.drain.abort();
    }
}

impl L4 {
    pub fn new(
        server: String,
        port: u16,
        account: Account<'_>,
        dialer: Option<Arc<dyn Outbound>>,
    ) -> Result<Self, String> {
        let source = match account {
            Account::Manual {
                private_key,
                peer_public_key,
            } => Source::Manual(tls::Credentials::new(private_key, peer_public_key)?),
            Account::Registered {
                key,
                storage,
                license,
            } => Source::Registered(registration::Registration {
                key,
                storage,
                license,
                tunnel: registration::Tunnel::Masque,
            }),
        };
        Ok(Self {
            server,
            port,
            source,
            dialer,
            node_resolver: None,
            session: Default::default(),
        })
    }

    pub fn with_node_resolver(mut self, resolver: Option<dns::NodeResolver>) -> Self {
        self.node_resolver = resolver;
        self
    }

    async fn establish(
        &self,
        credentials: &tls::Credentials,
        exit: Exit,
    ) -> Result<Session, Error> {
        let address = match &self.node_resolver {
            Some(resolver) => resolver
                .resolve(&self.server, self.port, exit)
                .await
                .map_err(Error::Connect)?
                .into_iter()
                .next()
                .ok_or(Error::InvalidTarget)?,
            None => super::resolve(&self.server, self.port).await?,
        };
        let (endpoint, conn, _) = super::connect_quic(
            credentials,
            address,
            self.dialer.as_ref(),
            exit,
            SNI,
        )
        .await?;
        let guard = QuicGuard { endpoint, conn };
        let control = h3::open_control(&guard.conn)
            .await
            .map_err(Error::Connect)?;
        let drain = tokio::spawn(h3::drain_uni(guard.conn.clone())).abort_handle();
        Ok(Session {
            guard,
            _control: control,
            drain,
            cache: Default::default(),
        })
    }

    async fn establish_account(&self, exit: Exit) -> Result<Session, Error> {
        let registration = match &self.source {
            Source::Manual(credentials) => return self.establish(credentials, exit).await,
            Source::Registered(registration) => registration,
        };
        let api = api::Api::new(
            api::BASE,
            self.dialer.clone().unwrap_or_else(|| Arc::new(Direct)),
            exit,
        );
        let device = registration::acquire(registration, &api)
            .await
            .map_err(Error::Protocol)?;
        let credentials = tls::Credentials::new(&device.private_key, &device.endpoint_pub_key)
            .map_err(Error::Protocol)?;
        let error = match self.establish(&credentials, exit).await {
            Ok(session) => return Ok(session),
            Err(error) => error,
        };
        // Check device state after handshake failure; target rejections do not trigger re-registration.
        match registration::renew(registration, &device, &api).await {
            Ok(Some(device)) => {
                let credentials =
                    tls::Credentials::new(&device.private_key, &device.endpoint_pub_key)
                        .map_err(Error::Protocol)?;
                self.establish(&credentials, exit).await
            }
            Ok(None) => Err(error),
            Err(renew) => {
                tracing::warn!(error = %renew, "WARP L4 device check failed");
                Err(error)
            }
        }
    }

    async fn session(&self, exit: Exit) -> Result<Arc<Session>, Error> {
        let mut slot = self.session.lock().await;
        if let Some(session) = slot
            .as_ref()
            .filter(|s| s.guard.conn.close_reason().is_none())
        {
            return Ok(session.clone());
        }
        *slot = None;
        let session = tokio::time::timeout(super::ESTABLISH_TIMEOUT, self.establish_account(exit))
            .await
            .map_err(|_| Error::Protocol("WARP L4 connection timed out".into()))??;
        let session = Arc::new(session);
        *slot = Some(session.clone());
        Ok(session)
    }
}

impl Session {
    async fn open(self: &Arc<Self>, target: SocketAddr) -> io::Result<Stream> {
        tokio::time::timeout(super::RESPONSE_TIMEOUT, async {
            let (mut send, mut recv) = self.guard.conn.open_bi().await.map_err(io::Error::other)?;
            send.write_all(&h3::connect_tcp_headers(&target.to_string()))
                .await?;
            loop {
                match h3::read_frame(&mut recv).await? {
                    Some((1, block)) => match h3::response_status(&block) {
                        Some(100..=199) => continue,
                        Some(200..=299) => {
                            return Ok(Stream {
                                inner: Framed::new(send, recv),
                                _session: self.clone(),
                            });
                        }
                        status => {
                            return Err(io::Error::other(format!(
                                "invalid WARP L4 CONNECT response: {}",
                                status.map_or_else(
                                    || "missing status code".into(),
                                    |status| status.to_string()
                                )
                            )));
                        }
                    },
                    Some(_) => continue,
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "CONNECT response ended prematurely",
                        ));
                    }
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "CONNECT response timed out"))?
    }

    async fn resolve(self: &Arc<Self>, host: &str) -> io::Result<IpAddr> {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = host.parse() {
            return Ok(ip);
        }
        let key = host.to_ascii_lowercase();
        if let Some((ip, _)) = self
            .cache
            .lock()
            .unwrap()
            .get(&key)
            .copied()
            .filter(|(_, at)| at.elapsed() < DNS_TTL)
        {
            return Ok(ip);
        }
        // Resolve via the WARP exit just like the IP tunnel to avoid bypassing the proxy.
        let result = tokio::time::timeout(Duration::from_secs(10), async {
            for kind in [1, 28] {
                let (id, query) = dns_query(&key, kind)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid domain name"))?;
                let mut stream = self.open("1.1.1.1:53".parse().unwrap()).await?;
                stream
                    .write_all(&(query.len() as u16).to_be_bytes())
                    .await?;
                stream.write_all(&query).await?;
                let length = stream.read_u16().await?;
                let mut response = vec![0; usize::from(length)];
                stream.read_exact(&mut response).await?;
                match parse_dns(&response, id, kind) {
                    Some(Some(ip)) => return Ok(ip),
                    Some(None) => continue,
                    None => return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid DNS response")),
                }
            }
            Err(io::Error::new(io::ErrorKind::NotFound, "domain resolved to no addresses"))
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS query timed out"))??;
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= 1024 {
            cache.retain(|_, (_, at)| at.elapsed() < DNS_TTL);
            if cache.len() >= 1024 {
                cache.clear();
            }
        }
        cache.insert(key, (result, Instant::now()));
        Ok(result)
    }
}

impl Outbound for L4 {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move {
            let session = self.session(exit).await?;
            let ip = session
                .resolve(&target.host)
                .await
                .map_err(Error::Connect)?;
            Ok(Box::new(
                session
                    .open(SocketAddr::new(ip, target.port))
                    .await
                    .map_err(Error::Connect)?,
            ) as BoxStream)
        })
    }
}

struct Stream {
    inner: Framed<quinn::SendStream, quinn::RecvStream>,
    _session: Arc<Session>,
}
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Parses frame headers and payloads incrementally without allocating based on server-declared lengths. Write buffer holds at most one 16 KiB DATA frame.
struct Framed<W, R> {
    send: W,
    recv: R,
    header: Vec<u8>,
    remaining: u64,
    data: bool,
    pending: Vec<u8>,
    written: usize,
    accepted: usize,
}
impl<W, R> Framed<W, R> {
    fn new(send: W, recv: R) -> Self {
        Self {
            send,
            recv,
            header: Vec::with_capacity(16),
            remaining: 0,
            data: false,
            pending: Vec::new(),
            written: 0,
            accepted: 0,
        }
    }
}
impl<W: Unpin, R: AsyncRead + Unpin> AsyncRead for Framed<W, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..64 {
            if this.remaining > 0 {
                let mut skip = [0; 4096];
                let capacity = if this.data {
                    buf.remaining()
                } else {
                    skip.len()
                };
                let count = this.remaining.min(capacity as u64) as usize;
                let storage = if this.data {
                    buf.initialize_unfilled_to(count)
                } else {
                    &mut skip[..count]
                };
                let mut part = ReadBuf::new(storage);
                std::task::ready!(Pin::new(&mut this.recv).poll_read(cx, &mut part))?;
                let n = part.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "HTTP/3 frame payload ended prematurely",
                    )));
                }
                this.remaining -= n as u64;
                if this.data {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            let mut header = this.header.as_slice();
            if let (Some(kind), Some(length)) =
                (h3::get_varint(&mut header), h3::get_varint(&mut header))
            {
                this.remaining = length;
                this.data = kind == 0;
                this.header.clear();
                continue;
            }
            let mut byte = [0];
            let mut read = ReadBuf::new(&mut byte);
            std::task::ready!(Pin::new(&mut this.recv).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(if this.header.is_empty() {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "HTTP/3 frame header ended prematurely",
                    ))
                });
            }
            this.header.push(byte[0]);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
impl<W: AsyncWrite + Unpin, R: Unpin> Framed<W, R> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.pending.len() {
            let n = std::task::ready!(
                Pin::new(&mut self.send).poll_write(cx, &self.pending[self.written..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += n;
        }
        self.pending.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}
impl<W: AsyncWrite + Unpin, R: Unpin> AsyncWrite for Framed<W, R> {
    // Matches WebSocket stream semantics: retry with the same buffer after Pending and confirm payload bytes only after the entire frame is written.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.pending.is_empty() {
            this.accepted = buf.len().min(16 << 10);
            if this.accepted == 0 {
                return Poll::Ready(Ok(0));
            }
            this.pending = h3::frame(0, &buf[..this.accepted]);
        }
        let n = this.accepted;
        std::task::ready!(this.drain(cx))?;
        this.accepted = 0;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.drain(cx))?;
        Pin::new(&mut this.send).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.drain(cx))?;
        Pin::new(&mut this.send).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    use rcgen::PublicKeyData;

    #[tokio::test]
    async fn framing_handles_backpressure_large_frames_half_close_and_truncation() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (left, right) = tokio::io::duplex(7);
            let (lr, lw) = tokio::io::split(left);
            let (rr, rw) = tokio::io::split(right);
            let mut client = Framed::new(lw, lr);
            let payload: Vec<u8> = (0..200_000).map(|n| (n % 251) as u8).collect();
            let expected = payload.clone();
            let server = tokio::spawn(async move {
                let mut peer = Framed::new(rw, rr);
                let mut bytes = Vec::new();
                peer.read_to_end(&mut bytes).await.unwrap();
                assert_eq!(bytes, expected);
                peer.write_all(b"after FIN").await.unwrap();
                peer.shutdown().await.unwrap();
            });
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"after FIN");
            server.await.unwrap();

            // Large DATA frame consumed across multiple reads, unknown frames skipped; trailing truncation must error rather than return clean EOF.
            let data = vec![42; 100_000];
            let mut input = h3::frame(0x21, b"ignored");
            input.extend(h3::frame(0, &data));
            input.extend([0, 4, 1]);
            let mut stream = Framed::new(tokio::io::sink(), input.as_slice());
            let mut result = Vec::new();
            assert_eq!(
                stream.read_to_end(&mut result).await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert_eq!(&result[..data.len()], &data);
            let mut stream = Framed::new(tokio::io::sink(), &[0x40][..]);
            assert_eq!(
                stream.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        })
        .await
        .unwrap();
    }

    async fn mock_stream(
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        cancelled: tokio::sync::mpsc::UnboundedSender<()>,
    ) {
        let (kind, headers) = h3::read_frame(&mut recv).await.unwrap().unwrap();
        assert_eq!(kind, 1);
        assert_eq!(&headers[..4], &[0, 0, 0xcf, 0x50]);
        let mut rest = &headers[4..];
        let length = h3::get_varint(&mut rest).unwrap() as usize;
        let authority = std::str::from_utf8(&rest[..length]).unwrap();
        let rejected = authority == "192.0.2.2:443";
        send.write_all(&h3::frame(0x21, b"GREASE")).await.unwrap();
        send.write_all(&h3::frame(
            1,
            if rejected {
                &[0, 0, 0xff, 5]
            } else {
                &[0, 0, 0xd9]
            },
        ))
        .await
        .unwrap();
        if rejected {
            return;
        }
        if authority == "192.0.2.3:443" {
            let mut byte = [0];
            assert!(matches!(recv.read(&mut byte).await, Ok(None) | Err(_)));
            assert!(send.stopped().await.unwrap().is_some());
            cancelled.send(()).unwrap();
            return;
        }
        let mut stream = Framed::new(send, recv);
        if authority == "1.1.1.1:53" {
            let length = stream.read_u16().await.unwrap();
            let mut query = vec![0; length as usize];
            stream.read_exact(&mut query).await.unwrap();
            let kind =
                u16::from_be_bytes(query[query.len() - 4..query.len() - 2].try_into().unwrap());
            query[2] = 0x81;
            query[3] = 0x80;
            if kind == 28 {
                query[7] = 1;
                query.extend([0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                query.extend(
                    "2001:db8::1"
                        .parse::<std::net::Ipv6Addr>()
                        .unwrap()
                        .octets(),
                );
            }
            stream
                .write_all(&(query.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&query).await.unwrap();
        } else {
            assert!(matches!(authority, "192.0.2.1:443" | "[2001:db8::1]:443"));
            let mut body = Vec::new();
            stream.read_to_end(&mut body).await.unwrap();
            stream.write_all(&body).await.unwrap();
        }
        stream.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn l4_reuses_quic_resolves_inside_proxy_and_reconnects() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(vec![SNI.into()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let peer = format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
                B64.encode(key.subject_public_key_info())
            );
            let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let server_config = quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
            ));
            let server =
                quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
            let address = server.local_addr().unwrap();
            let server_clone = server.clone();
            let (connected, mut connections) = tokio::sync::mpsc::channel(4);
            let (cancelled, mut cancellations) = tokio::sync::mpsc::unbounded_channel();
            let accept = tokio::spawn(async move {
                while let Some(incoming) = server_clone.accept().await {
                    let connection = incoming.await.unwrap();
                    connected.send(connection.clone()).await.unwrap();
                    let cancelled = cancelled.clone();
                    tokio::spawn(async move {
                        while let Ok((send, recv)) = connection.accept_bi().await {
                            tokio::spawn(mock_stream(send, recv, cancelled.clone()));
                        }
                    });
                }
            });
            let (private, _) = tls::generate_key().unwrap();
            let private = B64.encode(private);
            let client = L4::new(
                address.ip().to_string(),
                address.port(),
                Account::Manual {
                    private_key: &private,
                    peer_public_key: &peer,
                },
                None,
            )
            .unwrap();
            assert!(matches!(
                client.udp_session(Exit::default()).await,
                Err(Error::Unsupported)
            ));
            let exchange = |host: &'static str| {
                let client = &client;
                async move {
                    let target = Target {
                        host: host.into(),
                        port: 443,
                    };
                    let mut stream = client.connect_tcp(&target, Exit::default()).await.unwrap();
                    stream.write_all(b"request").await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut response = Vec::new();
                    stream.read_to_end(&mut response).await.unwrap();
                    assert_eq!(response, b"request");
                }
            };
            tokio::join!(
                exchange("192.0.2.1"),
                exchange("2001:db8::1"),
                exchange("v6.example.test")
            );
            let connection = connections.recv().await.unwrap();
            assert!(connections.try_recv().is_err());
            let session = client.session(Exit::default()).await.unwrap();
            assert_eq!(session.cache.lock().unwrap().len(), 1);
            // Dropping a single stream stops both of its directions without closing the shared session.
            let abandoned = client
                .connect_tcp(
                    &Target {
                        host: "192.0.2.3".into(),
                        port: 443,
                    },
                    Exit::default(),
                )
                .await
                .unwrap();
            drop(abandoned);
            cancellations.recv().await.unwrap();
            // A rejected target does not clear the session or trigger registration; other targets remain usable.
            assert!(
                client
                    .connect_tcp(
                        &Target {
                            host: "192.0.2.2".into(),
                            port: 443
                        },
                        Exit::default()
                    )
                    .await
                    .is_err()
            );
            exchange("192.0.2.1").await;
            connection.close(0u32.into(), b"reconnect");
            session.guard.conn.closed().await;
            exchange("192.0.2.1").await;
            connections.recv().await.unwrap();
            assert!(connections.try_recv().is_err());
            drop(session);
            drop(client);
            server.close(0u32.into(), b"done");
            accept.abort();
        })
        .await
        .unwrap();
    }
}
