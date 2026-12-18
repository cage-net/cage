//! TLS interception handles only the dual-leg handshakes; the HTTP layer uses standard stacks and streaming body observers.
//! Future rules and scripts can hook into the request/response stages in exchange without changing the interception entry point.
use super::*;
use outbound::BoxStream;
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

pub(super) type Error = Box<dyn std::error::Error + Send + Sync>;

struct Replay<T> {
    prefix: std::io::Cursor<Vec<u8>>,
    io: T,
}
impl<T: AsyncRead + Unpin> AsyncRead for Replay<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix.position() < self.prefix.get_ref().len() as u64 {
            return Pin::new(&mut self.prefix).poll_read(cx, buf);
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Replay<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

struct Managed {
    io: tokio::io::DuplexStream,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Managed {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl AsyncRead for Managed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl AsyncWrite for Managed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
pub fn wrap(
    capture: Arc<Capture>,
    upstream: BoxStream,
    connection: u64,
    port: u16,
    settings: Settings,
    version: u64,
) -> BoxStream {
    let (io, client) = tokio::io::duplex(32 * 1024);
    let task = tokio::spawn(async move {
        let _ = inspect(
            capture, client, upstream, connection, port, settings, version,
        )
        .await;
    });
    Box::new(Managed { io, task })
}
async fn inspect(
    capture: Arc<Capture>,
    mut client: tokio::io::DuplexStream,
    mut upstream: BoxStream,
    connection: u64,
    port: u16,
    settings: Settings,
    version: u64,
) -> Result<(), Error> {
    let mut prefix = Vec::new();
    let sniff = async {
        loop {
            match inspect::stream(&prefix) {
                inspect::Outcome::Done(inspection) => {
                    return Ok::<_, io::Error>(if inspection.protocol == flow::AppProtocol::Tls {
                        inspection.host
                    } else {
                        None
                    });
                }
                inspect::Outcome::Unknown => return Ok(None),
                inspect::Outcome::Incomplete => (),
            }
            if prefix.len() >= inspect::MAX_BUFFER {
                return Ok(None);
            }
            let mut bytes = [0u8; 4096];
            let limit = bytes.len().min(inspect::MAX_BUFFER - prefix.len());
            let count = if prefix.is_empty() {
                match tokio::time::timeout(
                    Duration::from_millis(300),
                    client.read(&mut bytes[..limit]),
                )
                .await
                {
                    Ok(result) => result?,
                    Err(_) => return Ok(None),
                }
            } else {
                client.read(&mut bytes[..limit]).await?
            };
            if count == 0 {
                return Ok(None);
            }
            prefix.extend_from_slice(&bytes[..count]);
        }
    };
    let host = tokio::time::timeout(Duration::from_millis(1000), sniff)
        .await
        .ok()
        .transpose()?
        .flatten();
    let Some(host) = host.filter(|host| settings.matches(host)) else {
        upstream.write_all(&prefix).await?;
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        return Ok(());
    };
    let permit = capture
        .permits
        .clone()
        .try_acquire_owned()
        .map_err(|_| io::Error::other("decryption connection limit reached"))?;
    let mut changed = capture.changed.subscribe();
    if *changed.borrow() != version {
        return Err(io::Error::other("decryption settings updated").into());
    }
    let id = format!(
        "{}-{}-{}",
        std::process::id(),
        time::OffsetDateTime::now_utc().unix_timestamp_nanos(),
        capture.next.fetch_add(1, Ordering::Relaxed)
    );
    // Keep a queryable record even on handshake failure; never log hostnames or certificate contents.
    let result = tokio::select! {
        result=intercept(capture.clone(),client,upstream,prefix,connection,port,host.clone())=>result,
        _=changed.changed()=>Err(io::Error::other("TLS decryption disabled or scope updated").into()),
    };
    if let Err(error) = &result {
        capture.insert(Record {
            id,
            connection_id: connection,
            instance_id: capture.instance_id.clone(),
            started_at: now_ms(),
            host,
            port,
            method: String::new(),
            path: String::new(),
            protocol: "TLS".into(),
            status: None,
            request: Message::default(),
            response: Message::default(),
            error: Some(error.to_string()),
            saved: false,
            tunnel: None,
        });
    }
    drop(permit);
    result
}
pub(super) fn now_ms() -> i64 {
    time::OffsetDateTime::now_utc()
        .unix_timestamp_nanos()
        .div_euclid(1_000_000) as i64
}

async fn intercept(
    capture: Arc<Capture>,
    client: tokio::io::DuplexStream,
    upstream: BoxStream,
    prefix: Vec<u8>,
    connection: u64,
    port: u16,
    host: String,
) -> Result<(), Error> {
    let config = tls::client_config(&[b"h2".to_vec(), b"http/1.1".to_vec()], false, false)
        .map_err(io::Error::other)?;
    intercept_with_config(
        capture,
        client,
        upstream,
        prefix,
        ConnectionContext {
            connection_id: connection,
            port,
            host,
        },
        config,
    )
    .await
}
// Separate handshake entry point lets tests inject an isolated root CA; production always uses standard trust verification.
pub(super) async fn intercept_with_config(
    capture: Arc<Capture>,
    client: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    upstream: BoxStream,
    prefix: Vec<u8>,
    context: ConnectionContext,
    mut config: rustls::ClientConfig,
) -> Result<(), Error> {
    let ConnectionContext {
        connection_id: connection,
        port,
        host,
    } = context;
    let client = Replay {
        prefix: std::io::Cursor::new(prefix),
        io: client,
    };
    let start = tokio::time::timeout(
        Duration::from_secs(10),
        LazyConfigAcceptor::new(rustls::server::Acceptor::default(), client),
    )
    .await??;
    let client_h2 = start
        .client_hello()
        .alpn()
        .is_some_and(|mut protocols| protocols.any(|protocol| protocol == b"h2"));
    let client_http1 = start
        .client_hello()
        .alpn()
        .is_none_or(|mut protocols| protocols.any(|protocol| protocol == b"http/1.1"));
    // HTTP/1.1 entry must preserve Upgrade semantics; an explicit h2-only config can still translate ordinary requests.
    if !client_h2
        && config
            .alpn_protocols
            .iter()
            .any(|protocol| protocol == b"http/1.1")
    {
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    let name = rustls::pki_types::ServerName::try_from(host.clone())?;
    let upstream = tokio::time::timeout(
        Duration::from_secs(10),
        TlsConnector::from(Arc::new(config)).connect(name, upstream),
    )
    .await??;
    let alpn = upstream
        .get_ref()
        .1
        .alpn_protocol()
        .unwrap_or(b"http/1.1")
        .to_vec();
    if alpn != b"h2" && alpn != b"http/1.1" {
        return Err(io::Error::other("target did not negotiate a supported HTTP protocol").into());
    }
    let cert = upstream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or("upstream did not present a certificate")?
        .to_vec();
    // Use HTTP/1.1 on both legs when both permit it, preserving connection-level upgrades.
    let client_h2 = client_h2 && (alpn == b"h2" || !client_http1);
    let signer = capture.clone();
    let sign_host = host.clone();
    let sign_alpn = if client_h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    };
    let server = tokio::task::spawn_blocking(move || {
        signer
            .authority
            .lock()
            .unwrap()
            .as_mut()
            .ok_or("root certificate has not been generated yet".to_string())?
            .leaf(&sign_host, &cert, sign_alpn)
    })
    .await?
    .map_err(io::Error::other)?;
    let client = tokio::time::timeout(Duration::from_secs(10), start.into_stream(server)).await??;
    crate::http::serve(
        capture,
        client,
        upstream,
        ConnectionContext {
            connection_id: connection,
            port,
            host,
        },
        crate::http::Protocols {
            client_h2,
            upstream_h2: alpn == b"h2",
        },
    )
    .await
}
