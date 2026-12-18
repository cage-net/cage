//! Server-side transport listener and unified TLS termination (Rustls and BoringSSL ECH); delivers logical streams after transport handshake without parsing proxy protocols.
use crate::{Transport, ws};
use outbound::{BoxStream, Io};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time::Instant,
};
use tokio_rustls::rustls;

pub(crate) fn match_sni_pattern(pattern: &str, raw_sni: &str) -> bool {
    let normalized = raw_sni.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let Some(prefix) = normalized
            .strip_suffix(suffix)
            .and_then(|head| head.strip_suffix('.'))
        else {
            return false;
        };
        !prefix.is_empty() && !prefix.contains('.')
    } else {
        pattern == normalized
    }
}

#[derive(Clone)]
struct RustlsAcceptor {
    default: Arc<rustls::ServerConfig>,
    by_sni: Vec<(String, Arc<rustls::ServerConfig>)>,
}

impl RustlsAcceptor {
    fn select(&self, sni: Option<&str>) -> Arc<rustls::ServerConfig> {
        if let Some(sni) = sni
            && let Some((_, cfg)) = self
                .by_sni
                .iter()
                .find(|(pattern, _)| match_sni_pattern(pattern, sni))
        {
            return cfg.clone();
        }
        self.default.clone()
    }

    async fn accept_io<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: IO,
    ) -> io::Result<tokio_rustls::server::TlsStream<IO>> {
        if self.by_sni.is_empty() {
            return tokio_rustls::TlsAcceptor::from(self.default.clone())
                .accept(stream)
                .await;
        }
        let handshake =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream)
                .await?;
        let config = self.select(handshake.client_hello().server_name());
        handshake.into_stream(config).await
    }
}

#[derive(Clone)]
enum TlsBackend {
    Rustls(RustlsAcceptor),
    #[cfg(feature = "ech")]
    Ech(crate::ech::TcpAcceptor),
}

/// Unified TCP TLS server terminator transparently supporting standard Rustls and BoringSSL ECH.
#[derive(Clone)]
pub struct TlsAcceptor {
    backend: TlsBackend,
    alpn: Vec<Vec<u8>>,
}

impl From<Arc<rustls::ServerConfig>> for TlsAcceptor {
    fn from(config: Arc<rustls::ServerConfig>) -> Self {
        Self::from_rustls(config)
    }
}

impl TlsAcceptor {
    #[cfg(target_os = "linux")]
    pub fn with_kernel_tls(mut self) -> Self {
        match &mut self.backend {
            TlsBackend::Rustls(acceptor) => {
                let mut config = (*acceptor.default).clone();
                config.enable_secret_extraction = true;
                acceptor.default = Arc::new(config);
                for (_, cfg) in &mut acceptor.by_sni {
                    let mut cloned = (**cfg).clone();
                    cloned.enable_secret_extraction = true;
                    *cfg = Arc::new(cloned);
                }
            }
            #[cfg(feature = "ech")]
            TlsBackend::Ech(_) => {}
        }
        self
    }

    pub fn from_rustls(config: Arc<rustls::ServerConfig>) -> Self {
        Self::from_rustls_with_alpn_by_sni(config, &[])
    }

    pub fn from_rustls_with_alpn_by_sni(
        config: Arc<rustls::ServerConfig>,
        alpn_by_sni: &[(String, Vec<Vec<u8>>)],
    ) -> Self {
        let alpn = config.alpn_protocols.clone();
        let by_sni = alpn_by_sni
            .iter()
            .map(|(pattern, protos)| {
                let mut per_sni = (*config).clone();
                per_sni.alpn_protocols = protos.clone();
                (pattern.clone(), Arc::new(per_sni))
            })
            .collect();
        Self {
            backend: TlsBackend::Rustls(RustlsAcceptor {
                default: config,
                by_sni,
            }),
            alpn,
        }
    }

    #[cfg(feature = "ech")]
    pub fn from_ech(config: &crate::ech::ServerConfig, alpn: &[Vec<u8>]) -> Result<Self, String> {
        Self::from_ech_with_versions(config, alpn, false)
    }

    #[cfg(feature = "ech")]
    pub fn from_ech_with_versions(
        config: &crate::ech::ServerConfig, alpn: &[Vec<u8>], tls13_only: bool,
    ) -> Result<Self, String> {
        Self::from_ech_with_alpn_by_sni(config, alpn, &[], tls13_only)
    }

    #[cfg(feature = "ech")]
    pub fn from_ech_with_alpn_by_sni(
        config: &crate::ech::ServerConfig,
        alpn: &[Vec<u8>],
        alpn_by_sni: &[(String, Vec<Vec<u8>>)],
        tls13_only: bool,
    ) -> Result<Self, String> {
        let acceptor =
            crate::ech::TcpAcceptor::with_versions_and_alpn_by_sni(config, alpn, alpn_by_sni, tls13_only)?;
        Ok(Self {
            backend: TlsBackend::Ech(acceptor),
            alpn: alpn.to_vec(),
        })
    }

    pub fn is_ech(&self) -> bool {
        #[cfg(feature = "ech")]
        {
            matches!(self.backend, TlsBackend::Ech(_))
        }
        #[cfg(not(feature = "ech"))]
        {
            false
        }
    }

    pub fn supports_vision(&self) -> bool {
        matches!(self.backend, TlsBackend::Rustls(_))
    }

    pub fn alpn(&self) -> &[Vec<u8>] {
        &self.alpn
    }

    /// Completes the server TLS handshake and returns a session carrying the effective SNI, ECH acceptance status, and exporter capability.
    pub async fn accept(&self, stream: BoxStream) -> io::Result<TlsSession> {
        match &self.backend {
            TlsBackend::Rustls(acceptor) => {
                let secured = acceptor.accept_io(stream).await?;
                let conn = secured.get_ref().1;
                let alpn = conn.alpn_protocol().map(<[u8]>::to_vec);
                let server_name = conn.server_name().map(str::to_owned);
                let tls13 = conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
                Ok(TlsSession {
                    inner: TlsSessionStream::Rustls(secured),
                    alpn,
                    server_name,
                    ech_accepted: false,
                    tls13,
                })
            }
            #[cfg(feature = "ech")]
            TlsBackend::Ech(acceptor) => {
                let secured = acceptor.accept_stream(stream).await?;
                let ssl = secured.ssl();
                let alpn = ssl.selected_alpn_protocol().map(<[u8]>::to_vec);
                let server_name = ssl
                    .servername(btls::ssl::NameType::HOST_NAME)
                    .map(str::to_owned);
                let ech_accepted = ssl.ech_accepted();
                let tls13 = ssl.version2() == Some(btls::ssl::SslVersion::TLS1_3);
                Ok(TlsSession {
                    inner: TlsSessionStream::Ech(secured),
                    alpn,
                    server_name,
                    ech_accepted,
                    tls13,
                })
            }
        }
    }

    /// Completes the server TLS handshake while preserving XTLS Vision passthrough control on the Rustls backend.
    pub async fn accept_with_vision(
        &self,
        stream: BoxStream,
    ) -> io::Result<(TlsSession, Option<crate::vision::Control>)> {
        let acceptor = match &self.backend {
            TlsBackend::Rustls(acceptor) => acceptor,
            #[cfg(feature = "ech")]
            TlsBackend::Ech(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "VLESS Vision does not support ECH yet",
                ));
            }
        };
        let secured = acceptor.accept_io(crate::vision::Records::new(stream)).await?;
        let conn = secured.get_ref().1;
        let alpn = conn.alpn_protocol().map(<[u8]>::to_vec);
        let server_name = conn.server_name().map(str::to_owned);
        let tls13 = conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
        let (secured, handle) = crate::vision::Stream::new(secured);
        Ok((
            TlsSession {
                inner: TlsSessionStream::RustlsVision(secured),
                alpn,
                server_name,
                ech_accepted: false,
                tls13,
            },
            tls13.then_some(handle),
        ))
    }

    async fn accept_vision(
        &self,
        stream: BoxStream,
    ) -> io::Result<(BoxStream, Option<crate::vision::Control>, Option<String>, bool)> {
        let (session, handle) = self.accept_with_vision(stream).await?;
        let server_name = session.server_name().map(str::to_owned);
        let ech_accepted = session.ech_accepted();
        Ok((session.into_stream(), handle, server_name, ech_accepted))
    }
}

enum TlsSessionStream {
    Rustls(tokio_rustls::server::TlsStream<BoxStream>),
    RustlsVision(crate::vision::Stream<tokio_rustls::server::TlsStream<crate::vision::Records>>),
    #[cfg(feature = "ech")]
    Ech(tokio_btls::SslStream<BoxStream>),
}

/// Post-handshake server TLS session for inbound routing, direct-auth metadata inspection, and key material export.
pub struct TlsSession {
    inner: TlsSessionStream,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
    ech_accepted: bool,
    tls13: bool,
}

impl TlsSession {
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// Effective SNI: inner SNI when ECH was accepted, otherwise the standard ClientHello SNI.
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    pub fn ech_accepted(&self) -> bool {
        self.ech_accepted
    }

    pub fn is_tls13(&self) -> bool {
        self.tls13
    }

    /// Exports keying material from the current TLS session (may be called multiple times with different labels per protocol).
    pub fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> io::Result<()> {
        match &self.inner {
            TlsSessionStream::Rustls(stream) => stream
                .get_ref()
                .1
                .export_keying_material(output, label, context)
                .map(|_| ())
                .map_err(io::Error::other),
            TlsSessionStream::RustlsVision(stream) => stream
                .tls_ref()
                .get_ref()
                .1
                .export_keying_material(output, label, context)
                .map(|_| ())
                .map_err(io::Error::other),
            #[cfg(feature = "ech")]
            TlsSessionStream::Ech(stream) => {
                crate::boringssl::export_keying_material(stream.ssl(), output, label, context)
            }
        }
    }

    /// Exports a 32-byte binding value on TLS 1.3 sessions only; returns `Ok(None)` for TLS 1.2.
    pub fn export_tls13_binding(&self, label: &[u8]) -> io::Result<Option<[u8; 32]>> {
        if !self.tls13 {
            return Ok(None);
        }
        let mut output = [0u8; 32];
        self.export_keying_material(&mut output, label, None)?;
        Ok(Some(output))
    }

    pub fn into_stream(self) -> BoxStream {
        match self.inner {
            TlsSessionStream::Rustls(stream) => Box::new(stream),
            TlsSessionStream::RustlsVision(stream) => Box::new(stream),
            #[cfg(feature = "ech")]
            TlsSessionStream::Ech(stream) => Box::new(stream),
        }
    }

    /// A Cage Wire route may share an ingress whose other routes use Vision.
    #[cfg(target_os = "linux")]
    pub fn into_kernel_tls_candidate(self) -> BoxStream {
        match self.inner {
            TlsSessionStream::RustlsVision(stream) => Box::new(stream.into_tls()),
            _ => self.into_stream(),
        }
    }

    pub fn into_connection(self, exporter: Option<&[u8]>) -> io::Result<crate::TlsConnection> {
        let binding = exporter
            .map(|label| self.export_tls13_binding(label))
            .transpose()?
            .flatten();
        let alpn = self.alpn.clone();
        let server_name = self.server_name.clone();
        let ech_accepted = self.ech_accepted;
        Ok(crate::TlsConnection {
            stream: self.into_stream(),
            alpn,
            server_name,
            ech_accepted,
            binding,
        })
    }
}

impl AsyncRead for TlsSession {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            TlsSessionStream::Rustls(stream) => Pin::new(stream).poll_read(cx, buf),
            TlsSessionStream::RustlsVision(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(feature = "ech")]
            TlsSessionStream::Ech(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TlsSession {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().inner {
            TlsSessionStream::Rustls(stream) => Pin::new(stream).poll_write(cx, buf),
            TlsSessionStream::RustlsVision(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(feature = "ech")]
            TlsSessionStream::Ech(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            TlsSessionStream::Rustls(stream) => Pin::new(stream).poll_flush(cx),
            TlsSessionStream::RustlsVision(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(feature = "ech")]
            TlsSessionStream::Ech(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            TlsSessionStream::Rustls(stream) => Pin::new(stream).poll_shutdown(cx),
            TlsSessionStream::RustlsVision(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(feature = "ech")]
            TlsSessionStream::Ech(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Accepts a single routed HTTP/2 gRPC request and adapts it into a logical byte stream.
pub async fn accept_grpc_h2_request(
    request: http::Request<h2::RecvStream>,
    respond: h2::server::SendResponse<bytes::Bytes>,
    service: &str,
) -> io::Result<Option<BoxStream>> {
    crate::grpc::accept_request(request, respond, service).await
}

/// Runs a gRPC HTTP/2 server over a TLS-terminated byte stream and passes each logical stream to the callback.
pub async fn serve_grpc_stream(
    stream: BoxStream,
    service: String,
    peer: SocketAddr,
    local: SocketAddr,
    server_name: Option<String>,
    ech_accepted: bool,
    accepted: mpsc::Sender<Accepted>,
    slots: Arc<Semaphore>,
) -> io::Result<()> {
    crate::grpc::serve(stream, service, peer, local, server_name, ech_accepted, accepted, slots)
        .await
}

pub struct Accepted {
    pub stream: BoxStream,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    /// Shared handshake deadline for the transport and proxy protocol layers.
    pub deadline: Instant,
    /// Allows switching to passthrough when outer TLS is 1.3 and the listener enables Vision; the protocol layer decides per request flow control.
    pub vision: Option<crate::vision::Control>,
    /// Effective SNI after TLS handshake (inner SNI when ECH was accepted).
    pub server_name: Option<String>,
    /// Whether ECH was accepted for this connection.
    pub ech_accepted: bool,
    // Passed along with the logical stream to the protocol handler and released after parsing; both phases share the concurrency cap.
    pub(super) _handshake_permit: OwnedSemaphorePermit,
}

impl Accepted {
    /// Transfer the authenticated stream and release the handshake permit.
    pub fn into_stream(self) -> (BoxStream, SocketAddr, SocketAddr) {
        (self.stream, self.peer, self.local)
    }
}

pub struct Listener {
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    transport: Transport,
    vision: bool,
}

impl Listener {
    pub fn new(
        listener: TcpListener,
        mut tls: Option<Arc<rustls::ServerConfig>>,
        transport: Transport,
    ) -> io::Result<Self> {
        transport
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if matches!(transport, Transport::Grpc { .. })
            && let Some(tls) = &mut tls
        {
            let config = Arc::make_mut(tls);
            if config.alpn_protocols.is_empty() {
                config.alpn_protocols = vec![b"h2".to_vec()];
            }
            if config.alpn_protocols != [b"h2".to_vec()] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "gRPC transport requires h2",
                ));
            }
        }
        Self::with_tls(listener, tls.map(TlsAcceptor::from_rustls), transport)
    }

    /// Builds a server transport listener using a unified [`TlsAcceptor`] (Rustls or ECH).
    pub fn with_tls(
        listener: TcpListener,
        tls: Option<TlsAcceptor>,
        transport: Transport,
    ) -> io::Result<Self> {
        transport
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if matches!(transport, Transport::Grpc { .. })
            && let Some(tls) = &tls
            && tls.alpn() != [b"h2".to_vec()]
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "gRPC transport requires h2",
            ));
        }
        Ok(Self {
            listener,
            tls,
            transport,
            vision: false,
        })
    }

    /// Retains passthrough switching capability per connection over TCP + TLS for XTLS Vision.
    /// Record boundaries are tracked on read; connections not using Vision keep the same read/write path.
    pub fn with_vision(mut self, enabled: bool) -> Self {
        self.vision = enabled
            && self.tls.as_ref().is_some_and(TlsAcceptor::supports_vision)
            && matches!(self.transport, Transport::Tcp);
        self
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Delivers logical streams; upper layers depend only on this entry point, while accept, handshake, and substream dispatch stay inside transport.
    pub fn serve<'a>(&'a self, accepted: mpsc::Sender<Accepted>) -> Io<'a, ()> {
        Box::pin(async move {
            let mut tasks = JoinSet::new();
            let slots = Arc::new(Semaphore::new(128));
            loop {
                tokio::select! {
                    biased;
                    _ = accepted.closed() => return Ok(()),
                    _ = tasks.join_next(), if !tasks.is_empty() => {},
                    connection = async {
                        let permit = slots.clone().acquire_owned().await
                            .map_err(|_| io::ErrorKind::BrokenPipe)?;
                        let (tcp, peer) = self.listener.accept().await?;
                        Ok::<_, io::Error>((tcp, peer, permit))
                    }, if tasks.len() < 128 => {
                        let (tcp, peer, permit) = connection?;
                        // Post-handshake records and response headers are small writes; enable keepalive to prevent dead connections from lingering.
                        let _ = outbound::configure_tcp(&tcp);
                        let local = tcp.local_addr()?;
                        let deadline = Instant::now() + Duration::from_secs(10);
                        let (tls, transport, accepted, vision) = (self.tls.clone(), self.transport.clone(), accepted.clone(), self.vision);
                        let grpc_slots = slots.clone();
                        outbound::tcp_tuning::spawn(&mut tasks, async move {
                            if let Transport::Grpc { service_name } = &transport {
                                let result = tokio::time::timeout_at(deadline, async {
                                    let mut stream: BoxStream = Box::new(tcp);
                                    let mut server_name = None;
                                    let mut ech_accepted = false;
                                    if let Some(tls) = tls {
                                        let observed = crate::diagnostics::observe_stream(stream, peer);
                                        let session = tls.accept(observed).await?;
                                        if session.alpn() != Some(b"h2") {
                                            return Err(io::Error::new(io::ErrorKind::InvalidData, "gRPC transport did not negotiate h2"));
                                        }
                                        server_name = session.server_name().map(str::to_owned);
                                        ech_accepted = session.ech_accepted();
                                        stream = session.into_stream();
                                    }
                                    Ok::<_, io::Error>((stream, server_name, ech_accepted))
                                }).await;
                                drop(permit);
                                if let Ok(Ok((stream, server_name, ech_accepted))) = result {
                                    let _ = crate::grpc::serve(stream, service_name.clone(), peer, local, server_name, ech_accepted, accepted, grpc_slots).await;
                                }
                                return;
                            }
                            let _ = tokio::time::timeout_at(deadline, async {
                                let mut stream: BoxStream = Box::new(tcp);
                                let mut control = None;
                                let mut server_name = None;
                                let mut ech_accepted = false;
                                if tls.is_some() {
                                    stream = crate::diagnostics::observe_stream(stream, peer);
                                }
                                match tls {
                                    Some(tls) if vision => {
                                        let (secured, handle, sni, ech) = tls.accept_vision(stream).await?;
                                        control = handle;
                                        server_name = sni;
                                        ech_accepted = ech;
                                        stream = secured;
                                    }
                                    Some(tls) => {
                                        let session = tls.accept(stream).await?;
                                        server_name = session.server_name().map(str::to_owned);
                                        ech_accepted = session.ech_accepted();
                                        stream = session.into_stream();
                                    }
                                    None => {}
                                }
                                if let Transport::WebSocket { path, host } = transport {
                                    stream = Box::new(ws::accept(stream, &path, host.as_deref()).await?);
                                }
                                accepted.send(Accepted {
                                    stream,
                                    peer,
                                    local,
                                    deadline,
                                    vision: control,
                                    server_name,
                                    ech_accepted,
                                    _handshake_permit: permit,
                                }).await
                                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                                Ok::<_, io::Error>(())
                            }).await;
                        });
                    }
                }
            }
        })
    }
}

pub fn tcp_stream_info(stream:&dyn outbound::Stream)->Option<outbound::TcpTransportInfo>{
    if let Some(inner)=outbound::read_prefix_inner(stream){return tcp_stream_info(inner);}
    let any=stream as &dyn std::any::Any;
    if let Some(tls)=any.downcast_ref::<tokio_rustls::server::TlsStream<BoxStream>>() {
        return outbound::tcp_stream_info(&**tls.get_ref().0);
    }
    outbound::tcp_stream_info(stream)
}

#[cfg(all(test, target_os = "linux"))]
mod tcp_tuning_tests {
    use super::*;
    use std::{os::fd::AsRawFd, sync::atomic::{AtomicU32, Ordering}};
    use tokio::net::TcpStream;

    fn lowat(stream: &BoxStream) -> u32 {
        let tcp = (&**stream as &dyn std::any::Any).downcast_ref::<TcpStream>().unwrap();
        let mut value = 0u32;
        let mut len = std::mem::size_of::<u32>() as libc::socklen_t;
        assert_eq!(unsafe { libc::getsockopt(tcp.as_raw_fd(), libc::IPPROTO_TCP, 25, (&mut value as *mut u32).cast(), &mut len) }, 0);
        value
    }

    #[tokio::test]
    async fn listener_reads_live_tcp_tuning_for_new_connections_only() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let listener = Listener::new(tcp, None, Transport::Tcp).unwrap();
        let setting = Arc::new(AtomicU32::new(0));
        let provider = setting.clone();
        let (tx, mut rx) = mpsc::channel(2);
        let task = tokio::spawn(outbound::tcp_tuning::scope(Arc::new(move || Some(provider.load(Ordering::Relaxed))), async move { listener.serve(tx).await }));
        let _first = TcpStream::connect(addr).await.unwrap();
        let a = rx.recv().await.unwrap().stream;
        assert_eq!(lowat(&a), 0);
        setting.store(512 * 1024, Ordering::Relaxed);
        let _second = TcpStream::connect(addr).await.unwrap();
        let b = rx.recv().await.unwrap().stream;
        assert_eq!(lowat(&b), 512 * 1024);
        assert_eq!(lowat(&a), 0);
        task.abort();
    }
}
