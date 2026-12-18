use crate::{
    PathDirection, routes, transfer, udp as measurement,
    wire::{self, Command, Direction, Reply, Request, SID_LEN, UDP_KEY_LEN, UdpCipher, UdpMaskKey},
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::Instant,
};
use tokio_rustls::TlsAcceptor;

const HTTP_404_HEADERS: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 9\r\nConnection: close\r\n\r\n";
const HTTP_404_BODY: &[u8] = b"Not Found";
const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"HEAD ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

pub struct ServerConfig {
    pub listen: SocketAddr,
    pub token: String,
    pub certificate_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub max_connections: usize,
}

struct Session {
    sid: [u8; SID_LEN],
    cipher: Arc<UdpCipher>,
    created: Instant,
    peer: Option<SocketAddr>,
    received: Vec<u32>,
    sent: u32,
    reserved: u64,
    training: bool,
    observed_ip: IpAddr,
    reverse_route_started: bool,
    reverse_mtu_started: bool,
    registration: Option<UdpRegistration>,
    stage: Option<UdpStage>,
}

struct UdpRegistration {
    peer: SocketAddr,
    challenge: u32,
    challenges_sent: u8,
    confirmations_sent: u8,
    failures: u8,
    verified: bool,
}

struct UdpStage {
    id: u16,
    train: measurement::Train,
    receiver: measurement::Receiver,
    download_started: bool,
    download_running: bool,
}

type Sessions = Arc<Mutex<HashMap<[u8; SID_LEN], Session>>>;

pub struct Server {
    tcp: TcpListener,
    udp: Arc<UdpSocket>,
    token: String,
    mask_key: Arc<UdpMaskKey>,
    tls: TlsAcceptor,
    sessions: Sessions,
    max_connections: usize,
}

fn reply() -> Reply {
    Reply {
        version: wire::VERSION,
        ..Reply::default()
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}

fn clean(sessions: &mut HashMap<[u8; SID_LEN], Session>) {
    sessions.retain(|_, s| s.created.elapsed() < Duration::from_secs(600));
}

fn looks_like_http(prefix: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|method| prefix.starts_with(method))
}

fn has_http_header_end(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|w| w == b"\r\n\r\n")
}

struct PrefixedIo<T> {
    prefix: Vec<u8>,
    offset: usize,
    inner: T,
}

impl<T> PrefixedIo<T> {
    fn new(inner: T, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.offset += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<T> {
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

impl Server {
    pub async fn bind(config: ServerConfig) -> Result<Self, String> {
        if config.token.len() < 32 || !(1..=64).contains(&config.max_connections) {
            return Err("authentication token must be at least 32 bytes and max_connections must be between 1 and 64".into());
        }
        let tls = tls::server_config(
            &config.certificate_pem,
            &config.key_pem,
            &[wire::ALPN.to_vec()],
            false,
            false,
        )?;
        let tcp = TcpListener::bind(config.listen)
            .await
            .map_err(|e| e.to_string())?;
        let udp = Arc::new(
            UdpSocket::bind(tcp.local_addr().map_err(|e| e.to_string())?)
                .await
                .map_err(|e| e.to_string())?,
        );
        let mut mask_secret = [0u8; UDP_KEY_LEN];
        getrandom::fill(&mut mask_secret).map_err(|e| e.to_string())?;
        let mask_key = Arc::new(UdpMaskKey::new(mask_secret));
        Ok(Self {
            tcp,
            udp,
            token: config.token,
            mask_key,
            tls: TlsAcceptor::from(Arc::new(tls)),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            max_connections: config.max_connections,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }

    pub async fn run(self) -> io::Result<()> {
        let semaphore = Arc::new(Semaphore::new(self.max_connections));
        let mut tasks = JoinSet::new();
        let udp = self.udp.clone();
        let sessions = self.sessions.clone();
        let mask_key = self.mask_key.clone();
        tasks.spawn(async move { udp_loop(udp, sessions, mask_key).await });
        loop {
            tokio::select! {
                accepted = self.tcp.accept() => {
                    let (stream, peer) = accepted?;
                    stream.set_nodelay(true)?;
                    let Ok(permit) = semaphore.clone().try_acquire_owned() else { continue; };
                    let tls = self.tls.clone();
                    let token = self.token.clone();
                    let udp = self.udp.clone();
                    let sessions = self.sessions.clone();
                    let mask_key = self.mask_key.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let _ = tokio::time::timeout(Duration::from_secs(70), async {
                            let io = tls.accept(stream).await?;
                            let exporter = io
                                .get_ref()
                                .1
                                .export_keying_material([0u8; 32], wire::AUTH_EXPORTER_LABEL, None)
                                .map_err(|e| invalid(&e.to_string()))?;
                            let Some(mut authed) = authenticate(io, &token, &exporter).await? else {
                                return Ok(());
                            };
                            handle(&mut authed, udp, sessions, mask_key, peer).await
                        }).await;
                        Ok(())
                    });
                }
                result = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Ok(Err(error))) = result {
                        return Err(error);
                    }
                }
            }
        }
    }
}

/// Verifies the session-bound 32-byte authentication header immediately after the TLS handshake;
/// unauthenticated probes never receive protocol JSON—plain HTTP requests get a standard 404 fallback, and everything else is silently closed.
async fn authenticate<T: AsyncRead + AsyncWrite + Unpin>(
    mut io: T,
    token: &str,
    exporter: &[u8; 32],
) -> io::Result<Option<PrefixedIo<T>>> {
    let mut buf = [0u8; 256];
    let mut filled = 0usize;
    let deadline = Instant::now() + Duration::from_secs(5);
    while filled < wire::AUTH_TAG_LEN {
        let Ok(read) = tokio::time::timeout_at(deadline, io.read(&mut buf[filled..])).await else {
            break;
        };
        let n = match read {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        filled += n;
        if looks_like_http(&buf[..filled]) && has_http_header_end(&buf[..filled]) {
            break;
        }
    }
    if filled >= wire::AUTH_TAG_LEN
        && wire::verify_auth_tag(token, exporter, &buf[..wire::AUTH_TAG_LEN])
    {
        return Ok(Some(PrefixedIo::new(
            io,
            buf[wire::AUTH_TAG_LEN..filled].to_vec(),
        )));
    }
    if looks_like_http(&buf[..filled]) {
        let mut seen_end = has_http_header_end(&buf[..filled]);
        let mut tail = buf[filled.saturating_sub(3)..filled].to_vec();
        let mut drained = filled;
        let drain_deadline = Instant::now() + Duration::from_secs(2);
        let mut scratch = [0u8; 512];
        while !seen_end && drained < 8192 {
            let Ok(Ok(n)) = tokio::time::timeout_at(drain_deadline, io.read(&mut scratch)).await
            else {
                break;
            };
            if n == 0 {
                break;
            }
            drained += n;
            tail.extend_from_slice(&scratch[..n]);
            if has_http_header_end(&tail) {
                seen_end = true;
            } else if tail.len() > 3 {
                let keep = tail.len() - 3;
                tail.drain(..keep);
            }
        }
        let _ = io.write_all(HTTP_404_HEADERS).await;
        if !buf[..filled].starts_with(b"HEAD ") {
            let _ = io.write_all(HTTP_404_BODY).await;
        }
        let _ = io.flush().await;
    }
    let _ = io.shutdown().await;
    Ok(None)
}

async fn udp_loop(
    udp: Arc<UdpSocket>,
    sessions: Sessions,
    mask_key: Arc<UdpMaskKey>,
) -> io::Result<()> {
    let mut buf = vec![0; 65_536];
    loop {
        let (len, peer) = udp.recv_from(&mut buf).await?;
        let packet = &buf[..len];
        let Some(sid) = UdpCipher::peek_sid(&mask_key, packet) else {
            continue;
        };
        let cipher = {
            let sessions = sessions.lock().unwrap();
            sessions
                .get(&sid)
                .filter(|s| s.created.elapsed() < Duration::from_secs(600))
                .map(|s| s.cipher.clone())
        };
        let Some(cipher) = cipher else {
            continue;
        };
        let Some((kind, seq)) = cipher.open(Direction::ClientToServer, packet) else {
            continue;
        };
        let response = {
            let mut sessions = sessions.lock().unwrap();
            sessions
                .get_mut(&sid)
                .and_then(|s| udp_response(s, peer, kind, seq, len))
        };
        if let Some((kind, seq)) = response
            && let Ok(reply_packet) =
                cipher.seal_sized(&mask_key, &sid, Direction::ServerToClient, kind, seq, len)
        {
            let _ = udp.send_to(&reply_packet, peer).await;
        }
    }
}

fn udp_response(
    session: &mut Session,
    peer: SocketAddr,
    kind: u8,
    seq: u32,
    len: usize,
) -> Option<(u8, u32)> {
    match kind {
        0 if len == wire::UDP_PACKET_LEN && seq < 500 => {
            if *session.peer.get_or_insert(peer) == peer && session.received.len() < 1500 {
                session.received.push(seq);
                return Some((1, seq));
            }
        }
        measurement::REGISTER if len == measurement::MIN_PACKET_BYTES => {
            if session.registration.is_none() {
                let mut challenge = [0u8; 4];
                getrandom::fill(&mut challenge).ok()?;
                session.registration = Some(UdpRegistration {
                    peer,
                    challenge: u32::from_be_bytes(challenge),
                    challenges_sent: 0,
                    confirmations_sent: 0,
                    failures: 0,
                    verified: false,
                });
            }
            let registration = session.registration.as_mut()?;
            if registration.peer == peer && registration.challenges_sent < 3 {
                registration.challenges_sent += 1;
                return Some((measurement::CHALLENGE, registration.challenge));
            }
        }
        measurement::CONFIRM if len == measurement::MIN_PACKET_BYTES => {
            let registration = session.registration.as_mut()?;
            if registration.peer == peer && registration.failures < 3 {
                if seq == registration.challenge {
                    registration.verified = true;
                    if registration.confirmations_sent < 3 {
                        registration.confirmations_sent += 1;
                        return Some((measurement::CONFIRMED, seq));
                    }
                } else if !registration.verified {
                    registration.failures += 1;
                }
            }
        }
        measurement::MEASURE_UP => {
            let registration = session.registration.as_ref()?;
            let stage = session.stage.as_mut()?;
            let (id, index) = measurement::split_sequence(seq);
            if registration.verified
                && registration.peer == peer
                && id == stage.id
                && len == usize::from(stage.train.packet_bytes)
            {
                stage.receiver.record(index, stage.train.count);
            }
        }
        _ => {}
    }
    None
}

async fn handle(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    udp: Arc<UdpSocket>,
    sessions: Sessions,
    mask_key: Arc<UdpMaskKey>,
    peer: SocketAddr,
) -> io::Result<()> {
    loop {
        let request: Request = tokio::time::timeout(Duration::from_secs(10), wire::read(io))
            .await
            .map_err(|_| invalid("request timeout"))??;
        if request.version != wire::VERSION {
            let mut r = reply();
            r.error = Some("protocol version mismatch".into());
            wire::write(io, &r).await?;
            return Ok(());
        }
        let mut r = reply();
        if matches!(request.command, Command::Open) {
            let mut sid = [0u8; SID_LEN];
            let mut udp_key = [0u8; UDP_KEY_LEN];
            getrandom::fill(&mut udp_key).map_err(|e| invalid(&e.to_string()))?;
            let cipher = Arc::new(UdpCipher::new(&udp_key));
            {
                let mut sessions = sessions.lock().unwrap();
                clean(&mut sessions);
                if sessions.len() >= 16 {
                    r.error = Some("probe session limit reached".into());
                } else {
                    loop {
                        getrandom::fill(&mut sid).map_err(|e| invalid(&e.to_string()))?;
                        if !sessions.contains_key(&sid) {
                            break;
                        }
                    }
                    sessions.insert(
                        sid,
                        Session {
                            sid,
                            cipher,
                            created: Instant::now(),
                            peer: None,
                            received: Vec::new(),
                            sent: 0,
                            reserved: 0,
                            training: false,
                            observed_ip: peer.ip().to_canonical(),
                            reverse_route_started: false,
                            reverse_mtu_started: false,
                            registration: None,
                            stage: None,
                        },
                    );
                    r.session = Some(wire::hex_encode(&sid));
                    r.udp_key = Some(wire::hex_encode(&udp_key));
                    r.udp_mask_key = Some(wire::hex_encode(mask_key.secret()));
                }
            }
            r.udp_port = udp.local_addr()?.port();
            r.observed_peer = Some(peer.ip().to_canonical().to_string());
            wire::write(io, &r).await?;
            continue;
        }
        let sid = request
            .session
            .as_deref()
            .and_then(wire::hex_decode::<SID_LEN>)
            .ok_or_else(|| invalid("missing probe session"))?;
        {
            let mut sessions = sessions.lock().unwrap();
            clean(&mut sessions);
            if !sessions.contains_key(&sid) {
                return Err(invalid("probe session expired"));
            }
        }
        match request.command {
            Command::Ping => wire::write(io, &r).await?,
            Command::Close => {
                sessions.lock().unwrap().remove(&sid);
                wire::write(io, &r).await?;
                return Ok(());
            }
            Command::Download {
                seconds,
                bytes,
                steady,
            }
            | Command::Upload {
                seconds,
                bytes,
                steady,
            } => {
                let steady = steady.unwrap_or(false);
                let (max_bytes, session_bytes) = if steady {
                    (wire::STEADY_TCP_BYTES, wire::STEADY_TCP_BYTES * 4)
                } else {
                    (wire::TCP_BYTES, wire::SESSION_BYTES)
                };
                if !(1..=30).contains(&seconds) || bytes == 0 || bytes > max_bytes {
                    return Err(invalid("transfer parameters out of range"));
                }
                {
                    let mut sessions = sessions.lock().unwrap();
                    let s = sessions
                        .get_mut(&sid)
                        .ok_or_else(|| invalid("session ended"))?;
                    if s.reserved + bytes > session_bytes {
                        return Err(invalid("session byte quota exceeded"));
                    }
                    s.reserved += bytes;
                }
                wire::write(io, &r).await?;
                if io.read_u8().await? != 1 {
                    return Err(invalid("invalid transfer start marker"));
                }
                if matches!(request.command, Command::Download { .. }) {
                    transfer::send(io, seconds, bytes).await?;
                } else {
                    r.transfer = Some(transfer::receive(io, seconds, bytes).await?);
                    wire::write(io, &r).await?;
                }
            }
            Command::UdpStats => {
                {
                    let sessions = sessions.lock().unwrap();
                    let s = sessions.get(&sid).ok_or_else(|| invalid("session ended"))?;
                    r.sequences = s.received.clone();
                    r.sent = s.sent;
                }
                wire::write(io, &r).await?;
            }
            Command::UdpTrain { count, interval_ms } => {
                if !(2..=500).contains(&count) || !(10..=100).contains(&interval_ms) {
                    return Err(invalid("datagram parameters out of range"));
                }
                let (sid, cipher, peer) = {
                    let mut sessions = sessions.lock().unwrap();
                    let s = sessions
                        .get_mut(&sid)
                        .ok_or_else(|| invalid("session ended"))?;
                    if s.training {
                        return Err(invalid("datagram test already started"));
                    }
                    s.training = true;
                    (
                        s.sid,
                        s.cipher.clone(),
                        s.peer.ok_or_else(|| invalid("no datagram received yet"))?,
                    )
                };
                for seq in 0..count {
                    // Allow only one bounded datagram train per session; the peer must first register via an authenticated datagram.
                    let packet = cipher.seal(&mask_key, &sid, Direction::ServerToClient, 2, seq)?;
                    udp.send_to(&packet, peer).await?;
                    if let Some(s) = sessions.lock().unwrap().get_mut(&sid) {
                        s.sent += 1;
                    } else {
                        return Err(invalid("session ended"));
                    }
                    tokio::time::sleep(Duration::from_millis(interval_ms as u64)).await;
                }
                wire::write(io, &r).await?;
            }
            Command::ReverseRoute { rounds } => {
                if !(1..=10).contains(&rounds) {
                    return Err(invalid("route probe rounds out of range"));
                }
                let target = {
                    let mut sessions = sessions.lock().unwrap();
                    let s = sessions
                        .get_mut(&sid)
                        .ok_or_else(|| invalid("session ended"))?;
                    if s.reverse_route_started {
                        return Err(invalid("reverse route probe already started"));
                    }
                    s.reverse_route_started = true;
                    s.observed_ip
                };
                r.route = Some(routes::trace(target, PathDirection::Reverse, rounds).await);
                wire::write(io, &r).await?;
            }
            Command::ReverseMtu => {
                let target = {
                    let mut sessions = sessions.lock().unwrap();
                    let s = sessions
                        .get_mut(&sid)
                        .ok_or_else(|| invalid("session ended"))?;
                    if s.reverse_mtu_started {
                        return Err(invalid("reverse PMTU probe already started"));
                    }
                    s.reverse_mtu_started = true;
                    s.observed_ip
                };
                r.path_mtu = Some(routes::path_mtu(target, PathDirection::Reverse).await);
                wire::write(io, &r).await?;
            }
            Command::UdpPrepare { train } => {
                if !train.valid() {
                    return Err(invalid("UDP measurement parameters out of range"));
                }
                {
                    let mut sessions = sessions.lock().unwrap();
                    let s = sessions
                        .get_mut(&sid)
                        .ok_or_else(|| invalid("session ended"))?;
                    if !s.registration.as_ref().is_some_and(|reg| reg.verified) {
                        r.error = Some("UDP measurement address not yet confirmed".into());
                    } else {
                        let id = s.stage.as_ref().map_or(1, |previous| previous.id + 1);
                        if id > measurement::MAX_STAGES
                            || s.stage
                                .as_ref()
                                .is_some_and(|previous| previous.download_running)
                        {
                            return Err(invalid("UDP measurement stage limit reached or stage still running"));
                        }
                        s.stage = Some(UdpStage {
                            id,
                            train,
                            receiver: measurement::Receiver::default(),
                            download_started: false,
                            download_running: false,
                        });
                        r.udp_stage = Some(id);
                    }
                }
                wire::write(io, &r).await?;
            }
            Command::UdpMeasureDown { stage } => {
                let (train, peer, cipher) = {
                    let mut sessions = sessions.lock().unwrap();
                    let s = sessions
                        .get_mut(&sid)
                        .ok_or_else(|| invalid("session ended"))?;
                    let peer = s
                        .registration
                        .as_ref()
                        .filter(|reg| reg.verified)
                        .ok_or_else(|| invalid("UDP measurement address not yet confirmed"))?
                        .peer;
                    let stage = s
                        .stage
                        .as_mut()
                        .filter(|current| current.id == stage)
                        .ok_or_else(|| invalid("UDP measurement stage not found"))?;
                    if stage.download_started {
                        return Err(invalid("UDP downlink stage already started"));
                    }
                    stage.download_started = true;
                    stage.download_running = true;
                    (stage.train, peer, s.cipher.clone())
                };
                r.udp_sent = Some(
                    measurement::send(train, |index| {
                        let udp = &udp;
                        let packet = cipher.seal_sized(
                            &mask_key,
                            &sid,
                            Direction::ServerToClient,
                            measurement::MEASURE_DOWN,
                            measurement::sequence(stage, index),
                            usize::from(train.packet_bytes),
                        );
                        async move {
                            udp.send_to(&packet?, peer).await?;
                            Ok(())
                        }
                    })
                    .await,
                );
                if let Some(current) = sessions
                    .lock()
                    .unwrap()
                    .get_mut(&sid)
                    .and_then(|s| s.stage.as_mut())
                    .filter(|current| current.id == stage)
                {
                    current.download_running = false;
                }
                wire::write(io, &r).await?;
            }
            Command::UdpMeasureStats { stage } => {
                {
                    let sessions = sessions.lock().unwrap();
                    let s = sessions.get(&sid).ok_or_else(|| invalid("session ended"))?;
                    let current = s
                        .stage
                        .as_ref()
                        .filter(|current| current.id == stage)
                        .ok_or_else(|| invalid("UDP measurement stage not found"))?;
                    r.udp_received = Some(current.receiver.capture.clone());
                }
                wire::write(io, &r).await?;
            }
            Command::Open => unreachable!(),
        }
    }
}
