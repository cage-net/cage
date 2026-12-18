//! RFC 9298 CONNECT-UDP over HTTP/3, with HTTP Datagrams (RFC 9297) or DATAGRAM capsules.
use super::forward::{Context, ReportOutcome, finish_h3, response};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{Request, StatusCode};
use inbound::{DatagramAcceptor, DatagramContext, DatagramIngress, InboundProtocol, Kind, Outcome};
use outbound::{BoxStream, Datagrams, Io, Target};
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex as StdMutex},
};
use tokio::{
    sync::{Mutex, mpsc, oneshot},
    task::JoinSet,
};

pub(crate) const PREFIX: &str = "/.well-known/masque/udp/";
pub(crate) const MAX_DATAGRAM_LEN: usize = 65_507;
const MAX_PAYLOAD: usize = MAX_DATAGRAM_LEN + 8;
const QUIC_VARINT_MAX: u64 = (1u64 << 62) - 1;

pub type DgramRoutes = Arc<StdMutex<HashMap<u64, mpsc::Sender<io::Result<Option<Bytes>>>>>>;

pub struct H3DgramContext {
    pub connection: quinn::Connection,
    pub qsid: u64,
    pub routes: DgramRoutes,
}

pub(crate) struct DgramRouteGuard {
    routes: DgramRoutes,
    qsid: u64,
}

impl H3DgramContext {
    pub(crate) fn register(
        &self,
        sender: mpsc::Sender<io::Result<Option<Bytes>>>,
    ) -> DgramRouteGuard {
        self.routes.lock().unwrap().insert(self.qsid, sender);
        DgramRouteGuard {
            routes: self.routes.clone(),
            qsid: self.qsid,
        }
    }
}

impl Drop for DgramRouteGuard {
    fn drop(&mut self) {
        self.routes.lock().unwrap().remove(&self.qsid);
    }
}

/// Spawn a task that decodes incoming RFC 9297 HTTP/3 datagrams and dispatches them by quarter stream ID.
pub fn spawn_dgram_reader(
    tasks: &mut JoinSet<()>,
    connection: quinn::Connection,
    routes: DgramRoutes,
) {
    if connection.max_datagram_size().is_none() {
        return;
    }
    tasks.spawn(async move {
        while let Ok(raw) = connection.read_datagram().await {
            if let Ok((qsid, payload)) = decode_h3_datagram(raw) {
                let tx = routes.lock().unwrap().get(&qsid).cloned();
                if let Some(tx) = tx {
                    let _ = tx.try_send(Ok(Some(payload)));
                }
            }
        }
    });
}

pub(crate) fn encode_h3_datagram(quarter_stream_id: u64, payload: &[u8]) -> io::Result<Bytes> {
    if quarter_stream_id > QUIC_VARINT_MAX {
        return Err(crate::invalid("quarter_stream_id exceeds QUIC varint limit"));
    }
    if payload.len() > MAX_PAYLOAD {
        return Err(crate::invalid("H3 DATAGRAM payload exceeds limit"));
    }
    let mut out = BytesMut::with_capacity(8 + payload.len());
    if quarter_stream_id < (1 << 6) {
        out.put_u8(quarter_stream_id as u8);
    } else if quarter_stream_id < (1 << 14) {
        out.put_u16((quarter_stream_id as u16) | 0x4000);
    } else if quarter_stream_id < (1 << 30) {
        out.put_u32((quarter_stream_id as u32) | 0x8000_0000);
    } else {
        out.put_u64(quarter_stream_id | 0xc000_0000_0000_0000);
    }
    out.extend_from_slice(payload);
    Ok(out.freeze())
}

fn decode_h3_datagram(frame: Bytes) -> io::Result<(u64, Bytes)> {
    if frame.is_empty() {
        return Err(crate::invalid("H3 DATAGRAM is empty"));
    }
    let first = frame[0];
    let len = 1usize << (first >> 6);
    if frame.len() < len {
        return Err(crate::invalid("H3 DATAGRAM quarter_stream_id truncated"));
    }
    let qsid = match len {
        1 => u64::from(first & 0x3f),
        2 => u64::from(u16::from_be_bytes([first & 0x3f, frame[1]])),
        4 => u64::from(u32::from_be_bytes([
            first & 0x3f,
            frame[1],
            frame[2],
            frame[3],
        ])),
        8 => u64::from_be_bytes([
            first & 0x3f,
            frame[1],
            frame[2],
            frame[3],
            frame[4],
            frame[5],
            frame[6],
            frame[7],
        ]),
        _ => unreachable!(),
    };
    Ok((qsid, frame.slice(len..)))
}

fn udp_target(path: &str) -> Option<Target> {
    let (host, port) = path
        .strip_prefix(PREFIX)?
        .strip_suffix('/')?
        .split_once('/')?;
    let host = percent_encoding::percent_decode_str(host)
        .decode_utf8()
        .ok()?;
    let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some(Target {
            host: host.into_owned(),
            port,
        });
    }
    crate::parse_authority(&format!("{host}:{port}"), None).ok()
}

pub(crate) async fn handle<S>(
    request: Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
    ctx: Context<'_>,
    dgram: Option<H3DgramContext>,
) where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    S::RecvStream: Send + Unpin + 'static,
    S::SendStream: Send + 'static,
{
    let uri = request.uri();
    let path = uri.path_and_query().map_or("", |path| path.as_str());
    let Some(target) = udp_target(path) else {
        finish_h3(&mut stream, response(StatusCode::NOT_FOUND)).await;
        return;
    };
    let absolute = uri.to_string();
    let uuid = match ctx.authenticate(request.headers(), request.method(), &[&absolute, path]) {
        Ok(uuid) if inbound::users::authorize_uuid(&uuid).is_ok() => uuid,
        Ok(_) => {
            finish_h3(&mut stream, response(StatusCode::FORBIDDEN)).await;
            return;
        }
        Err(error) => {
            finish_h3(&mut stream, *error).await;
            return;
        }
    };

    let (upload, received) = mpsc::channel(32);
    let (download, mut to_client) = mpsc::channel(32);
    let (result, outcome) = oneshot::channel();
    let report = ReportOutcome::new(result);
    let ingress = Arc::new(Ingress {
        target: target.clone(),
        received: Mutex::new(received),
        download,
        local: ctx.local,
        peer: ctx.peer,
    });
    let request = inbound::Request {
        authorization: None,
        user_id: Some(outbound::uri::format_uuid(uuid)),
        target,
        protocol: InboundProtocol::Http,
        kind: Kind::Datagrams(Box::new(Acceptor {
            ingress,
            report: report.clone(),
        })),
        responder: Box::new(report),
    };
    if ctx
        .accepted
        .send(ctx.accepted(request, Box::new(tokio::io::empty())))
        .await
        .is_err()
    {
        finish_h3(&mut stream, response(StatusCode::SERVICE_UNAVAILABLE)).await;
        return;
    }
    let status = match outcome.await {
        Ok(Outcome::Connected) => StatusCode::OK,
        Ok(Outcome::Rejected) => StatusCode::FORBIDDEN,
        Ok(Outcome::Failed) => StatusCode::BAD_GATEWAY,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    };
    if status != StatusCode::OK {
        finish_h3(&mut stream, response(status)).await;
        return;
    }

    let _registration = dgram.as_ref().map(|dgram| dgram.register(upload.clone()));
    let response = http::Response::builder()
        .status(StatusCode::OK)
        .header("capsule-protocol", "?1")
        .body(())
        .unwrap();
    if stream.send_response(response).await.is_err() {
        return;
    }
    let (mut send, mut recv) = stream.split();
    let mut capsules = CapsuleReader::default();

    tokio::select! {
        _ = async {
            while let Ok(Some(payload)) = capsules.next(&mut recv).await {
                if upload.send(Ok(Some(payload))).await.is_err() {
                    break;
                }
            }
        } => {}
        _ = async {
            while let Some(data) = to_client.recv().await {
                if let Some(dgram) = &dgram
                    && let Ok(packet) = encode_h3_datagram(dgram.qsid, &data)
                {
                    match dgram.connection.send_datagram(packet) {
                        Ok(()) => continue,
                        Err(quinn::SendDatagramError::ConnectionLost(_)) => break,
                        Err(_) => {}
                    }
                }
                if send.send_data(encode_capsule(&data)).await.is_err() { break; }
            }
        } => {}
    }
    let _ = send.finish().await;
}

struct Acceptor {
    ingress: Arc<Ingress>,
    report: ReportOutcome,
}
impl DatagramAcceptor for Acceptor {
    fn open(
        self: Box<Self>,
        _: BoxStream,
        _: DatagramContext,
    ) -> Io<'static, Arc<dyn DatagramIngress>> {
        Box::pin(async move {
            self.report.report(Outcome::Connected)?;
            Ok(self.ingress as Arc<dyn DatagramIngress>)
        })
    }
}

struct Ingress {
    target: Target,
    received: Mutex<mpsc::Receiver<io::Result<Option<Bytes>>>>,
    download: mpsc::Sender<Bytes>,
    local: SocketAddr,
    peer: SocketAddr,
}

impl DatagramIngress for Ingress {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    fn source_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }
}

impl Datagrams for Ingress {
    fn send_to<'a>(&'a self, _: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if payload.len() <= MAX_DATAGRAM_LEN {
                match self.download.try_send(encode_udp_payload(payload)) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                    Err(mpsc::error::TrySendError::Closed(_)) => return Err(eof()),
                }
            }
            Ok(())
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut incoming = self.received.lock().await;
            while let Some(payload) = incoming.recv().await {
                let Some(mut data) = payload? else {
                    break;
                };
                if let Some(0) = read_varint(&mut data) {
                    return Ok((self.target.clone(), data.to_vec()));
                }
            }
            Err(eof())
        })
    }
}

fn eof() -> io::Error {
    io::Error::from(io::ErrorKind::UnexpectedEof)
}

pub(crate) fn read_varint(data: &mut Bytes) -> Option<u64> {
    let first = *data.first()?;
    let size = 1 << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    let encoded = data.get(1..size)?;
    for byte in encoded {
        value = (value << 8) | u64::from(*byte);
    }
    data.advance(size);
    Some(value)
}

pub(crate) fn encode_udp_payload(payload: &[u8]) -> Bytes {
    let mut data = BytesMut::with_capacity(1 + payload.len());
    data.put_u8(0); // Context ID for an unmodified UDP payload.
    data.extend_from_slice(payload);
    data.freeze()
}

pub(crate) fn encode_capsule(data: &[u8]) -> Bytes {
    let mut capsule = BytesMut::with_capacity(5 + data.len());
    capsule.put_u8(0); // DATAGRAM capsule type.
    let len = data.len();
    match len {
        0..64 => capsule.put_u8(len as u8),
        64..16_384 => capsule.put_u16(0x4000 | len as u16),
        _ => capsule.put_u32(0x8000_0000 | len as u32),
    }
    capsule.extend_from_slice(data);
    capsule.freeze()
}

#[derive(Default)]
pub(crate) struct CapsuleReader {
    pending: Bytes,
}

pub(crate) trait CapsuleStream: Send {
    fn data(&mut self) -> impl Future<Output = io::Result<Option<Bytes>>> + Send;
}

impl<R: h3::quic::RecvStream + Send> CapsuleStream for h3::server::RequestStream<R, Bytes> {
    async fn data(&mut self) -> io::Result<Option<Bytes>> {
        self.recv_data()
            .await
            .map(|data| data.map(|mut data| data.copy_to_bytes(data.remaining())))
            .map_err(io::Error::other)
    }
}

impl<R: h3::quic::RecvStream + Send> CapsuleStream for h3::client::RequestStream<R, Bytes> {
    async fn data(&mut self) -> io::Result<Option<Bytes>> {
        self.recv_data()
            .await
            .map(|data| data.map(|mut data| data.copy_to_bytes(data.remaining())))
            .map_err(io::Error::other)
    }
}

impl CapsuleReader {
    async fn refill(&mut self, receive: &mut impl CapsuleStream) -> io::Result<bool> {
        while self.pending.is_empty() {
            let Some(data) = receive.data().await? else {
                return Ok(false);
            };
            self.pending = data;
        }
        Ok(true)
    }

    async fn read_exact(
        &mut self,
        receive: &mut impl CapsuleStream,
        mut buffer: &mut [u8],
    ) -> io::Result<()> {
        while !buffer.is_empty() {
            if !self.refill(receive).await? {
                return Err(eof());
            }
            let len = buffer.len().min(self.pending.len());
            self.pending.copy_to_slice(&mut buffer[..len]);
            buffer = &mut buffer[len..];
        }
        Ok(())
    }

    async fn varint(&mut self, receive: &mut impl CapsuleStream) -> io::Result<Option<u64>> {
        if !self.refill(receive).await? {
            return Ok(None);
        }
        let mut encoded = [0; 8];
        encoded[0] = self.pending.get_u8();
        let len = 1 << (encoded[0] >> 6);
        self.read_exact(receive, &mut encoded[1..len]).await?;
        let mut value = u64::from(encoded[0] & 0x3f);
        for &byte in &encoded[1..len] {
            value = (value << 8) | u64::from(byte);
        }
        Ok(Some(value))
    }

    pub(crate) async fn next(
        &mut self,
        receive: &mut impl CapsuleStream,
    ) -> io::Result<Option<Bytes>> {
        while let Some(kind) = self.varint(receive).await? {
            let mut len = self.varint(receive).await?.ok_or_else(eof)?;
            if kind == 0 && len <= MAX_PAYLOAD as u64 {
                let mut payload = vec![0; len as usize];
                self.read_exact(receive, &mut payload).await?;
                return Ok(Some(Bytes::from(payload)));
            }
            // Unknown capsule types are skipped without allocating for their advertised length.
            while len > 0 {
                if !self.refill(receive).await? {
                    return Err(eof());
                }
                let consume = len.min(self.pending.len() as u64) as usize;
                self.pending.advance(consume);
                len -= consume as u64;
            }
        }
        Ok(None)
    }
}
