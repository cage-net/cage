pub(super) mod mux;
use crate::padding::Scheme;
use bytes::{Buf, Bytes, BytesMut};
use outbound::BoxStream;
use std::{
    io,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    sync::Mutex,
    time,
};

pub(crate) const WASTE: u8 = 0;
pub(crate) const SYN: u8 = 1;
pub(crate) const PSH: u8 = 2;
pub(crate) const FIN: u8 = 3;
pub(crate) const SETTINGS: u8 = 4;
pub(crate) const ALERT: u8 = 5;
pub(crate) const PADDING: u8 = 6;
pub(crate) const SYN_ACK: u8 = 7;
pub(crate) const HEART_REQUEST: u8 = 8;
pub(crate) const HEART_RESPONSE: u8 = 9;
pub(crate) const SERVER_SETTINGS: u8 = 10;
pub(crate) const HEADER: usize = 7;
// Keep the header and payload together in one 16 KiB TLS plaintext record.
pub(crate) const FRAME_PAYLOAD: usize = 16 * 1024 - HEADER;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) type Padding = Arc<RwLock<Arc<Scheme>>>;

pub(crate) fn frame(buf: &mut Vec<u8>, command: u8, stream_id: u32, payload: &[u8]) {
    buf.extend_from_slice(&header(command, stream_id, payload.len() as u16));
    buf.extend_from_slice(payload);
}

fn header(command: u8, stream_id: u32, size: u16) -> [u8; HEADER] {
    let mut header = [0; HEADER];
    header[0] = command;
    header[1..5].copy_from_slice(&stream_id.to_be_bytes());
    header[5..].copy_from_slice(&size.to_be_bytes());
    header
}

pub(crate) fn packet(command: u8, id: u32, data: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(HEADER + data.len());
    frame(&mut encoded, command, id, data);
    encoded
}

pub(crate) struct Frame {
    pub(crate) command: u8,
    pub(crate) id: u32,
    pub(crate) data: Bytes,
}

pub(crate) struct Reader {
    io: ReadHalf<BoxStream>,
    buffered: BytesMut,
}

impl Reader {
    pub(crate) fn new(io: ReadHalf<BoxStream>) -> Self {
        Self {
            io,
            buffered: BytesMut::new(),
        }
    }
    // Keep incomplete frames across cancellation when a stream closes or an idle session is checked out.
    pub(crate) async fn next(&mut self) -> io::Result<Frame> {
        loop {
            let reserve = if self.buffered.len() >= HEADER {
                let size = usize::from(u16::from_be_bytes([self.buffered[5], self.buffered[6]]));
                if self.buffered.len() >= HEADER + size {
                    let mut data = self.buffered.split_to(HEADER + size);
                    let command = data.get_u8();
                    let id = data.get_u32();
                    data.advance(2);
                    return Ok(Frame {
                        command,
                        id,
                        data: data.freeze(),
                    });
                }
                (HEADER + size - self.buffered.len()).min(HEADER + FRAME_PAYLOAD)
            } else {
                4096
            };
            self.buffered.reserve(reserve);
            if self.io.read_buf(&mut self.buffered).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

struct Writer {
    io: WriteHalf<BoxStream>,
    scheme: Arc<Scheme>,
    index: u32,
    healthy: bool,
}

impl Writer {
    async fn write(&mut self, mut data: &[u8]) -> io::Result<()> {
        self.healthy = false;
        self.index = self.index.saturating_add(1);
        for step in self.scheme.steps(self.index) {
            let Some(size) = step.size() else {
                if data.is_empty() {
                    break;
                }
                continue;
            };
            if data.len() > size {
                self.io.write_all(&data[..size]).await?;
                self.io.flush().await?;
                data = &data[size..];
            } else if data.is_empty() || size > data.len() + HEADER {
                let padding = if data.is_empty() {
                    size
                } else {
                    size - data.len() - HEADER
                };
                let mut padded = Vec::with_capacity(data.len() + HEADER + padding);
                padded.extend_from_slice(data);
                padded.extend_from_slice(&header(WASTE, 0, padding as u16));
                padded.resize(data.len() + HEADER + padding, 0);
                self.io.write_all(&padded).await?;
                self.io.flush().await?;
                data = &[];
            } else {
                self.io.write_all(data).await?;
                self.io.flush().await?;
                data = &[];
            }
        }
        if !data.is_empty() {
            self.io.write_all(data).await?;
            self.io.flush().await?;
        }
        self.healthy = true;
        Ok(())
    }

    async fn control(&mut self, command: u8, id: u32) -> io::Result<()> {
        time::timeout(CONTROL_TIMEOUT, self.write(&header(command, id, 0))).await?
    }
}

pub(crate) struct Session {
    reader: Reader,
    writer: Writer,
    padding: Padding,
    pub(crate) sequence: u64,
    id: u32,
    version: u8,
    initial: Option<Vec<u8>>,
}

pub(crate) enum OpenResult {
    Ready,
    Refused(String),
}

async fn handle_control(
    frame: Frame,
    writer: &Mutex<&mut Writer>,
    padding: &Padding,
    version: &mut u8,
) -> io::Result<()> {
    if frame.command == HEART_REQUEST {
        return writer.lock().await.control(HEART_RESPONSE, frame.id).await;
    }
    update_control(frame, padding, version)
}

fn update_control(frame: Frame, padding: &Padding, version: &mut u8) -> io::Result<()> {
    match frame.command {
        PADDING => {
            if let Some(scheme) = Scheme::parse(&frame.data) {
                *padding.write().unwrap() = Arc::new(scheme);
            }
        }
        SERVER_SETTINGS => {
            if let Ok(settings) = std::str::from_utf8(&frame.data) {
                if let Some(value) = settings.lines().find_map(|line| line.strip_prefix("v=")) {
                    *version = value.parse().unwrap_or(1);
                }
            }
        }
        ALERT => {
            return Err(io::Error::other(format!(
                "AnyTLS server closed session: {}",
                String::from_utf8_lossy(&frame.data)
            )));
        }
        _ => {}
    }
    Ok(())
}

fn refusal(data: &[u8]) -> String {
    format!(
        "AnyTLS server failed to connect to target: {}",
        String::from_utf8_lossy(data)
    )
}

impl Session {
    pub(crate) async fn new(
        mut io: BoxStream,
        password: [u8; 32],
        padding: Padding,
        sequence: u64,
    ) -> io::Result<Self> {
        let scheme = padding.read().unwrap().clone();
        let size = scheme.authentication_bytes();
        let mut auth = Vec::with_capacity(34 + size);
        auth.extend_from_slice(&password);
        auth.extend_from_slice(&(size as u16).to_be_bytes());
        auth.resize(34 + size, 0);
        time::timeout(CONTROL_TIMEOUT, async {
            io.write_all(&auth).await?;
            io.flush().await
        })
        .await??;
        let (read, write) = tokio::io::split(io);
        let settings = format!(
            "v=2\nclient=cage/{}\npadding-md5={}",
            env!("CARGO_PKG_VERSION"),
            scheme.digest
        );
        let mut initial = Vec::new();
        frame(&mut initial, SETTINGS, 0, settings.as_bytes());
        Ok(Self {
            reader: Reader::new(read),
            writer: Writer {
                io: write,
                scheme,
                index: 0,
                healthy: true,
            },
            padding,
            sequence,
            id: 0,
            version: 1,
            initial: Some(initial),
        })
    }

    pub(crate) async fn open(
        &mut self,
        address: &[u8],
        first_payload: &[u8],
    ) -> io::Result<OpenResult> {
        if !self.writer.healthy {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.id = self
            .id
            .checked_add(1)
            .ok_or(io::ErrorKind::ConnectionAborted)?;
        let mut data = self.initial.take().unwrap_or_default();
        frame(&mut data, SYN, self.id, &[]);
        frame(&mut data, PSH, self.id, address);
        time::timeout(CONTROL_TIMEOUT, async {
            self.writer.write(&data).await?;
            if !first_payload.is_empty() {
                data.clear();
                frame(&mut data, PSH, self.id, first_payload);
                self.writer.write(&data).await?;
            }
            // A fresh connection has yet to learn the peer version. A v1 peer
            // can wait for application traffic before it sends any data.
            if self.version < 2 {
                return Ok(OpenResult::Ready);
            }
            let writer = Mutex::new(&mut self.writer);
            loop {
                let reply = self.reader.next().await?;
                if reply.id == self.id {
                    match reply.command {
                        SYN_ACK if reply.data.is_empty() => return Ok(OpenResult::Ready),
                        SYN_ACK => return Ok(OpenResult::Refused(refusal(&reply.data))),
                        FIN => return Ok(OpenResult::Refused("AnyTLS server closed proxy stream".into())),
                        _ => {}
                    }
                }
                handle_control(reply, &writer, &self.padding, &mut self.version).await?;
            }
        })
        .await?
    }

    pub(crate) async fn idle(&mut self) -> io::Result<()> {
        let writer = Mutex::new(&mut self.writer);
        loop {
            let frame = self.reader.next().await?;
            handle_control(frame, &writer, &self.padding, &mut self.version).await?;
        }
    }

    pub(crate) async fn relay(&mut self, pipe: &mut DuplexStream) -> (bool, io::Result<()>) {
        let (mut app_read, mut app_write) = tokio::io::split(pipe);
        let writer = Mutex::new(&mut self.writer);
        let id = self.id;
        let receive = async {
            loop {
                let frame = self.reader.next().await?;
                match (frame.command, frame.id == id) {
                    (SYN_ACK, true) if !frame.data.is_empty() => {
                        return Ok(Err(io::Error::other(refusal(&frame.data))));
                    }
                    (PSH, true) => {
                        if app_write.write_all(&frame.data).await.is_err() {
                            return Ok(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
                        }
                    }
                    (FIN, true) => return Ok(Ok(())),
                    _ => handle_control(frame, &writer, &self.padding, &mut self.version).await?,
                }
            }
        };
        let send = async {
            let mut data = vec![0; HEADER + FRAME_PAYLOAD];
            data[..HEADER].copy_from_slice(&header(PSH, id, 0));
            loop {
                let read = app_read.read(&mut data[HEADER..]).await?;
                if read == 0 {
                    return writer.lock().await.control(FIN, id).await;
                }
                data[5..HEADER].copy_from_slice(&(read as u16).to_be_bytes());
                writer.lock().await.write(&data[..HEADER + read]).await?;
            }
        };
        let (recycle, result) = tokio::select! {
            result = receive => match result {
                Ok(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe => {
                    let sent = if let Ok(mut writer) = writer.try_lock() {
                        writer.healthy && writer.control(FIN, id).await.is_ok()
                    } else {
                        false
                    };
                    (sent, Ok(()))
                }
                Ok(result) => (true, result),
                Err(error) => (false, Err(error)),
            },
            result = send => (result.is_ok(), result),
        };
        (recycle && self.writer.healthy, result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn upload_keeps_padding_boundaries_and_flushes_a_lone_full_frame() {
        time::timeout(Duration::from_secs(3), async {
            let (wire, peer) = tokio::io::duplex(128 * 1024);
            let scheme = Scheme::parse(b"stop=4\n3=20000-20000").unwrap();
            let mut session = Session::new(
                Box::new(wire),
                [42; 32],
                Arc::new(RwLock::new(Arc::new(scheme))),
                0,
            )
            .await
            .unwrap();
            session.open(b"address", &[]).await.unwrap();
            let (mut read, _write) = tokio::io::split(Box::new(peer) as BoxStream);
            let mut auth = [0; 34];
            read.read_exact(&mut auth).await.unwrap();
            let mut reader = Reader::new(read);
            for command in [SETTINGS, SYN, PSH] {
                assert_eq!(reader.next().await.unwrap().command, command);
            }

            let (mut app, mut pipe) = tokio::io::duplex(32 * 1024);
            let task = tokio::spawn(async move { session.relay(&mut pipe).await });
            let pair = vec![17; 2 * FRAME_PAYLOAD];
            app.write_all(&pair).await.unwrap();
            for half in pair.chunks(FRAME_PAYLOAD) {
                let got = reader.next().await.unwrap();
                assert_eq!((got.command, got.id), (PSH, 1));
                assert_eq!(&got.data[..], half);
            }
            let waste = reader.next().await.unwrap();
            assert_eq!(waste.command, WASTE);
            assert_eq!(waste.data.len(), 20000 - FRAME_PAYLOAD - 2 * HEADER);
            app.write_all(&pair[..FRAME_PAYLOAD]).await.unwrap();
            assert_eq!(
                reader.next().await.unwrap().data.as_ref(),
                &pair[..FRAME_PAYLOAD]
            );
            app.shutdown().await.unwrap();
            assert_eq!(reader.next().await.unwrap().command, FIN);
            let (recycle, result) = task.await.unwrap();
            assert!(recycle);
            result.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_partial_read_resumes_at_the_same_frame() {
        let (client, mut peer) = tokio::io::duplex(128 * 1024);
        let (read, _write) = tokio::io::split(Box::new(client) as BoxStream);
        let mut reader = Reader::new(read);
        let payload = vec![0x5a; usize::from(u16::MAX)];
        let encoded = packet(PSH, 17, &payload);
        peer.write_all(&encoded[..HEADER + 1]).await.unwrap();
        tokio::select! {
            biased;
            _ = reader.next() => panic!("incomplete frame was returned"),
            _ = std::future::ready(()) => {}
        }
        peer.write_all(&encoded[HEADER + 1..]).await.unwrap();
        peer.write_all(&packet(FIN, 17, &[])).await.unwrap();
        let received = reader.next().await.unwrap();
        assert_eq!((received.command, received.id), (PSH, 17));
        assert_eq!(&received.data[..], payload);
        let fin = reader.next().await.unwrap();
        assert_eq!((fin.command, fin.id, fin.data.len()), (FIN, 17, 0));
    }
}
