//! Bidirectional WebSocket byte stream (RFC 6455) exposing binary frame payloads as a byte stream.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use outbound::Error;
use sha1::{Digest, Sha1};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HANDSHAKE: usize = 8 * 1024;
const MAX_FRAME: u64 = 16 * 1024 * 1024;
/// Maximum payload per frame to prevent large writes from monopolizing the connection.
const WRITE_CHUNK: usize = 16 * 1024;

const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xA;

pub(crate) fn accept_key(key: &str) -> String {
    STANDARD.encode(Sha1::digest(format!("{key}{GUID}").as_bytes()))
}

/// Sends the upgrade request and validates the response. Any bytes arriving after the handshake response are preserved for subsequent reads.
pub async fn connect<S>(mut stream: S, host: &str, path: &str) -> Result<WsStream<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|error| Error::Protocol(format!("failed to generate random bytes: {error}")))?;
    let key = STANDARD.encode(nonce);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(Error::Connect)?;
    stream.flush().await.map_err(Error::Connect)?;

    let mut buffer = Vec::new();
    let end = loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        if buffer.len() > MAX_HANDSHAKE {
            return Err(Error::Protocol("WebSocket handshake response too large".into()));
        }
        let mut chunk = [0u8; 2048];
        match stream.read(&mut chunk).await.map_err(Error::Connect)? {
            0 => {
                return Err(Error::Protocol(
                    "server closed connection during WebSocket handshake".into(),
                ));
            }
            count => buffer.extend_from_slice(&chunk[..count]),
        }
    };
    let head = std::str::from_utf8(&buffer[..end])
        .map_err(|_| Error::Protocol("invalid WebSocket handshake response".into()))?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    if status.split_whitespace().nth(1) != Some("101") {
        return Err(Error::Protocol(format!("WebSocket upgrade rejected: {status}")));
    }
    let expected = accept_key(&key);
    let accepted = lines
        .filter_map(|line| line.split_once(':'))
        .any(|(name, value)| {
            name.trim().eq_ignore_ascii_case("sec-websocket-accept") && value.trim() == expected
        });
    if !accepted {
        return Err(Error::Protocol("WebSocket handshake accept key mismatch".into()));
    }
    Ok(WsStream {
        inner: stream,
        rx: buffer.split_off(end),
        rx_start: 0,
        payload: Vec::new(),
        payload_pos: 0,
        out: Vec::new(),
        out_pos: 0,
        out_payload: None,
        eof: false,
        close_queued: false,
        server: false,
        fragmented: false,
    })
}

/// Server-side upgrade: bounds header size and preserves bytes arriving immediately after the request.
pub async fn accept<S>(mut stream: S, path: &str, host: Option<&str>) -> io::Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffer = Vec::new();
    let end = loop {
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos + 4 > MAX_HANDSHAKE {
                return Err(invalid("WebSocket request header too large"));
            }
            break pos + 4;
        }
        if buffer.len() >= MAX_HANDSHAKE {
            return Err(invalid("WebSocket request header too large"));
        }
        let mut chunk = [0; 1024];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buffer[..end]).map_err(|_| invalid("invalid WebSocket request"))?;
    let mut lines = head.split("\r\n");
    let request = lines
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .collect::<Vec<_>>();
    if request != ["GET", path, "HTTP/1.1"] {
        return Err(invalid("invalid WebSocket request path"));
    }
    let mut headers = std::collections::HashMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid("invalid WebSocket request header"))?;
        if headers
            .insert(name.trim().to_ascii_lowercase(), value.trim())
            .is_some()
        {
            return Err(invalid("duplicate WebSocket request header"));
        }
    }
    let get = |name: &str| headers.get(name).copied().unwrap_or_default();
    if !get("upgrade").eq_ignore_ascii_case("websocket")
        || !get("connection")
            .split(',')
            .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
        || get("sec-websocket-version") != "13"
        || get("host").is_empty()
        || host.is_some_and(|host| !get("host").eq_ignore_ascii_case(host))
    {
        return Err(invalid("invalid WebSocket upgrade request"));
    }
    let key = get("sec-websocket-key");
    if STANDARD.decode(key).map_or(true, |key| key.len() != 16) {
        return Err(invalid("invalid WebSocket request key"));
    }
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept_key(key)
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(WsStream {
        inner: stream,
        rx: buffer.split_off(end),
        rx_start: 0,
        payload: Vec::new(),
        payload_pos: 0,
        out: Vec::new(),
        out_pos: 0,
        out_payload: None,
        eof: false,
        close_queued: false,
        server: true,
        fragmented: false,
    })
}

/// Encodes a WebSocket frame: client-sent frames must be masked.
fn encode_role(opcode: u8, payload: &[u8], server: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | opcode);
    let mask_bit = if server { 0 } else { 0x80 };
    match payload.len() {
        length if length < 126 => frame.push(mask_bit | length as u8),
        length if length <= usize::from(u16::MAX) => {
            frame.push(mask_bit | 126);
            frame.extend_from_slice(&(length as u16).to_be_bytes());
        }
        length => {
            frame.push(mask_bit | 127);
            frame.extend_from_slice(&(length as u64).to_be_bytes());
        }
    }
    if server {
        frame.extend_from_slice(payload);
        return frame;
    }
    // Masking only prevents intermediary misinterpretation; falling back to zeros if RNG fails still interoperates.
    let mut mask = [0u8; 4];
    let _ = getrandom::fill(&mut mask);
    frame.extend_from_slice(&mask);
    frame.extend(
        payload
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ mask[index % 4]),
    );
    frame
}

pub(crate) enum Frame {
    Data(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Parses one frame from the front of the buffer, returning the frame and bytes consumed, or `None` if incomplete.
pub(crate) fn parse(data: &[u8]) -> io::Result<Option<(Frame, usize)>> {
    if data.len() < 2 {
        return Ok(None);
    }
    let (first, second) = (data[0], data[1]);
    if first & 0x70 != 0 {
        return Err(invalid("WebSocket frame has unnegotiated RSV bits"));
    }
    let opcode = first & 0x0f;
    let masked = second & 0x80 != 0;
    let (length, mut offset) = match second & 0x7f {
        126 if data.len() >= 4 => (u64::from(u16::from_be_bytes([data[2], data[3]])), 4),
        127 if data.len() >= 10 => (
            u64::from_be_bytes(data[2..10].try_into().expect("slice length is 8")),
            10,
        ),
        126 | 127 => return Ok(None),
        length => (u64::from(length), 2),
    };
    if length > MAX_FRAME {
        return Err(invalid("WebSocket frame too large"));
    }
    if opcode >= 0x8 && (length > 125 || first & 0x80 == 0) {
        return Err(invalid("invalid WebSocket control frame"));
    }
    let mask = if masked {
        if data.len() < offset + 4 {
            return Ok(None);
        }
        offset += 4;
        Some([
            data[offset - 4],
            data[offset - 3],
            data[offset - 2],
            data[offset - 1],
        ])
    } else {
        None
    };
    let total = offset + length as usize;
    if data.len() < total {
        return Ok(None);
    }
    let mut payload = data[offset..total].to_vec();
    if let Some(mask) = mask {
        payload
            .iter_mut()
            .enumerate()
            .for_each(|(index, byte)| *byte ^= mask[index % 4]);
    }
    let frame = match opcode {
        OPCODE_CONTINUATION | OPCODE_TEXT | OPCODE_BINARY => Frame::Data(payload),
        OPCODE_PING => Frame::Ping(payload),
        OPCODE_PONG => Frame::Pong,
        OPCODE_CLOSE => Frame::Close,
        _ => return Err(invalid("unknown WebSocket frame opcode")),
    };
    Ok(Some((frame, total)))
}

pub struct WsStream<S> {
    inner: S,
    /// Bytes read from the underlying stream but not yet parsed, valid from `rx_start`.
    rx: Vec<u8>,
    rx_start: usize,
    /// Decoded payload bytes not yet delivered to the reader.
    payload: Vec<u8>,
    payload_pos: usize,
    /// Outbound frames queued for writing (may include Pong replies to Ping, or Close).
    out: Vec<u8>,
    out_pos: usize,
    /// Payload byte count to report to the caller once `out` finishes draining.
    out_payload: Option<usize>,
    eof: bool,
    close_queued: bool,
    server: bool,
    fragmented: bool,
}

impl<S: AsyncWrite + Unpin> WsStream<S> {
    fn drive_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let count =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_pos..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos += count;
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn queue_close(&mut self) {
        if !self.close_queued {
            self.close_queued = true;
            // Status code 1000: normal closure.
            self.out.extend_from_slice(&encode_role(
                OPCODE_CLOSE,
                &1000u16.to_be_bytes(),
                self.server,
            ));
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.payload_pos < this.payload.len() {
                let count = buf.remaining().min(this.payload.len() - this.payload_pos);
                buf.put_slice(&this.payload[this.payload_pos..this.payload_pos + count]);
                this.payload_pos += count;
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let pending = &this.rx[this.rx_start..];
            if pending.len() >= 2 && (pending[1] & 0x80 != 0) != this.server {
                return Poll::Ready(Err(invalid("invalid WebSocket frame masking for role")));
            }
            if let Some((frame, used)) = parse(pending)? {
                let opcode = pending[0] & 0x0f;
                let fin = pending[0] & 0x80 != 0;
                match opcode {
                    OPCODE_CONTINUATION => {
                        if !this.fragmented {
                            return Poll::Ready(Err(invalid("unexpected WebSocket continuation frame")));
                        }
                        if fin {
                            this.fragmented = false;
                        }
                    }
                    OPCODE_BINARY | OPCODE_TEXT => {
                        if this.fragmented {
                            return Poll::Ready(Err(invalid("previous WebSocket fragmented message incomplete")));
                        }
                        this.fragmented = !fin;
                    }
                    _ => {}
                }
                this.rx_start += used;
                if this.rx_start == this.rx.len() {
                    this.rx.clear();
                    this.rx_start = 0;
                }
                match frame {
                    Frame::Data(data) => {
                        this.payload = data;
                        this.payload_pos = 0;
                    }
                    Frame::Ping(data) => {
                        this.out
                            .extend_from_slice(&encode_role(OPCODE_PONG, &data, this.server));
                        // Best-effort write; any remainder continues on the next write or flush.
                        let _ = this.drive_out(cx);
                    }
                    Frame::Pong => {}
                    Frame::Close => {
                        this.eof = true;
                        this.queue_close();
                        let _ = this.drive_out(cx);
                    }
                }
                continue;
            }
            let mut chunk = [0u8; 16 * 1024];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                this.eof = true;
            } else {
                this.rx.extend_from_slice(read.filled());
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    /// Frames at most one chunk per call. If a write returns Pending, retry with the same buffer.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            ready!(this.drive_out(cx))?;
            if let Some(count) = this.out_payload.take() {
                return Poll::Ready(Ok(count));
            }
            // Close ends the WebSocket session, not just one direction of its payload.
            // RFC 6455 forbids sending further data frames after sending Close.
            if this.close_queued {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let count = buf.len().min(WRITE_CHUNK);
            this.out
                .extend_from_slice(&encode_role(OPCODE_BINARY, &buf[..count], this.server));
            this.out_payload = Some(count);
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drive_out(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    /// Sends a Close frame before shutting down the write half of the underlying stream.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.queue_close();
        ready!(this.drive_out(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{DuplexStream, duplex};

    /// Server helper: reads the upgrade request and replies, sending `extra` immediately after the response.
    async fn accept(server: &mut DuplexStream, extra: &[u8]) {
        let mut request = Vec::new();
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let mut chunk = [0u8; 512];
            let count = server.read(&mut chunk).await.unwrap();
            assert_ne!(count, 0);
            request.extend_from_slice(&chunk[..count]);
        }
        let text = String::from_utf8(request).unwrap();
        assert!(text.starts_with("GET /ws?ed=1 HTTP/1.1\r\nHost: example.com\r\n"));
        let key = text
            .lines()
            .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap();
        let mut response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nsec-websocket-accept: {}\r\n\r\n",
            accept_key(key)
        )
        .into_bytes();
        response.extend_from_slice(extra);
        server.write_all(&response).await.unwrap();
    }

    fn server_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![if fin { 0x80 } else { 0 } | opcode];
        match payload.len() {
            length if length < 126 => frame.push(length as u8),
            length if length <= usize::from(u16::MAX) => {
                frame.push(126);
                frame.extend_from_slice(&(length as u16).to_be_bytes());
            }
            length => {
                frame.push(127);
                frame.extend_from_slice(&(length as u64).to_be_bytes());
            }
        }
        frame.extend_from_slice(payload);
        frame
    }

    /// Reads a client frame and asserts that it is masked.
    async fn read_frame(server: &mut DuplexStream) -> (u8, Vec<u8>) {
        let mut head = [0u8; 2];
        server.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0] & 0x80, 0x80, "client should not fragment frames");
        assert_eq!(head[1] & 0x80, 0x80, "client frames must be masked");
        let length = match head[1] & 0x7f {
            126 => {
                let mut bytes = [0u8; 2];
                server.read_exact(&mut bytes).await.unwrap();
                usize::from(u16::from_be_bytes(bytes))
            }
            127 => {
                let mut bytes = [0u8; 8];
                server.read_exact(&mut bytes).await.unwrap();
                u64::from_be_bytes(bytes) as usize
            }
            length => usize::from(length),
        };
        let mut mask = [0u8; 4];
        server.read_exact(&mut mask).await.unwrap();
        let mut payload = vec![0u8; length];
        server.read_exact(&mut payload).await.unwrap();
        payload
            .iter_mut()
            .enumerate()
            .for_each(|(index, byte)| *byte ^= mask[index % 4]);
        (head[0] & 0x0f, payload)
    }

    async fn connected(extra: &[u8]) -> (WsStream<DuplexStream>, DuplexStream) {
        let (client, mut server) = duplex(1 << 20);
        let (stream, ()) = tokio::join!(
            async {
                connect(client, "example.com", "/ws?ed=1")
                    .await
                    .ok()
                    .unwrap()
            },
            accept(&mut server, extra)
        );
        (stream, server)
    }

    #[test]
    fn computes_the_accept_key_from_rfc_6455() {
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn carries_bytes_across_frame_size_boundaries() {
        for size in [1usize, 125, 126, 65_535, 65_536, 200_000] {
            let (mut client, mut server) = connected(&[]).await;
            let data: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
            let expected = data.clone();
            let peer = tokio::spawn(async move {
                let mut received = Vec::new();
                while received.len() < size {
                    let (opcode, payload) = read_frame(&mut server).await;
                    assert_eq!(opcode, OPCODE_BINARY);
                    assert!(payload.len() <= WRITE_CHUNK);
                    received.extend_from_slice(&payload);
                }
                server
                    .write_all(&server_frame(true, OPCODE_BINARY, &received))
                    .await
                    .unwrap();
                received
            });
            client.write_all(&data).await.unwrap();
            let mut echoed = vec![0u8; size];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, expected, "{size}");
            assert_eq!(peer.await.unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn joins_fragments_and_answers_ping_with_pong() {
        let (mut client, mut server) = connected(&[]).await;
        server
            .write_all(&server_frame(true, OPCODE_PING, b"p"))
            .await
            .unwrap();
        server
            .write_all(&server_frame(false, OPCODE_BINARY, b"ab"))
            .await
            .unwrap();
        server
            .write_all(&server_frame(true, OPCODE_CONTINUATION, b"cd"))
            .await
            .unwrap();
        let mut data = [0u8; 4];
        client.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"abcd");
        assert_eq!(read_frame(&mut server).await, (OPCODE_PONG, b"p".to_vec()));
    }

    #[tokio::test]
    async fn ends_on_close_frame_and_replies() {
        let (mut client, mut server) = connected(&[]).await;
        server
            .write_all(&server_frame(true, OPCODE_CLOSE, &1000u16.to_be_bytes()))
            .await
            .unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        assert_eq!(
            read_frame(&mut server).await,
            (OPCODE_CLOSE, 1000u16.to_be_bytes().to_vec())
        );
    }

    #[tokio::test]
    async fn shutdown_sends_close_and_ends_the_transport() {
        let (mut client, mut server) = connected(&[]).await;
        client.write_all(b"x").await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(
            client.write_all(b"after-close").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            read_frame(&mut server).await,
            (OPCODE_BINARY, b"x".to_vec())
        );
        assert_eq!(read_frame(&mut server).await.0, OPCODE_CLOSE);
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn keeps_frames_that_arrive_with_the_handshake_response() {
        let early = server_frame(true, OPCODE_BINARY, b"early");
        let (mut client, _server) = connected(&early).await;
        let mut data = [0u8; 5];
        client.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"early");
    }

    #[tokio::test]
    async fn rejects_a_bad_upgrade_response() {
        for response in [
            "HTTP/1.1 200 OK\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: wrong\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\n\r\n",
        ] {
            let (client, mut server) = duplex(4096);
            server.write_all(response.as_bytes()).await.unwrap();
            let result = connect(client, "example.com", "/").await;
            assert!(matches!(result, Err(Error::Protocol(_))), "{response}");
        }
        // Connection closed before response completed.
        let (client, mut server) = duplex(4096);
        server.write_all(b"HTTP/1.1 101").await.unwrap();
        server.shutdown().await.unwrap();
        assert!(matches!(
            connect(client, "example.com", "/").await,
            Err(Error::Protocol(_))
        ));
    }

    #[test]
    fn parse_rejects_malformed_frames_and_waits_for_partial_ones() {
        assert!(matches!(parse(&[0x82]), Ok(None)));
        assert!(matches!(parse(&[0x82, 126, 0]), Ok(None)));
        assert!(matches!(parse(&[0x82, 3, 1, 2]), Ok(None)));
        assert!(parse(&[0xc2, 0]).is_err(), "reserved bits");
        assert!(parse(&[0x83, 0]).is_err(), "unknown opcode");
        assert!(parse(&[0x09, 0]).is_err(), "fragmented control frame");
        assert!(parse(&[0x89, 126, 0, 200]).is_err(), "oversized control frame");
        assert!(
            parse(&[0x82, 127, 0xff, 0, 0, 0, 0, 0, 0, 0]).is_err(),
            "oversized frame"
        );
        // Server frames that happen to be masked are still decoded properly.
        let masked = [0x82, 0x82, 1, 2, 3, 4, b'a' ^ 1, b'b' ^ 2];
        let Ok(Some((Frame::Data(data), 8))) = parse(&masked) else {
            panic!("expected a parsed frame")
        };
        assert_eq!(data, b"ab");
    }
}

#[cfg(test)]
mod server_tests {
    use super::*;
    #[tokio::test]
    async fn server_rejects_unmasked_client_frames() {
        let (mut peer, network) = tokio::io::duplex(1024);
        let upgrade =
            tokio::spawn(
                async move { accept(network, "/tunnel", Some("localhost")).await.unwrap() },
            );
        peer.write_all(b"GET /tunnel HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
        let mut server = upgrade.await.unwrap();
        peer.write_all(&[0x82, 1, b'x']).await.unwrap();
        let mut byte = [0];
        assert_eq!(
            server.read(&mut byte).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    #[tokio::test]
    async fn server_rejects_wrong_path_without_upgrading() {
        let (mut peer, network) = tokio::io::duplex(1024);
        let upgrade =
            tokio::spawn(async move { accept(network, "/tunnel", None).await.err().unwrap() });
        peer.write_all(b"GET /wrong HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
        assert_eq!(upgrade.await.unwrap().kind(), io::ErrorKind::InvalidData);
        let mut response = [0; 128];
        assert_eq!(peer.read(&mut response).await.unwrap(), 0);
    }
}
