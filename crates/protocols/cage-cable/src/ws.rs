//! Cage Cable v1 WebSocket-over-TLS (WSS, RFC 6455) carrier, explicitly selectable in Direct and CDN modes.
//!
//! - Each Upgrade carries a single TCP flow or UDP association, and closes the connection when done;
//! - 1 complete WebSocket Binary message (opcode 0x2, after reassembling fragments) = 1 CDN protected record or Direct plain binary message, omitting the 5-byte gRPC header;
//! - Direct verifies ServerProof in the 101 response. Only CDN applies inner AEAD to every data message.
//! - A one-way `Event::Fin` does not send a WebSocket `Close` frame; `Close(1000)` is sent only after entering `Closed` (or terminating via `OPEN_ERROR`/`ABORT`);
//!   receiving `Close` or underlying EOF before a logical `FIN` is always treated as abnormal truncation (`Aborted`).

use crate::crypto::{RecordOpener, RecordSealer};
use crate::grpc::{BatchReceiver, RecvItem, ServerBatchSender, encode_wire_body};
use crate::proto::{Event, MAX_OUTER_MSG_LEN, PreparedData, PreparedWire};
use base64::Engine as _;
use bytes::{Buf, BytesMut};
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_WS_FRAGMENTS: usize = 128;
const WS_OPCODE_CONT: u8 = 0x0;
const WS_OPCODE_BINARY: u8 = 0x2;
const WS_OPCODE_CLOSE: u8 = 0x8;
const WS_OPCODE_PING: u8 = 0x9;
const WS_OPCODE_PONG: u8 = 0xA;

/// Compute the RFC 6455 `Sec-WebSocket-Accept` value: `base64(SHA-1(key || GUID))`.
pub fn compute_accept_key(sec_ws_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_ws_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_ws_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID);
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    base64::engine::general_purpose::STANDARD.encode(hash.as_ref())
}

/// The carrier determines the protection before any OPEN is accepted or sent.
pub enum Protection {
    Direct(crate::auth::ServerProof),
    DirectNamed {
        header: String,
        proof: crate::auth::ServerProof,
    },
    Cdn {
        sealer: RecordSealer,
        opener: RecordOpener,
    },
}

impl Protection {
    pub fn direct_with_header(header: impl Into<String>, proof: crate::auth::ServerProof) -> Self {
        let header = header.into();
        if header.eq_ignore_ascii_case(crate::auth::PROOF_HEADER) {
            Self::Direct(proof)
        } else {
            Self::DirectNamed { header, proof }
        }
    }

    pub(crate) fn direct_header_name(&self) -> Option<&str> {
        self.direct_proof().map(|(h, _)| h)
    }

    fn direct_proof(&self) -> Option<(&str, &crate::auth::ServerProof)> {
        match self {
            Self::Direct(proof) => Some((crate::auth::PROOF_HEADER, proof)),
            Self::DirectNamed { header, proof } => Some((header.as_str(), proof)),
            Self::Cdn { .. } => None,
        }
    }

    fn records(self) -> (Option<RecordSealer>, Option<RecordOpener>) {
        match self {
            Self::Direct(_) | Self::DirectNamed { .. } => (None, None),
            Self::Cdn { sealer, opener } => (Some(sealer), Some(opener)),
        }
    }
}

/// Perform a standard RFC 6455 client HTTP/1.1 Upgrade handshake and return `(WsSender, WsReceiver)`.
pub async fn client_handshake<S>(
    stream: S,
    authority: &str,
    path: &str,
    auth_header: &str,
    bearer_value: &str,
    protection: Protection,
) -> io::Result<(WsSender<S>, WsReceiver<S>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    client_handshake_with_fingerprint(
        stream,
        authority,
        path,
        auth_header,
        bearer_value,
        None,
        protection,
    )
    .await
}

/// Perform a standard RFC 6455 client HTTP/1.1 Upgrade handshake with browser-profile request headers.
#[allow(clippy::too_many_arguments)]
pub async fn client_handshake_with_fingerprint<S>(
    mut stream: S,
    authority: &str,
    path: &str,
    auth_header: &str,
    bearer_value: &str,
    client_fingerprint: Option<&str>,
    protection: Protection,
) -> io::Result<(WsSender<S>, WsReceiver<S>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut key_raw = [0u8; 16];
    getrandom::fill(&mut key_raw).map_err(io::Error::other)?;
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_raw);
    let expected_accept = compute_accept_key(&ws_key);
    let user_agent = cage_proto::auth_header::browser_user_agent(client_fingerprint);

    use std::fmt::Write as _;
    let mut req = String::with_capacity(
        256 + path.len()
            + authority.len() * 2
            + user_agent.len()
            + auth_header.len()
            + bearer_value.len(),
    );
    write!(req, "GET {path} HTTP/1.1\r\nHost: {authority}\r\n").unwrap();
    cage_proto::auth_header::append_http1_defaults(
        &mut req,
        auth_header,
        user_agent,
        Some(authority),
    );
    write!(
        req,
        "Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         {auth_header}: {bearer_value}\r\n\
         \r\n"
    )
    .unwrap();
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (head, leftover) = read_http_head(&mut stream).await?;
    let head_str = std::str::from_utf8(&head)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "WSS response headers are not valid UTF-8"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "WSS response is missing status line"))?;
    let mut parts = status_line.split_whitespace();
    let http_ver = parts.next();
    let status = parts.next().unwrap_or_default();
    if http_ver != Some("HTTP/1.1") || status != "101" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("WSS upgrade rejected: HTTP {status}"),
        ));
    }

    let expected_proof_hdr = protection
        .direct_proof()
        .map(|(h, _)| h.to_ascii_lowercase());
    let mut upgrade_ok = false;
    let mut conn_ok = false;
    let mut accept_ok = false;
    let mut proofs = Vec::new();
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let k = name.trim().to_ascii_lowercase();
            let v = val.trim_matches([' ', '\t']);
            match k.as_str() {
                "upgrade"
                    if v.split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("websocket")) =>
                {
                    upgrade_ok = true;
                }
                "connection"
                    if v.split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade")) =>
                {
                    conn_ok = true;
                }
                "sec-websocket-accept" if v == expected_accept && !accept_ok => accept_ok = true,
                "sec-websocket-accept" => return Err(io::ErrorKind::InvalidData.into()),
                other if expected_proof_hdr.as_deref() == Some(other) => proofs.push(v.as_bytes()),
                _ => {}
            }
        }
    }
    if !upgrade_ok || !conn_ok || !accept_ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WSS 101 response header validation failed",
        ));
    }

    if let Some((_, expected)) = protection.direct_proof() {
        crate::auth::verify_proof(expected, proofs.into_iter())?;
    }
    let (sealer, opener) = protection.records();
    Ok(split(stream, leftover, sealer, opener, true))
}

/// Confirm the Upgrade on the server. Only Direct includes ServerProof.
pub async fn server_accept<S>(
    mut stream: S,
    sec_ws_key: &str,
    leftover: BytesMut,
    protection: Protection,
) -> io::Result<(WsSender<S>, WsReceiver<S>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // A conforming Direct client cannot have submitted a frame before the proof.
    if protection.direct_proof().is_some() && !leftover.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Direct frame before Upgrade",
        ));
    }
    let accept = compute_accept_key(sec_ws_key);
    let proof = match protection.direct_proof() {
        Some((header, tag)) => format!(
            "{header}: {}\r\n",
            crate::auth::proof_header(tag).to_str().expect("base64url")
        ),
        None => String::new(),
    };
    let (sealer, opener) = protection.records();
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n{proof}\
         \r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;

    Ok(split(stream, leftover, sealer, opener, false))
}

pub(crate) fn server_upgraded<S>(
    stream: S,
    leftover: BytesMut,
    protection: Protection,
) -> io::Result<(WsSender<S>, WsReceiver<S>)>
where
    S: AsyncRead + AsyncWrite,
{
    if protection.direct_proof().is_some() && !leftover.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Direct frame before Upgrade",
        ));
    }
    let (sealer, opener) = protection.records();
    Ok(split(stream, leftover, sealer, opener, false))
}

fn split<S: AsyncRead + AsyncWrite>(
    stream: S,
    leftover: BytesMut,
    sealer: Option<RecordSealer>,
    opener: Option<RecordOpener>,
    client: bool,
) -> (WsSender<S>, WsReceiver<S>) {
    let (r, w) = tokio::io::split(stream);
    let writer = Arc::new(Mutex::new(WsWrite {
        io: w,
        close_sent: false,
    }));
    let (local_fin, sent) = tokio::sync::oneshot::channel();
    (
        WsSender {
            writer: writer.clone(),
            sealer,
            mask_outbound: client,
            failed: false,
            local_fin: Some(local_fin),
        },
        WsReceiver {
            assembled: None,
            fragments: 0,
            local_fin: Some(sent),
            peer_fin: false,
            close_budget: None,
            initial_policy: None,
            upload: Default::default(),
            reader: r,
            buf: leftover,
            pong_writer: writer,
            opener,
            expect_masked: !client,
            mask_pong: client,
        },
    )
}

/// Read HTTP/1.1 headers from the byte stream up to `\r\n\r\n`, returning the header bytes and any pre-read trailing bytes.
/// Enforces a hard `16,384 B` buffer cap (never reading past `MAX_HTTP_HEADER_BYTES`) and `<= 64` header fields.
pub async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(Vec<u8>, BytesMut)> {
    let mut buf = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = buf.split_to(pos + 4);
            let header_lines = head[..pos].iter().filter(|&&b| b == b'\n').count();
            if header_lines > MAX_HTTP_HEADERS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/1.1 header count exceeds 64-field limit",
                ));
            }
            return Ok((head.to_vec(), buf));
        }
        let rem = MAX_HTTP_HEADER_BYTES.saturating_sub(buf.len());
        if rem == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 headers exceed 16 KiB limit",
            ));
        }
        let cap = tmp.len().min(rem);
        let n = stream.read(&mut tmp[..cap]).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

struct WsWrite<W> {
    io: W,
    close_sent: bool,
}

impl<W: AsyncWrite + Unpin> WsWrite<W> {
    async fn close(&mut self, payload: &[u8], masked: bool) -> io::Result<()> {
        if self.close_sent {
            return Ok(());
        }
        self.close_sent = true;
        write_ws_frame(&mut self.io, WS_OPCODE_CLOSE, payload, masked).await
    }
}

pub struct WsSender<S> {
    local_fin: Option<tokio::sync::oneshot::Sender<()>>,
    writer: Arc<Mutex<WsWrite<WriteHalf<S>>>>,
    sealer: Option<RecordSealer>,
    mask_outbound: bool,
    failed: bool,
}

struct PendingWsRecord<'a, W: AsyncWrite + Unpin + Send + 'static> {
    writer: &'a Arc<Mutex<WsWrite<W>>>,
    failed: &'a mut bool,
    sealer: &'a mut Option<RecordSealer>,
    committed: bool,
}

impl<W: AsyncWrite + Unpin + Send + 'static> Drop for PendingWsRecord<'_, W> {
    fn drop(&mut self) {
        // A partial plain Direct frame also makes the byte stream unusable.
        if !self.committed || self.sealer.as_ref().is_some_and(|s| s.exhausted()) {
            if let Some(sealer) = &mut self.sealer {
                sealer.invalidate();
            }
            *self.failed = true;
            let writer = Arc::clone(self.writer);
            tokio::spawn(async move {
                let mut writer = writer.lock().await;
                writer.close_sent = true;
                let _ = writer.io.shutdown().await;
            });
        }
    }
}

impl<S: AsyncWrite + Unpin + Send + 'static> WsSender<S> {
    pub(crate) async fn send_open(
        &mut self,
        records: &crate::client::OpeningRecords,
    ) -> io::Result<()> {
        let mut w = self.writer.lock().await;
        if self.failed || w.close_sent {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let mut pending = PendingWsRecord {
            writer: &self.writer,
            failed: &mut self.failed,
            sealer: &mut self.sealer,
            committed: false,
        };
        let mut wire = Vec::new();
        for batch in records.batches() {
            let body = encode_wire_body(batch, pending.sealer.as_mut())?;
            // Each complete binary message gets its own mask, even in one write.
            append_masked_frame(&mut wire, WS_OPCODE_BINARY, &body)?;
        }
        w.io.write_all(&wire).await?;
        w.io.flush().await?;
        pending.committed = true;
        Ok(())
    }

    pub(crate) async fn send_open_ok(
        &mut self,
        events: &[Event],
        initial_data: Option<bytes::Bytes>,
        raw: bool,
    ) -> io::Result<()> {
        if raw || !crate::grpc::is_valid_open_ok_batch(events) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let Some(data) = initial_data.filter(|data| !data.is_empty()) else {
            return self.send_batch(events).await;
        };
        let mut w = self.writer.lock().await;
        if self.failed || w.close_sent {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let mut pending = PendingWsRecord {
            writer: &self.writer,
            failed: &mut self.failed,
            sealer: &mut self.sealer,
            committed: false,
        };
        let mut wire = Vec::new();
        let body = encode_wire_body(events, pending.sealer.as_mut())?;
        append_ws_frame(&mut wire, WS_OPCODE_BINARY, &body, self.mask_outbound)?;
        for chunk in data.chunks(crate::proto::MAX_DATA_LEN) {
            let batch = [Event::Data(data.slice_ref(chunk))];
            let body = encode_wire_body(&batch, pending.sealer.as_mut())?;
            append_ws_frame(&mut wire, WS_OPCODE_BINARY, &body, self.mask_outbound)?;
        }
        w.io.write_all(&wire).await?;
        w.io.flush().await?;
        pending.committed = true;
        drop(pending);
        Ok(())
    }

    pub async fn send_batch(&mut self, events: &[Event]) -> io::Result<()> {
        self.send_message(events).await?;
        if matches!(events.last(), Some(Event::Fin))
            && let Some(fin) = self.local_fin.take()
        {
            let _ = fin.send(());
        }
        Ok(())
    }

    async fn send_message(&mut self, events: &[Event]) -> io::Result<()> {
        let mut w = self.writer.lock().await;
        if self.failed || w.close_sent {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let body = encode_wire_body(events, self.sealer.as_mut())?;
        let mut pending = PendingWsRecord {
            writer: &self.writer,
            failed: &mut self.failed,
            sealer: &mut self.sealer,
            committed: false,
        };
        write_ws_frame(&mut w.io, WS_OPCODE_BINARY, &body, self.mask_outbound).await?;
        pending.committed = true;
        drop(pending);
        Ok(())
    }

    pub async fn send_prepared_data(
        &mut self,
        data: PreparedData,
        padding: Option<bytes::Bytes>,
    ) -> io::Result<()> {
        let mut w = self.writer.lock().await;
        if self.failed || w.close_sent {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let body = data.encode(self.sealer.as_mut(), false, padding.as_deref())?;
        let mut pending = PendingWsRecord {
            writer: &self.writer,
            failed: &mut self.failed,
            sealer: &mut self.sealer,
            committed: false,
        };
        write_prepared_ws_frame(&mut w.io, body, self.mask_outbound).await?;
        pending.committed = true;
        Ok(())
    }

    /// Send a standard `Close(1000)` frame on normal termination (must not be called on one-way half-close `FIN`).
    pub async fn finish_close(&mut self) -> io::Result<()> {
        self.finish_close_with_code(1000).await
    }

    pub(crate) async fn finish_close_with_code(&mut self, code: u16) -> io::Result<()> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.writer
            .lock()
            .await
            .close(&code.to_be_bytes(), self.mask_outbound)
            .await
    }
}

impl<S: AsyncWrite + Unpin + Send + 'static> ServerBatchSender for WsSender<S> {
    fn cancel(&mut self) {
        self.failed = true;
        if let Some(sealer) = &mut self.sealer {
            sealer.invalidate();
        }
    }

    fn send_batch<'a>(
        &'a mut self,
        events: &'a [Event],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(WsSender::send_batch(self, events))
    }

    fn send_open_ok<'a>(
        &'a mut self,
        events: &'a [Event],
        initial_data: Option<bytes::Bytes>,
        raw: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(WsSender::send_open_ok(self, events, initial_data, raw))
    }

    fn send_prepared_data(
        &mut self,
        data: PreparedData,
        padding: Option<bytes::Bytes>,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(WsSender::send_prepared_data(self, data, padding))
    }

    fn finish_trailers(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(WsSender::finish_close(self))
    }
}

pub struct WsReceiver<S> {
    local_fin: Option<tokio::sync::oneshot::Receiver<()>>,
    peer_fin: bool,
    close_budget: Option<usize>,
    reader: ReadHalf<S>,
    buf: BytesMut,
    pong_writer: Arc<Mutex<WsWrite<WriteHalf<S>>>>,
    opener: Option<RecordOpener>,
    initial_policy: Option<crate::proto::OpenPolicy>,
    upload: crate::grpc::UploadBudget,
    expect_masked: bool,
    mask_pong: bool,
    assembled: Option<BytesMut>,
    fragments: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> WsReceiver<S> {
    fn decode_message(&mut self, input: BytesMut) -> io::Result<RecvItem> {
        self.upload.record(input.len(), self.opener.as_ref());
        let policy = self.initial_policy.take();
        let (item, skipped) = if self.opener.is_some() {
            crate::grpc::decode_protected_with_stats(input, &mut self.opener, policy)?
        } else {
            let (events, skipped) =
                crate::proto::decode_batch_with_open_stats(input.freeze(), policy)?;
            (RecvItem::Batch(events), skipped)
        };
        self.upload.add_skipped_tlvs(skipped);
        self.peer_fin =
            matches!(&item, RecvItem::Batch(events) if matches!(events.last(), Some(Event::Fin)));
        Ok(item)
    }

    async fn read_exact_buf(&mut self, len: usize) -> io::Result<Option<()>> {
        if self.close_budget.is_some_and(|left| len > left) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        while self.buf.len() < len {
            if self.buf.capacity() == self.buf.len() {
                self.buf
                    .reserve((len - self.buf.len()).min(64 * 1024).max(1));
            }
            let n = if self.close_budget.is_some() {
                (&mut self.reader).take((len - self.buf.len()) as u64).read_buf(&mut self.buf).await?
            } else {
                self.reader.read_buf(&mut self.buf).await?
            };
            if n == 0 {
                return Ok(None);
            }
        }
        Ok(Some(()))
    }

    async fn next_ws_frame(&mut self) -> io::Result<Option<(bool, u8, BytesMut)>> {
        if self.read_exact_buf(2).await?.is_none() {
            if !self.buf.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "WebSocket frame header truncated",
                ));
            }
            return Ok(None);
        }
        let b0 = self.buf[0];
        let b1 = self.buf[1];
        let mut header = 2usize;

        if b0 & 0x70 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket non-zero RSV extension bits are not supported",
            ));
        }
        let fin = (b0 & 0x80) != 0;
        let opcode = b0 & 0x0f;
        let masked = (b1 & 0x80) != 0;
        if masked != self.expect_masked {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket masking direction violates RFC 6455",
            ));
        }

        let payload_len = match b1 & 0x7f {
            n @ 0..=125 => n as usize,
            126 => {
                if self.read_exact_buf(header + 2).await?.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "WebSocket length truncated",
                    ));
                }
                let n =
                    u16::from_be_bytes(self.buf[header..header + 2].try_into().unwrap()) as usize;
                header += 2;
                if n < 126 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                n
            }
            127 => {
                if self.read_exact_buf(header + 8).await?.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "WebSocket length truncated",
                    ));
                }
                let raw = u64::from_be_bytes(self.buf[header..header + 8].try_into().unwrap());
                header += 8;
                if raw < 65536 || raw >> 63 != 0 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                usize::try_from(raw)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "WebSocket frame length overflow"))?
            }
            _ => unreachable!(),
        };

        let is_control = opcode >= 0x8;
        if is_control && (!fin || payload_len > 125) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket control frame illegally fragmented or oversized",
            ));
        }
        if !is_control && payload_len > MAX_OUTER_MSG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket message exceeds 136 KiB limit",
            ));
        }

        let mask_key = if masked {
            if self.read_exact_buf(header + 4).await?.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "WebSocket mask truncated",
                ));
            }
            let k: [u8; 4] = self.buf[header..header + 4].try_into().unwrap();
            header += 4;
            Some(k)
        } else {
            None
        };

        if self.read_exact_buf(header + payload_len).await?.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "WebSocket payload truncated",
            ));
        }
        if let Some(left) = &mut self.close_budget {
            *left -= header + payload_len;
        }
        self.buf.advance(header);
        let mut payload = self.buf.split_to(payload_len);
        if let Some(mask) = mask_key {
            mask_bytes(&mut payload, mask);
        }
        Ok(Some((fin, opcode, payload)))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> BatchReceiver for WsReceiver<S> {
    fn finish_terminal(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            // Discard at most one outer message worth of in-flight wire bytes,
            // including masks, control frames and fragmented frame headers.
            self.close_budget = Some(MAX_OUTER_MSG_LEN);
            self.assembled = None;
            let _ = tokio::time::timeout(crate::TIMEOUT, async {
                while let Ok(Some((_, opcode, _))) = self.next_ws_frame().await {
                    if opcode == WS_OPCODE_CLOSE {
                        break;
                    }
                }
            }).await;
        })
    }

    fn expect_initial_open(&mut self, policy: crate::proto::OpenPolicy) {
        self.initial_policy = Some(policy);
        self.upload = Default::default();
    }
    fn check_upload(&mut self, events: &[Event], opening: bool) -> io::Result<()> {
        self.upload.check(events, opening)
    }

    fn validate_eof(&self, state: &mut crate::state::StreamState, clean: bool) -> io::Result<()> {
        use crate::state::Phase;
        if clean && matches!(state.phase, Phase::Closed | Phase::Aborted) {
            return Ok(());
        }
        state.phase = Phase::Aborted;
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "WebSocket closed without clean bidirectional flow teardown",
        ))
    }

    fn next_batch(&mut self) -> Pin<Box<dyn Future<Output = io::Result<RecvItem>> + Send + '_>> {
        // A single FIN leaves the other direction writable. Bound the close
        // handshake only once the reverse FIN has gone out as well.
        let closing = if self.peer_fin {
            self.local_fin.take()
        } else {
            None
        };
        let read = async move {
            loop {
                let Some((fin, opcode, payload)) = self.next_ws_frame().await? else {
                    if self.assembled.is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "WebSocket stream ended mid-fragmented message",
                        ));
                    }
                    // Underlying EOF without Close(1000) -> treat as abnormal truncation.
                    return Ok(RecvItem::Eof { trailers_ok: false });
                };
                match opcode {
                    WS_OPCODE_PING => {
                        let mut w = self.pong_writer.lock().await;
                        if !w.close_sent {
                            write_ws_frame(&mut w.io, WS_OPCODE_PONG, &payload, self.mask_pong)
                                .await?;
                        }
                    }
                    WS_OPCODE_PONG => {}
                    WS_OPCODE_CLOSE => {
                        if self.assembled.is_some() {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "WebSocket received Close before fragmented message completed",
                            ));
                        }
                        if payload.len() == 1 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "WebSocket Close status code truncated",
                            ));
                        }
                        let clean_code = if payload.len() >= 2 {
                            let code = u16::from_be_bytes([payload[0], payload[1]]);
                            if !matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999) {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "WebSocket Close status code invalid on wire",
                                ));
                            }
                            if std::str::from_utf8(&payload[2..]).is_err() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "WebSocket Close reason is not valid UTF-8",
                                ));
                            }
                            code == 1000
                        } else {
                            false
                        };
                        let echo = if payload.len() >= 2 {
                            &payload[..2]
                        } else {
                            &[][..]
                        };
                        self.pong_writer
                            .lock()
                            .await
                            .close(echo, self.mask_pong)
                            .await?;
                        return Ok(RecvItem::Eof {
                            trailers_ok: clean_code,
                        });
                    }
                    WS_OPCODE_BINARY => {
                        if self.assembled.is_some() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "WebSocket received new Binary frame during fragmented message",
                            ));
                        }
                        if fin {
                            if payload.is_empty() || payload.len() > MAX_OUTER_MSG_LEN {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "Invalid WebSocket Binary message length",
                                ));
                            }
                            return self.decode_message(payload);
                        }
                        self.assembled = Some(payload);
                        self.fragments = 1;
                    }
                    WS_OPCODE_CONT => {
                        let Some(buf) = self.assembled.as_mut() else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Received unexpected WebSocket continuation frame",
                            ));
                        };
                        self.fragments += 1;
                        if self.fragments > MAX_WS_FRAGMENTS {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "WebSocket fragmented message exceeds 128-fragment limit",
                            ));
                        }
                        if buf.len().saturating_add(payload.len()) > MAX_OUTER_MSG_LEN {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Reassembled WebSocket message exceeds 136 KiB limit",
                            ));
                        }
                        buf.extend_from_slice(&payload);
                        if fin {
                            self.fragments = 0;
                            let full = self.assembled.take().unwrap();
                            if full.is_empty() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "WebSocket Binary message cannot be empty",
                                ));
                            }
                            return self.decode_message(full);
                        }
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Cage Cable WSS only allows Binary frames (Text and reserved frames are rejected)",
                        ));
                    }
                }
            }
        };
        let Some(local_fin) = closing else {
            return Box::pin(read);
        };
        Box::pin(async move {
            tokio::select! {
                result = read => result,
                _ = async {
                    let _ = local_fin.await;
                    tokio::time::sleep(crate::TIMEOUT).await;
                } => Err(io::ErrorKind::TimedOut.into()),
            }
        })
    }
}

fn append_ws_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8], masked: bool) -> io::Result<()> {
    let (hdr, len, mask) = ws_header(opcode, payload.len(), masked)?;
    out.reserve(len + payload.len());
    out.extend_from_slice(&hdr[..len]);
    let start = out.len();
    out.extend_from_slice(payload);
    if let Some(mask) = mask {
        mask_bytes(&mut out[start..], mask);
    }
    Ok(())
}

fn append_masked_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8]) -> io::Result<()> {
    append_ws_frame(out, opcode, payload, true)
}

async fn write_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
    masked: bool,
) -> io::Result<()> {
    if masked {
        let mut frame = Vec::new();
        append_masked_frame(&mut frame, opcode, payload)?;
        writer.write_all(&frame).await?;
    } else {
        let (hdr, len, _) = ws_header(opcode, payload.len(), false)?;
        writer.write_all(&hdr[..len]).await?;
        if !payload.is_empty() {
            writer.write_all(payload).await?;
        }
    }
    writer.flush().await
}

fn ws_header(
    opcode: u8,
    payload_len: usize,
    masked: bool,
) -> io::Result<([u8; 14], usize, Option<[u8; 4]>)> {
    let mut hdr = [0u8; 14];
    hdr[0] = 0x80 | (opcode & 0x0f);
    let mask_bit = if masked { 0x80 } else { 0x00 };
    let mut len = if payload_len < 126 {
        hdr[1] = mask_bit | (payload_len as u8);
        2
    } else if payload_len <= u16::MAX as usize {
        hdr[1] = mask_bit | 126;
        hdr[2..4].copy_from_slice(&(payload_len as u16).to_be_bytes());
        4
    } else {
        hdr[1] = mask_bit | 127;
        hdr[2..10].copy_from_slice(&(payload_len as u64).to_be_bytes());
        10
    };
    let mask = if masked {
        let mut mask = [0u8; 4];
        getrandom::fill(&mut mask).map_err(io::Error::other)?;
        hdr[len..len + 4].copy_from_slice(&mask);
        len += 4;
        Some(mask)
    } else {
        None
    };
    Ok((hdr, len, mask))
}

fn mask_bytes(payload: &mut [u8], mask: [u8; 4]) {
    let word = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let mut chunks = payload.chunks_exact_mut(8);
    for lane in &mut chunks {
        let value = u64::from_ne_bytes(lane.try_into().unwrap()) ^ word;
        lane.copy_from_slice(&value.to_ne_bytes());
    }
    for (i, byte) in chunks.into_remainder().iter_mut().enumerate() {
        *byte ^= mask[i & 3];
    }
}

async fn write_prepared_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut wire: PreparedWire,
    masked: bool,
) -> io::Result<()> {
    let (hdr, header_len, mask) = ws_header(WS_OPCODE_BINARY, wire.buf.len() - wire.start, masked)?;
    let frame_start = wire.start - header_len;
    wire.buf[frame_start..wire.start].copy_from_slice(&hdr[..header_len]);
    if let Some(mask) = mask {
        mask_bytes(&mut wire.buf[wire.start..], mask);
    }
    // TLS receives a single contiguous WebSocket frame; masked and
    // unmasked TCP DATA both reuse the allocation prepared by poll_write.
    writer.write_all(&wire.buf[frame_start..]).await?;
    writer.flush().await
}

#[cfg(test)]
mod prepared_frame_tests {
    use super::*;
    use bytes::Bytes;

    #[tokio::test]
    async fn direct_upgrade_rejects_missing_wrong_and_duplicate_proofs_before_open() {
        let tag = crate::auth::ServerProof::calculate(&[7; 32], b"token", &101u16.to_be_bytes());
        let good = crate::auth::proof_header(&tag);
        let good = good.to_str().unwrap();
        for fields in [
            String::new(),
            "X-Request-Id: AAAAAAAAAAAAAAAAAAAAAA\r\n".into(),
            format!("X-Request-Id: {good}\r\nx-request-id: {good}\r\n"),
        ] {
            let (client, mut peer) = tokio::io::duplex(2048);
            let handshake = client_handshake(
                client,
                "example.com",
                "/",
                "authorization",
                "Bearer test",
                Protection::Direct(tag.clone()),
            );
            let server = async {
                let (request, extra) = read_http_head(&mut peer).await.unwrap();
                assert!(extra.is_empty());
                let key = std::str::from_utf8(&request)
                    .unwrap()
                    .lines()
                    .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
                    .unwrap();
                let accept = compute_accept_key(key);
                let response = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n{fields}\r\n"
                );
                peer.write_all(response.as_bytes()).await.unwrap();
            };
            let (result, ()) = tokio::join!(handshake, server);
            assert_eq!(
                result.err().unwrap().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_close_drains_until_reply_byte_limit_or_deadline() {
        for case in ["reply", "limit", "silent"] {
            let (client, io) = tokio::io::duplex(MAX_OUTER_MSG_LEN * 2);
            let (mut server, mut upload) = split(io, BytesMut::new(), None, None, false);
            server.send_batch(&[Event::Abort { code: crate::proto::StatusCode::Reset }]).await.unwrap();
            server.finish_trailers().await.unwrap();
            let (mut peer, mut incoming) = split(client, BytesMut::new(), None, None, true);
            let start = tokio::time::Instant::now();
            if case == "reply" {
                peer.send_batch(&[Event::Data(Bytes::from_static(b"late"))]).await.unwrap();
                assert!(matches!(incoming.next_batch().await.unwrap(), RecvItem::Batch(events)
                    if matches!(events.as_slice(), [Event::Abort { .. }])));
                assert!(matches!(incoming.next_batch().await.unwrap(), RecvItem::Eof { trailers_ok: true }));
            } else if case == "limit" {
                for _ in 0..3 {
                    peer.send_batch(&[Event::Data(Bytes::from(vec![1; 48 * 1024]))]).await.unwrap();
                }
            }
            upload.finish_terminal().await;
            assert_eq!(start.elapsed() >= crate::TIMEOUT, case == "silent");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn closing_deadline_starts_only_after_both_fin() {
        let (a, b) = tokio::io::duplex(1024);
        let (mut client, mut incoming) = split(a, BytesMut::new(), None, None, true);
        let (mut server, mut upload) = split(b, BytesMut::new(), None, None, false);
        server.send_batch(&[Event::Fin]).await.unwrap();
        assert!(
            matches!(incoming.next_batch().await.unwrap(), RecvItem::Batch(batch) if batch == [Event::Fin])
        );
        let mut close = incoming.next_batch();
        assert!(
            tokio::time::timeout(crate::TIMEOUT * 2, &mut close)
                .await
                .is_err()
        );
        client
            .send_batch(&[Event::Data(Bytes::from_static(b"late"))])
            .await
            .unwrap();
        client.send_batch(&[Event::Fin]).await.unwrap();
        assert!(
            matches!(upload.next_batch().await.unwrap(), RecvItem::Batch(batch) if batch == [Event::Data(Bytes::from_static(b"late"))])
        );
        assert!(
            matches!(upload.next_batch().await.unwrap(), RecvItem::Batch(batch) if batch == [Event::Fin])
        );
        let result = tokio::time::timeout(crate::TIMEOUT * 2, close)
            .await
            .unwrap();
        assert!(matches!(result, Err(err) if err.kind() == io::ErrorKind::TimedOut));
    }

    #[tokio::test]
    async fn abandoning_partial_wss_frame_shuts_down_the_transport() {
        for cdn in [false, true] {
            use crate::crypto::{Direction, RecordSealer};
            let (socket, mut peer) = tokio::io::duplex(8);
            let (_read, write) = tokio::io::split(socket);
            let writer = Arc::new(Mutex::new(WsWrite {
                io: write,
                close_sent: false,
            }));
            let mut sender = WsSender {
                local_fin: None,
                writer,
                sealer: cdn.then(|| RecordSealer::new(&[1; 32], Direction::ClientToServer)),
                mask_outbound: false,
                failed: false,
            };
            let events = [Event::Data(Bytes::from_static(
                b"payload cannot fit into the duplex buffer",
            ))];
            {
                let mut pending = std::pin::pin!(sender.send_batch(&events));
                assert!(futures_util::poll!(pending.as_mut()).is_pending());
            }
            assert!(sender.send_batch(&events).await.is_err());
            let mut partial = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                peer.read_to_end(&mut partial),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(partial.len(), 8);
        }
    }

    #[tokio::test]
    async fn prepared_ws_frame_preserves_length_mask_and_payload() {
        for size in [1, 119, 125, 126, 65520, 65536, crate::proto::MAX_DATA_LEN] {
            let payload = Bytes::from((0..size).map(|n| (n % 251) as u8).collect::<Vec<_>>());
            let expected = encode_wire_body(&[Event::Data(payload.clone())], None).unwrap();
            for masked in [false, true] {
                let prepared = PreparedData::new(&payload)
                    .unwrap()
                    .encode(None, false, None)
                    .unwrap();
                let (mut writer, mut reader) = tokio::io::duplex(MAX_OUTER_MSG_LEN + 14);
                write_prepared_ws_frame(&mut writer, prepared, masked)
                    .await
                    .unwrap();
                drop(writer);
                let mut frame = Vec::new();
                reader.read_to_end(&mut frame).await.unwrap();
                assert_eq!(frame[0], 0x82);
                assert_eq!(frame[1] & 0x80 != 0, masked);
                let (len, mut start) = match frame[1] & 0x7f {
                    n @ 0..=125 => (n as usize, 2),
                    126 => (
                        u16::from_be_bytes(frame[2..4].try_into().unwrap()) as usize,
                        4,
                    ),
                    127 => (
                        u64::from_be_bytes(frame[2..10].try_into().unwrap()) as usize,
                        10,
                    ),
                    _ => unreachable!(),
                };
                assert_eq!(len, expected.len());
                if masked {
                    let key: [u8; 4] = frame[start..start + 4].try_into().unwrap();
                    start += 4;
                    // Use independent bytewise masking to check the wordwise encoder.
                    for (i, byte) in frame[start..].iter_mut().enumerate() {
                        *byte ^= key[i & 3];
                    }
                }
                assert_eq!(&frame[start..], expected.as_ref());
            }
        }
    }

    #[tokio::test]
    async fn ws_send_open_ok_coalesces_separate_binary_frames_for_direct_and_cdn() {
        use crate::crypto::{self, InnerCipher, RecordOpener, RecordSealer};

        let user = [0x11; crypto::KEY_LEN];
        let nonce = [0x22; crypto::NONCE_LEN];
        let salt = [0x33; crypto::NONCE_LEN];
        let ctx = [0x44; crypto::KEY_LEN];
        let timestamp_s = 1_700_000_000;
        let banner = Bytes::from_static(b"ws-banner");
        let ok_batch = vec![Event::open_ok(0), Event::Timing(Box::default())];

        for direct in [true, false] {
            let (server_io, client_io) = tokio::io::duplex(4096);
            let secret = crypto::s2c_key_hash(
                &user,
                &nonce,
                &salt,
                &ctx,
                crypto::cdn_record_binding(InnerCipher::Chacha20),
                timestamp_s,
            );
            let sealer = (!direct).then(|| RecordSealer::new_s2c_with_salt(&secret, salt));
            let opener = (!direct).then(|| {
                RecordOpener::new_deferred_s2c_with_hash(
                    user,
                    nonce,
                    ctx,
                    timestamp_s,
                    InnerCipher::Chacha20,
                )
            });
            let (mut sender, _server_rx) = split(server_io, BytesMut::new(), sealer, None, false);
            let (_client_tx, mut receiver) = split(client_io, BytesMut::new(), None, opener, true);

            sender
                .send_open_ok(&ok_batch, Some(banner.clone()), false)
                .await
                .unwrap();
            assert_eq!(sender.sealer.is_none(), direct);
            let RecvItem::Batch(first) = receiver.next_batch().await.unwrap() else {
                panic!("expected WS OPEN_OK batch");
            };
            assert_eq!(first, ok_batch);
            assert_eq!(receiver.opener.is_none(), direct);
            let RecvItem::Batch(second) = receiver.next_batch().await.unwrap() else {
                panic!("expected WS DATA batch");
            };
            assert_eq!(second, vec![Event::Data(banner.clone())]);
        }
    }

    #[tokio::test]
    async fn ws_enforces_fragment_cap_http_head_bounds_upgrade_tokens_and_close_validation() {
        // 1. 128 fragments succeed; 129th continuation fragment fails immediately (SEC-04).
        {
            let (mut peer, server_io) = tokio::io::duplex(64 * 1024);
            let (_tx, mut rx) = split(server_io, BytesMut::new(), None, None, false);
            let mut wire = Vec::new();
            // Fragment 1: BINARY(fin=false), 1B MSG_DATA (0x10) masked with [0,0,0,0]
            wire.extend_from_slice(&[0x02, 0x81, 0, 0, 0, 0, crate::proto::MSG_DATA]);
            for _ in 1..127 {
                // CONT(fin=false), 0B payload
                wire.extend_from_slice(&[0x00, 0x80, 0, 0, 0, 0]);
            }
            // Fragment 128: CONT(fin=true), 1B 'x'
            wire.extend_from_slice(&[0x80, 0x81, 0, 0, 0, 0, b'x']);
            peer.write_all(&wire).await.unwrap();
            let RecvItem::Batch(events) = rx.next_batch().await.unwrap() else {
                panic!("expected 128-fragment message to succeed");
            };
            assert_eq!(events, vec![Event::Data(Bytes::from_static(b"x"))]);

            // Now send 129 fragments (1 BINARY + 128 CONT(fin=false)) -> fails on fragment 129!
            let mut too_many = Vec::new();
            too_many.extend_from_slice(&[0x02, 0x80, 0, 0, 0, 0]);
            for _ in 0..128 {
                too_many.extend_from_slice(&[0x00, 0x80, 0, 0, 0, 0]);
            }
            peer.write_all(&too_many).await.unwrap();
            assert_eq!(
                rx.next_batch().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }

        // 2. read_http_head clips read slice to MAX_HTTP_HEADER_BYTES (16,384 B) and enforces <= 64 headers.
        {
            let (mut w, mut r) = tokio::io::duplex(32 * 1024);
            let mut req64 = String::from("GET / HTTP/1.1\r\n");
            for i in 0..64 {
                req64.push_str(&format!("X-H{i}: v\r\n"));
            }
            req64.push_str("\r\nTRAILING");
            w.write_all(req64.as_bytes()).await.unwrap();
            let (head, leftover) = read_http_head(&mut r).await.unwrap();
            assert!(head.ends_with(b"\r\n\r\n"));
            assert_eq!(&leftover[..], b"TRAILING");

            let (mut w65, mut r65) = tokio::io::duplex(32 * 1024);
            let mut req65 = String::from("GET / HTTP/1.1\r\n");
            for i in 0..65 {
                req65.push_str(&format!("X-H{i}: v\r\n"));
            }
            req65.push_str("\r\n");
            w65.write_all(req65.as_bytes()).await.unwrap();
            assert_eq!(
                read_http_head(&mut r65).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );

            // 16,384 B exact header with trailing bytes in stream: buf never exceeds 16,384 B and unread tail stays in stream!
            let (mut w16k, mut r16k) = tokio::io::duplex(32 * 1024);
            let prefix = b"GET / HTTP/1.1\r\nX-Pad: ";
            let suffix = b"\r\n\r\n";
            let pad_len = MAX_HTTP_HEADER_BYTES - prefix.len() - suffix.len();
            let mut exact = Vec::with_capacity(MAX_HTTP_HEADER_BYTES + 16);
            exact.extend_from_slice(prefix);
            exact.resize(prefix.len() + pad_len, b'a');
            exact.extend_from_slice(suffix);
            assert_eq!(exact.len(), MAX_HTTP_HEADER_BYTES);
            exact.extend_from_slice(b"BODY_AFTER_16K");
            w16k.write_all(&exact).await.unwrap();
            drop(w16k);
            let (head16k, left16k) = read_http_head(&mut r16k).await.unwrap();
            assert_eq!(head16k.len(), MAX_HTTP_HEADER_BYTES);
            assert!(left16k.is_empty());
            let mut rest = Vec::new();
            r16k.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"BODY_AFTER_16K");
        }

        // 3. Client handshake accepts comma-separated `Upgrade: h2c, WebSocket` token.
        {
            let tag = crate::auth::ServerProof::calculate(&[7; 32], b"tok", &101u16.to_be_bytes());
            let good = crate::auth::proof_header(&tag).to_str().unwrap().to_owned();
            let (client, mut peer) = tokio::io::duplex(4096);
            let hs = client_handshake(
                client,
                "example.com",
                "/",
                "authorization",
                "Bearer tok",
                Protection::Direct(tag),
            );
            let srv = async {
                let (req, _) = read_http_head(&mut peer).await.unwrap();
                let key = std::str::from_utf8(&req)
                    .unwrap()
                    .lines()
                    .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
                    .unwrap();
                let accept = compute_accept_key(key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, Upgrade\r\nUpgrade: h2c, WebSocket\r\nSec-WebSocket-Accept: {accept}\r\nx-request-id: {good}\r\n\r\n"
                );
                peer.write_all(resp.as_bytes()).await.unwrap();
            };
            let (res, ()) = tokio::join!(hs, srv);
            assert!(res.is_ok());
        }

        // 4. Empty 0-byte Close frame is not clean Close(1000) EOF, and invalid UTF-8 Close reason is InvalidData.
        {
            let (mut peer, server_io) = tokio::io::duplex(1024);
            let (_tx, mut rx) = split(server_io, BytesMut::new(), None, None, false);
            write_ws_frame(&mut peer, WS_OPCODE_CLOSE, &[], true)
                .await
                .unwrap();
            assert!(matches!(
                rx.next_batch().await.unwrap(),
                RecvItem::Eof { trailers_ok: false }
            ));

            let (mut peer2, server_io2) = tokio::io::duplex(1024);
            let (_tx2, mut rx2) = split(server_io2, BytesMut::new(), None, None, false);
            write_ws_frame(&mut peer2, WS_OPCODE_CLOSE, &[0x03, 0xe8, 0xff, 0xfe], true)
                .await
                .unwrap();
            assert_eq!(
                rx2.next_batch().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
