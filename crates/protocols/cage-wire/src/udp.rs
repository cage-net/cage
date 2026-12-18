use crate::wire::invalid as protocol_error;
use cage_proto::target::{MAX_TARGET_BLOCK_LEN, TargetBlock};
use outbound::{BoxStream, Datagrams, Io, Target};
use std::{
    io,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};

pub use cage_proto::flow::MAX_DATAGRAM_LEN as MAX_DATAGRAM;

pub const PADDED_SENTINEL: u16 = 0xFFFE;
pub const PADDED_SENTINEL_BYTES: [u8; 2] = PADDED_SENTINEL.to_be_bytes();
pub const MAX_PADDED_DATAGRAM: usize = 16_384;
pub const MIN_UDP_PAD_LEN: usize = 1;
pub const MAX_UDP_PAD_LEN: usize = 2_048;
pub const MAX_PADDED_UDP_DATAGRAMS: u8 = 8;

use cage_proto::flow::{datagram_frame_len, datagram_payload_len};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DatagramWindow {
    seen: u8,
}

impl DatagramWindow {
    pub(crate) const fn new(seen: u8) -> Self {
        Self {
            seen: if seen > MAX_PADDED_UDP_DATAGRAMS {
                MAX_PADDED_UDP_DATAGRAMS
            } else {
                seen
            },
        }
    }

    pub(crate) const fn allows_padding(self) -> bool {
        self.seen < MAX_PADDED_UDP_DATAGRAMS
    }

    pub(crate) fn record(&mut self, padded: bool) -> io::Result<()> {
        if padded && !self.allows_padding() {
            return Err(protocol_error("Cage Wire UDP padding eligibility exceeded"));
        }
        self.seen = self.seen.saturating_add(1).min(MAX_PADDED_UDP_DATAGRAMS);
        Ok(())
    }
}

/// The target starts after the payload length. None means its size is not yet known.
pub(super) fn target_len(target: &[u8], allow_domain: bool) -> io::Result<Option<usize>> {
    match target {
        [] => Ok(None),
        [1, ..] => Ok(Some(7)),
        [3, ..] => Ok(Some(19)),
        [2] if allow_domain => Ok(None),
        [2, len, ..] if allow_domain => {
            let size = 4 + usize::from(*len);
            if *len == 0 || size > MAX_TARGET_BLOCK_LEN {
                return Err(protocol_error("invalid UDP domain length"));
            }
            Ok(Some(size))
        }
        _ => Err(protocol_error("invalid UDP target type")),
    }
}

pub(crate) fn frame_len_with_window(
    bytes: &[u8],
    multi: bool,
    window: &mut DatagramWindow,
) -> io::Result<usize> {
    let header = bytes
        .first_chunk::<2>()
        .ok_or_else(|| protocol_error("truncated UDP length"))?;
    if u16::from_be_bytes(*header) == PADDED_SENTINEL {
        if !window.allows_padding() {
            return Err(protocol_error("Cage Wire UDP padding eligibility exceeded"));
        }
        let pad_bytes = bytes
            .get(2..4)
            .ok_or_else(|| protocol_error("truncated UDP padding length"))?;
        let pad_len = usize::from(u16::from_be_bytes([pad_bytes[0], pad_bytes[1]]));
        if !(MIN_UDP_PAD_LEN..=MAX_UDP_PAD_LEN).contains(&pad_len) {
            return Err(protocol_error("Cage Wire UDP padding length out of range"));
        }
        let inner = bytes
            .get(4..)
            .ok_or_else(|| protocol_error("truncated padded UDP frame"))?;
        let dgram_len = datagram_payload_len(inner)?;
        if dgram_len > MAX_PADDED_DATAGRAM {
            return Err(protocol_error("Cage Wire padded UDP payload exceeds limit"));
        }
        let ordinary_len = datagram_frame_len(inner, multi)?;
        window.record(true)?;
        Ok(4 + ordinary_len + pad_len)
    } else {
        let ordinary_len = datagram_frame_len(bytes, multi)?;
        window.record(false)?;
        Ok(ordinary_len)
    }
}

pub(crate) fn initial_fixed_datagram(
    bytes: &[u8],
) -> io::Result<Option<inbound::InitialDatagram>> {
    let Some(header) = bytes.first_chunk::<2>() else {
        return Ok(None);
    };
    if u16::from_be_bytes(*header) == PADDED_SENTINEL {
        let Some(pad_bytes) = bytes.get(2..4) else {
            return Ok(None);
        };
        let pad_len = usize::from(u16::from_be_bytes([pad_bytes[0], pad_bytes[1]]));
        if !(MIN_UDP_PAD_LEN..=MAX_UDP_PAD_LEN).contains(&pad_len) {
            return Err(protocol_error("Cage Wire UDP padding length out of range"));
        }
        let Some(inner) = bytes.get(4..6) else {
            return Ok(None);
        };
        let dgram_len = datagram_payload_len(inner)?;
        if dgram_len > MAX_PADDED_DATAGRAM {
            return Err(protocol_error("Cage Wire padded UDP payload exceeds limit"));
        }
        let payload_end = 6 + dgram_len;
        let frame_end = payload_end + pad_len;
        Ok((bytes.len() >= frame_end).then_some(inbound::InitialDatagram {
            payload: 6..payload_end,
            frame_end,
        }))
    } else {
        let frame_end = datagram_frame_len(bytes, false)?;
        Ok((bytes.len() >= frame_end).then_some(inbound::InitialDatagram {
            payload: 2..frame_end,
            frame_end,
        }))
    }
}

#[cfg(test)]
pub(crate) fn frame_len(bytes: &[u8], multi: bool) -> io::Result<usize> {
    let mut window = DatagramWindow::default();
    frame_len_with_window(bytes, multi, &mut window)
}

pub(crate) fn encode_frame(frame: &mut Vec<u8>, address: Option<TargetBlock>, payload: &[u8]) {
    frame.clear();
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    if let Some(address) = address {
        address.encode(frame);
    }
    frame.extend_from_slice(payload);
}

#[allow(dead_code)]
pub(crate) fn encode_padded_frame_with_bytes(
    frame: &mut Vec<u8>,
    address: Option<TargetBlock>,
    payload: &[u8],
    padding: &[u8],
) -> io::Result<()> {
    if payload.len() > MAX_PADDED_DATAGRAM {
        return Err(protocol_error("Cage Wire padded UDP payload exceeds limit"));
    }
    if !(MIN_UDP_PAD_LEN..=MAX_UDP_PAD_LEN).contains(&padding.len()) {
        return Err(protocol_error("Cage Wire UDP padding length out of range"));
    }
    frame.clear();
    frame.extend_from_slice(&PADDED_SENTINEL_BYTES);
    frame.extend_from_slice(&(padding.len() as u16).to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    if let Some(address) = address {
        address.encode(frame);
    }
    frame.extend_from_slice(payload);
    frame.extend_from_slice(padding);
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn encode_padded_frame(
    frame: &mut Vec<u8>,
    address: Option<TargetBlock>,
    payload: &[u8],
    pad_len: usize,
) -> io::Result<()> {
    if payload.len() > MAX_PADDED_DATAGRAM {
        return Err(protocol_error("Cage Wire padded UDP payload exceeds limit"));
    }
    if !(MIN_UDP_PAD_LEN..=MAX_UDP_PAD_LEN).contains(&pad_len) {
        return Err(protocol_error("Cage Wire UDP padding length out of range"));
    }
    frame.clear();
    frame.extend_from_slice(&PADDED_SENTINEL_BYTES);
    frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    if let Some(address) = address {
        address.encode(frame);
    }
    frame.extend_from_slice(payload);
    frame.resize(frame.len() + pad_len, 0);
    Ok(())
}

struct Endpoints {
    fixed: Option<Target>,
    server: Option<inbound::DatagramContext>,
}

pub struct Association {
    endpoints: Endpoints,
    reader: Mutex<Reader>,
    writer: Mutex<Writer>,
    stop_sending: AtomicBool,
}

impl Association {
    #[cfg(test)]
    pub fn new(stream: BoxStream, target: Target) -> Self {
        Self::new_with_tx_count(stream, target, 0)
    }
    pub(crate) fn new_with_tx_count(stream: BoxStream, target: Target, tx_count: u8) -> Self {
        Self::with_endpoints(stream, Some(target), None, 0, tx_count)
    }
    #[cfg(test)]
    pub fn client(stream: BoxStream) -> Self {
        Self::client_with_tx_count(stream, 0)
    }
    pub(crate) fn client_with_tx_count(stream: BoxStream, tx_count: u8) -> Self {
        Self::with_endpoints(stream, None, None, 0, tx_count)
    }
    #[cfg(test)]
    pub fn server(
        stream: BoxStream,
        context: inbound::DatagramContext,
        fixed: Option<Target>,
    ) -> Self {
        Self::server_with_rx_count(stream, context, fixed, 0)
    }
    pub(crate) fn server_with_rx_count(
        stream: BoxStream,
        context: inbound::DatagramContext,
        fixed: Option<Target>,
        rx_count: u8,
    ) -> Self {
        Self::with_endpoints(stream, fixed, Some(context), rx_count, 0)
    }
    fn with_endpoints(
        stream: BoxStream,
        fixed: Option<Target>,
        server: Option<inbound::DatagramContext>,
        rx_count: u8,
        tx_count: u8,
    ) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            endpoints: Endpoints { fixed, server },
            stop_sending: AtomicBool::new(false),
            reader: Mutex::new(Reader {
                reader,
                header: [0; MAX_TARGET_BLOCK_LEN + 6],
                header_read: 0,
                data: Vec::new(),
                data_read: 0,
                stage: RxStage::Header,
                rx_window: DatagramWindow::new(rx_count),
                failed: false,
            }),
            writer: Mutex::new(Writer {
                writer,
                frame: Vec::new(),
                tx_window: DatagramWindow::new(tx_count),
                failed: false,
            }),
        }
    }

    #[allow(dead_code)]
    pub(crate) async fn send_padded_to(
        &self,
        target: &Target,
        payload: &[u8],
        pad_len: usize,
    ) -> io::Result<()> {
        let padding = vec![0u8; pad_len];
        self.send_padded_with_bytes(target, payload, &padding).await
    }

    #[allow(dead_code)]
    pub(crate) async fn send_padded_with_bytes(
        &self,
        target: &Target,
        payload: &[u8],
        padding: &[u8],
    ) -> io::Result<()> {
        if payload.len() > MAX_PADDED_DATAGRAM {
            return Err(protocol_error("Cage Wire padded UDP payload exceeds limit"));
        }
        if !(MIN_UDP_PAD_LEN..=MAX_UDP_PAD_LEN).contains(&padding.len()) {
            return Err(protocol_error("Cage Wire UDP padding length out of range"));
        }
        let address = self.encode_target(target)?;
        let mut state = self.writer.lock().await;
        let Writer {
            writer,
            frame,
            tx_window,
            failed,
        } = &mut *state;
        if *failed || self.stop_sending.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if !tx_window.allows_padding() {
            return Err(protocol_error("Cage Wire UDP padding eligibility exceeded"));
        }
        encode_padded_frame_with_bytes(frame, address, payload, padding)?;
        tx_window.record(true)?;
        *failed = true;
        writer.write_all(frame).await?;
        writer.flush().await?;
        *failed = false;
        Ok(())
    }

    fn encode_target<'a>(&self, target: &'a Target) -> io::Result<Option<TargetBlock<'a>>> {
        match &self.endpoints.fixed {
            Some(fixed) if target != fixed => {
                Err(protocol_error("Cage Wire UDP target address mismatch"))
            }
            Some(_) => Ok(None),
            None => {
                let address = TargetBlock::from_input(&target.host, target.port)?;
                Ok(Some(if self.endpoints.server.is_some() {
                    address.require_ip()?
                } else {
                    address
                }))
            }
        }
    }
}

enum RxStage {
    Header,
    Payload {
        target: Target,
        pad_remaining: usize,
    },
    Padding {
        target: Target,
        pad_remaining: usize,
    },
}

struct Reader {
    reader: ReadHalf<BoxStream>,
    header: [u8; MAX_TARGET_BLOCK_LEN + 6],
    header_read: usize,
    data: Vec<u8>,
    data_read: usize,
    stage: RxStage,
    rx_window: DatagramWindow,
    failed: bool,
}

impl Reader {
    // All partial progress lives with the stream, so select can cancel any read.
    async fn read_header(&mut self, end: usize) -> io::Result<()> {
        while self.header_read < end {
            let n = self
                .reader
                .read(&mut self.header[self.header_read..end])
                .await?;
            if n == 0 {
                if self.header_read == 0 {
                    // Only a clean read at a frame boundary is a half-close.
                    return Ok(());
                }
                return Err(protocol_error("truncated UDP frame header"));
            }
            self.header_read += n;
        }
        Ok(())
    }

    async fn recv(&mut self, endpoints: &Endpoints) -> io::Result<Option<(Target, Vec<u8>)>> {
        loop {
            match &mut self.stage {
                RxStage::Header => {
                    self.read_header(2).await?;
                    if self.header_read == 0 {
                        return Ok(None);
                    }
                    let first = u16::from_be_bytes([self.header[0], self.header[1]]);
                    let (padded, pad_len, ordinary_offset) = if first == PADDED_SENTINEL {
                        if !self.rx_window.allows_padding() {
                            return Err(protocol_error(
                                "Cage Wire UDP padding eligibility exceeded",
                            ));
                        }
                        self.read_header(4).await?;
                        let pad_len =
                            usize::from(u16::from_be_bytes([self.header[2], self.header[3]]));
                        if !(MIN_UDP_PAD_LEN..=MAX_UDP_PAD_LEN).contains(&pad_len) {
                            return Err(protocol_error("Cage Wire UDP padding length out of range"));
                        }
                        self.read_header(6).await?;
                        (true, pad_len, 4)
                    } else {
                        (false, 0, 0)
                    };
                    let len =
                        datagram_payload_len(&self.header[ordinary_offset..ordinary_offset + 2])?;
                    if padded && len > MAX_PADDED_DATAGRAM {
                        return Err(protocol_error(
                            "Cage Wire padded UDP payload exceeds limit",
                        ));
                    }
                    let target_offset = ordinary_offset + 2;
                    let target = match &endpoints.fixed {
                        Some(target) => target.clone(),
                        None => {
                            self.read_header(target_offset + 2).await?;
                            let size = target_len(
                                &self.header[target_offset..target_offset + 2],
                                endpoints.server.is_some(),
                            )?
                            .ok_or_else(|| protocol_error("truncated UDP target"))?;
                            self.read_header(target_offset + size).await?;
                            let (host, port) = TargetBlock::decode(
                                &self.header[target_offset..target_offset + size],
                            )?
                            .into_parts();
                            Target { host, port }
                        }
                    };
                    self.rx_window.record(padded)?;
                    self.header_read = 0;
                    self.data.resize(len, 0);
                    self.data_read = 0;
                    self.stage = RxStage::Payload {
                        target,
                        pad_remaining: pad_len,
                    };
                }
                RxStage::Payload { .. } => {
                    while self.data_read < self.data.len() {
                        let n = self.reader.read(&mut self.data[self.data_read..]).await?;
                        if n == 0 {
                            return Err(protocol_error("truncated UDP payload"));
                        }
                        self.data_read += n;
                    }
                    let RxStage::Payload {
                        target,
                        pad_remaining,
                    } = std::mem::replace(&mut self.stage, RxStage::Header)
                    else {
                        unreachable!();
                    };
                    if pad_remaining == 0 {
                        self.data_read = 0;
                        return Ok(Some((target, std::mem::take(&mut self.data))));
                    }
                    self.stage = RxStage::Padding {
                        target,
                        pad_remaining,
                    };
                }
                RxStage::Padding { pad_remaining, .. } => {
                    let mut scratch = [0u8; 2048];
                    while *pad_remaining > 0 {
                        let want = (*pad_remaining).min(scratch.len());
                        let n = self.reader.read(&mut scratch[..want]).await?;
                        if n == 0 {
                            return Err(protocol_error("truncated UDP padding"));
                        }
                        *pad_remaining -= n;
                    }
                    let RxStage::Padding { target, .. } =
                        std::mem::replace(&mut self.stage, RxStage::Header)
                    else {
                        unreachable!();
                    };
                    self.data_read = 0;
                    return Ok(Some((target, std::mem::take(&mut self.data))));
                }
            }
        }
    }
}

struct Writer {
    writer: WriteHalf<BoxStream>,
    frame: Vec<u8>,
    tx_window: DatagramWindow,
    failed: bool,
}

impl Datagrams for Association {
    fn supports_half_close(&self) -> bool {
        true
    }
    fn shutdown_send(&self) -> Io<'_, ()> {
        Box::pin(async move {
            // Close admission before waiting for an in-flight frame to finish.
            self.stop_sending.store(true, Ordering::Release);
            let mut writer = self.writer.lock().await;
            writer.writer.shutdown().await
        })
    }
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if payload.len() > MAX_DATAGRAM {
                return Ok(());
            }
            let address = self.encode_target(target)?;
            let mut state = self.writer.lock().await;
            let Writer {
                writer,
                frame,
                tx_window,
                failed,
            } = &mut *state;
            if *failed || self.stop_sending.load(Ordering::Acquire) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            encode_frame(frame, address, payload);
            tx_window.record(false)?;
            *failed = true;
            writer.write_all(frame).await?;
            writer.flush().await?;
            *failed = false;
            Ok(())
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut reader = self.reader.lock().await;
            if reader.failed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            match reader.recv(&self.endpoints).await {
                Ok(Some(packet)) => Ok(packet),
                Ok(None) => {
                    // The server may still owe replies after client EOF. A client
                    // receiving server EOF must finish its upload and close TLS.
                    if self.endpoints.server.is_none() {
                        self.shutdown_send().await?;
                    }
                    reader.failed = true;
                    Err(io::ErrorKind::UnexpectedEof.into())
                }
                Err(error) => {
                    reader.failed = true;
                    self.stop_sending.store(true, Ordering::Release);
                    // The relay reserves UnexpectedEof for a clean half-close.
                    if error.kind() == io::ErrorKind::UnexpectedEof {
                        return Err(protocol_error("truncated UDP transport"));
                    }
                    Err(error)
                }
            }
        })
    }
}

impl inbound::DatagramIngress for Association {
    fn requires_bound_peer(&self) -> bool {
        true
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoints
            .server
            .as_ref()
            .map(|ctx| ctx.local)
            .ok_or_else(|| io::ErrorKind::Unsupported.into())
    }
    fn source_addr(&self) -> Option<SocketAddr> {
        self.endpoints.server.as_ref().map(|ctx| ctx.peer)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    #[tokio::test]
    async fn server_first_eof_stops_fixed_and_multi_client_uploads() {
        let target = Target {
            host: "127.0.0.1".into(),
            port: 53,
        };
        for multi in [false, true] {
            let (a, mut b) = tokio::io::duplex(32);
            let client = if multi {
                Association::client(Box::new(a))
            } else {
                Association::new(Box::new(a), target.clone())
            };
            b.shutdown().await.unwrap();
            assert_eq!(
                client.recv_from().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert_eq!(
                client.send_to(&target, b"late").await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            let mut buf = [0; 1];
            assert_eq!(
                timeout(Duration::from_secs(1), b.read(&mut buf))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
        }
    }

    #[tokio::test]
    async fn server_eof_finishes_an_in_flight_frame_but_not_a_queued_one() {
        let target = Target {
            host: "127.0.0.1".into(),
            port: 53,
        };
        let (a, mut b) = tokio::io::duplex(2);
        let client = Association::new(Box::new(a), target.clone());
        let mut first = client.send_to(&target, b"ab");
        let mut queued = client.send_to(&target, b"cd");
        let mut header = [0; 2];
        tokio::select! {
            r = &mut first => panic!("frame completed before payload could fit: {r:?}"),
            r = b.read_exact(&mut header) => r.unwrap(),
        };
        assert_eq!(header, [0, 2]);
        b.shutdown().await.unwrap();
        let mut received = Vec::new();
        let (late, eof, sent, drained) = timeout(Duration::from_secs(1), async {
            tokio::join!(biased; &mut queued, client.recv_from(), &mut first, b.read_to_end(&mut received))
        }).await.unwrap();
        assert_eq!(late.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(eof.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        sent.unwrap();
        drained.unwrap();
        assert_eq!(received, b"ab");
    }

    #[tokio::test]
    async fn multi_frames_preserve_address_boundaries_and_allow_a_final_reply() {
        let (a, b) = tokio::io::duplex(1024);
        let client = Association::client(Box::new(a));
        let addr = "127.0.0.1:1234".parse().unwrap();
        let server = Association::server(
            Box::new(b),
            inbound::DatagramContext {
                listen: addr,
                peer: addr,
                local: addr,
            },
            None,
        );
        let mut domain = Target {
            host: "NAS.".into(),
            port: 53,
        };
        let ip = Target {
            host: "::1".into(),
            port: 4321,
        };
        client.send_to(&domain, &vec![0; 65_510]).await.unwrap();
        client.send_to(&domain, &[]).await.unwrap();
        client.send_to(&ip, b"question").await.unwrap();
        client.shutdown_send().await.unwrap();
        domain.host = "nas".into();
        assert_eq!(server.recv_from().await.unwrap(), (domain.clone(), vec![]));
        assert_eq!(
            server.recv_from().await.unwrap(),
            (ip.clone(), b"question".to_vec())
        );
        assert_eq!(
            server.recv_from().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert!(server.send_to(&domain, b"invalid source").await.is_err());
        server.send_to(&ip, &vec![0; 65_527]).await.unwrap();
        server.send_to(&ip, b"reply").await.unwrap();
        assert_eq!(client.recv_from().await.unwrap(), (ip, b"reply".to_vec()));
    }

    #[tokio::test]
    async fn fragmented_multi_source_and_invalid_domain_reply() {
        let (a, mut b) = tokio::io::duplex(32);
        let client = Association::client(Box::new(a));
        b.write_all(&[0, 1, 1, 127, 0]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(5), client.recv_from())
                .await
                .is_err()
        );
        b.write_all(&[0, 1, 0, 53, 42, 0, 0, 2, 1, b'a', 0, 53])
            .await
            .unwrap();
        assert_eq!(
            client.recv_from().await.unwrap(),
            (
                Target {
                    host: "127.0.0.1".into(),
                    port: 53
                },
                vec![42]
            )
        );
        assert_eq!(
            client.recv_from().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn receive_cancellation_preserves_header_and_payload_progress() {
        let (stream, mut raw) = tokio::io::duplex(16);
        let target = Target {
            host: "127.0.0.1".into(),
            port: 9,
        };
        let association = Association::new(Box::new(stream), target.clone());
        raw.write_all(&[0]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(5), association.recv_from())
                .await
                .is_err()
        );
        raw.write_all(&[3, 1, 2]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(5), association.recv_from())
                .await
                .is_err()
        );
        raw.write_all(&[3, 0, 0]).await.unwrap();
        assert_eq!(
            association.recv_from().await.unwrap(),
            (target.clone(), vec![1, 2, 3])
        );
        assert_eq!(association.recv_from().await.unwrap(), (target, vec![]));
        raw.write_u16(65_508).await.unwrap();
        assert_eq!(
            association.recv_from().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    fn server_ctx() -> inbound::DatagramContext {
        let addr = "127.0.0.1:1234".parse().unwrap();
        inbound::DatagramContext {
            listen: addr,
            peer: addr,
            local: addr,
        }
    }

    #[tokio::test]
    async fn padded_fixed_and_multi_bidirectional_interleaved_empty_and_max_limits() {
        let t1 = Target {
            host: "1.1.1.1".into(),
            port: 53,
        };
        let t2 = Target {
            host: "::1".into(),
            port: 443,
        };
        let domain_host = [63, 63, 63, 61].map(|n| "a".repeat(n)).join(".");
        let max_domain = Target {
            host: domain_host,
            port: 5353,
        };

        for multi in [false, true] {
            let (a, b) = tokio::io::duplex(256 * 1024);
            let client = if multi {
                Association::client(Box::new(a))
            } else {
                Association::new(Box::new(a), t1.clone())
            };
            let server = Association::server(
                Box::new(b),
                server_ctx(),
                (!multi).then(|| t1.clone()),
            );

            // Oversize external datagram dropped before framing must NOT consume padding window.
            client.send_to(&t1, &vec![0x5a; MAX_DATAGRAM + 1]).await.unwrap();

            // Uplink packets 1..=8: interleaved ordinary, padded, empty, target switches, and max legal padded size.
            let max_padded_payload = vec![0x3c; MAX_PADDED_DATAGRAM];
            let max_padding = vec![0xa5; MAX_UDP_PAD_LEN];
            let uplink_plan: Vec<(Target, Vec<u8>, Option<Vec<u8>>)> = if multi {
                vec![
                    (t1.clone(), vec![], Some(vec![0xaa, 0xbb])),                   // #1 padded empty
                    (t2.clone(), b"ord-2".to_vec(), None),                          // #2 ordinary (different target)
                    (max_domain.clone(), max_padded_payload.clone(), Some(max_padding.clone())), // #3 max multi padded (18,695 B)
                    (t1.clone(), vec![], None),                                     // #4 ordinary empty
                    (t2.clone(), b"pad-5".to_vec(), Some(vec![0x01])),              // #5 min pad (1 B)
                    (t1.clone(), b"ord-6".to_vec(), None),                          // #6 ordinary
                    (max_domain.clone(), b"ord-7".to_vec(), None),                  // #7 ordinary
                    (t2.clone(), b"pad-8-edge".to_vec(), Some(vec![0xde, 0xad, 0xbe, 0xef])), // #8 padded (last legal!)
                ]
            } else {
                vec![
                    (t1.clone(), vec![], Some(vec![0xaa, 0xbb])),                   // #1 padded empty
                    (t1.clone(), b"ord-2".to_vec(), None),                          // #2 ordinary
                    (t1.clone(), max_padded_payload.clone(), Some(max_padding.clone())), // #3 max fixed padded (18,438 B)
                    (t1.clone(), vec![], None),                                     // #4 ordinary empty
                    (t1.clone(), b"pad-5".to_vec(), Some(vec![0x01])),              // #5 min pad (1 B)
                    (t1.clone(), b"ord-6".to_vec(), None),                          // #6 ordinary
                    (t1.clone(), b"ord-7".to_vec(), None),                          // #7 ordinary
                    (t1.clone(), b"pad-8-edge".to_vec(), Some(vec![0xde, 0xad, 0xbe, 0xef])), // #8 padded (last legal!)
                ]
            };

            let send_up = async {
                for (dst, payload, pad) in &uplink_plan {
                    match pad {
                        Some(pad) => client.send_padded_with_bytes(dst, payload, pad).await.unwrap(),
                        None => client.send_to(dst, payload).await.unwrap(),
                    }
                }
                // #9 padded MUST be rejected by sender window without corrupting stream.
                assert_eq!(
                    client.send_padded_to(&t1, b"bad-9", 1).await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                // #9 ordinary max-size datagram (65,507 B) MUST still succeed.
                client.send_to(&t1, &vec![0x77; MAX_DATAGRAM]).await.unwrap();
            };
            let recv_up = async {
                for (expected_dst, expected_payload, _) in &uplink_plan {
                    assert_eq!(
                        server.recv_from().await.unwrap(),
                        (expected_dst.clone(), expected_payload.clone())
                    );
                }
                assert_eq!(
                    server.recv_from().await.unwrap(),
                    (t1.clone(), vec![0x77; MAX_DATAGRAM])
                );
            };
            tokio::join!(send_up, recv_up);

            // Downlink counter is independent of uplink (uplink already sent 9 packets, downlink still gets full 8!).
            let down_t = if multi { &t2 } else { &t1 };
            let downlink_plan: Vec<(Target, Vec<u8>, Option<Vec<u8>>)> = vec![
                (down_t.clone(), max_padded_payload.clone(), Some(max_padding.clone())), // #1 max downlink padded (IPv6 18,457 B / fixed 18,438 B)
                (t1.clone(), b"d-2".to_vec(), None),
                (down_t.clone(), vec![], Some(vec![0x55])),
                (t1.clone(), vec![], None),
                (down_t.clone(), b"d-5".to_vec(), Some(vec![0x11; 17])),
                (t1.clone(), b"d-6".to_vec(), None),
                (down_t.clone(), b"d-7".to_vec(), None),
                (t1.clone(), b"d-8-edge".to_vec(), Some(vec![0xfe; 8])), // #8 padded legal
            ];
            let send_down = async {
                for (src, payload, pad) in &downlink_plan {
                    match pad {
                        Some(pad) => server.send_padded_with_bytes(src, payload, pad).await.unwrap(),
                        None => server.send_to(src, payload).await.unwrap(),
                    }
                }
                assert_eq!(
                    server.send_padded_to(&t1, b"bad-d9", 1).await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                server.send_to(&t1, b"d-9-ord").await.unwrap();
                server.shutdown_send().await.unwrap();
            };
            let recv_down = async {
                for (expected_src, expected_payload, _) in &downlink_plan {
                    assert_eq!(
                        client.recv_from().await.unwrap(),
                        (expected_src.clone(), expected_payload.clone())
                    );
                }
                assert_eq!(
                    client.recv_from().await.unwrap(),
                    (t1.clone(), b"d-9-ord".to_vec())
                );
                assert_eq!(
                    client.recv_from().await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
            };
            tokio::join!(send_down, recv_down);
        }
    }

    #[tokio::test]
    async fn padded_udp_rejects_9th_invalid_sentinels_lengths_nesting_domain_and_truncations() {
        let fixed_target = Target {
            host: "1.1.1.1".into(),
            port: 53,
        };
        let ip_block = || TargetBlock::from_input("1.1.1.1", 53).unwrap();
        let dom_block = || TargetBlock::from_input("nas", 53).unwrap();

        // 1. 9th padded frame rejected on receive (both fixed & multi, both client & server)
        for (multi, is_server) in [(false, true), (true, true), (false, false), (true, false)] {
            let (stream, mut raw) = tokio::io::duplex(4096);
            let assoc = match (is_server, multi) {
                (true, false) => Association::server(Box::new(stream), server_ctx(), Some(fixed_target.clone())),
                (true, true) => Association::server(Box::new(stream), server_ctx(), None),
                (false, false) => Association::new(Box::new(stream), fixed_target.clone()),
                (false, true) => Association::client(Box::new(stream)),
            };
            let mut wire = Vec::new();
            let mut frame = Vec::new();
            for i in 0..8u8 {
                let addr = multi.then(ip_block);
                if i % 2 == 0 {
                    encode_padded_frame_with_bytes(&mut frame, addr, &[i], &[0xaa; 3]).unwrap();
                } else {
                    encode_frame(&mut frame, addr, &[i]);
                }
                wire.extend_from_slice(&frame);
            }
            // Append illegal 9th padded frame.
            encode_padded_frame_with_bytes(&mut frame, multi.then(ip_block), &[8], &[0xbb]).unwrap();
            wire.extend_from_slice(&frame);
            raw.write_all(&wire).await.unwrap();
            for i in 0..8u8 {
                assert_eq!(assoc.recv_from().await.unwrap(), (fixed_target.clone(), vec![i]));
            }
            assert_eq!(
                assoc.recv_from().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }

        // 2. Illegal sentinels (0xFFE4..=0xFFFD, 0xFFFF), pad_len == 0, pad_len == 2049,
        //    dgram_len == 16385, dgram_len == 65507 inside padded, nested 0xFFFE,
        //    and downlink domain inside multi padded frame.
        let mut invalid_fixed: Vec<(&str, Vec<u8>)> = vec![
            ("sentinel 0xFFE4", vec![0xff, 0xe4, 0, 1, 0, 0]),
            ("sentinel 0xFFEC", vec![0xff, 0xec, 0, 1, 0, 0]),
            ("sentinel 0xFFFD", vec![0xff, 0xfd, 0, 1, 0, 0]),
            ("sentinel 0xFFFF", vec![0xff, 0xff, 0, 1, 0, 0]),
            ("pad_len 0", vec![0xff, 0xfe, 0x00, 0x00, 0x00, 0x01, 0x42]),
            ("pad_len 2049", vec![0xff, 0xfe, 0x08, 0x01, 0x00, 0x00]),
            ("dgram_len 16385", vec![0xff, 0xfe, 0x00, 0x01, 0x40, 0x01]),
            ("dgram_len 65507 in padded", vec![0xff, 0xfe, 0x00, 0x01, 0xff, 0xe3]),
            ("nested 0xFFFE", vec![0xff, 0xfe, 0x00, 0x02, 0xff, 0xfe, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]),
        ];
        for (label, bytes) in invalid_fixed.drain(..) {
            let assoc = Association::new(Box::new(std::io::Cursor::new(bytes)), fixed_target.clone());
            assert_eq!(
                assoc.recv_from().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "fixed case failed: {label}"
            );
        }

        // Downlink multi-target padded frame carrying domain TargetBlock MUST fail.
        let mut dom_padded = Vec::new();
        encode_padded_frame_with_bytes(&mut dom_padded, Some(dom_block()), b"hi", &[0xaa; 2]).unwrap();
        let client_multi = Association::client(Box::new(std::io::Cursor::new(dom_padded.clone())));
        assert_eq!(
            client_multi.recv_from().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // Same frame is legal on uplink (server receiving from client).
        let server_multi = Association::server(Box::new(std::io::Cursor::new(dom_padded)), server_ctx(), None);
        assert_eq!(
            server_multi.recv_from().await.unwrap(),
            (Target { host: "nas".into(), port: 53 }, b"hi".to_vec())
        );

        // 3. Truncation at EVERY byte offset 1..frame.len() (including inside trailing padding!)
        //    must return InvalidData and never deliver payload.
        let mut fixed_padded = Vec::new();
        encode_padded_frame_with_bytes(&mut fixed_padded, None, b"abc", &[0xaa, 0xbb, 0xcc, 0xdd]).unwrap();
        assert_eq!(fixed_padded.len(), 13);
        for cut in 1..fixed_padded.len() {
            let assoc = Association::new(
                Box::new(std::io::Cursor::new(fixed_padded[..cut].to_vec())),
                fixed_target.clone(),
            );
            assert_eq!(
                assoc.recv_from().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "fixed truncation at cut={cut}"
            );
        }

        let mut multi_padded = Vec::new();
        encode_padded_frame_with_bytes(&mut multi_padded, Some(ip_block()), b"xy", &[0x11, 0x22, 0x33]).unwrap();
        assert_eq!(multi_padded.len(), 18);
        for cut in 1..multi_padded.len() {
            let assoc = Association::client(Box::new(std::io::Cursor::new(multi_padded[..cut].to_vec())));
            assert_eq!(
                assoc.recv_from().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "multi truncation at cut={cut}"
            );
        }

        // 4. Cancellation safety at EVERY single byte boundary (header, target, payload, AND trailing padding).
        let (stream, mut raw) = tokio::io::duplex(64);
        let assoc = Association::client(Box::new(stream));
        for &byte in &multi_padded[..multi_padded.len() - 1] {
            raw.write_all(&[byte]).await.unwrap();
            assert!(
                timeout(Duration::from_millis(3), assoc.recv_from())
                    .await
                    .is_err()
            );
        }
        raw.write_all(&multi_padded[multi_padded.len() - 1..]).await.unwrap();
        assert_eq!(
            assoc.recv_from().await.unwrap(),
            (fixed_target, b"xy".to_vec())
        );
    }

    #[test]
    fn ordinary_udp_frames_are_byte_for_byte_unchanged_and_initial_fixed_separates_padding() {
        let mut out = Vec::new();
        encode_frame(&mut out, None, &[0xab, 0xcd]);
        assert_eq!(out, [0x00, 0x02, 0xab, 0xcd]);
        let ip = TargetBlock::from_input("1.1.1.1", 53).unwrap();
        encode_frame(&mut out, Some(ip), &[0xab, 0xcd]);
        assert_eq!(out, [0x00, 0x02, 1, 1, 1, 1, 1, 0, 53, 0xab, 0xcd]);

        // initial_fixed_datagram returns payload slice distinct from frame_end for padded frames.
        let mut padded = Vec::new();
        encode_padded_frame_with_bytes(&mut padded, None, &[0xab, 0xcd], &[0xee; 4]).unwrap();
        assert_eq!(padded, [0xff, 0xfe, 0x00, 0x04, 0x00, 0x02, 0xab, 0xcd, 0xee, 0xee, 0xee, 0xee]);
        for cut in 0..padded.len() {
            assert_eq!(initial_fixed_datagram(&padded[..cut]).unwrap(), None);
        }
        let parsed = initial_fixed_datagram(&padded).unwrap().unwrap();
        assert_eq!(parsed.payload, 6..8);
        assert_eq!(parsed.frame_end, 12);
        assert_eq!(&padded[parsed.payload], &[0xab, 0xcd]);
    }
}
