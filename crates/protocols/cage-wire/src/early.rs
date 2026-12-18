//! Cold OPEN and the bounded, authenticated uplink ending at AEAD_END or a direction-specific half-close.
use super::{flow::PaddingRx, wire::*};
use outbound::BoxStream;
use ring::aead::{Aad, LessSafeKey, Nonce};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

pub(crate) use cage_proto::flow::MAX_PRE_OPEN_UNITS as MAX_UNITS;
pub(crate) const FIN_LEN: usize = 4;
pub(crate) const DRAIN_LIMIT: usize = EARLY_BUDGET + FIN_LEN + (MAX_UNITS + 1) * 18;

pub(crate) fn upload_limit(mode: Mode) -> usize {
    upload_limit_opt(Some(mode))
}

pub(crate) fn upload_limit_opt(mode: Option<Mode>) -> usize {
    EARLY_BUDGET + if mode == Some(Mode::TcpChunked) { FIN_LEN } else { 0 }
}

// The service may pre-read ordinary blocks after AEAD_END or on a warm
// carrier. Walk at most 16 headers, never treating a DATA suffix as FIN.
pub(crate) fn validate_chunked_prefix(mut bytes: &[u8]) -> io::Result<()> {
    let mut left = EARLY_BUDGET;
    let mut units = 0;
    let mut padding = PaddingRx::default();
    while !bytes.is_empty() {
        if left < 5 || units == MAX_UNITS {
            return if control(FIN, 0, &[]).starts_with(bytes) {
                Ok(())
            } else {
                Err(invalid("Cage Wire pre-dial FIN reserve"))
            };
        }
        let Some(header) = bytes.first_chunk::<4>() else {
            return Ok(());
        };
        let size = match Block::decode(*header)? {
            Block::Data(n) => {
                padding.ordinary();
                4 + n
            }
            Block::Padded { data, pad } => {
                padding.accept(data)?;
                4 + data + pad
            }
            Block::Control {
                opcode: FIN,
                flags: 0,
                len: 0,
            } if bytes.len() == FIN_LEN => return Ok(()),
            _ => return Err(invalid("Cage Wire pre-dial control")),
        };
        left = left
            .checked_sub(size)
            .ok_or_else(|| invalid("Cage Wire pre-dial block too large"))?;
        units += 1;
        let Some(rest) = bytes.get(size..) else {
            return Ok(());
        };
        bytes = rest;
    }
    Ok(())
}

// Enforce the 16-datagram, 64 KiB, and 8-datagram padding-eligibility caps on
// warm carriers and post-AEAD_END streaming prefixes, including empty frames
// (`00 00`) and Wire padded frames (`ff fe ...`).
pub(crate) fn validate_udp_prefix(mut bytes: &[u8], multi: bool) -> io::Result<()> {
    use cage_proto::target::{MIN_TARGET_BLOCK_LEN, TargetBlock};

    let mut left = EARLY_BUDGET;
    let mut units = 0;
    let mut window = super::udp::DatagramWindow::default();
    let min_target = if multi { MIN_TARGET_BLOCK_LEN } else { 0 };
    let over_budget = || invalid("Cage Wire pre-dial UDP datagram exceeds budget");
    while !bytes.is_empty() {
        if units == MAX_UNITS {
            return Err(invalid("Cage Wire pre-dial UDP unit limit"));
        }
        if left < 2 + min_target {
            return Err(over_budget());
        }
        let Some(first_bytes) = bytes.first_chunk::<2>() else {
            return Ok(());
        };
        let first = u16::from_be_bytes(*first_bytes);
        let (padded, pad_len, ordinary_offset) = if first == super::udp::PADDED_SENTINEL {
            if !window.allows_padding() {
                return Err(invalid("Cage Wire UDP padding eligibility exceeded"));
            }
            if left < 6 + min_target + super::udp::MIN_UDP_PAD_LEN {
                return Err(over_budget());
            }
            let Some(pad_bytes) = bytes.get(2..4) else {
                return Ok(());
            };
            let pad_len = usize::from(u16::from_be_bytes([pad_bytes[0], pad_bytes[1]]));
            if !(super::udp::MIN_UDP_PAD_LEN..=super::udp::MAX_UDP_PAD_LEN).contains(&pad_len) {
                return Err(invalid("Cage Wire UDP padding length out of range"));
            }
            if left < 6 + min_target + pad_len {
                return Err(over_budget());
            }
            (true, pad_len, 4)
        } else {
            (false, 0, 0)
        };
        let Some(ordinary) = bytes.get(ordinary_offset..) else {
            return Ok(());
        };
        let Some(rest) = ordinary.get(2..) else {
            return Ok(());
        };
        let payload = cage_proto::flow::datagram_payload_len(ordinary)?;
        if padded && payload > super::udp::MAX_PADDED_DATAGRAM {
            return Err(invalid("Cage Wire padded UDP payload exceeds limit"));
        }
        if ordinary_offset + 2 + min_target + payload + pad_len > left {
            return Err(over_budget());
        }
        let target_len = if multi {
            let Some(len) = super::udp::target_len(rest, true)? else {
                return Ok(());
            };
            len
        } else {
            0
        };
        let size = ordinary_offset + 2 + target_len + payload + pad_len;
        left = left.checked_sub(size).ok_or_else(over_budget)?;
        if multi {
            let Some(target) = rest.get(..target_len) else {
                return Ok(());
            };
            TargetBlock::decode(target)?;
        }
        window.record(padded)?;
        units += 1;
        let Some(tail) = bytes.get(size..) else {
            return Ok(());
        };
        bytes = tail;
    }
    Ok(())
}

pub(crate) struct Records {
    key: LessSafeKey,
    aad: [u8; 78],
    seq: u64,
    bytes_left: usize,
    ended: bool,
}

impl Records {
    pub(crate) fn new(key: LessSafeKey, context: &Key, auth: &[u8; AUTH_LEN]) -> Self {
        let mut aad = [0; 78];
        aad[..32].copy_from_slice(context);
        aad[32..68].copy_from_slice(auth);
        Self {
            key,
            aad,
            seq: 0,
            bytes_left: EARLY_BUDGET,
            ended: false,
        }
    }

    pub(crate) fn full(&self) -> bool {
        self.seq > MAX_UNITS as u64
    }

    fn check_len(&self, len: usize, allow_fin: bool) -> io::Result<()> {
        let valid = if self.seq == 0 {
            (OPEN_RECORD_MIN..=OPEN_RECORD_MAX).contains(&len)
        } else if self.full() {
            len == 0 || (allow_fin && len == FIN_LEN)
        } else {
            let reserve = if allow_fin { FIN_LEN } else { 0 };
            len <= self.bytes_left + reserve
        };
        if self.ended || len > MAX_INIT_DATA_LEN || !valid {
            return Err(invalid("Cage Wire early record length or sequence"));
        }
        Ok(())
    }

    fn advance(&mut self, len: usize, allow_fin: bool) -> io::Result<Nonce> {
        self.check_len(len, allow_fin)?;
        let seq = self.seq.to_be_bytes();
        self.aad[68..76].copy_from_slice(&seq);
        self.aad[76..].copy_from_slice(&(len as u16).to_be_bytes());
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&seq);
        if self.seq != 0 {
            self.bytes_left = self.bytes_left.saturating_sub(len);
        }
        self.ended = len == 0;
        self.seq += 1;
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    pub(crate) fn seal(&mut self, body: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.seal_record(body, out, false)
    }

    pub(crate) fn seal_fin(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.seal_record(&control(FIN, 0, &[]), out, true)
    }

    fn seal_record(&mut self, body: &[u8], out: &mut Vec<u8>, fin: bool) -> io::Result<()> {
        let nonce = self.advance(body.len(), fin)?;
        self.ended |= fin;
        out.reserve(18 + body.len());
        out.extend_from_slice(&self.aad[76..]);
        let start = out.len();
        out.extend_from_slice(body);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&self.aad), &mut out[start..])
            .map_err(|_| invalid("Cage Wire early record encryption"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    pub(crate) fn open(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
        self.open_record(buf, false)
    }

    fn open_record(&mut self, buf: &mut Vec<u8>, allow_fin: bool) -> io::Result<()> {
        let len = buf
            .len()
            .checked_sub(16)
            .ok_or_else(|| invalid("truncated early tag"))?;
        let nonce = self.advance(len, allow_fin)?;
        self.key
            .open_in_place(nonce, Aad::from(&self.aad), buf)
            .map_err(|_| invalid("Cage Wire early record authentication"))?;
        buf.truncate(len);
        Ok(())
    }

    pub(crate) async fn read_parsed_open(&mut self, stream: &mut BoxStream) -> io::Result<ParsedOpen> {
        let len = usize::from(stream.read_u16().await?);
        self.check_len(len, false)?;
        let mut record = vec![0; len + 16];
        stream.read_exact(&mut record).await?;
        self.open(&mut record)?;
        ParsedOpen::decode_initial(&record)
    }
}

#[derive(Default)]
pub(crate) struct Budget {
    units: usize,
    padding: PaddingRx,
    udp_window: super::udp::DatagramWindow,
    fin: bool,
}

impl Budget {
    pub(crate) fn validate(&mut self, mode: Mode, mut bytes: &[u8]) -> io::Result<()> {
        if mode == Mode::Tcp {
            return Ok(());
        }
        while !bytes.is_empty() {
            if self.fin {
                return Err(invalid("payload after early FIN"));
            }
            let size = match mode {
                Mode::Tcp => unreachable!(),
                Mode::UdpFixed | Mode::UdpMulti => super::udp::frame_len_with_window(
                    bytes,
                    mode == Mode::UdpMulti,
                    &mut self.udp_window,
                )?,
                Mode::TcpChunked => {
                    let header = bytes
                        .first_chunk::<4>()
                        .ok_or_else(|| invalid("truncated early block"))?;
                    match Block::decode(*header)? {
                        Block::Data(n) => {
                            self.padding.ordinary();
                            4 + n
                        }
                        Block::Padded { data, pad } => {
                            self.padding.accept(data)?;
                            4 + data + pad
                        }
                        Block::Control {
                            opcode: FIN,
                            flags: 0,
                            len: 0,
                        } if bytes.len() == 4 => {
                            self.fin = true;
                            return Ok(());
                        }
                        _ => return Err(invalid("invalid early block")),
                    }
                }
            };
            self.units += 1;
            if self.units > MAX_UNITS {
                return Err(invalid("early payload unit limit"));
            }
            bytes = bytes
                .get(size..)
                .ok_or_else(|| invalid("early payload crosses record boundary"))?;
        }
        Ok(())
    }
}

// Read just one record at a time. Cancellation by the dial/relay handoff keeps
// both cursors and the original transport; no read can consume post-marker data.
struct Reader {
    wire_read: usize,
    stream: BoxStream,
    records: Option<Records>,
    mode: Mode,
    budget: Budget,
    length: [u8; 2],
    filled: usize,
    record: Vec<u8>,
    cursor: usize,
    available: usize,
    failed: bool,
}

pub(crate) fn wrap(stream: BoxStream, records: Records, mode: Mode) -> BoxStream {
    Box::new(Reader {
        wire_read: 0,
        stream,
        records: Some(records),
        mode,
        budget: Budget::default(),
        length: [0; 2],
        filled: 0,
        record: Vec::new(),
        cursor: 0,
        available: 0,
        failed: false,
    })
}

/// After refusal consume ciphertext directly, including any partial record.
/// Bytes still in the transport prefix count when actually drained.
pub(crate) fn rejection_input(
    mut stream: &mut dyn outbound::Stream,
    warm_remaining: usize,
) -> (&mut dyn outbound::Stream, usize) {
    if (&*stream as &dyn std::any::Any).is::<BoxStream>() {
        stream = &mut **(stream as &mut dyn std::any::Any).downcast_mut::<BoxStream>().unwrap();
    }
    if (&*stream as &dyn std::any::Any).is::<Reader>() {
        let reader = (stream as &mut dyn std::any::Any).downcast_mut::<Reader>().unwrap();
        return (&mut *reader.stream, DRAIN_LIMIT.saturating_sub(reader.wire_read));
    }
    (stream, warm_remaining)
}

fn reader(stream: &dyn outbound::Stream) -> Option<&Reader> {
    let mut stream = stream;
    while let Some(inner) = outbound::read_prefix_inner(stream) {
        stream = inner;
    }
    (stream as &dyn std::any::Any).downcast_ref::<Reader>()
}

pub(crate) fn protected(stream: &dyn outbound::Stream) -> bool {
    reader(stream).is_some_and(|r| r.records.is_some())
}

pub(crate) fn tcp_info(mut stream: &dyn outbound::Stream) -> Option<outbound::TcpTransportInfo> {
    if let Some(reader) = reader(stream) {
        stream = &*reader.stream;
    }
    transport::server::tcp_stream_info(stream)
}

pub(crate) fn unwrap_finished(stream: BoxStream) -> BoxStream {
    let (stream, mut prefix) = outbound::take_read_prefix(stream);
    if !(&*stream as &dyn std::any::Any)
        .downcast_ref::<Reader>()
        .is_some_and(|r| r.records.is_none() && r.available == 0 && !r.failed)
    {
        return outbound::with_read_prefix(stream, prefix);
    }
    let any: Box<dyn std::any::Any + Send> = stream;
    let inner = any.downcast::<Reader>().unwrap().stream;
    let (inner, tail) = outbound::take_read_prefix(inner);
    prefix.extend_from_slice(&tail);
    outbound::with_read_prefix(inner, prefix)
}

fn fill(stream: &mut BoxStream, cx: &mut Context<'_>, bytes: &mut [u8]) -> Poll<io::Result<usize>> {
    let mut buf = ReadBuf::new(bytes);
    ready!(Pin::new(stream).poll_read(cx, &mut buf))?;
    Poll::Ready(Ok(buf.filled().len()))
}

impl Reader {
    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let r = self;
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if r.cursor < r.available {
                let n = dst.remaining().min(r.available - r.cursor);
                dst.put_slice(&r.record[r.cursor..r.cursor + n]);
                r.cursor += n;
                if r.cursor == r.available {
                    r.cursor = 0;
                    r.available = 0;
                    r.record.clear();
                }
                return Poll::Ready(Ok(()));
            }
            let Some(records) = &mut r.records else {
                let before = dst.filled().len();
                let result = Pin::new(&mut r.stream).poll_read(cx, dst);
                r.wire_read = r.wire_read.saturating_add(dst.filled().len() - before);
                return result;
            };
            while r.filled < 2 {
                let n = ready!(fill(&mut r.stream, cx, &mut r.length[r.filled..]))?;
                if n == 0 {
                    // The TLS adapter reports a missing close_notify as an error.
                    // Only a clean close between records ends Raw/UDP early.
                    if r.filled != 0 || r.mode == Mode::TcpChunked {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    r.records = None;
                    return Poll::Ready(Ok(()));
                }
                r.wire_read += n;
                r.filled += n;
            }
            let len = usize::from(u16::from_be_bytes(r.length));
            // Reserve at most four bytes and one record for a final empty FIN.
            // A suffix resembling FIN inside DATA must never earn the reserve.
            let chunked = r.mode == Mode::TcpChunked;
            records.check_len(len, chunked)?;
            let needs_fin = len != 0 && (records.full() || len > records.bytes_left);
            r.record.resize(len + 16, 0);
            while r.filled < len + 18 {
                let n = ready!(fill(&mut r.stream, cx, &mut r.record[r.filled - 2..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                r.wire_read += n;
                r.filled += n;
            }
            records.open_record(&mut r.record, chunked)?;
            r.filled = 0;
            if len == 0 {
                r.records = None;
                r.record = Vec::new();
                continue;
            }
            r.budget.validate(r.mode, &r.record)?;
            if r.budget.fin {
                r.records = None;
            } else if needs_fin {
                return Poll::Ready(Err(invalid("only FIN may use the terminal reserve")));
            }
            r.available = len;
        }
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let r = self.get_mut();
        if r.failed {
            return Poll::Ready(Err(invalid("Cage Wire early record failed")));
        }
        let result = r.poll_read_inner(cx, dst);
        if matches!(result, Poll::Ready(Err(_))) {
            r.failed = true;
            r.record.clear();
        }
        result
    }
}

impl AsyncWrite for Reader {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn udp_prefix_accepts_rfc_9_1_2_and_fragmented_targets() {
        let rfc = [0, 2, 1, 1, 1, 1, 1, 0, 53, 0xab, 0xcd];
        assert_eq!(crate::udp::frame_len(&rfc, true).unwrap(), rfc.len());
        validate_udp_prefix(&rfc, true).unwrap();

        let mut frames = rfc.to_vec();
        frames.extend_from_slice(&[0, 0, 2, 3, b'n', b'a', b's', 0, 53]);
        frames.extend_from_slice(&[0, 1, 3]);
        frames.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        frames.extend_from_slice(&[0, 53, 42]);
        for end in 0..=frames.len() {
            validate_udp_prefix(&frames[..end], true).unwrap();
        }
        for invalid in [
            &[0xff, 0xe4][..],
            &[0, 0, 4],
            &[0, 0, 2, 0],
            &[0, 0, 2, 254],
            &[0, 0, 1, 1, 1, 1, 1, 0, 0],
        ] {
            assert!(validate_udp_prefix(invalid, true).is_err());
        }
    }

    #[test]
    fn udp_prefix_charges_declared_payload_and_target_before_completion() {
        let empty = [0, 0, 1, 1, 1, 1, 1, 0, 53];
        let mut frames = empty.repeat(MAX_UNITS);
        validate_udp_prefix(&frames, true).unwrap();
        frames.push(0);
        assert!(validate_udp_prefix(&frames, true).is_err());

        let mut frames = empty.to_vec();
        frames[..2].copy_from_slice(&(crate::udp::MAX_DATAGRAM as u16).to_be_bytes());
        frames.resize(empty.len() + crate::udp::MAX_DATAGRAM, 0);
        let remaining = EARLY_BUDGET - frames.len() - empty.len();
        let offset = frames.len();
        frames.extend_from_slice(&[0, remaining as u8, 1]);
        validate_udp_prefix(&frames, true).unwrap();
        frames[offset + 1] += 1;
        assert!(validate_udp_prefix(&frames, true).is_err());
    }

    fn pair() -> (Records, Records) {
        let ctx = context("test", &[2; 32]);
        let proof = AuthProof::new(
            &[7; 16],
            &user_key(&[7; 16], &[9; 32]),
            &[2; 32],
            &ctx,
            AuthMode::Inline,
            0,
        )
        .unwrap();
        let mut tx = proof.records(&ctx);
        let mut rx = proof.records(&ctx);
        let mut record = Vec::new();
        tx.seal(&[0; OPEN_RECORD_MIN], &mut record).unwrap();
        rx.open(&mut record.split_off(2)).unwrap();
        (tx, rx)
    }

    #[tokio::test]
    async fn split_tags_and_coalesced_plaintext_preserve_the_switch_boundary() {
        let (mut tx, rx) = pair();
        let mut wire = Vec::new();
        tx.seal(b"hello", &mut wire).unwrap();
        tx.seal(b"world", &mut wire).unwrap();
        tx.seal(&[], &mut wire).unwrap();
        wire.extend_from_slice(b"tail");
        for size in [1, 2, 7, 512] {
            let (mut peer, stream) = tokio::io::duplex(size);
            let mut reader = wrap(Box::new(stream), rx_for_test(), Mode::Tcp);
            let ((), bytes) = tokio::join!(
                async {
                    peer.write_all(&wire).await.unwrap();
                    peer.shutdown().await.unwrap();
                },
                async {
                    let mut out = Vec::new();
                    reader.read_to_end(&mut out).await.unwrap();
                    out
                }
            );
            assert_eq!(bytes, b"helloworldtail");
        }
        wire[22] ^= 1;
        let mut reader = wrap(Box::new(std::io::Cursor::new(wire)), rx, Mode::Tcp);
        let mut out = Vec::new();
        assert_eq!(
            reader.read_to_end(&mut out).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(out.is_empty());
    }

    fn rx_for_test() -> Records {
        pair().1
    }

    #[tokio::test]
    async fn protected_fin_is_delivered_without_waiting_for_a_switch() {
        let (mut tx, rx) = pair();
        let fin = control(FIN, 0, &[]);
        let mut wire = Vec::new();
        tx.seal_fin(&mut wire).unwrap();
        assert!(tx.seal(&[], &mut wire).is_err());
        for cut in 0..wire.len() {
            let mut reader = wrap(
                Box::new(std::io::Cursor::new(wire[..cut].to_vec())),
                rx_for_test(),
                Mode::TcpChunked,
            );
            let mut out = Vec::new();
            assert_eq!(
                reader.read_to_end(&mut out).await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert!(out.is_empty());
        }
        let (mut peer, stream) = tokio::io::duplex(128);
        let mut reader = wrap(Box::new(stream), rx, Mode::TcpChunked);
        peer.write_all(&wire).await.unwrap();
        let mut buf = [0; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            reader.read_exact(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..], &fin);
        assert!(!protected(&*reader));
    }

    #[tokio::test]
    async fn full_upload_has_room_for_exactly_one_terminal_fin() {
        let mut block = vec![0x61; 4096];
        block[..4].copy_from_slice(&4092u32.to_be_bytes());
        let mut wire = Vec::new();
        let (mut tx, rx) = pair();
        for _ in 0..MAX_UNITS {
            tx.seal(&block, &mut wire).unwrap();
        }
        tx.seal_fin(&mut wire).unwrap();
        assert_eq!(wire.len(), DRAIN_LIMIT);
        let mut out = Vec::new();
        wrap(Box::new(std::io::Cursor::new(wire)), rx, Mode::TcpChunked)
            .read_to_end(&mut out)
            .await
            .unwrap();
        assert_eq!(out.len(), EARLY_BUDGET + FIN_LEN);
        for end in EARLY_BUDGET..=out.len() {
            validate_chunked_prefix(&out[..end]).unwrap();
        }
        out[EARLY_BUDGET] = 0;
        assert!(validate_chunked_prefix(&out).is_err());
        // A forged DATA length cannot claim the spare FIN bytes.
        for valid in [true, false] {
            let (mut tx, rx) = pair();
            let mut wire = Vec::new();
            let mut data = vec![0x55; EARLY_BUDGET - 8];
            data[..4].copy_from_slice(&((EARLY_BUDGET - 12) as u32).to_be_bytes());
            tx.seal(&data, &mut wire).unwrap();
            let mut last = vec![0, 0, 0, 4, 1, 2, 3, 4];
            last.extend(control(FIN, 0, &[]));
            if !valid {
                last[3] = 8;
            }
            tx.seal_record(&last, &mut wire, true).unwrap();
            let mut received = Vec::new();
            let result = wrap(Box::new(std::io::Cursor::new(wire)), rx, Mode::TcpChunked)
                .read_to_end(&mut received)
                .await;
            assert_eq!(result.is_ok(), valid);
            assert_eq!(
                received.len(),
                if valid {
                    EARLY_BUDGET + FIN_LEN
                } else {
                    data.len()
                }
            );
        }
    }

    #[tokio::test]
    async fn raw_and_udp_only_accept_authenticated_eof_between_records() {
        use crate::tests::tls_pair;
        for (mode, data) in [
            (Mode::Tcp, b"hello".as_slice()),
            (Mode::UdpFixed, &[0, 1, 42][..]),
            (Mode::UdpMulti, &[0, 1, 1, 127, 0, 0, 1, 0, 53, 42][..]),
        ] {
            for clean in [true, false] {
                let (server, client) = tls_pair(b"http/1.1");
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let tcp = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                let (mut socket, session) = tokio::try_join!(
                    client.connect("localhost".try_into().unwrap(), tcp),
                    server.accept(Box::new(listener.accept().await.unwrap().0)),
                )
                .unwrap();
                let (mut tx, rx) = pair();
                let mut reader = wrap(session.into_stream(), rx, mode);
                let mut wire = Vec::new();
                tx.seal(data, &mut wire).unwrap();
                socket.write_all(&wire).await.unwrap();
                socket.flush().await.unwrap();
                if clean {
                    socket.shutdown().await.unwrap();
                } else {
                    socket.get_mut().0.shutdown().await.unwrap();
                }
                let mut received = Vec::new();
                let result = reader.read_to_end(&mut received).await;
                assert_eq!(received, data);
                if clean {
                    result.unwrap();
                    reader.write_all(b"reply").await.unwrap();
                    reader.shutdown().await.unwrap();
                    let mut reply = Vec::new();
                    socket.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply, b"reply");
                } else {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                }
            }
            let (mut tx, _) = pair();
            let mut frame = Vec::new();
            tx.seal(data, &mut frame).unwrap();
            for cut in 1..frame.len() {
                let mut reader = wrap(
                    Box::new(std::io::Cursor::new(frame[..cut].to_vec())),
                    rx_for_test(),
                    mode,
                );
                assert_eq!(
                    reader.read_u8().await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
            }
        }
    }

    #[tokio::test]
    async fn server_upgrades_downlink_while_authenticating_prefetched_upload() {
        use super::super::flow::{Flow, Role};
        let (mut tx, rx) = pair();
        let (mut peer, stream) = tokio::io::duplex(256);
        let reader = wrap(Box::new(stream), rx, Mode::TcpChunked);
        let stream = outbound::with_read_prefix(reader, vec![0, 0, 0, 1, b'x']);
        let mut flow = Flow::new(
            stream,
            Role::Server,
            Mode::TcpChunked,
            crate::tests::SUCCESS,
            10,
            Some(0),
        );
        flow.write_all(b"a").await.unwrap();
        assert_eq!(peer.read_u32().await.unwrap(), u32::from_be_bytes(ESCALATE));
        assert_eq!(peer.read_u8().await.unwrap(), b'a');
        assert_eq!(flow.read_u8().await.unwrap(), b'x');
        let mut wire = Vec::new();
        tx.seal(&[0, 0, 0, 1, b'y'], &mut wire).unwrap();
        tx.seal(&[], &mut wire).unwrap();
        wire.extend_from_slice(&ESCALATE);
        wire.push(b'z');
        peer.write_all(&wire).await.unwrap();
        assert_eq!(flow.read_u8().await.unwrap(), b'y');
        assert_eq!(flow.read_u8().await.unwrap(), b'z');
        flow.write_all(b"b").await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), b'b');
    }

    #[tokio::test]
    async fn downlink_upgrade_drives_one_authenticated_reply_even_under_backpressure() {
        use super::super::flow::{Flow, Role};
        let (tx, mut rx) = pair();
        // One byte of capacity forces both markers to span multiple polls.
        let (mut peer, stream) = tokio::io::duplex(1);
        let mut flow = Flow::new(
            Box::new(stream),
            Role::Client,
            Mode::TcpChunked,
            crate::tests::SUCCESS,
            10,
            None,
        );
        flow.uplink_records = Some(Box::new(tx));
        let (seen, wait) = tokio::sync::oneshot::channel();
        let down = async {
            peer.write_all(&ESCALATE).await.unwrap();
            peer.write_all(b"x").await.unwrap();
            // Do not drain the response until the client has received Raw bytes.
            wait.await.unwrap();
            assert_eq!(peer.read_u16().await.unwrap(), 0);
            let mut tag = vec![0; 16];
            peer.read_exact(&mut tag).await.unwrap();
            rx.open(&mut tag).unwrap();
            assert!(tag.is_empty());
            assert_eq!(peer.read_u32().await.unwrap(), u32::from_be_bytes(ESCALATE));
            peer.shutdown().await.unwrap();
            assert_eq!(peer.read_to_end(&mut vec![]).await.unwrap(), 0);
        };
        let up = async {
            assert_eq!(flow.read_u8().await.unwrap(), b'x');
            seen.send(()).unwrap();
            assert_eq!(flow.read(&mut [0]).await.unwrap(), 0);
            flow.shutdown().await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::join!(down, up);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn confirmed_idle_shutdown_preserves_protected_fin_across_downlink_upgrade() {
        use super::super::flow::{Flow, Role};
        let (tx, mut rx) = pair();
        let (mut peer, stream) = tokio::io::duplex(2);
        let mut flow = Flow::new(
            Box::new(stream),
            Role::Client,
            Mode::TcpChunked,
            crate::tests::SUCCESS,
            10,
            None,
        );
        flow.uplink_records = Some(Box::new(tx));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut flow).poll_shutdown(&mut cx).is_pending());
        let down = async {
            peer.write_all(&ESCALATE).await.unwrap();
            peer.write_all(b"hello").await.unwrap();
            peer.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            peer.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes.len(), 22);
            assert_eq!(&bytes[..2], &[0, 4]);
            bytes.drain(..2);
            rx.open(&mut bytes).unwrap();
            assert_eq!(bytes, control(FIN, 0, &[]));
        };
        let up = async {
            let mut raw = Vec::new();
            flow.read_to_end(&mut raw).await.unwrap();
            assert_eq!(raw, b"hello");
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::join!(down, up);
        })
        .await
        .unwrap();
    }

    #[test]
    fn record_unit_and_byte_budgets_are_independent() {
        let (mut tx, _) = pair();
        for _ in 0..16 {
            tx.seal(&[1], &mut vec![]).unwrap();
        }
        assert!(tx.seal(&[1], &mut vec![]).is_err());
        tx.seal(&[], &mut vec![]).unwrap();
        let (mut tx, _) = pair();
        tx.seal(&vec![1; 65_535], &mut vec![]).unwrap();
        tx.seal(&[1], &mut vec![]).unwrap();
        assert!(tx.seal(&[1], &mut vec![]).is_err());
        let mut budget = Budget::default();
        let frame = [0, 1, 2, 1, b'a', 0, 53, 42];
        let mut multi = Budget::default();
        multi
            .validate(Mode::UdpMulti, &[frame, frame].concat())
            .unwrap();
        assert!(multi.validate(Mode::UdpMulti, &frame[..7]).is_err());
        budget.validate(Mode::UdpFixed, &[0; 30]).unwrap();
        budget.validate(Mode::UdpFixed, &[0; 2]).unwrap();
        assert!(budget.validate(Mode::UdpFixed, &[0; 2]).is_err());
        let mut budget = Budget::default();
        budget.validate(Mode::TcpChunked, &[0, 0, 0, 1, 1]).unwrap();
        let mut padded = Vec::new();
        PaddingTx::new(true).frame(&[1], 16, 16, &mut padded);
        assert!(budget.validate(Mode::TcpChunked, &padded).is_err());
    }

    #[tokio::test]
    async fn rejection_counts_partial_ciphertext_without_waiting_for_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut tx, rx) = pair();
        let mut data = Vec::new();
        tx.seal(b"payload", &mut data).unwrap();
        data.push(0);
        let (mut writer, reader) = tokio::io::duplex(128);
        writer.write_all(&data).await.unwrap();
        let mut stream = wrap(Box::new(reader), rx, Mode::Tcp);
        stream.read_exact(&mut [0; 7]).await.unwrap();
        let mut scratch = [0; 1];
        tokio::select! {
            biased;
            _ = stream.read(&mut scratch) => panic!("partial header"),
            _ = std::future::ready(()) => {}
        }
        let (raw, remaining) = rejection_input(&mut stream, 0);
        assert_eq!(remaining, DRAIN_LIMIT - data.len());
        writer.write_all(b"x").await.unwrap();
        raw.read_exact(&mut scratch).await.unwrap();
        assert_eq!(&scratch, b"x");
    }

    #[test]
    fn udp_padded_budget_and_streaming_prefix_validation() {
        use super::super::udp::{
            MAX_PADDED_DATAGRAM, MAX_UDP_PAD_LEN, encode_frame, encode_padded_frame_with_bytes,
        };
        use cage_proto::target::TargetBlock;

        let ip = || TargetBlock::from_input("1.1.1.1", 53).unwrap();
        let dom = || TargetBlock::from_input("nas", 53).unwrap();

        for multi in [false, true] {
            // 1. Streaming prefix: 8 interleaved ordinary/padded/empty frames, every single byte cut is Ok.
            let mut stream = Vec::new();
            let mut frame = Vec::new();
            for i in 0..8u8 {
                let target = multi.then(|| if i % 2 == 0 { ip() } else { dom() });
                match i % 3 {
                    0 => encode_padded_frame_with_bytes(&mut frame, target, &[], &[0xaa]).unwrap(),
                    1 => encode_frame(&mut frame, target, &[i]),
                    _ => encode_padded_frame_with_bytes(&mut frame, target, &[i, i + 1], &[0xbb; 4]).unwrap(),
                }
                stream.extend_from_slice(&frame);
            }
            for cut in 0..=stream.len() {
                validate_udp_prefix(&stream[..cut], multi)
                    .unwrap_or_else(|e| panic!("multi={multi} cut={cut}: {e}"));
            }
            // 9th padded frame rejected immediately at sentinel bytes `FF FE`.
            let mut with_9th_padded = stream.clone();
            with_9th_padded.extend_from_slice(&[0xff, 0xfe]);
            assert_eq!(
                validate_udp_prefix(&with_9th_padded, multi).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            // 9th..16th ordinary empty frames accepted, 17th rejected.
            let mut sixteen = stream.clone();
            for _ in 8..16 {
                encode_frame(&mut frame, multi.then(ip), &[]);
                sixteen.extend_from_slice(&frame);
            }
            validate_udp_prefix(&sixteen, multi).unwrap();
            let mut seventeen = sixteen.clone();
            encode_frame(&mut frame, multi.then(ip), &[]);
            seventeen.extend_from_slice(&frame);
            assert_eq!(
                validate_udp_prefix(&seventeen, multi).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );

            // 2. Budget: same 8 frames across two protected records, 9th padded fails, truncation fails.
            let mut budget = Budget::default();
            let mode = if multi { Mode::UdpMulti } else { Mode::UdpFixed };
            let mut rec_a = Vec::new();
            let mut rec_b = Vec::new();
            for i in 0..8u8 {
                let target = multi.then(|| if i % 2 == 0 { ip() } else { dom() });
                if i == 7 || i % 2 == 0 {
                    encode_padded_frame_with_bytes(&mut frame, target, &[i], &[0x55; 2]).unwrap();
                } else {
                    encode_frame(&mut frame, target, &[]);
                }
                if i < 4 {
                    rec_a.extend_from_slice(&frame);
                } else {
                    rec_b.extend_from_slice(&frame);
                }
            }
            budget.validate(mode, &rec_a).unwrap();
            budget.validate(mode, &rec_b).unwrap();
            encode_padded_frame_with_bytes(&mut frame, multi.then(ip), b"x", &[0x99]).unwrap();
            assert_eq!(
                budget.validate(mode, &frame).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            // Truncated padded frame in a protected record (missing last padding byte).
            let mut trunc_budget = Budget::default();
            assert_eq!(
                trunc_budget.validate(mode, &frame[..frame.len() - 1]).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );

            // 3. Full encoded byte budget: 3 max-padded frames fit (<= 65,536 B), 4th exceeds budget.
            let mut max_frame = Vec::new();
            encode_padded_frame_with_bytes(
                &mut max_frame,
                multi.then(ip),
                &vec![0x11; MAX_PADDED_DATAGRAM],
                &vec![0x22; MAX_UDP_PAD_LEN],
            )
            .unwrap();
            let mut three = Vec::new();
            for _ in 0..3 {
                three.extend_from_slice(&max_frame);
            }
            assert!(three.len() <= EARLY_BUDGET);
            validate_udp_prefix(&three, multi).unwrap();
            let mut four = three.clone();
            four.extend_from_slice(&max_frame);
            assert!(four.len() > EARLY_BUDGET);
            assert_eq!(
                validate_udp_prefix(&four, multi).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );

            // 4. Negative checks: invalid sentinels, pad_len=0/2049, dgram_len=16385, nested 0xFFFE.
            for bad in [
                vec![0xff, 0xe4],
                vec![0xff, 0xfd],
                vec![0xff, 0xff],
                vec![0xff, 0xfe, 0x00, 0x00],
                vec![0xff, 0xfe, 0x08, 0x01],
                vec![0xff, 0xfe, 0x00, 0x01, 0x40, 0x01],
                vec![0xff, 0xfe, 0x00, 0x01, 0xff, 0xfe],
            ] {
                assert_eq!(
                    validate_udp_prefix(&bad, multi).unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                let mut b = Budget::default();
                assert_eq!(
                    b.validate(mode, &bad).unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
            }
        }
    }
}
