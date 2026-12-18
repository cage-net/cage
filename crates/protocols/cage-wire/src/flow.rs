//! Directional block state. Reuse is explicit and requires the caller's
//! completed-flow receipt; dropping a Flow never grants reuse by itself.
use super::wire::*;
use outbound::BoxStream;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::{Instant, timeout},
};

const WRITE_BLOCK: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxEnd {
    Open,
    FinWriting,
    RawClosing,
    Fin,
    Closed,
}

#[derive(Clone, Copy)]
enum Rx {
    Header,
    Data(usize),
    Padding(usize),
    Control { opcode: u8, flags: u8, len: usize },
    Fin,
    FinClosed,
    Raw,
    RawEof,
}

#[derive(Clone, Copy, Debug)]
enum Terminal {
    Ready(Instant),
    Retired,
}

#[derive(Default)]
pub(crate) struct PaddingRx {
    blocks: u8,
    bytes: usize,
    saw_data: bool,
}

impl PaddingRx {
    pub(crate) fn ordinary(&mut self) {
        self.saw_data = true;
    }

    pub(crate) fn accept(&mut self, data: usize) -> io::Result<()> {
        if self.saw_data || self.blocks >= 8 || self.bytes + data > 32 * 1024 {
            return Err(invalid("Cage Wire padding budget"));
        }
        self.blocks += 1;
        self.bytes += data;
        Ok(())
    }
}

pub struct Flow {
    transport: BoxStream,
    role: Role,
    reusable: bool,
    ttl_cap: u16,
    trailer: bool,
    seq: u32,
    sample_start: Option<outbound::TcpTransportInfo>,
    peer_trailer: Vec<u8>,
    rx: Rx,
    rx_header: [u8; 4],
    rx_read: usize,
    control: [u8; crate::flow_trailer::MAX_LEN],
    pad_after: usize,
    rx_padding: PaddingRx,
    // Only the cold client still owes an authenticated terminal record.
    pub(crate) uplink_records: Option<Box<super::early::Records>>,
    tx_raw: bool,
    tx_padding: PaddingTx,
    tx_end: TxEnd,
    tx: Vec<u8>,
    tx_written: usize,
    pub(crate) flush_early: bool,
    needs_flush: bool,
    force_raw: bool,
    escalated: bool,
    tx_total: usize,
    threshold: Option<usize>,
    terminal: Option<Terminal>,
    failed: bool,
}

impl Flow {
    pub fn new(
        transport: BoxStream,
        role: Role,
        mode: Mode,
        response: OpenResponse,
        ttl_cap: u16,
        threshold: Option<usize>,
    ) -> Self {
        let raw = mode != Mode::TcpChunked;
        let sample_start = if role == Role::Server && response.flags & TRAILER_ACK != 0 {
            super::early::tcp_info(&*transport)
        } else {
            None
        };
        Self {
            transport,
            role,
            reusable: mode == Mode::TcpChunked
                && ttl_cap != 0
                && response.flags & RESPONSE_DRAINING == 0,
            ttl_cap,
            trailer: response.flags & TRAILER_ACK != 0,
            seq: response.seq,
            sample_start,
            peer_trailer: Vec::new(),
            rx: if raw { Rx::Raw } else { Rx::Header },
            rx_header: [0; 4],
            rx_read: 0,
            control: [0; crate::flow_trailer::MAX_LEN],
            pad_after: 0,
            rx_padding: PaddingRx::default(),
            uplink_records: None,
            tx_raw: raw,
            tx_padding: PaddingTx::new(false),
            tx_end: TxEnd::Open,
            tx: Vec::new(),
            tx_written: 0,
            flush_early: false,
            needs_flush: false,
            force_raw: false,
            escalated: raw,
            tx_total: 0,
            threshold,
            terminal: None,
            failed: false,
        }
    }

    pub(crate) fn enable_initial_padding(&mut self) {
        if !self.tx_raw {
            self.tx_padding = PaddingTx::new(true);
        }
    }

    /// Account for payload submitted together with OPEN before confirmation.
    pub fn initial_uploaded(&mut self, bytes: usize) {
        self.tx_total = bytes;
    }

    pub(crate) fn resume_early_upload(
        &mut self,
        total: usize,
        pending: Vec<u8>,
        written: usize,
        end: TxEnd,
        padding: PaddingTx,
    ) {
        self.tx_total = total;
        self.tx = pending;
        self.tx_written = written;
        self.tx_end = end;
        self.tx_padding = padding;
    }

    pub fn is_raw(&self) -> bool {
        self.tx_raw
            && matches!(self.rx, Rx::Raw | Rx::RawEof)
            && self.uplink_records.is_none()
            && (self.role != Role::Server || !super::early::protected(&*self.transport))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn ready_raw(&self) -> bool {
        self.is_raw()
            && matches!(self.rx, Rx::Raw)
            && !self.force_raw
            && !self.flush_early
            && self.tx.is_empty()
            && self.tx_end == TxEnd::Open
            && !self.failed
    }

    pub fn into_raw(self) -> Result<BoxStream, Self> {
        if !self.failed && self.is_raw() && !self.force_raw && !self.flush_early && self.tx.is_empty()
        {
            Ok(super::early::unwrap_finished(self.transport))
        } else {
            Err(self)
        }
    }

    pub fn peer_trailer(&self) -> &[u8] {
        &self.peer_trailer
    }

    fn sample_trailer(&self) -> Vec<u8> {
        if self.escalated || self.role != Role::Server || !self.trailer {
            return Vec::new();
        }
        let Some(start) = self.sample_start else {
            return Vec::new();
        };
        let Some(end) = super::early::tcp_info(&*self.transport) else {
            return Vec::new();
        };
        crate::flow_trailer::encode(start, end, self.seq > 1)
    }

    fn queue_aead_end(&mut self) -> io::Result<()> {
        if let Some(mut records) = self.uplink_records.take() {
            records.seal(&[], &mut self.tx)?;
            // A caller can switch to reading after its first accepted write.
            // Keep driving a short marker + payload even without poll_flush.
            self.flush_early = true;
        }
        Ok(())
    }

    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_written < self.tx.len() {
            let n =
                ready!(Pin::new(&mut *self.transport).poll_write(cx, &self.tx[self.tx_written..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.tx_written += n;
        }
        if self.tx_raw && !self.tx.is_empty() {
            // Subsequent Raw writes bypass the framing buffer.
            self.tx = Vec::new();
        } else {
            self.tx.clear();
        }
        self.tx_written = 0;
        if self.flush_early {
            if self.tx_end == TxEnd::RawClosing {
                ready!(Pin::new(&mut *self.transport).poll_shutdown(cx))?;
                self.tx_end = TxEnd::Closed;
            } else {
                ready!(Pin::new(&mut *self.transport).poll_flush(cx))?;
                if self.tx_end == TxEnd::FinWriting {
                    self.tx_end = TxEnd::Fin;
                }
            }
            self.flush_early = false;
            self.needs_flush = false;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_upgrade(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.force_raw {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_pending(cx))?;
        match self.tx_end {
            TxEnd::Open => {
                if !self.tx_raw {
                    self.queue_aead_end()?;
                    self.tx.extend_from_slice(&ESCALATE);
                    self.tx_raw = true;
                    self.escalated = true;
                    self.reusable = false;
                }
                ready!(self.poll_pending(cx))?;
                ready!(Pin::new(&mut *self.transport).poll_flush(cx))?;
            }
            TxEnd::FinWriting => {
                ready!(Pin::new(&mut *self.transport).poll_flush(cx))?;
                self.tx_end = TxEnd::Fin;
            }
            TxEnd::Fin | TxEnd::Closed | TxEnd::RawClosing => {}
        }
        if self.tx_end == TxEnd::Fin {
            ready!(Pin::new(&mut *self.transport).poll_shutdown(cx))?;
            self.tx_end = TxEnd::Closed;
        }
        self.force_raw = false;
        Poll::Ready(Ok(()))
    }

    fn upgrade_received(&mut self) {
        self.rx = Rx::Raw;
        self.escalated = true;
        self.reusable = false;
        self.force_raw = true;
    }

    /// Logical FIN terminates the application direction, not the TLS socket.
    /// Once the other direction has escalated and closed, consume the peer's
    /// physical close before handing the socket back to its owner. Dropping a
    /// TCP socket with unread TLS records can abort queued response data.
    fn poll_close_after_fin(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.escalated && matches!(self.rx, Rx::Fin) && self.tx_end == TxEnd::Closed {
            let mut scratch = [0u8; 1];
            let mut read = ReadBuf::new(&mut scratch);
            ready!(Pin::new(&mut *self.transport).poll_read(cx, &mut read))?;
            if !read.filled().is_empty() {
                return Poll::Ready(Err(invalid("Cage Wire data after logical FIN")));
            }
            self.rx = Rx::FinClosed;
        }
        Poll::Ready(Ok(()))
    }

    fn check_after_client_fin(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let mut scratch = [0; 1];
        let mut read = ReadBuf::new(&mut scratch);
        if let Poll::Ready(result) = Pin::new(&mut *self.transport).poll_read(cx, &mut read) {
            result?;
            if !read.filled().is_empty() {
                return Err(invalid("Cage Wire data after logical FIN"));
            }
            // Peer already sent TLS close_notify after C2S FIN; never reserve
            // an idle permit or send READY on a half-closed TLS stream.
            self.reusable = false;
        }
        Ok(())
    }

    pub fn is_reusable(&self) -> bool {
        self.reusable && !self.failed && !self.escalated
    }

    pub(crate) async fn poll_client_post_fin(&mut self) -> io::Result<()> {
        if self.role == Role::Server && !self.escalated && matches!(self.rx, Rx::Fin) {
            let transport = std::mem::replace(&mut self.transport, Box::new(tokio::io::empty()));
            let stream = super::early::unwrap_finished(transport);
            let (stream, remaining) = outbound::take_read_prefix(stream);
            if !remaining.is_empty() {
                self.transport = outbound::with_read_prefix(stream, remaining);
                self.reusable = false;
                return Err(invalid("Cage Wire data after logical FIN"));
            }
            self.transport = stream;
            std::future::poll_fn(|cx| Poll::Ready(self.check_after_client_fin(cx))).await?;
        }
        Ok(())
    }

    fn validate_ready(&self, body: &[u8]) -> io::Result<Terminal> {
        if self.role != Role::Client
            || !self.reusable
            || self.escalated
            || self.tx_end != TxEnd::Fin
            || !self.tx.is_empty()
            || self.terminal.is_some()
        {
            return Err(invalid("Cage Wire premature or duplicate READY"));
        }
        let ttl = u16::from_be_bytes(
            body.try_into()
                .map_err(|_| invalid("Cage Wire READY size"))?,
        );
        if ttl == 0 || ttl > self.ttl_cap {
            return Err(invalid("Cage Wire READY TTL"));
        }
        // The expiry is fixed at decode, never during pool insertion. Leave a
        // margin for transit and processing and cap it by local policy later.
        Ok(Terminal::Ready(
            Instant::now() + Duration::from_secs(u64::from(ttl.saturating_sub(1))),
        ))
    }

    fn accept_fin(&mut self, flags: u8, len: usize) -> io::Result<()> {
        let body = &self.control[..len];
        match self.role {
            Role::Server if flags == 0 && len == 0 => {}
            Role::Server => return Err(invalid("Cage Wire C2S FIN")),
            Role::Client => {
                validate_trailer(body, self.trailer)?;
                self.peer_trailer.extend_from_slice(body);
            }
        }
        self.rx = Rx::Fin;
        Ok(())
    }

    fn poll_drain_padding(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Rx::Padding(left) = self.rx {
            let mut scratch = [0u8; 2048];
            let mut b = ReadBuf::new(&mut scratch[..left]);
            ready!(Pin::new(&mut *self.transport).poll_read(cx, &mut b))?;
            let n = b.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.rx = if n == left {
                Rx::Header
            } else {
                Rx::Padding(left - n)
            };
        }
        Poll::Ready(Ok(()))
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.tx.is_empty() || self.needs_flush {
            self.flush_early = true;
            self.needs_flush = false;
        }
        loop {
            if (!self.tx.is_empty() || self.flush_early)
                && let Poll::Ready(Err(error)) = self.poll_pending(cx)
            {
                return Poll::Ready(Err(error));
            }
            if self.force_raw {
                // Never stop reading just because a queued reverse marker is
                // blocked. Polling it here also drives it without app writes.
                if let Poll::Ready(Err(error)) = self.poll_upgrade(cx) {
                    return Poll::Ready(Err(error));
                }
            }
            match self.rx {
                Rx::Raw => {
                    let before = dst.filled().len();
                    ready!(Pin::new(&mut *self.transport).poll_read(cx, dst))?;
                    if dst.filled().len() != before {
                        return Poll::Ready(Ok(()));
                    }
                    self.rx = Rx::RawEof;
                }
                Rx::RawEof => {
                    // The application may already have stopped polling writes
                    // after a logical FIN. Do not publish EOF until the reverse
                    // upgrade/physical shutdown has actually been committed.
                    ready!(self.poll_upgrade(cx))?;
                    return Poll::Ready(Ok(()));
                }
                Rx::Fin => {
                    if self.role == Role::Server && !self.escalated {
                        self.check_after_client_fin(cx)?;
                    }
                    return self.poll_close_after_fin(cx);
                }
                Rx::FinClosed => return Poll::Ready(Ok(())),
                Rx::Header => {
                    while self.rx_read < 4 {
                        let mut b = ReadBuf::new(&mut self.rx_header[self.rx_read..]);
                        ready!(Pin::new(&mut *self.transport).poll_read(cx, &mut b))?;
                        if b.filled().is_empty() {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        self.rx_read += b.filled().len();
                    }
                    let block = Block::decode(self.rx_header)?;
                    self.rx_read = 0;
                    self.rx = match block {
                        Block::Data(len) => {
                            self.rx_padding.ordinary();
                            Rx::Data(len)
                        }
                        Block::Padded { data, pad } => {
                            self.rx_padding.accept(data)?;
                            self.pad_after = pad;
                            Rx::Data(data)
                        }
                        Block::Control {
                            opcode: FIN, len, ..
                        } if len > 0 && (self.role == Role::Server || !self.trailer) => {
                            return Poll::Ready(Err(invalid("unauthorized FIN payload")));
                        }
                        Block::Control {
                            opcode: opcode @ (FIN | ABORT),
                            flags,
                            len,
                        } => Rx::Control { opcode, flags, len },
                        Block::Control { .. } => {
                            return Poll::Ready(Err(invalid("Cage Wire premature control")));
                        }
                        Block::Escalate => {
                            self.upgrade_received();
                            Rx::Raw
                        }
                    };
                }
                Rx::Data(left) => {
                    let limit = left.min(dst.remaining());
                    let n = if limit == dst.remaining() {
                        let before = dst.filled().len();
                        ready!(Pin::new(&mut *self.transport).poll_read(cx, dst))?;
                        dst.filled().len() - before
                    } else {
                        // Preserve the caller's uninitialized buffer and avoid
                        // consuming the next frame's bytes.
                        let mut limited = dst.take(limit);
                        ready!(Pin::new(&mut *self.transport).poll_read(cx, &mut limited))?;
                        let n = limited.filled().len();
                        // ReadBuf::take borrows the same uninitialized memory.
                        unsafe {
                            dst.assume_init(n);
                        }
                        dst.advance(n);
                        n
                    };
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    if n == left {
                        let pad = std::mem::take(&mut self.pad_after);
                        if pad == 0 {
                            self.rx = Rx::Header;
                        } else {
                            self.rx = Rx::Padding(pad);
                            if let Poll::Ready(Err(error)) = self.poll_drain_padding(cx) {
                                return Poll::Ready(Err(error));
                            }
                        }
                    } else {
                        self.rx = Rx::Data(left - n);
                    }
                    return Poll::Ready(Ok(()));
                }
                Rx::Padding(_) => {
                    ready!(self.poll_drain_padding(cx))?;
                }
                Rx::Control { opcode, flags, len } => {
                    while self.rx_read < len {
                        let mut b = ReadBuf::new(&mut self.control[self.rx_read..len]);
                        ready!(Pin::new(&mut *self.transport).poll_read(cx, &mut b))?;
                        if b.filled().is_empty() {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        self.rx_read += b.filled().len();
                    }
                    self.rx_read = 0;
                    if opcode == ABORT {
                        let status = cage_proto::status::StatusCode::from(self.control[0]);
                        status.validate_abort(self.role == Role::Server)?;
                        return Poll::Ready(Err(status.aborted()));
                    }
                    self.accept_fin(flags, len)?;
                    // A crossed FIN can arrive after the local Raw write side
                    // has already closed; drive the transport close in that case.
                }
            }
        }
    }

    fn poll_write_inner(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        if self.failed || self.tx_end != TxEnd::Open {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Poll::Ready(Err(error)) = self.poll_drain_padding(cx) {
            return Poll::Ready(Err(error));
        }
        ready!(self.poll_pending(cx))?;
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.tx_raw
            && self
                .threshold
                .is_some_and(|threshold| self.tx_total >= threshold)
        {
            self.force_raw = true;
        }
        ready!(self.poll_upgrade(cx))?;
        self.queue_aead_end()?;
        if self.tx_raw && self.tx.is_empty() {
            let n = ready!(Pin::new(&mut *self.transport).poll_write(cx, bytes))?;
            self.needs_flush = true;
            return Poll::Ready(Ok(n));
        }
        // A successful full vectored write commits the header and payload
        // with no additional userspace copy. If only a prefix was accepted,
        // own exactly the unsent bytes before returning; cancellation cannot
        // change the frame body after its length has been committed.
        if self.tx.is_empty()
            && !self.tx_padding.needs_padding()
            && self.transport.is_write_vectored()
        {
            let n = bytes.len().min(WRITE_BLOCK);
            let header = (n as u32).to_be_bytes();
            let slices = [io::IoSlice::new(&header), io::IoSlice::new(&bytes[..n])];
            let written = ready!(Pin::new(&mut *self.transport).poll_write_vectored(cx, &slices))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            if written > n + 4 {
                return Poll::Ready(Err(invalid("invalid vectored write progress")));
            }
            self.tx_padding.ordinary();
            if written < 4 {
                self.tx.extend_from_slice(&header[written..]);
                self.tx.extend_from_slice(&bytes[..n]);
            } else if written < n + 4 {
                self.tx.extend_from_slice(&bytes[written - 4..n]);
            }
            self.tx_total = self.tx_total.saturating_add(n);
            self.needs_flush = true;
            return Poll::Ready(Ok(n));
        }
        let n = if self.tx_raw {
            // Keep the first regular payload with its marker even on a short write.
            let n = bytes.len().min(MAX_DATA);
            self.tx.extend_from_slice(&bytes[..n]);
            n
        } else {
            self.tx_padding
                .frame(bytes, usize::MAX, WRITE_BLOCK, &mut self.tx)
        };
        self.tx_total = self.tx_total.saturating_add(n);
        self.needs_flush = true;
        // Pending bytes have been accepted and are owned by this flow. An
        // interrupted poll never reports that uncopied data has been accepted.
        if let Poll::Ready(Err(error)) = self.poll_pending(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Poll::Ready(Err(error)) = self.poll_drain_padding(cx) {
            return Poll::Ready(Err(error));
        }
        ready!(self.poll_pending(cx))?;
        ready!(self.poll_upgrade(cx))?;
        ready!(Pin::new(&mut *self.transport).poll_flush(cx))?;
        self.needs_flush = false;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Poll::Ready(Err(error)) = self.poll_drain_padding(cx) {
            return Poll::Ready(Err(error));
        }
        ready!(self.poll_pending(cx))?;
        ready!(self.poll_upgrade(cx))?;
        match self.tx_end {
            TxEnd::Closed => return self.poll_close_after_fin(cx),
            TxEnd::Fin => return Poll::Ready(Ok(())),
            TxEnd::Open | TxEnd::RawClosing if self.tx_raw => {
                self.uplink_records = None;
                self.tx_end = TxEnd::RawClosing;
                ready!(Pin::new(&mut *self.transport).poll_shutdown(cx))?;
                self.tx_end = TxEnd::Closed;
                self.needs_flush = false;
                return self.poll_close_after_fin(cx);
            }
            TxEnd::Open => {
                if let Some(mut records) = self.uplink_records.take() {
                    records.seal_fin(&mut self.tx)?;
                } else {
                    self.tx = control(FIN, 0, &self.sample_trailer());
                }
                self.tx_end = TxEnd::FinWriting;
            }
            TxEnd::FinWriting => {}
            TxEnd::RawClosing => return Poll::Ready(Err(invalid("invalid RAW shutdown"))),
        }
        ready!(self.poll_pending(cx))?;
        ready!(Pin::new(&mut *self.transport).poll_flush(cx))?;
        self.needs_flush = false;
        self.tx_end = TxEnd::Fin;
        Poll::Ready(Ok(()))
    }

    pub fn can_finalize(&self) -> bool {
        !self.failed
            && !self.escalated
            && matches!(self.rx, Rx::Fin)
            && matches!(self.tx_end, TxEnd::Fin)
            && self.tx.is_empty()
    }

    /// Send the disposition only after the caller has completed the old flow
    /// and acquired an idle permit. A timeout/cancel/error is never reusable.
    pub async fn finish_server(
        mut self,
        clean: bool,
        idle_ttl: Option<u16>,
        wait: Duration,
    ) -> io::Result<Option<BoxStream>> {
        if self.role != Role::Server || !clean || !self.can_finalize() {
            return Ok(None);
        }
        // A prefixed pre-dial buffer must be fully consumed before reuse.
        let stream = super::early::unwrap_finished(self.transport);
        let (stream, remaining) = outbound::take_read_prefix(stream);
        if !remaining.is_empty() {
            return Ok(None);
        }
        self.transport = stream;
        std::future::poll_fn(|cx| Poll::Ready(self.check_after_client_fin(cx))).await?;
        let ttl = idle_ttl.filter(|ttl| *ttl > 0 && *ttl <= self.ttl_cap && self.reusable);
        let finish = async {
            if let Some(ttl) = ttl {
                write_control(&mut self.transport, READY, 0, &ttl.to_be_bytes()).await?;
            } else {
                write_control(&mut self.transport, RETIRE, 0, &[0]).await?;
                self.transport.shutdown().await?;
            }
            Ok::<_, io::Error>(())
        };
        timeout(wait, finish).await??;
        Ok(ttl.map(|_| self.transport))
    }

    /// The carrier owner, not the application's next read, consumes an
    /// independent READY/RETIRE after the last application byte/EOF.
    pub async fn finish_client(
        mut self,
        clean: bool,
        wait: Duration,
    ) -> io::Result<Option<(BoxStream, Instant)>> {
        if self.role != Role::Client || !clean || !self.can_finalize() {
            return Ok(None);
        }
        if self.terminal.is_none() {
            let disposition = async {
                let mut header = [0; 4];
                let n = self.transport.read(&mut header[..1]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Cage Wire missing READY/RETIRE",
                    ));
                }
                self.transport.read_exact(&mut header[1..]).await?;
                match Block::decode(header)? {
                    Block::Control {
                        opcode: READY,
                        flags: 0,
                        len: 2,
                    } => {
                        let mut body = [0; 2];
                        self.transport.read_exact(&mut body).await?;
                        self.validate_ready(&body)
                    }
                    Block::Control {
                        opcode: RETIRE,
                        flags: 0,
                        len: 1,
                    } => {
                        let mut reason = [0; 1];
                        self.transport.read_exact(&mut reason).await?;
                        Ok(Terminal::Retired)
                    }
                    _ => Err(invalid("Cage Wire unexpected disposition")),
                }
            };
            self.terminal = Some(timeout(wait, disposition).await??);
        }
        match self.terminal {
            Some(Terminal::Ready(expires)) if expires > Instant::now() => {
                Ok(Some((self.transport, expires)))
            }
            Some(Terminal::Ready(_)) => {
                let _ = timeout(Duration::from_secs(1), self.transport.shutdown()).await;
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

impl AsyncRead for Flow {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = self.poll_read_inner(cx, dst);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }
}

impl AsyncWrite for Flow {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = self.poll_write_inner(cx, bytes);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.poll_flush_inner(cx);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.poll_shutdown_inner(cx);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(threshold: Option<usize>) -> (Flow, Flow) {
        let (c, s) = tokio::io::duplex(128 * 1024);
        let response = OpenResponse {
            seq: 1,
            status: 0,
            flags: 0,
            dns_us: 0,
            connect_us: 0,
            load: 0,
            pad_len: 0,
        };
        (
            Flow::new(
                Box::new(c),
                Role::Client,
                Mode::TcpChunked,
                response,
                75,
                threshold,
            ),
            Flow::new(
                Box::new(s),
                Role::Server,
                Mode::TcpChunked,
                response,
                75,
                threshold,
            ),
        )
    }

    #[tokio::test]
    async fn pending_upload_progresses_on_reads_without_holding_back_download() {
        let (stream, mut peer) = tokio::io::duplex(1);
        let mut flow = Flow::new(
            Box::new(stream),
            Role::Client,
            Mode::Tcp,
            crate::tests::SUCCESS,
            0,
            None,
        );
        // An accepted upload wrote two bytes before confirmation and hit backpressure.
        flow.resume_early_upload(0, (0..18).collect(), 2, TxEnd::Open, PaddingTx::new(false));
        flow.flush_early = true;
        peer.write_all(b"a").await.unwrap();
        assert_eq!(flow.read_u8().await.unwrap(), b'a');
        let peer = async move {
            let mut marker = [0; 16];
            peer.read_exact(&mut marker).await.unwrap();
            assert_eq!(&marker[..], &(2..18).collect::<Vec<_>>());
            peer.write_all(b"b").await.unwrap();
        };
        timeout(Duration::from_secs(1), async {
            let ((), byte) = tokio::join!(peer, flow.read_u8());
            assert_eq!(byte.unwrap(), b'b');
            assert!(!flow.flush_early);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn read_completes_half_close_interrupted_by_confirmation() {
        for (mode, end) in [
            (Mode::Tcp, TxEnd::RawClosing),
            (Mode::TcpChunked, TxEnd::FinWriting),
        ] {
            let (stream, mut peer) = tokio::io::duplex(8);
            let mut flow = Flow::new(
                Box::new(stream),
                Role::Client,
                mode,
                crate::tests::SUCCESS,
                0,
                None,
            );
            let fin = if mode == Mode::Tcp {
                Vec::new()
            } else {
                control(FIN, 0, &[])
            };
            flow.resume_early_upload(0, fin.clone(), 0, end, PaddingTx::new(false));
            flow.flush_early = true;
            let server = async move {
                if mode == Mode::Tcp {
                    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
                    peer.shutdown().await.unwrap();
                } else {
                    let mut received = [0; 4];
                    peer.read_exact(&mut received).await.unwrap();
                    assert_eq!(&received[..], &fin);
                    peer.write_all(&fin).await.unwrap();
                }
            };
            timeout(Duration::from_secs(1), async {
                let mut byte = [0; 1];
                let ((), read) = tokio::join!(server, flow.read(&mut byte));
                assert_eq!(read.unwrap(), 0);
                assert!(matches!(flow.tx_end, TxEnd::Closed | TxEnd::Fin));
            })
            .await
            .unwrap();
        }
    }

    struct PartialVectored {
        bytes: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        limit: usize,
        pending: bool,
    }
    impl AsyncRead for PartialVectored {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for PartialVectored {
        fn is_write_vectored(&self) -> bool {
            true
        }
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.pending {
                self.pending = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = bytes.len().min(self.limit);
            self.bytes.lock().unwrap().extend_from_slice(&bytes[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            slices: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            if self.pending {
                self.pending = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let mut remaining = self.limit;
            for slice in slices {
                let n = slice.len().min(remaining);
                self.bytes.lock().unwrap().extend_from_slice(&slice[..n]);
                remaining -= n;
                if remaining == 0 {
                    break;
                }
            }
            Poll::Ready(Ok(self.limit - remaining))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    #[tokio::test]
    async fn initial_fin_does_not_reset_when_reading_the_ordinary_stream() {
        let (stream, mut peer) = tokio::io::duplex(256);
        let initial = control(FIN, 0, &[]);
        let mut flow = Flow::new(
            outbound::with_read_prefix(Box::new(stream), initial),
            Role::Server,
            Mode::TcpChunked,
            OpenResponse {
                seq: 1,
                status: 0,
                flags: 0,
                dns_us: 0,
                connect_us: 0,
                load: 0,
                pad_len: 0,
            },
            60,
            None,
        );
        peer.write_all(&[0, 0, 0, 1, b'x']).await.unwrap();
        let mut app = Vec::new();
        assert_eq!(
            flow.read_to_end(&mut app).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(app.is_empty());
    }

    #[tokio::test]
    async fn clean_chunked_fin_without_disposition_is_a_transport_failure() {
        let (stream, mut peer) = tokio::io::duplex(256);
        let mut client = Flow::new(
            Box::new(stream),
            Role::Client,
            Mode::TcpChunked,
            OpenResponse {
                seq: 1,
                status: 0,
                flags: 0,
                dns_us: 0,
                connect_us: 0,
                load: 0,
                pad_len: 0,
            },
            60,
            None,
        );
        client.shutdown().await.unwrap();
        peer.write_all(&[0, 0, 0, 1, b'x']).await.unwrap();
        peer.write_all(&control(FIN, 0, &[])).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut app = Vec::new();
        client.read_to_end(&mut app).await.unwrap();
        assert_eq!(app, b"x");
        assert_eq!(
            client
                .finish_client(true, Duration::from_secs(1))
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn vectored_data_owns_partial_frame_tail_after_commit() {
        for limit in [1, 3, 4, 5, 128] {
            let bytes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let transport = PartialVectored {
                bytes: bytes.clone(),
                limit,
                pending: true,
            };
            let response = OpenResponse {
                seq: 1,
                status: 0,
                flags: 0,
                dns_us: 0,
                connect_us: 0,
                load: 0,
                pad_len: 0,
            };
            let mut flow = Flow::new(
                Box::new(transport),
                Role::Client,
                Mode::TcpChunked,
                response,
                75,
                None,
            );
            flow.write_all(b"first payload").await.unwrap();
            flow.write_all(b"second").await.unwrap();
            flow.flush().await.unwrap();
            let mut expected = Vec::new();
            expected.extend_from_slice(&13u32.to_be_bytes());
            expected.extend_from_slice(b"first payload");
            expected.extend_from_slice(&6u32.to_be_bytes());
            expected.extend_from_slice(b"second");
            assert_eq!(*bytes.lock().unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn independent_ready_follows_both_half_close_orders() {
        for reverse in [false, true] {
            let (mut client, mut server) = pair(None);
            let server_task = async {
                if reverse {
                    server.write_all(b"response").await.unwrap();
                    server.shutdown().await.unwrap();
                }
                let mut data = Vec::new();
                server.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, b"request");
                if !reverse {
                    server.write_all(b"response").await.unwrap();
                    server.shutdown().await.unwrap();
                }
                assert!(
                    server
                        .finish_server(true, Some(75), Duration::from_secs(1))
                        .await
                        .unwrap()
                        .is_some()
                );
            };
            let client_task = async {
                let mut data = Vec::new();
                if reverse {
                    client.read_to_end(&mut data).await.unwrap();
                }
                client.write_all(b"request").await.unwrap();
                client.shutdown().await.unwrap();
                if !reverse {
                    client.read_to_end(&mut data).await.unwrap();
                }
                assert_eq!(data, b"response");
                assert!(
                    client
                        .finish_client(true, Duration::from_secs(1))
                        .await
                        .unwrap()
                        .is_some()
                );
            };
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(server_task, client_task);
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn early_ready_is_rejected_and_not_recycled() {
        let (client, mut server) = tokio::io::duplex(32);
        let response = OpenResponse {
            seq: 1,
            status: 0,
            flags: 0,
            dns_us: 0,
            connect_us: 0,
            load: 0,
            pad_len: 0,
        };
        let mut client = Flow::new(
            Box::new(client),
            Role::Client,
            Mode::TcpChunked,
            response,
            75,
            None,
        );
        write_control(&mut server, READY, 0, &75u16.to_be_bytes())
            .await
            .unwrap();
        assert_eq!(
            client.read(&mut [0; 1]).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(
            client
                .finish_client(true, Duration::from_secs(1))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn raw_escalation_delivers_exact_payload_and_never_recycles() {
        let (mut client, mut server) = pair(Some(1024));
        let data = vec![4; 192 * 1024];
        let server_task = async {
            let mut upload = Vec::new();
            server.read_to_end(&mut upload).await.unwrap();
            assert_eq!(upload, data);
            server.write_all(b"ok").await.unwrap();
            server.shutdown().await.unwrap();
            assert!(
                server
                    .finish_server(true, Some(75), Duration::from_secs(1))
                    .await
                    .unwrap()
                    .is_none()
            );
        };
        let client_task = async {
            client.write_all(&data).await.unwrap();
            client.shutdown().await.unwrap();
            let mut download = Vec::new();
            client.read_to_end(&mut download).await.unwrap();
            assert_eq!(download, b"ok");
            assert!(
                client
                    .finish_client(true, Duration::from_secs(1))
                    .await
                    .unwrap()
                    .is_none()
            );
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(server_task, client_task);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn escalated_sender_waits_for_transport_close_after_logical_fin() {
        // The already-finished direction never sends another application byte.
        // Delay its physical half-close until the raw response has arrived.
        let (mut peer, transport) = tokio::io::duplex(256);
        let response = OpenResponse {
            seq: 1,
            status: 0,
            flags: 0,
            dns_us: 0,
            connect_us: 0,
            load: 0,
            pad_len: 0,
        };
        let mut sender = Flow::new(
            Box::new(transport),
            Role::Server,
            Mode::TcpChunked,
            response,
            75,
            Some(32),
        );
        write_control(&mut peer, FIN, 0, &[]).await.unwrap();
        assert_eq!(sender.read(&mut [0; 1]).await.unwrap(), 0);
        let payload = vec![0x71; 1024];
        let mut received = Vec::new();
        let sender_task = async {
            sender.write_all(&payload[..32]).await.unwrap();
            sender.write_all(&payload[32..]).await.unwrap();
            sender.shutdown().await.unwrap();
        };
        tokio::pin!(sender_task);
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                biased;
                _ = &mut sender_task => panic!("raw sender retired while peer transport remained open"),
                result = peer.read_to_end(&mut received) => { result.unwrap(); }
            }
            assert_eq!(&received[..4], &32u32.to_be_bytes());
            assert_eq!(&received[4..36], &payload[..32]);
            assert_eq!(&received[36..40], &ESCALATE);
            assert_eq!(&received[40..], &payload[32..]);
            peer.shutdown().await.unwrap();
            sender_task.await;
        }).await.unwrap();
    }

    struct DelayedShutdown {
        inner: tokio::io::DuplexStream,
        delay: Option<Pin<Box<tokio::time::Sleep>>>,
    }

    impl AsyncRead for DelayedShutdown {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            dst: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, dst)
        }
    }

    impl AsyncWrite for DelayedShutdown {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            use std::future::Future;
            let delay = self
                .delay
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(20))));
            ready!(delay.as_mut().poll(cx));
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn raw_eof_waits_for_pending_reverse_upgrade_shutdown() {
        let (transport, mut peer) = tokio::io::duplex(128);
        let response = OpenResponse {
            seq: 1,
            status: 0,
            flags: 0,
            dns_us: 0,
            connect_us: 0,
            load: 0,
            pad_len: 0,
        };
        let mut client = Flow::new(
            Box::new(DelayedShutdown {
                inner: transport,
                delay: None,
            }),
            Role::Client,
            Mode::TcpChunked,
            response,
            75,
            None,
        );
        client.shutdown().await.unwrap();
        let mut fin = [0; 4];
        peer.read_exact(&mut fin).await.unwrap();
        assert_eq!(fin, control(FIN, 0, &[]).as_slice());
        peer.write_all(&ESCALATE).await.unwrap();
        peer.write_all(b"response").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, b"response");
        assert_eq!(client.tx_end, TxEnd::Closed);
        assert!(!client.force_raw);
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn crossed_fin_after_local_raw_shutdown_still_drives_peer_close() {
        let (mut peer, transport) = tokio::io::duplex(128);
        let response = OpenResponse {
            seq: 1,
            status: 0,
            flags: 0,
            dns_us: 0,
            connect_us: 0,
            load: 0,
            pad_len: 0,
        };
        let mut flow = Flow::new(
            Box::new(transport),
            Role::Server,
            Mode::TcpChunked,
            response,
            75,
            Some(1),
        );
        flow.write_all(b"a").await.unwrap();
        flow.write_all(b"b").await.unwrap();
        flow.shutdown().await.unwrap();
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.unwrap();
        assert_eq!(&data[5..9], &ESCALATE);
        write_control(&mut peer, FIN, 0, &[]).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), flow.read(&mut [0; 1]))
                .await
                .is_err()
        );
        peer.shutdown().await.unwrap();
        assert_eq!(flow.read(&mut [0; 1]).await.unwrap(), 0);
        assert!(matches!(flow.rx, Rx::FinClosed));
    }

    #[tokio::test]
    async fn rejects_truncated_chunk_and_invalid_terminal() {
        let (client, mut server) = tokio::io::duplex(32);
        let response = OpenResponse {
            seq: 1,
            status: 0,
            flags: 0,
            dns_us: 0,
            connect_us: 0,
            load: 0,
            pad_len: 0,
        };
        let mut client = Flow::new(
            Box::new(client),
            Role::Client,
            Mode::TcpChunked,
            response,
            75,
            None,
        );
        server.write_all(&12u32.to_be_bytes()).await.unwrap();
        server.write_all(b"short").await.unwrap();
        server.shutdown().await.unwrap();
        assert_eq!(
            client
                .read_to_end(&mut Vec::new())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert!(
            client
                .finish_client(true, Duration::from_secs(1))
                .await
                .unwrap()
                .is_none()
        );
    }
}
