//! Single-owner TCP runtime. The driver is the sole producer on the device output queue.
use super::*;

impl Drop for Shared {
    fn drop(&mut self) {
        self.notify.notify_one();
    }
}

#[derive(Clone)]
pub struct Stack {
    pub(super) shared: Arc<Shared>,
}

impl Stack {
    pub fn recovery_statistics(&self) -> tcp::Statistics {
        self.shared.inner.lock().unwrap().tcp.recovery_statistics()
    }
    pub(super) fn start(
        config: Config,
        executor: tokio::runtime::Handle,
        pool: Option<PacketPool>,
    ) -> io::Result<(Self, PacketIo)> {
        let (incoming, input) = mpsc::channel(config.packet_queue);
        let (output, outgoing) = mpsc::channel(config.packet_queue);
        let (capture, datagrams) = if config.capture_udp {
            let (tx, rx) = mpsc::channel(config.packet_queue);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let shared = Arc::new(Shared::new(config, Instant::now(), pool)?);
        executor.spawn(driver(
            Driver {
                shared: Arc::downgrade(&shared),
            },
            shared.notify.clone(),
            input,
            output,
            capture,
        ));
        Ok((
            Self { shared },
            PacketIo {
                incoming,
                outgoing,
                datagrams,
            },
        ))
    }

    pub fn wake(&self) {
        self.shared.notify.notify_one();
    }

    pub fn listen(&self, local: SocketAddr) -> io::Result<()> {
        if local.port() == 0 || (!local.ip().is_unspecified() && !self.allowed(local.ip())) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "listen address not available",
            ));
        }
        let mut inner = self.shared.inner.lock().unwrap();
        inner.check()?;
        if !inner.tcp.listen(local) {
            return Err(io::Error::from(io::ErrorKind::AddrInUse));
        }
        Ok(())
    }

    pub fn unlisten(&self, local: SocketAddr) {
        self.shared.inner.lock().unwrap().tcp.unlisten(local);
    }

    pub async fn accept(&self) -> io::Result<TcpStream> {
        loop {
            let notified = self.shared.accept.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.shared.inner.lock().unwrap();
                inner.check()?;
                if let Some(id) = inner.tcp.accept() {
                    inner.tcp_waiters.insert(id, Waiters::default());
                    return Ok(TcpStream {
                        stack: self.clone(),
                        id,
                    });
                }
            }
            notified.await;
        }
    }

    pub(super) fn start_connect(&self, ip: IpAddr, remote: SocketAddr) -> io::Result<TcpStream> {
        let id = {
            let mut inner = self.shared.inner.lock().unwrap();
            inner.check()?;
            let isn = random()?;
            let mut result = Err(table::Error::AddressInUse);
            for _ in 0..16384 {
                let local = SocketAddr::new(ip, inner.port());
                result = inner
                    .tcp
                    .connect(self.shared.epoch.elapsed(), local, remote, isn);
                if result != Err(table::Error::AddressInUse) {
                    break;
                }
            }
            let id = result.map_err(tcp_error)?;
            inner.tcp_waiters.insert(id, Waiters::default());
            id
        };
        // Dropping the stream on future cancellation synchronously releases the connection so no orphaned SYN-SENT remains.
        Ok(TcpStream {
            stack: self.clone(),
            id,
        })
    }

    /// Explicit close wakes all waiters; normal handle drop stops the driver once the last Stack/stream/socket is dropped.
    pub fn close(&self) {
        stop(&self.shared);
        self.wake();
    }

    pub fn diagnostics(&self) -> table::Diagnostics {
        self.shared.inner.lock().unwrap().tcp.diagnostics()
    }

    /// Explicitly samples all connections; not run automatically on the driver's per-packet path.
    pub fn send_states(&self) -> Vec<tcp::SendState> {
        self.shared.inner.lock().unwrap().tcp.send_states()
    }
}

pub struct TcpStream {
    pub(super) stack: Stack,
    pub(super) id: ConnectionId,
}

impl Output<'_> {
    pub(super) fn submit(
        &mut self,
        inner: &mut Inner,
        shared: &Shared,
        now: Duration,
    ) -> Option<bool> {
        let mut udp_freed = false;
        for remaining in (1..=DRIVER_BATCH).rev() {
            let permit = match self.channel.try_reserve() {
                Ok(permit) => permit,
                Err(mpsc::error::TrySendError::Full(_)) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => return None,
            };
            // Encode a connection's consecutive segments in one batch bounded by available output capacity and batch remainder,
            // then alternate with UDP; the driver is the sole sender on the output channel, so capacity cannot be stolen.
            if self.tcp_out.is_empty() && !(self.prefer_udp && !inner.udp_out.is_empty()) {
                let limit = (self.channel.capacity() + 1).min(remaining).min(TCP_BURST);
                if inner
                    .tcp
                    .poll_encoded(
                        now,
                        shared.config.tcp.mtu,
                        limit,
                        shared.packet_pool.as_ref(),
                        &mut self.tcp_out,
                    )
                    .is_err()
                {
                    return None;
                }
            }
            if let Some(packet) = self.tcp_out.pop_front() {
                let Ok(packet) = packet else { return None };
                permit.send(packet);
                self.prefer_udp = true;
            } else if let Some((owner, packet)) = inner.udp_out.pop_front() {
                inner.udp_out_bytes -= packet.len();
                inner.udp_paths.sent(&packet, owner, now);
                permit.send(packet);
                udp_freed = true;
                self.prefer_udp = false;
            } else {
                break;
            }
        }
        debug_assert!(self.tcp_out.is_empty());
        Some(udp_freed)
    }

    pub(super) async fn wait_for_capacity(&mut self) -> bool {
        self.channel.reserve().await.is_ok()
    }
}
