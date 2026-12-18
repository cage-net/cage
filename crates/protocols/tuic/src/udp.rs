//! TUIC v5 UDP relay: native mode uses QUIC datagrams, quic mode uses unidirectional streams.

use crate::codec::{self, Command, PacketHeader, Reassembler};
use crate::stream::ActiveGuard;
use crate::{Live, UdpMode};
use bytes::Bytes;
use futures_util::FutureExt;
use outbound::{ConnectionInfo, Datagrams, Io, Target};
use quinn::SendDatagramError;
use std::io;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore, mpsc};

/// Maximum queued inbound fragments per session; excess fragments are dropped.
const INBOUND_QUEUE: usize = 256;
/// Maximum concurrent in-flight send streams in quic mode.
const IN_FLIGHT_STREAMS: usize = 64;
/// Size limit and timeout for reading a single inbound unidirectional stream.
const MAX_STREAM: usize = 128 * 1024;
const STREAM_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) type Inbound = (PacketHeader, Vec<u8>);

/// Parses inbound bytes (a datagram or the full contents of a unidirectional stream) and dispatches to the matching session; unrecognized or orphaned packets are dropped.
pub(crate) fn dispatch(live: &Live, bytes: &[u8]) {
    let Some((Command::Packet(header), used)) = codec::parse(bytes) else {
        return;
    };
    let payload = &bytes[used..];
    if payload.len() != usize::from(header.size) {
        return;
    }
    let sender = live.udp.lock().unwrap().get(&header.assoc_id).cloned();
    if let Some(sender) = sender {
        let _ = sender.try_send((header, payload.to_vec()));
    }
}

/// Reads datagrams from the server until the connection closes.
pub(crate) async fn receive_datagrams(live: Arc<Live>) {
    while let Ok(bytes) = live.connection.read_datagram().await {
        dispatch(&live, &bytes);
    }
}

/// Accepts server-opened unidirectional streams (return datagrams in quic mode) until the connection closes.
pub(crate) async fn receive_streams(live: Arc<Live>) {
    while let Ok(mut stream) = live.connection.accept_uni().await {
        let live = live.clone();
        tokio::spawn(async move {
            if let Ok(Ok(bytes)) =
                tokio::time::timeout(STREAM_TIMEOUT, stream.read_to_end(MAX_STREAM)).await
            {
                dispatch(&live, &bytes);
            }
        });
    }
}

/// The association carrier is fixed by the first packet actually sent; creating an early association alone does not alter the configured mode.
struct RelayMode {
    configured: UdpMode,
    selected: OnceLock<UdpMode>,
}
impl RelayMode {
    fn new(configured: UdpMode) -> Self {
        Self {
            configured,
            selected: OnceLock::new(),
        }
    }
    fn select(&self, early: bool) -> UdpMode {
        *self.selected.get_or_init(|| {
            if early {
                UdpMode::Quic
            } else {
                self.configured
            }
        })
    }
}

pub(crate) struct TuicUdp {
    live: Arc<Live>,
    mode: RelayMode,
    info: ConnectionInfo,
    assoc_id: u16,
    next_packet: AtomicU16,
    inbound: Mutex<(mpsc::Receiver<Inbound>, Reassembler)>,
    streams: Arc<Semaphore>,
    _active: ActiveGuard,
}

impl TuicUdp {
    pub(crate) fn new(live: Arc<Live>, mode: UdpMode, info: ConnectionInfo) -> io::Result<Self> {
        let (sender, receiver) = mpsc::channel(INBOUND_QUEUE);
        let assoc_id = {
            let mut sessions = live.udp.lock().unwrap();
            let id = (0..=u16::MAX)
                .map(|_| live.next_assoc.fetch_add(1, Ordering::Relaxed))
                .find(|id| !sessions.contains_key(id))
                .ok_or_else(|| io::Error::other("association IDs exhausted"))?;
            sessions.insert(id, sender);
            id
        };
        Ok(Self {
            assoc_id,
            mode: RelayMode::new(mode),
            info,
            next_packet: AtomicU16::new(0),
            inbound: Mutex::new((receiver, Reassembler::default())),
            streams: Arc::new(Semaphore::new(IN_FLIGHT_STREAMS)),
            _active: ActiveGuard::new(live.clone()),
            live,
        })
    }

    fn lost(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionReset, error)
    }
}

impl Datagrams for TuicUdp {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            // Drop datagrams whose address cannot be encoded.
            let Ok(address) = codec::address(&target.host, target.port) else {
                return Ok(());
            };
            let packet_id = self.next_packet.fetch_add(1, Ordering::Relaxed);
            // Quinn may retain unsent datagrams when 0-RTT is rejected, making per-packet replay impossible to track.
            // Early UDP uses unidirectional streams as allowed by the protocol; associations created after auth use the configured mode.
            // The first packet actually sent fixes the association mode and cannot switch carriers afterward.
            let mode = self.mode.select(self.live.ready.borrow().is_none());
            match mode {
                UdpMode::Native => {
                    let Some(max) = self.live.connection.max_datagram_size() else {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "server does not support datagrams",
                        ));
                    };
                    let Some(parts) = codec::split(payload.len(), max, address.len()) else {
                        return Ok(());
                    };
                    let total = parts.len() as u8;
                    for (id, range) in parts.into_iter().enumerate() {
                        let mut packet = codec::packet(
                            self.assoc_id,
                            packet_id,
                            total,
                            id as u8,
                            range.len() as u16,
                            (id == 0).then_some(address.as_slice()),
                        );
                        packet.extend_from_slice(&payload[range]);
                        match self.live.connection.send_datagram(Bytes::from(packet)) {
                            Ok(()) => {}
                            Err(SendDatagramError::TooLarge) => return Ok(()),
                            Err(error) => return Err(Self::lost(error)),
                        }
                    }
                }
                UdpMode::Quic => {
                    let Ok(size) = u16::try_from(payload.len()) else {
                        return Ok(());
                    };
                    // Drop when too many streams are in flight to prevent unbounded buildup if the peer slows down.
                    let Ok(permit) = self.streams.clone().try_acquire_owned() else {
                        return Ok(());
                    };
                    let mut packet =
                        codec::packet(self.assoc_id, packet_id, 1, 0, size, Some(&address));
                    packet.extend_from_slice(payload);
                    let live = self.live.clone();
                    let info = self.info.clone();
                    tokio::spawn(async move {
                        let _ = async {
                            let mut stream =
                                live.connection.open_uni().await.map_err(Self::lost)?;
                            // Synchronously check handshake completion so ordinary streams are not mistaken for early streams while auth is queued.
                            let early = live.handshake.clone().now_or_never().is_none();
                            let sent = stream.write_all(&packet).await;
                            if sent.is_ok() {
                                if early {
                                    info.mark_early_data_sent();
                                }
                                let _ = stream.finish();
                            }
                            let rejected = matches!(sent, Err(quinn::WriteError::ZeroRttRejected));
                            if (early || rejected) && !live.wait_ready().await? {
                                let mut stream =
                                    live.connection.open_uni().await.map_err(Self::lost)?;
                                stream.write_all(&packet).await.map_err(Self::lost)?;
                                stream.finish().map_err(Self::lost)?;
                            } else {
                                sent.map_err(Self::lost)?;
                            }
                            Ok::<_, io::Error>(())
                        }
                        .await;
                        drop(permit);
                    });
                }
            }
            Ok(())
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut inbound = self.inbound.lock().await;
            loop {
                let (header, data) = tokio::select! {
                    error = self.live.connection.closed() => return Err(Self::lost(error)),
                    item = inbound.0.recv() => item.ok_or_else(|| Self::lost("session closed"))?,
                };
                if let Some(done) = inbound.1.push(header, data, Instant::now()) {
                    return Ok(done);
                }
            }
        })
    }
}

impl Drop for TuicUdp {
    fn drop(&mut self) {
        self.live.udp.lock().unwrap().remove(&self.assoc_id);
        if self.live.connection.close_reason().is_some() {
            return;
        }
        let live = self.live.clone();
        let command = codec::dissociate(self.assoc_id);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if live.wait_ready().await.is_ok()
                    && let Ok(mut stream) = live.connection.open_uni().await
                    && stream.write_all(&command).await.is_ok()
                {
                    let _ = stream.finish();
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn association_mode_is_fixed_by_first_send() {
        let early = RelayMode::new(UdpMode::Native);
        assert!(matches!(early.select(true), UdpMode::Quic));
        assert!(matches!(early.select(false), UdpMode::Quic));
        let deferred = RelayMode::new(UdpMode::Native);
        assert!(matches!(deferred.select(false), UdpMode::Native));
        assert!(matches!(deferred.select(true), UdpMode::Native));
        let quic = RelayMode::new(UdpMode::Quic);
        assert!(matches!(quic.select(false), UdpMode::Quic));
    }
}
