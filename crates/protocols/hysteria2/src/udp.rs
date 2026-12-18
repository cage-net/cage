use crate::{Live, codec};
use outbound::{Datagrams, Error, Io, Target};
use std::{
    collections::HashMap,
    io,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, mpsc};

pub(crate) struct Packet {
    id: u16,
    index: u8,
    count: u8,
    target: Target,
    payload: Vec<u8>,
}
pub(crate) fn decode(mut bytes: &[u8]) -> Option<(u32, Packet)> {
    let session = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?);
    let id = u16::from_be_bytes(bytes.get(4..6)?.try_into().ok()?);
    let index = *bytes.get(6)?;
    let count = *bytes.get(7)?;
    if count == 0 || (count > 1 && index >= count) {
        return None;
    }
    bytes = &bytes[8..];
    let length = codec::take_varint(&mut bytes)?;
    let target = codec::target(bytes.get(..length)?)?;
    let payload = bytes.get(length..)?.to_vec();
    if payload.len() > 65507 {
        return None;
    }
    Some((
        session,
        Packet {
            id,
            index,
            count,
            target,
            payload,
        },
    ))
}
pub(crate) fn receive(live: &Arc<Live>) {
    let weak = Arc::downgrade(live);
    let connection = live.connection.clone();
    tokio::spawn(async move {
        while let Ok(bytes) = connection.read_datagram().await {
            let Some(live) = weak.upgrade() else {
                break;
            };
            if let Some((session, packet)) = decode(&bytes)
                && let Some(sender) = live.sessions.lock().unwrap().get(&session)
            {
                let _ = sender.try_send(packet);
            }
        }
        if let Some(live) = weak.upgrade() {
            live.sessions.lock().unwrap().clear();
        }
    });
}
struct Fragments {
    created: Instant,
    target: Target,
    parts: Vec<Option<Vec<u8>>>,
    size: usize,
}
struct Receiver {
    incoming: mpsc::Receiver<Packet>,
    reassembler: Reassembler,
}
#[derive(Default)]
pub(crate) struct Reassembler {
    fragments: HashMap<u16, Fragments>,
}
pub(crate) struct Session {
    live: Arc<Live>,
    id: u32,
    next_packet: AtomicU16,
    recv: Mutex<Receiver>,
}
impl Session {
    pub(crate) fn new(live: Arc<Live>) -> Result<Self, Error> {
        let (send, incoming) = mpsc::channel(128);
        // Never reuse a session ID on the same connection, even after its local session closes.
        let id = live
            .next_session
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Error::Protocol("Hysteria2 session limit reached; please reconnect".into()))?;
        live.sessions.lock().unwrap().insert(id, send);
        Ok(Self {
            live,
            id,
            next_packet: AtomicU16::new(0),
            recv: Mutex::new(Receiver {
                incoming,
                reassembler: Reassembler::default(),
            }),
        })
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.live.sessions.lock().unwrap().remove(&self.id);
    }
}
impl Datagrams for Session {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            send(
                &self.live.connection,
                self.id,
                &self.next_packet,
                target,
                payload,
            )
        })
    }
    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut recv = self.recv.lock().await;
            loop {
                let packet = recv
                    .incoming
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
                if let Some(result) = recv.reassembler.accept(packet) {
                    return Ok(result);
                }
            }
        })
    }
}

pub(crate) fn send(
    connection: &quinn::Connection,
    id: u32,
    next: &AtomicU16,
    target: &Target,
    payload: &[u8],
) -> io::Result<()> {
    let Ok(address) = codec::address(target) else {
        return Ok(());
    };
    if payload.len() > 65507 {
        return Ok(());
    }
    let mut header = Vec::new();
    header.extend_from_slice(&id.to_be_bytes());
    header.extend_from_slice(&next.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    header.extend_from_slice(&[0, 1]);
    codec::varint(&mut header, address.len());
    header.extend_from_slice(address.as_bytes());
    let Some(maximum) = connection.max_datagram_size() else {
        return Err(io::ErrorKind::Unsupported.into());
    };
    let Some(capacity) = maximum.checked_sub(header.len()).filter(|&n| n > 0) else {
        return Ok(());
    };
    let count = payload.len().div_ceil(capacity).max(1);
    if count > 255 {
        return Ok(());
    }
    for index in 0..count {
        let mut packet = header.clone();
        packet[6] = index as u8;
        packet[7] = count as u8;
        packet.extend_from_slice(
            &payload[index * capacity..payload.len().min((index + 1) * capacity)],
        );
        match connection.send_datagram(packet.into()) {
            Ok(()) => {}
            Err(quinn::SendDatagramError::TooLarge) => break,
            Err(error) => return Err(io::Error::other(error)),
        }
    }
    Ok(())
}

impl Reassembler {
    pub(crate) fn accept(&mut self, packet: Packet) -> Option<(Target, Vec<u8>)> {
        self.fragments
            .retain(|_, fragments| fragments.created.elapsed() < Duration::from_secs(5));
        if packet.count == 1 {
            return Some((packet.target, packet.payload));
        }
        if !self.fragments.contains_key(&packet.id) && self.fragments.len() >= 64 {
            return None;
        }
        let fragments = self
            .fragments
            .entry(packet.id)
            .or_insert_with(|| Fragments {
                created: Instant::now(),
                target: packet.target.clone(),
                parts: vec![None; packet.count as usize],
                size: 0,
            });
        if fragments.target != packet.target || fragments.parts.len() != packet.count as usize {
            self.fragments.remove(&packet.id);
            return None;
        }
        let part = &mut fragments.parts[packet.index as usize];
        if part.is_none() {
            fragments.size += packet.payload.len();
            *part = Some(packet.payload);
        }
        if fragments.size > 65507 {
            self.fragments.remove(&packet.id);
            return None;
        }
        if fragments.parts.iter().all(Option::is_some) {
            let fragments = self.fragments.remove(&packet.id).unwrap();
            return Some((
                fragments.target,
                fragments.parts.into_iter().flatten().flatten().collect(),
            ));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(id: u16, index: u8, count: u8, payload: Vec<u8>) -> Packet {
        Packet {
            id,
            index,
            count,
            target: Target {
                host: "::1".into(),
                port: 53,
            },
            payload,
        }
    }
    #[test]
    fn reassembly_handles_reordering_duplicates_expiry_and_size_limits() {
        let mut recv = Reassembler::default();
        // A 32 KiB packet, out of order, with one duplicate.
        let payload: Vec<u8> = (0..32768).map(|i| (i % 251) as u8).collect();
        for index in (1..32).rev() {
            assert!(
                recv.accept(packet(
                    1,
                    index,
                    32,
                    payload[index as usize * 1024..(index as usize + 1) * 1024].to_vec()
                ))
                .is_none()
            );
        }
        assert!(
            recv.accept(packet(1, 1, 32, payload[1024..2048].to_vec()))
                .is_none()
        );
        assert!(
            recv.accept(packet(2, 0, 2, b"other-session-packet".to_vec()))
                .is_none()
        );
        assert!(
            recv.accept(packet(1, 0, 32, payload[..1024].to_vec()))
                .unwrap()
                .1
                == payload
        );
        assert!(recv.fragments.contains_key(&2));
        recv.fragments.get_mut(&2).unwrap().created = Instant::now() - Duration::from_secs(6);
        assert!(recv.accept(packet(2, 1, 2, b"late".to_vec())).is_none());
        assert!(recv.accept(packet(3, 0, 2, vec![0; 40000])).is_none());
        assert!(recv.accept(packet(3, 1, 2, vec![0; 40000])).is_none());
        assert!(!recv.fragments.contains_key(&3));
        assert_eq!(
            recv.accept(packet(4, 0, 1, vec![])).unwrap().1,
            Vec::<u8>::new()
        );
    }
    #[test]
    fn malformed_datagrams_are_discarded() {
        for input in [
            &b""[..],
            &b"12345678"[..],
            &[0, 0, 0, 0, 0, 0, 2, 2, 0][..],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0][..],
        ] {
            assert!(decode(input).is_none());
        }
    }
}
