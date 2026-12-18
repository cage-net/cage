//! Bounded UDP transmit receipts and path MTU estimates. Records only first fragments handed off to the lower output channel.
//! Full path tables evict round-robin by slot without scanning idle paths; closing a socket reclaims entries via the owner index.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use crate::{
    icmp::{Feedback, FeedbackKind, QuotedTransport},
    udp::SocketId,
};

const RECEIPTS: usize = 16;
const RECENT: usize = RECEIPTS / 2;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const RECEIPT_TTL: Duration = Duration::from_secs(60);
const PATH_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Flow(SocketAddr, SocketAddr);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Receipt {
    transport: QuotedTransport,
    length: usize,
    at: Duration,
}

struct Path {
    flow: Flow,
    owner: Option<SocketId>,
    receipts: VecDeque<Receipt>,
    samples: VecDeque<Receipt>,
    next_sample: Duration,
    mtu: Option<(usize, Duration)>,
}

pub(crate) struct Paths {
    capacity: usize,
    index: HashMap<Flow, usize>,
    owners: HashMap<SocketId, HashSet<Flow>>,
    slots: Vec<Option<Path>>,
    free: Vec<usize>,
    cursor: usize,
}

impl Paths {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            index: HashMap::new(),
            owners: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            cursor: 0,
        }
    }

    pub fn mtu(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        now: Duration,
        ceiling: usize,
    ) -> usize {
        self.index
            .get(&Flow(local, remote))
            .and_then(|&slot| self.slots[slot].as_ref())
            .and_then(|path| path.mtu)
            .filter(|&(_, until)| now < until)
            .map_or(ceiling, |(mtu, _)| mtu.min(ceiling))
    }

    // Input comes from our own encoder. Locate only plain UDP packets or UDP-bearing first fragments without recomputing checksums.
    pub fn sent(&mut self, packet: &[u8], owner: Option<SocketId>, now: Duration) {
        if self.capacity == 0 {
            return;
        }
        let (local, remote, offset) = match packet.first().map(|byte| byte >> 4) {
            Some(4) if packet.len() >= 28 && packet[9] == 17 => {
                if u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff != 0 {
                    return;
                }
                (
                    Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).unwrap()).into(),
                    Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap()).into(),
                    usize::from(packet[0] & 15) * 4,
                )
            }
            Some(6) if packet.len() >= 48 => {
                let offset = match packet[6] {
                    17 => 40,
                    44 if packet.len() >= 56
                        && packet[40] == 17
                        && u16::from_be_bytes([packet[42], packet[43]]) & 0xfff8 == 0 =>
                    {
                        48
                    }
                    _ => return,
                };
                (
                    Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap()).into(),
                    Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()).into(),
                    offset,
                )
            }
            _ => return,
        };
        let Some(header) = packet.get(offset..offset + 8) else {
            return;
        };
        let flow = Flow(
            SocketAddr::new(local, u16::from_be_bytes([header[0], header[1]])),
            SocketAddr::new(remote, u16::from_be_bytes([header[2], header[3]])),
        );
        let slot = if let Some(&slot) = self.index.get(&flow) {
            if self.slots[slot].as_ref().unwrap().owner != owner {
                self.remove(slot);
                self.insert(slot, flow, owner);
            }
            slot
        } else {
            let slot = if let Some(slot) = self.free.pop() {
                slot
            } else if self.slots.len() < self.capacity {
                self.slots.push(None);
                self.slots.len() - 1
            } else {
                let slot = self.cursor;
                self.cursor = (self.cursor + 1) % self.capacity;
                self.remove(slot);
                slot
            };
            self.insert(slot, flow, owner);
            slot
        };
        let path = self.slots[slot].as_mut().unwrap();
        if path.receipts.len() == RECENT {
            path.receipts.pop_front();
        }
        let receipt = Receipt {
            transport: QuotedTransport::Udp {
                length: u16::from_be_bytes([header[4], header[5]]),
                checksum: u16::from_be_bytes([header[6], header[7]]),
            },
            length: packet.len(),
            at: now,
        };
        path.receipts.push_back(receipt);
        // Keep time-sampled receipts so high packet rates do not overwrite all evidence before an ICMP round trip completes.
        if now >= path.next_sample {
            if path.samples.len() == RECEIPTS - RECENT {
                path.samples.pop_front();
            }
            path.samples.push_back(receipt);
            path.next_sample = now + SAMPLE_INTERVAL;
        }
    }

    fn insert(&mut self, slot: usize, flow: Flow, owner: Option<SocketId>) {
        self.index.insert(flow, slot);
        if let Some(owner) = owner {
            self.owners.entry(owner).or_default().insert(flow);
        }
        self.slots[slot] = Some(Path {
            flow,
            owner,
            receipts: VecDeque::with_capacity(RECENT),
            samples: VecDeque::with_capacity(RECEIPTS - RECENT),
            next_sample: Duration::ZERO,
            mtu: None,
        });
    }

    fn remove(&mut self, slot: usize) {
        let path = self.slots[slot].take().unwrap();
        self.index.remove(&path.flow);
        if let Some(owner) = path.owner {
            let flows = self.owners.get_mut(&owner).unwrap();
            flows.remove(&path.flow);
            if flows.is_empty() {
                self.owners.remove(&owner);
            }
        }
    }

    pub fn close(&mut self, owner: SocketId) {
        let Some(flows) = self.owners.remove(&owner) else {
            return;
        };
        for flow in flows {
            let slot = self.index.remove(&flow).unwrap();
            self.slots[slot] = None;
            self.free.push(slot);
        }
    }

    /// Returns whether the feedback matched and which owner (if any) to notify; a matched receipt is consumed once.
    pub fn receive(
        &mut self,
        feedback: &Feedback,
        now: Duration,
        ceiling: usize,
    ) -> Option<Option<SocketId>> {
        let &slot = self.index.get(&Flow(feedback.local, feedback.remote))?;
        let path = self.slots[slot].as_mut()?;
        let receipt = *path.receipts.iter().chain(&path.samples).find(|receipt| {
            receipt.transport == feedback.transport
                && receipt.length == feedback.quoted_len
                && now.saturating_sub(receipt.at) < RECEIPT_TTL
        })?;
        if let FeedbackKind::PacketTooBig { mtu } = feedback.kind {
            let mtu = if mtu == 0 && feedback.local.is_ipv4() {
                [
                    65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 68,
                ]
                .into_iter()
                .find(|&mtu| mtu < feedback.quoted_len)?
            } else {
                usize::try_from(mtu).ok()?
            };
            let current = path
                .mtu
                .filter(|&(_, until)| now < until)
                .map_or(ceiling, |(mtu, _)| mtu.min(ceiling));
            if mtu < if feedback.local.is_ipv6() { 1280 } else { 68 }
                || mtu >= current
                || mtu >= feedback.quoted_len
            {
                return None;
            }
            path.mtu = Some((mtu, now + PATH_TTL));
        }
        // The same transmission may reside in both the recent and sampled rings; purge both on consumption to prevent feedback replay.
        path.receipts.retain(|entry| *entry != receipt);
        path.samples.retain(|entry| *entry != receipt);
        Some(path.owner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        icmp,
        udp::{self, UdpTable},
    };

    fn wire(v6: bool, port: u16) -> Vec<u8> {
        let local = if v6 {
            "[2001:db8::1]:1000"
        } else {
            "192.0.2.1:1000"
        }
        .parse()
        .unwrap();
        let mut remote: SocketAddr = if v6 {
            "[2001:db8::2]:2000"
        } else {
            "192.0.2.2:2000"
        }
        .parse()
        .unwrap();
        remote.set_port(port);
        udp::encode_slice(local, remote, &[7; 1400], 1500).unwrap()
    }

    fn feedback(wire: &[u8], mtu: u32) -> Feedback {
        let error = icmp::error_reply(wire, icmp::ErrorKind::PacketTooBig { mtu }, 1280, None)
            .unwrap()
            .unwrap();
        icmp::decode_error(&error).unwrap().unwrap()
    }

    #[test]
    fn feedback_requires_live_exact_sent_signature_and_is_consumed_once() {
        for v6 in [false, true] {
            let wire = wire(v6, 2000);
            let feedback = feedback(&wire, 1280);
            let mut paths = Paths::new(2);
            assert_eq!(paths.receive(&feedback, Duration::ZERO, 1500), None);
            paths.sent(&wire, None, Duration::ZERO);
            for bad in [
                Feedback {
                    quoted_len: feedback.quoted_len + 1,
                    ..feedback
                },
                Feedback {
                    transport: QuotedTransport::Udp {
                        length: 1408,
                        checksum: 0,
                    },
                    ..feedback
                },
                Feedback {
                    kind: FeedbackKind::PacketTooBig { mtu: 10 },
                    ..feedback
                },
                Feedback {
                    kind: FeedbackKind::PacketTooBig { mtu: 1500 },
                    ..feedback
                },
            ] {
                assert_eq!(paths.receive(&bad, Duration::from_secs(1), 1500), None);
            }
            assert_eq!(
                paths.receive(&feedback, Duration::from_secs(1), 1500),
                Some(None)
            );
            assert_eq!(paths.receive(&feedback, Duration::from_secs(1), 1500), None);
            assert_eq!(
                paths.mtu(
                    feedback.local,
                    feedback.remote,
                    Duration::from_secs(600),
                    1500
                ),
                1280
            );
            assert_eq!(
                paths.mtu(
                    feedback.local,
                    feedback.remote,
                    Duration::from_secs(601),
                    1500
                ),
                1500
            );
            paths.sent(&wire, None, Duration::from_secs(601));
            assert_eq!(
                paths.receive(&feedback, Duration::from_secs(661), 1500),
                None
            );
        }
    }

    #[test]
    fn bounded_fifo_eviction_close_and_owner_change_remove_stale_state() {
        let mut sockets = UdpTable::new(2, 1, 100);
        let owner = sockets.bind("192.0.2.1:1000".parse().unwrap()).unwrap();
        let mut paths = Paths::new(2);
        for port in 1..=100 {
            paths.sent(&wire(false, port), Some(owner), Duration::ZERO);
            assert!(paths.index.len() <= 2);
            assert!(paths.slots.len() <= 2);
            assert!(paths.owners[&owner].len() <= 2);
        }
        let packet = wire(false, 100);
        let feedback = feedback(&packet, 1280);
        assert_eq!(
            paths.receive(&feedback, Duration::ZERO, 1500),
            Some(Some(owner))
        );
        paths.sent(&packet, None, Duration::ZERO); // Switching the same 4-tuple to a transparent source must not inherit old owner state.
        assert_eq!(
            paths.mtu(feedback.local, feedback.remote, Duration::ZERO, 1500),
            1500
        );
        paths.close(owner);
        assert!(paths.owners.is_empty());
        assert_eq!(paths.index.len(), 1);
        paths.sent(&packet, Some(owner), Duration::ZERO);
        paths.close(owner);
        assert!(paths.index.is_empty());
        for port in 1..=100 {
            paths.sent(&wire(false, port), Some(owner), Duration::ZERO);
            paths.close(owner);
        }
        assert!(paths.free.len() <= 2);
        assert!(paths.slots.len() <= 2);
    }

    #[test]
    fn receipt_ring_is_bounded_and_can_be_disabled() {
        let mut paths = Paths::new(1);
        let packet = wire(false, 2000);
        for _ in 0..100 {
            paths.sent(&packet, None, Duration::ZERO);
        }
        let path = paths.slots[0].as_ref().unwrap();
        assert_eq!(path.receipts.len(), RECENT);
        assert_eq!(path.samples.len(), 1);
        let mut disabled = Paths::new(0);
        disabled.sent(&packet, None, Duration::ZERO);
        assert!(disabled.index.is_empty());
    }

    #[test]
    fn sampled_receipt_survives_a_fast_burst_until_delayed_router_feedback() {
        let first = wire(false, 2000);
        let feedback = feedback(&first, 1280);
        let mut paths = Paths::new(1);
        paths.sent(&first, None, Duration::ZERO);
        for value in 1..=100 {
            let packet =
                udp::encode_slice(feedback.local, feedback.remote, &[value; 1400], 1500).unwrap();
            paths.sent(&packet, None, Duration::from_millis(1));
        }
        assert_eq!(
            paths.receive(&feedback, Duration::from_millis(500), 1500),
            Some(None)
        );
        assert_eq!(
            paths.receive(&feedback, Duration::from_millis(500), 1500),
            None
        );
        for second in 1..=100 {
            paths.sent(&first, None, Duration::from_secs(second));
        }
        let path = paths.slots[0].as_ref().unwrap();
        assert!(path.receipts.len() + path.samples.len() <= RECEIPTS);
    }
}
