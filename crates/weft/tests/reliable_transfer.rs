//! Connects standalone send/receive components over a deterministic link to test multi-window transfers, ACK loss, reordering, and receive backpressure.
//! Omits TCP handshakes, packet headers, and congestion control; does not replace full-stack interop tests.

use std::{collections::BTreeMap, time::Duration};

use weft::{
    receive::ReceiveBuffer,
    send::{SendBuffer, Transmission},
};

enum Event {
    Data(Transmission),
    Ack {
        sequence: u32,
        window: usize,
        sacks: [Option<(u32, u32)>; 3],
    },
}

struct Link {
    events: BTreeMap<(u64, u64), Event>,
    rng: u32,
    serial: u64,
    loss_percent: u32,
}

impl Link {
    fn send(&mut self, now: u64, event: Event) {
        self.rng = self.rng.wrapping_mul(1664525).wrapping_add(1013904223);
        if self.rng % 100 < self.loss_percent {
            return;
        }
        self.serial += 1;
        // One-way delay 30–69 ms; independent per-packet delays induce reordering.
        self.events.insert(
            (now + 30 + u64::from((self.rng >> 16) % 40), self.serial),
            event,
        );
    }
}

fn transfer(loss_percent: u32, origin: u32) {
    let expected: Vec<u8> = (0..262144).map(|i| (i * 13 + i / 47) as u8).collect();
    let mut output = Vec::new();
    let mut tx = SendBuffer::new(origin, expected.len()).unwrap();
    let mut rx = ReceiveBuffer::new(origin, 8192, 64).unwrap();
    let mut link = Link {
        events: BTreeMap::new(),
        rng: 0x9421_67ad,
        serial: 0,
        loss_percent,
    };
    assert_eq!(tx.write(&expected), expected.len());
    let mut peer_window = 8192;
    let mut packets = 0;
    for tick in 0..120000_u64 {
        let now = tick * 5;
        let clock = Duration::from_millis(now);
        while link
            .events
            .first_key_value()
            .is_some_and(|((at, _), _)| *at <= now)
        {
            match link.events.pop_first().unwrap().1 {
                Event::Data(segment) => {
                    let _ = rx.insert(segment.sequence, &segment.payload, false);
                    link.send(
                        now,
                        Event::Ack {
                            sequence: rx.ack(),
                            window: rx.window(),
                            sacks: rx.sack_ranges(),
                        },
                    );
                }
                Event::Ack {
                    sequence,
                    window,
                    sacks,
                } => {
                    if tx.acknowledge(clock, sequence, &sacks).is_ok() {
                        peer_window = window;
                    }
                }
            }
        }
        // Application reads 2 KiB every 20 ms to induce receive backpressure; window updates may also be lost.
        if tick % 4 == 0 {
            let mut data = [0; 2048];
            let n = rx.read(&mut data);
            output.extend_from_slice(&data[..n]);
            if n > 0 {
                link.send(
                    now,
                    Event::Ack {
                        sequence: rx.ack(),
                        window: rx.window(),
                        sacks: rx.sack_ranges(),
                    },
                );
            }
        }
        if let Some(segment) = tx.retransmit(clock, 1000).unwrap() {
            packets += 1;
            link.send(now, Event::Data(segment));
        }
        for _ in 0..8 {
            let budget = peer_window.saturating_sub(tx.bytes_in_flight()).min(1000);
            let Some(segment) = tx.transmit(clock, budget).unwrap() else {
                break;
            };
            packets += 1;
            link.send(now, Event::Data(segment));
        }
        assert!(rx.buffered_len() <= 8192);
        if tx.buffered_len() == 0 && output.len() == expected.len() {
            assert_eq!(output, expected);
            assert!(
                packets < 3000,
                "unexpected retransmission amplification: {packets}"
            );
            return;
        }
        // Standalone components have no persist timer yet; keep a periodic window refresh so its absence is not mistaken for a reliability bug.
        if tick % 200 == 0 {
            peer_window = rx.window().max(1);
        }
    }
    panic!(
        "transfer stalled: loss={loss_percent}, delivered={}, buffered={}, flight={}",
        output.len(),
        tx.buffered_len(),
        tx.bytes_in_flight()
    );
}

#[test]
fn reliable_transfer_with_reorder_and_slow_reader() {
    transfer(0, 100);
}

#[test]
fn reliable_transfer_with_bidirectional_loss_and_sequence_wrap() {
    transfer(8, u32::MAX - 100);
}
