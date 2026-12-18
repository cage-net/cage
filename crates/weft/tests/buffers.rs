use std::time::Duration;

use weft::{
    receive::{ReceiveBuffer, ReceiveError},
    send::{SendBuffer, SendError},
    sequence,
};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[test]
fn nextseg_distinguishes_proven_holes_optimistic_repairs_and_single_rescue() {
    let mut tx = SendBuffer::new(u32::MAX - 15, 128).unwrap();
    tx.write(&[7; 40]);
    for _ in 0..8 {
        tx.transmit(ms(0), 4).unwrap();
    }
    let origin = u32::MAX - 15;
    let seq = |offset| origin.wrapping_add(offset);
    let sacks = [
        Some((seq(4), seq(8))),
        Some((seq(12), seq(20))),
        Some((seq(24), seq(28))),
    ];
    for n in 1..=3 {
        tx.acknowledge(ms(n), seq(0), &sacks).unwrap();
    }
    assert_eq!(tx.retransmit(ms(4), 4).unwrap().unwrap().sequence, seq(0));
    assert_eq!(tx.retransmit(ms(4), 4).unwrap().unwrap().sequence, seq(8));
    assert!(tx.retransmit(ms(4), 4).unwrap().is_none());
    assert_eq!(tx.transmit(ms(4), 4).unwrap().unwrap().sequence, seq(32));
    assert_eq!(tx.transmit(ms(4), 4).unwrap().unwrap().sequence, seq(36));
    assert_eq!(
        tx.retransmit_fallback(ms(4), 4).unwrap().unwrap().sequence,
        seq(20)
    );
    assert!(tx.retransmit_fallback(ms(4), 4).unwrap().is_none());
    tx.acknowledge(ms(5), seq(4), &sacks).unwrap();
    let before = tx.pipe(4);
    let rescue = tx.retransmit_fallback(ms(5), 4).unwrap().unwrap();
    assert_eq!(rescue.sequence, seq(36));
    assert_eq!(tx.pipe(4), before + 4);
    assert!(tx.retransmit_fallback(ms(5), 4).unwrap().is_none());
    tx.acknowledge(ms(6), seq(40), &[None; 3]).unwrap();
    assert!(!tx.in_recovery());
    assert_eq!(tx.pipe(4), 0);
    let mut tx = SendBuffer::new(0, 64).unwrap();
    tx.write(&[7; 12]);
    tx.transmit(ms(0), 12).unwrap();
    for now in 1..=3 {
        tx.acknowledge(ms(now), 0, &[Some((0, 4)), None, None])
            .unwrap();
    }
    // SACK is only advisory and cannot release data prior to the cumulative ACK, yet the initial repair must still skip SACKed ranges.
    assert_eq!(tx.retransmit(ms(4), 4).unwrap().unwrap().sequence, 4);
    assert_eq!(tx.buffered_len(), 12);
}

#[test]
fn delivery_credit_counts_sack_and_cumulative_union_once_across_wraparound() {
    let origin = u32::MAX - 15;
    let mut tx = SendBuffer::new(origin, 64).unwrap();
    tx.write(&[7; 40]);
    for _ in 0..10 {
        tx.transmit(ms(0), 4).unwrap();
    }
    let seq = |offset| origin.wrapping_add(offset);
    let sacks = [Some((seq(8), seq(16))), Some((seq(12), seq(24))), None];
    assert_eq!(
        tx.acknowledge(ms(10), seq(0), &sacks).unwrap().delivered,
        16
    );
    assert_eq!(tx.acknowledge(ms(10), seq(0), &sacks).unwrap().delivered, 0);
    let partial = tx
        .acknowledge(ms(20), seq(12), &[Some((seq(12), seq(24))), None, None])
        .unwrap();
    assert_eq!(partial.bytes, 12);
    assert_eq!(partial.delivered, 8);
    assert_eq!(
        tx.acknowledge(ms(30), seq(24), &[None; 3])
            .unwrap()
            .delivered,
        0
    );
    assert_eq!(
        tx.acknowledge(ms(40), seq(40), &[None; 3])
            .unwrap()
            .delivered,
        16
    );
}

#[test]
fn transmission_metadata_cap_pauses_new_data_until_ack_reclaims_slots() {
    let mut tx = SendBuffer::new(0, 9000).unwrap();
    tx.write(&[7; 9000]);
    for _ in 0..8192 {
        assert!(tx.transmit(ms(0), 1).unwrap().is_some());
    }
    assert!(tx.transmit(ms(0), 1).unwrap().is_none());
    assert_eq!(tx.bytes_in_flight(), 8192);
    tx.acknowledge(ms(100), 1, &[None; 3]).unwrap();
    assert_eq!(tx.transmit(ms(100), 1).unwrap().unwrap().sequence, 8192);
}

fn sampled_sender() -> SendBuffer {
    let mut tx = SendBuffer::new(u32::MAX - 3, 128).unwrap();
    tx.write(b"abcd");
    tx.transmit(ms(0), 4).unwrap();
    tx.acknowledge(ms(100), 0, &[None; 3]).unwrap();
    tx
}

#[test]
fn tail_probe_requires_fresh_rtt_and_rearms_only_rto_after_one_segment() {
    let mut unknown = SendBuffer::new(0, 128).unwrap();
    unknown.write(b"abcd");
    unknown.transmit(ms(0), 4).unwrap();
    assert_eq!(unknown.probe_deadline(4), None);
    let mut tx = sampled_sender();
    tx.write(b"ABCDEFGHijkl");
    tx.transmit(ms(120), 4).unwrap();
    assert_eq!(tx.probe_deadline(4), Some(ms(520))); // Single segment in flight adds 200 ms delayed-ACK margin.
    tx.transmit(ms(130), 4).unwrap();
    assert_eq!(tx.probe_deadline(4), Some(ms(330)));
    assert!(tx.probe(ms(329), 4, 4).unwrap().is_none());
    let probe = tx.probe(ms(330), 4, 4).unwrap().unwrap();
    assert!(!probe.retransmission);
    assert_eq!(probe.payload.as_ref(), b"ijkl");
    assert_eq!(probe.sequence, 8);
    assert_eq!(tx.bytes_in_flight(), 12);
    assert_eq!(tx.deadline(), Some(ms(1330)));
    assert_eq!(tx.probe_deadline(4), None);
    assert!(tx.probe(ms(400), 4, 4).unwrap().is_none());
    tx.acknowledge(ms(430), 12, &[None; 3]).unwrap();
    assert!(!tx.process_probe_ack(12, false, &[None; 3]));
    tx.write(b"mnop");
    tx.transmit(ms(440), 4).unwrap();
    assert_eq!(tx.probe_deadline(4), Some(ms(840)));
}

#[test]
fn tail_retransmission_respects_receive_window_and_karn_sample_ambiguity() {
    let mut tx = sampled_sender();
    tx.write(b"ABCDEFGHijkl");
    tx.transmit(ms(120), 4).unwrap();
    tx.transmit(ms(120), 4).unwrap();
    // A full new segment does not fit in the receive window; fall back to retransmitting the highest-sequence segment.
    let probe = tx.probe(ms(320), 4, 3).unwrap().unwrap();
    assert!(probe.retransmission);
    assert_eq!(
        (probe.sequence, probe.payload.as_ref()),
        (4, b"EFGH".as_slice())
    );
    assert_eq!(tx.bytes_in_flight(), 8);
    tx.acknowledge(ms(420), 8, &[None; 3]).unwrap();
    assert_eq!(tx.smoothed_rtt(), Some(ms(100)));
    assert!(!tx.process_probe_ack(8, false, &[None; 3]));
    // The first ACK equal to probe end must not clear probe state, nor may a forged out-of-range ACK.
    assert!(!tx.process_probe_ack(1000, false, &[None; 3]));
    tx.transmit(ms(430), 4).unwrap();
    assert_eq!(tx.probe_deadline(4), None);
    tx.acknowledge(ms(530), 12, &[None; 3]).unwrap();
    assert!(tx.process_probe_ack(12, false, &[None; 3]));
    tx.write(b"mnop");
    tx.transmit(ms(540), 4).unwrap();
    assert!(tx.probe_deadline(4).is_some());
}

#[test]
fn dsack_or_duplicate_ack_disproves_tail_probe_loss_and_failures_fall_back_to_rto() {
    for dsack in [false, true] {
        let mut tx = sampled_sender();
        tx.write(b"ABCDEFGH");
        tx.transmit(ms(120), 4).unwrap();
        tx.transmit(ms(120), 4).unwrap();
        tx.probe(ms(320), 4, 0).unwrap().unwrap();
        tx.acknowledge(ms(420), 8, &[None; 3]).unwrap();
        assert!(!tx.process_probe_ack(8, false, &[None; 3]));
        let sacks = if dsack {
            [Some((4, 8)), None, None]
        } else {
            [None; 3]
        };
        assert!(!tx.process_probe_ack(8, !dsack, &sacks));
        tx.write(b"ijkl");
        tx.transmit(ms(430), 4).unwrap();
        tx.acknowledge(ms(530), 12, &[None; 3]).unwrap();
        assert!(!tx.process_probe_ack(12, false, &[None; 3]));
    }
    let mut tx = sampled_sender();
    tx.write(b"ABCDEFGH");
    tx.transmit(ms(120), 4).unwrap();
    tx.transmit(ms(120), 4).unwrap();
    tx.probe(ms(320), 4, 0).unwrap().unwrap();
    assert!(tx.retransmit(ms(1319), 4).unwrap().is_none());
    assert_eq!(tx.retransmit(ms(1320), 4).unwrap().unwrap().sequence, 0);
    assert_eq!(tx.probe_deadline(4), None);
}

#[test]
fn sack_and_fast_recovery_suppress_probe_timer_without_hiding_rto() {
    let mut tx = sampled_sender();
    tx.write(b"ABCDEFGHIJKLMNOP");
    tx.transmit(ms(120), 16).unwrap();
    assert_eq!(tx.probe_deadline(4), Some(ms(320)));
    tx.acknowledge(ms(150), 0, &[Some((4, 8)), None, None])
        .unwrap();
    assert_eq!(tx.probe_deadline(4), None);
    tx.acknowledge(ms(160), 0, &[Some((4, 16)), None, None])
        .unwrap();
    assert!(tx.detect_sack_loss(4));
    assert_eq!(tx.probe_deadline(4), None);
    assert_eq!(tx.deadline(), Some(ms(1120)));
}

#[test]
fn sack_pipe_accounts_for_lost_originals_and_retransmitted_copies() {
    let mut tx = SendBuffer::new(0, 64).unwrap();
    tx.write(&[42; 32]);
    tx.transmit(ms(0), 24).unwrap();
    assert_eq!(tx.pipe(4), 24);
    tx.acknowledge(ms(1), 0, &[Some((4, 8)), Some((12, 24)), None])
        .unwrap();
    assert!(tx.detect_sack_loss(4));
    assert!(tx.needs_initial_retransmission());
    assert_eq!(tx.pipe(4), 0);
    tx.retransmit(ms(2), 4).unwrap().unwrap();
    assert!(!tx.needs_initial_retransmission());
    assert_eq!(tx.pipe(4), 4);
    tx.retransmit(ms(2), 4).unwrap().unwrap();
    assert_eq!(tx.pipe(4), 8);
    tx.transmit(ms(2), 4).unwrap().unwrap();
    assert_eq!(tx.pipe(4), 12);
    tx.acknowledge(ms(3), 4, &[None; 3]).unwrap();
    assert_eq!(tx.pipe(4), 8);
    tx.acknowledge(ms(4), 28, &[None; 3]).unwrap();
    assert!(!tx.in_recovery());
    assert_eq!(tx.pipe(4), 0);

    // Retransmitted copies without sufficient loss evidence must be counted alongside the original.
    let mut tx = SendBuffer::new(0, 64).unwrap();
    tx.write(&[42; 16]);
    tx.transmit(ms(0), 16).unwrap();
    for at in 1..=3 {
        tx.acknowledge(ms(at), 0, &[Some((4, 8)), Some((12, 16)), None])
            .unwrap();
    }
    assert_eq!(tx.pipe(4), 8);
    tx.retransmit(ms(4), 4).unwrap().unwrap();
    assert_eq!(tx.pipe(4), 12);
    assert!(tx.retransmit(ms(4), 4).unwrap().is_none());
    tx.retransmit_fallback(ms(4), 4).unwrap().unwrap();
    assert_eq!(tx.pipe(4), 16);
    // RTO clears SACK and marks old originals by send age; already-retransmitted copies still count toward Pipe.
    tx.retransmit(ms(1000), 4).unwrap().unwrap();
    assert!(!tx.in_recovery());
    assert_eq!(tx.pipe(4), 4);
    assert!(tx.recovery_sending());
}

#[test]
fn sack_loss_evidence_is_independent_of_window_updates_and_cumulative_progress() {
    let mut tx = SendBuffer::new(100, 8000).unwrap();
    tx.write(&vec![42; 8000]);
    for _ in 0..8 {
        tx.transmit(ms(0), 1000).unwrap().unwrap();
    }
    // A window update is not a classic duplicate ACK; exactly two MSS of SACK evidence is still insufficient to declare loss.
    tx.acknowledge_eligible(ms(100), 1100, &[Some((3100, 5100)), None, None], false)
        .unwrap();
    assert!(!tx.detect_sack_loss(1000));
    // A segment advancing the cumulative ACK can still carry SACK evidence of further deliveries above a later hole.
    tx.acknowledge_eligible(ms(110), 2100, &[Some((3100, 7100)), None, None], false)
        .unwrap();
    assert!(tx.detect_sack_loss(1000));
    assert!(!tx.detect_sack_loss(1000));
    let repair = tx.retransmit(ms(110), 1000).unwrap().unwrap();
    assert_eq!(repair.sequence, 2100);
    assert_eq!(repair.payload.len(), 1000);
    assert_eq!(tx.buffered_len(), 6000); // SACK must not release payload early.
    assert!(tx.retransmit(ms(110), 1000).unwrap().is_none());
}

#[test]
fn contiguous_receive_wraps_ring_and_wire_sequence_without_changing_bytes_or_fin() {
    let origin = u32::MAX - 32;
    let mut rx = ReceiveBuffer::new(origin, 4096, 1).unwrap();
    let mut written = 0usize;
    let mut read = 0usize;
    for round in 0..1000 {
        let length = (round * 31 % 137) + 1;
        let data: Vec<_> = (written..written + length)
            .map(|n| (n % 251) as u8)
            .collect();
        let inserted = rx
            .insert(origin.wrapping_add(written as u32), &data, false)
            .unwrap();
        assert_eq!(inserted.advanced, length as u64);
        written += length;
        let mut output = vec![0; (round * 17 % 161) + 1];
        let n = rx.read(&mut output);
        assert_eq!(
            &output[..n],
            &(read..read + n)
                .map(|n| (n % 251) as u8)
                .collect::<Vec<_>>()
        );
        read += n;
        assert_eq!(rx.buffered_len(), written - read);
        assert_eq!(rx.ack(), origin.wrapping_add(written as u32));
    }
    assert!(rx.insert(rx.ack(), &[], true).unwrap().finished);
    let mut output = vec![0; 4096];
    let n = rx.read(&mut output);
    assert_eq!(
        &output[..n],
        &(read..written).map(|n| (n % 251) as u8).collect::<Vec<_>>()
    );
    assert_eq!(rx.read(&mut output), 0);
}

#[test]
fn serial_mapping_handles_multiple_wraps_and_ambiguity() {
    for checkpoint in [0, 100, u32::MAX as u64, (1_u64 << 32) * 7 + 20] {
        let wire = sequence::wrap(u32::MAX - 5, checkpoint);
        assert_eq!(
            sequence::unwrap(wire, u32::MAX - 5, checkpoint),
            Some(checkpoint)
        );
        assert_eq!(
            sequence::unwrap(wire.wrapping_add(1 << 31), u32::MAX - 5, checkpoint),
            None
        );
    }
    assert_eq!(sequence::unwrap(99, 100, 0), None);
}

#[test]
fn out_of_order_overlap_preserves_first_arrival_and_merges_sack() {
    let mut rx = ReceiveBuffer::new(100, 32, 4).unwrap();
    rx.insert(104, b"EFGH", false).unwrap();
    rx.insert(102, b"cdefghij", false).unwrap();
    assert_eq!(rx.sack_ranges(), [Some((102, 110)), None, None]);
    assert_eq!(rx.ack(), 100);
    assert_eq!(rx.buffered_len(), 8);
    rx.insert(100, b"ABCD", false).unwrap();
    assert_eq!(rx.ack(), 110);
    let mut data = [0; 32];
    assert_eq!(rx.read(&mut data), 10);
    assert_eq!(&data[..10], b"ABcdEFGHij");
    assert_eq!(rx.buffered_len(), 0);
}

#[test]
fn receive_window_keeps_right_edge_when_buffering_out_of_order() {
    let mut rx = ReceiveBuffer::new(100, 8, 4).unwrap();
    rx.insert(104, b"EFGH", false).unwrap();
    assert_eq!(rx.window(), 8);
    rx.insert(100, b"ABCD", false).unwrap();
    assert_eq!(rx.window(), 0);
    assert_eq!(
        rx.insert(108, b"I", false),
        Err(ReceiveError::OutsideWindow)
    );
    let mut data = [0; 4];
    rx.read(&mut data);
    assert_eq!(rx.window(), 4);
    rx.insert(108, b"IJKL", false).unwrap();
    assert_eq!(rx.buffered_len(), 8);
}

#[test]
fn fin_waits_for_gaps_and_clips_future_data() {
    let mut rx = ReceiveBuffer::new(100, 32, 4).unwrap();
    rx.insert(108, b"ignored", false).unwrap();
    rx.insert(104, b"EFGH", true).unwrap();
    assert!(!rx.is_finished());
    assert_eq!(rx.buffered_len(), 4);
    rx.insert(100, b"ABCD", false).unwrap();
    assert_eq!(rx.ack(), 109);
    assert!(rx.is_finished());
    assert_eq!(rx.insert(109, b"bad", false), Err(ReceiveError::AfterFin));
    let mut output = [0; 32];
    assert_eq!(rx.read(&mut output), 8);
    assert_eq!(&output[..8], b"ABCDEFGH");
}

#[test]
fn truncated_segment_does_not_accept_out_of_window_fin() {
    let mut rx = ReceiveBuffer::new(100, 4, 4).unwrap();
    rx.insert(100, b"ABCDEF", true).unwrap();
    assert!(!rx.is_finished());
    assert_eq!(rx.ack(), 104);
    rx.read(&mut [0; 4]);
    rx.insert(104, b"EF", true).unwrap();
    assert!(rx.is_finished());
    assert_eq!(rx.ack(), 107);
}

#[test]
fn fin_after_duplicate_payload_is_still_new_sequence_space() {
    let mut rx = ReceiveBuffer::new(100, 16, 4).unwrap();
    rx.insert(100, b"ABCD", false).unwrap();
    let result = rx.insert(100, b"ABCD", true).unwrap();
    assert_eq!(result.advanced, 1);
    assert!(result.finished);
    assert_eq!(rx.ack(), 105);
}

#[test]
fn gap_limit_rejection_is_atomic_and_gap_fill_remains_possible() {
    let mut rx = ReceiveBuffer::new(0, 64, 2).unwrap();
    rx.insert(2, b"AB", false).unwrap();
    rx.insert(6, b"CD", false).unwrap();
    let sacks = rx.sack_ranges();
    assert_eq!(rx.insert(10, b"EF", true), Err(ReceiveError::TooManyGaps));
    assert_eq!(rx.sack_ranges(), sacks);
    assert_eq!(rx.buffered_len(), 4);
    rx.insert(0, b"01", false).unwrap();
    rx.insert(4, b"45", false).unwrap();
    assert_eq!(rx.ack(), 8);
}

#[test]
fn old_prefix_and_sequence_wrap_are_trimmed() {
    let mut rx = ReceiveBuffer::new(u32::MAX - 1, 16, 4).unwrap();
    assert!(rx.insert(u32::MAX - 3, b"xxABCD", false).unwrap().duplicate);
    assert_eq!(rx.ack(), 2);
    assert_eq!(rx.insert(u32::MAX, b"BC", false).unwrap().advanced, 0);
    let mut output = [0; 4];
    rx.read(&mut output);
    assert_eq!(&output, b"ABCD");
}

#[test]
fn sack_first_block_tracks_latest_arrival() {
    let mut rx = ReceiveBuffer::new(0, 100, 8).unwrap();
    rx.insert(30, b"abc", false).unwrap();
    rx.insert(10, b"abc", false).unwrap();
    rx.insert(20, b"abc", false).unwrap();
    assert_eq!(
        rx.sack_ranges(),
        [Some((20, 23)), Some((30, 33)), Some((10, 13))]
    );
}

#[test]
fn selective_recovery_retransmits_only_holes() {
    let mut tx = SendBuffer::new(100, 128).unwrap();
    tx.write(b"AAAABBBBCCCCDDDDEEEEFFFF");
    for _ in 0..6 {
        tx.transmit(ms(0), 4).unwrap().unwrap();
    }
    let sacks = [Some((104, 108)), Some((112, 124)), None];
    for n in 1..=3 {
        tx.acknowledge(ms(n), 100, &sacks).unwrap();
    }
    let first = tx.retransmit(ms(4), 4).unwrap().unwrap();
    assert_eq!(
        (first.sequence, first.payload.as_ref()),
        (100, b"AAAA".as_slice())
    );
    let second = tx.retransmit(ms(4), 4).unwrap().unwrap();
    assert_eq!(
        (second.sequence, second.payload.as_ref()),
        (108, b"CCCC".as_slice())
    );
    assert!(tx.retransmit(ms(4), 4).unwrap().is_none());
    // SACK does not release the send buffer.
    assert_eq!(tx.buffered_len(), 24);
    tx.acknowledge(ms(10), 124, &[None; 3]).unwrap();
    assert_eq!(tx.buffered_len(), 0);
    assert_eq!(tx.deadline(), None);
}

#[test]
fn rto_retransmits_one_segment_and_handles_sack_reneging() {
    let mut tx = SendBuffer::new(0, 32).unwrap();
    tx.write(b"abcdefghijkl");
    tx.transmit(ms(0), 12).unwrap();
    tx.acknowledge(ms(1), 0, &[Some((0, 12)), None, None])
        .unwrap();
    assert!(tx.retransmit(ms(999), 4).unwrap().is_none());
    assert_eq!(
        tx.retransmit(ms(1000), 4)
            .unwrap()
            .unwrap()
            .payload
            .as_ref(),
        b"abcd"
    );
    assert_eq!(tx.deadline(), Some(ms(3000)));
    // The initial RTO segment consumes the 1-MSS cwnd, so the caller grants no further send budget.
    assert!(tx.retransmit(ms(1000), 0).unwrap().is_none());
    assert_eq!(tx.retransmit(ms(3000), 4).unwrap().unwrap().sequence, 0);
    assert_eq!(tx.retransmission_timeout(), ms(4000));
    tx.acknowledge(ms(3100), 4, &[None; 3]).unwrap();
    // Karn's algorithm: an ACK after retransmission must not lower RTO using an ambiguous RTT sample.
    assert_eq!(tx.retransmission_timeout(), ms(4000));
}

#[test]
fn invalid_ack_and_clock_cannot_release_data() {
    let mut tx = SendBuffer::new(u32::MAX - 3, 8).unwrap();
    assert_eq!(tx.write(b"abcdefghijkl"), 8);
    tx.transmit(ms(10), 4).unwrap();
    assert_eq!(
        tx.acknowledge(ms(20), 10, &[None; 3]),
        Err(SendError::InvalidAck)
    );
    assert_eq!(tx.buffered_len(), 8);
    assert_eq!(tx.transmit(ms(9), 4), Err(SendError::ClockWentBackwards));
    tx.acknowledge(ms(20), 0, &[None; 3]).unwrap();
    assert_eq!(tx.buffered_len(), 4);
    assert_eq!(tx.available(), 4);
}

#[test]
fn cumulative_ack_can_split_a_transmission() {
    let mut tx = SendBuffer::new(0, 32).unwrap();
    tx.write(b"abcdefghijkl");
    tx.transmit(ms(0), 12).unwrap();
    tx.acknowledge(ms(5), 3, &[None; 3]).unwrap();
    assert_eq!(
        tx.retransmit(ms(1005), 4)
            .unwrap()
            .unwrap()
            .payload
            .as_ref(),
        b"defg"
    );
}

#[test]
fn non_sack_fast_retransmit_does_not_resend_entire_window() {
    let mut tx = SendBuffer::new(0, 32).unwrap();
    tx.write(b"abcdefghijkl");
    tx.transmit(ms(0), 12).unwrap();
    for n in 1..=3 {
        tx.acknowledge(ms(n), 0, &[None; 3]).unwrap();
    }
    assert_eq!(
        tx.retransmit(ms(4), 4).unwrap().unwrap().payload.as_ref(),
        b"abcd"
    );
    assert!(tx.retransmit(ms(4), 4).unwrap().is_none());
}

#[test]
fn window_updates_interrupt_duplicate_ack_counting() {
    let mut tx = SendBuffer::new(0, 32).unwrap();
    tx.write(b"abcdefgh");
    tx.transmit(ms(0), 8).unwrap();
    tx.acknowledge(ms(1), 0, &[None; 3]).unwrap();
    tx.acknowledge(ms(2), 0, &[None; 3]).unwrap();
    tx.acknowledge_eligible(ms(3), 0, &[None; 3], false)
        .unwrap();
    tx.acknowledge(ms(4), 0, &[None; 3]).unwrap();
    assert!(!tx.in_recovery());
    assert!(tx.retransmit(ms(5), 4).unwrap().is_none());
}

#[test]
fn deterministic_reorder_duplicate_and_overlap_stress() {
    let data: Vec<u8> = (0..32_768).map(|i| (i * 31 + i / 257) as u8).collect();
    let mut rx = ReceiveBuffer::new(u32::MAX - 100, data.len(), 1024).unwrap();
    let mut order: Vec<usize> = (0..data.len() / 32).collect();
    let mut rng = 0x35b9_1a73_u32;
    for i in (1..order.len()).rev() {
        rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        order.swap(i, rng as usize % (i + 1));
    }
    for i in order {
        let start = i * 32;
        let end = (start + 48).min(data.len());
        rx.insert(
            sequence::wrap(u32::MAX - 100, start as u64),
            &data[start..end],
            false,
        )
        .unwrap();
        assert!(rx.buffered_len() <= data.len());
    }
    let mut output = vec![0; data.len()];
    assert_eq!(rx.read(&mut output), data.len());
    assert_eq!(output, data);
}
