//! Native, opt-in microbenchmarks for retained STREAM data. All setup and
//! query generation happen outside the timed regions.
use super::SendBuffer;
use bytes::Bytes;
use std::{
    hint::black_box,
    mem::{size_of, size_of_val},
    ops::Range,
    time::Instant,
};

const FRAME_BYTES: usize = 1280;
const MIB: usize = 1024 * 1024;

fn make_buffer(total: usize, chunk: usize, retain_hole: bool) -> SendBuffer {
    assert_eq!(total % chunk, 0);
    let mut buf = SendBuffer::new();
    for i in 0..total / chunk {
        buf.write(Bytes::from(vec![(i % 251) as u8; chunk]));
    }
    assert_eq!(buf.poll_transmit(total + 16).0, 0..total as u64);
    if retain_hole {
        // A partial prefix ACK and almost all of the first half ACKed,
        // but a single unacknowledged byte pins the retained allocations.
        let prefix = (chunk / 2) as u64;
        buf.ack(0..prefix);
        buf.ack(prefix + 1..(total / 2) as u64);
        assert_eq!(buf.buffered(), total as u64);
    }
    buf
}

// Baseline: exactly the production frame-copy loop before indexing.
fn copy_frame(buf: &SendBuffer, mut offsets: Range<u64>, out: &mut Vec<u8>) {
    while offsets.start != offsets.end {
        let data = buf.get(offsets.clone());
        debug_assert!(!data.is_empty());
        offsets.start += data.len() as u64;
        out.extend_from_slice(data);
    }
}

fn record(
    name: &str,
    buf: &SendBuffer,
    chunk: usize,
    operations: usize,
    bytes: u64,
    elapsed: u128,
    checksum: u64,
) {
    let descriptor_bytes = buf.unacked_segments.front().map_or(0, size_of_val);
    println!(
        "SEND_BUFFER_BENCH,{name},{chunk},{},{},{operations},{bytes},{elapsed},{checksum},{descriptor_bytes},{},{}",
        buf.buffered(),
        buf.unacked_segments.len(),
        buf.unacked_segments.capacity(),
        size_of::<SendBuffer>(),
    );
}

fn next_random(state: &mut u64) -> u64 {
    // Deterministic xorshift; keep query generation out of timed region.
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn lookup(
    name: &str,
    total: usize,
    chunk: usize,
    start: usize,
    end: usize,
    ops: usize,
    hole: bool,
) {
    let buf = make_buffer(total, chunk, hole);
    let mut rng = 0x9e37_79b9_7f4a_7c15;
    let offsets: Vec<_> = (0..ops)
        .map(|_| {
            let offset = start + (next_random(&mut rng) % (end - start) as u64) as usize;
            offset as u64..(offset + FRAME_BYTES).min(total) as u64
        })
        .collect();
    for range in offsets.iter().take(512) {
        black_box(buf.get(black_box(range.clone())));
    }
    let mut checksum = 0u64;
    let mut bytes = 0u64;
    let timer = Instant::now();
    for range in offsets {
        let data = black_box(buf.get(black_box(range)));
        bytes += data.len() as u64;
        checksum = checksum.wrapping_add(data[0] as u64 + data[data.len() - 1] as u64);
    }
    record(
        name,
        &buf,
        chunk,
        ops,
        bytes,
        timer.elapsed().as_nanos(),
        black_box(checksum),
    );
}

fn copy_frames(
    name: &str,
    total: usize,
    chunk: usize,
    start: usize,
    end: usize,
    passes: usize,
    hole: bool,
) {
    let buf = make_buffer(total, chunk, hole);
    let ranges: Vec<_> = (start..end)
        .step_by(FRAME_BYTES)
        .map(|offset| offset as u64..(offset + FRAME_BYTES).min(end) as u64)
        .collect();
    let mut out = Vec::with_capacity(FRAME_BYTES);
    for range in ranges.iter().take(32) {
        out.clear();
        copy_frame(&buf, range.clone(), &mut out);
        black_box(&out);
    }
    let mut checksum = 0u64;
    let timer = Instant::now();
    for _ in 0..passes {
        for range in &ranges {
            out.clear();
            copy_frame(black_box(&buf), black_box(range.clone()), &mut out);
            checksum = checksum.wrapping_add(out[0] as u64 + out[out.len() - 1] as u64);
            black_box(out.as_slice());
        }
    }
    record(
        name,
        &buf,
        chunk,
        ranges.len() * passes,
        ((end - start) * passes) as u64,
        timer.elapsed().as_nanos(),
        black_box(checksum),
    );
}

fn rolling_ack() {
    const CHUNK: usize = 16 * 1024;
    const OPS: usize = 200_000;
    let mut buf = make_buffer(4 * CHUNK, CHUNK, false);
    // Keep four outstanding descriptors; exercise partial front trimming,
    // full pop, and append with nonzero absolute offsets.
    let data = Bytes::from_static(&[42; CHUNK]);
    let mut base = 0u64;
    let timer = Instant::now();
    for _ in 0..OPS {
        buf.write(black_box(data.clone()));
        black_box(buf.poll_transmit(CHUNK + 16));
        let mid = base + (CHUNK / 2) as u64;
        let end = base + CHUNK as u64;
        buf.ack(base..mid);
        buf.ack(mid..end);
        base = end;
    }
    assert_eq!(buf.buffered(), (4 * CHUNK) as u64);
    record(
        "rolling_ack_4",
        &buf,
        CHUNK,
        OPS,
        (OPS * CHUNK) as u64,
        timer.elapsed().as_nanos(),
        black_box(buf.offset()),
    );
}

#[test]
#[ignore = "native release microbenchmark"]
fn send_buffer_lookup_benchmark() {
    println!(
        "SEND_BUFFER_COLUMNS,scenario,chunk_bytes,retained_bytes,segments,operations,bytes,elapsed_ns,checksum,descriptor_bytes,capacity,buffer_struct_bytes"
    );
    lookup(
        "front_4",
        64 * 1024,
        16 * 1024,
        0,
        16 * 1024,
        500_000,
        false,
    );
    lookup(
        "random_4",
        64 * 1024,
        16 * 1024,
        0,
        64 * 1024,
        500_000,
        false,
    );
    lookup(
        "tail_512",
        8 * MIB,
        16 * 1024,
        8 * MIB - 16 * 1024,
        8 * MIB,
        100_000,
        true,
    );
    lookup(
        "random_512",
        8 * MIB,
        16 * 1024,
        4 * MIB,
        8 * MIB,
        100_000,
        true,
    );
    lookup("random_8192", 8 * MIB, 1024, 4 * MIB, 8 * MIB, 30_000, true);
    copy_frames(
        "copy_front_4",
        64 * 1024,
        16 * 1024,
        0,
        16 * 1024,
        8192,
        false,
    );
    copy_frames(
        "copy_small_4",
        64 * 1024,
        16 * 1024,
        0,
        64 * 1024,
        2048,
        false,
    );
    copy_frames(
        "copy_seq_512",
        8 * MIB,
        16 * 1024,
        4 * MIB,
        8 * MIB,
        4,
        true,
    );
    copy_frames("copy_seq_8192", 8 * MIB, 1024, 4 * MIB, 8 * MIB, 2, true);
    copy_frames(
        "copy_tiny_4096",
        256 * 1024,
        64,
        128 * 1024,
        256 * 1024,
        16,
        true,
    );
    rolling_ack();
}
