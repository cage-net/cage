//! Measures one full-duplex IPv4 TCP workload using two independent Weft stacks in a fresh process.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::VecDeque,
    env, io,
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, watch},
    task::JoinSet,
};
use weft::runtime::{Config, Stack, TcpStream};

const CHUNK: usize = 32 * 1024;
const DROP_EVERY: usize = 97;

// Count allocations/reallocations throughout the process. Separate cache lines avoid
// contending on a single counter as additional Tokio workers become active.
#[repr(align(128))]
struct Counter(AtomicU64);
static COUNTERS: [Counter; 64] = [const { Counter(AtomicU64::new(0)) }; 64];
static NEXT_SLOT: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static SLOT: usize = NEXT_SLOT.fetch_add(1, Relaxed) % COUNTERS.len();
}

fn count_allocation() {
    SLOT.with(|slot| COUNTERS[*slot].0.fetch_add(1, Relaxed));
}

fn allocations() -> u64 {
    COUNTERS.iter().map(|counter| counter.0.load(Relaxed)).sum()
}

struct Allocator;
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

// SAFETY: All pointers and layouts are forwarded unchanged to the same system allocator.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count_allocation();
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count_allocation();
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        count_allocation();
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

// POSIX clock() aggregates CPU time across all process threads at 10^6 ticks/s.
#[cfg(unix)]
fn cpu_seconds() -> Option<f64> {
    unsafe extern "C" {
        fn clock() -> std::ffi::c_long;
    }
    let ticks = unsafe { clock() };
    (ticks >= 0).then(|| ticks as f64 / 1e6)
}

#[cfg(not(unix))]
fn cpu_seconds() -> Option<f64> {
    None
}

fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        line.strip_prefix("VmHWM:")?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    })
}

const fn pattern(mut seed: u32) -> [u8; CHUNK] {
    let mut block = [0; CHUNK];
    let mut n = 0;
    while n < CHUNK {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        block[n] = (seed >> 24) as u8;
        n += 1;
    }
    block
}

static UP: [u8; CHUNK] = pattern(1);
static DOWN: [u8; CHUNK] = pattern(2);

fn endpoint(host: u8, options: Options) -> io::Result<(Stack, weft::runtime::PacketIo)> {
    Stack::new(Config {
        ipv4: Some(Ipv4Addr::new(192, 0, 2, host)),
        packet_pool_capacity: options.pool_capacity,
        tcp: weft::tcp::Config {
            mtu: options.mtu,
            congestion: options.congestion,
            ..Default::default()
        },
        limits: weft::table::Limits {
            buffer_bytes: options.buffer_bytes,
            ..Default::default()
        },
        ..Config::default()
    })
}

// Both endpoints use IPv4 with no IP options or fragmentation for TCP. Account for
// the actual IHL and TCP data offset so ACKs, SYNs and FINs without data survive.
fn carries_data(packet: &[u8]) -> bool {
    let ip = usize::from(packet[0] & 15) * 4;
    packet[9] == 6 && ip + usize::from(packet[ip + 12] >> 4) * 4 < packet.len()
}

#[derive(Clone, Copy)]
struct Link {
    loss: bool,
    mtu: usize,
    delay: Duration,
    mbps: usize,
}

#[derive(Default)]
struct LinkStats {
    data_packets: usize,
    dropped: usize,
    mtu_dropped: usize,
    peak_queue_packets: usize,
    peak_wire_wait_us: u64,
}

impl LinkStats {
    fn discard(&mut self, link: Link, packet: &[u8]) -> bool {
        if link.mtu != 0 && packet.len() > link.mtu {
            self.mtu_dropped += 1;
            return true;
        }
        if link.loss && carries_data(packet) {
            self.data_packets += 1;
            if self.data_packets.is_multiple_of(DROP_EVERY) {
                self.dropped += 1;
                return true;
            }
        }
        false
    }
}

async fn relay(
    mut source: mpsc::Receiver<Vec<u8>>,
    target: mpsc::Sender<Vec<u8>>,
    link: Link,
    recycle: Option<weft::packet_pool::PacketPool>,
) -> LinkStats {
    let mut stats = LinkStats::default();
    if link.delay.is_zero() && link.mbps == 0 {
        while let Some(packet) = source.recv().await {
            if stats.discard(link, &packet) {
                if let Some(pool) = &recycle {
                    pool.recycle(packet);
                }
                continue;
            }
            if target.send(packet).await.is_err() {
                break;
            }
        }
        return stats;
    }
    // Delay packets concurrently (not one sleep per packet). Serialization adds
    // queueing delay at the requested link rate; the finite queue backpressures
    // the upstream rather than allocating an unbounded WAN pipeline.
    let mut queue = VecDeque::<(tokio::time::Instant, Vec<u8>)>::new();
    let mut next_wire = tokio::time::Instant::now();
    let mut closed = false;
    loop {
        while queue
            .front()
            .is_some_and(|(at, _)| *at <= tokio::time::Instant::now())
        {
            let (_, packet) = queue.pop_front().unwrap();
            if target.send(packet).await.is_err() {
                return stats;
            }
        }
        if closed && queue.is_empty() {
            return stats;
        }
        let deadline = queue.front().map(|(at, _)| *at);
        tokio::select! {
            packet = source.recv(), if !closed && queue.len() < 4096 => {
                let Some(packet) = packet else { closed = true; continue };
                if stats.discard(link, &packet) {
                    if let Some(pool) = &recycle { pool.recycle(packet); }
                    continue;
                }
                next_wire = next_wire.max(tokio::time::Instant::now());
                if link.mbps > 0 {
                    next_wire += Duration::from_secs_f64(packet.len() as f64 * 8.0 / (link.mbps as f64 * 1e6));
                }
                stats.peak_wire_wait_us = stats.peak_wire_wait_us.max(
                    next_wire.saturating_duration_since(tokio::time::Instant::now()).as_micros() as u64);
                queue.push_back((next_wire + link.delay, packet));
                stats.peak_queue_packets = stats.peak_queue_packets.max(queue.len());
            }
            _ = async {
                match deadline {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {}
        }
    }
}

async fn transfer(
    stream: TcpStream,
    send: &'static [u8; CHUNK],
    expect: &'static [u8; CHUNK],
    mut buffer: Vec<u8>,
    bytes: usize,
    mut start: watch::Receiver<bool>,
) -> io::Result<()> {
    start.wait_for(|go| *go).await.map_err(io::Error::other)?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let transmit = async {
        let mut remaining = bytes;
        while remaining != 0 {
            let n = remaining.min(CHUNK);
            writer.write_all(&send[..n]).await?;
            remaining -= n;
        }
        writer.shutdown().await
    };
    let receive = async {
        let mut remaining = bytes;
        while remaining != 0 {
            let n = remaining.min(CHUNK);
            reader.read_exact(&mut buffer[..n]).await?;
            if buffer[..n] != expect[..n] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "payload mismatch",
                ));
            }
            remaining -= n;
        }
        if reader.read(&mut buffer[..1]).await? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing payload",
            ));
        }
        Ok(())
    };
    tokio::try_join!(transmit, receive)?;
    Ok(())
}

#[derive(Clone, Copy)]
struct Scenario {
    flows: usize,
    bytes_per_direction: usize,
    workers: usize,
    loss: bool,
    options: Options,
}

#[derive(Clone, Copy)]
struct Options {
    pool_capacity: usize,
    mtu: usize,
    congestion: weft::tcp::Congestion,
    buffer_bytes: usize,
    link_mtu: usize,
    link_delay_ms: usize,
    link_mbps: usize,
}

fn number_env(name: &str, default: usize) -> io::Result<usize> {
    match env::var(name) {
        Ok(value) => value.parse().map_err(io::Error::other),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(error) => Err(io::Error::other(error)),
    }
}

impl Options {
    fn from_env() -> io::Result<Self> {
        Ok(Self {
            pool_capacity: number_env("WEFT_POOL_CAPACITY", 0)?,
            mtu: number_env("WEFT_TCP_MTU", 1280)?,
            congestion: match env::var("WEFT_CONGESTION").as_deref() {
                Ok("cubic") => weft::tcp::Congestion::Cubic,
                Ok("reno") | Err(env::VarError::NotPresent) => weft::tcp::Congestion::Reno,
                _ => return Err(io::Error::other("WEFT_CONGESTION must be reno or cubic")),
            },
            buffer_bytes: number_env("WEFT_BUFFER_BYTES", 64 << 20)?,
            link_mtu: number_env("WEFT_LINK_MTU", 0)?,
            link_delay_ms: number_env("WEFT_LINK_DELAY_MS", 0)?,
            link_mbps: number_env("WEFT_LINK_MBPS", 0)?,
        })
    }
}

fn positive(arg: Option<String>, default: usize) -> io::Result<usize> {
    match arg {
        None => Ok(default),
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "expected positive integer")
            }),
    }
}

fn main() -> io::Result<()> {
    let mut args = env::args().skip(1);
    let flows = positive(args.next(), 1)?;
    let bytes_per_direction = positive(args.next(), 128 << 20)?;
    let loss = match args.next().as_deref() {
        Some("clean") | None => false,
        Some("loss") => true,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected clean or loss",
            ));
        }
    };
    let workers = positive(args.next(), 4)?;
    if args.next().is_some() || bytes_per_direction < flows || bytes_per_direction > usize::MAX / 2
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid workload",
        ));
    }
    let scenario = Scenario {
        flows,
        bytes_per_direction,
        workers,
        loss,
        options: Options::from_env()?,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_time()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(180), measure(scenario))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "benchmark exceeded 180 s"))?
    })
}

async fn measure(scenario: Scenario) -> io::Result<()> {
    let Scenario {
        flows,
        bytes_per_direction,
        workers,
        loss,
        options,
    } = scenario;
    let (client, left) = endpoint(1, options)?;
    let (server, right) = endpoint(2, options)?;
    let link = Link {
        loss,
        mtu: options.link_mtu,
        delay: Duration::from_millis(options.link_delay_ms as u64),
        mbps: options.link_mbps,
    };
    let up_link = tokio::spawn(relay(
        left.outgoing,
        right.incoming,
        link,
        client.packet_pool(),
    ));
    let down_link = tokio::spawn(relay(
        right.outgoing,
        left.incoming,
        link,
        server.packet_pool(),
    ));
    let target = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 443));
    server.listen(target)?;
    let (release, start) = watch::channel(false);
    let mut jobs = JoinSet::new();
    for index in 0..flows {
        let (active, passive) = tokio::try_join!(client.connect(target), server.accept())?;
        let bytes = bytes_per_direction / flows + usize::from(index < bytes_per_direction % flows);
        jobs.spawn(transfer(
            active,
            &UP,
            &DOWN,
            vec![0; CHUNK],
            bytes,
            start.clone(),
        ));
        jobs.spawn(transfer(
            passive,
            &DOWN,
            &UP,
            vec![0; CHUNK],
            bytes,
            start.clone(),
        ));
    }
    let cpu_start = cpu_seconds();
    let alloc_start = allocations();
    let started = Instant::now();
    release.send_replace(true);
    while let Some(result) = jobs.join_next().await {
        result.map_err(io::Error::other)??;
    }
    let elapsed = started.elapsed().as_secs_f64();
    let alloc_count = allocations() - alloc_start;
    let cpu = cpu_start.zip(cpu_seconds()).map(|(start, end)| end - start);
    let rss = peak_rss_kib();
    let mut recovery = client.recovery_statistics();
    recovery += server.recovery_statistics();
    let pool_stats: Vec<_> = [&client, &server]
        .into_iter()
        .filter_map(|stack| stack.packet_pool().map(|pool| pool.statistics()))
        .collect();
    let hits: u64 = pool_stats.iter().map(|s| s.hits).sum();
    let misses: u64 = pool_stats.iter().map(|s| s.misses).sum();
    let returned: u64 = pool_stats.iter().map(|s| s.returned).sum();
    let pool_discarded: u64 = pool_stats.iter().map(|s| s.discarded).sum();
    let retained_bytes: usize = pool_stats.iter().map(|s| s.retained_bytes).sum();
    client.close();
    server.close();
    let up = up_link.await.map_err(io::Error::other)?;
    let down = down_link.await.map_err(io::Error::other)?;
    if loss && (up.dropped == 0 || down.dropped == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "loss workload too small to drop data in each direction",
        ));
    }
    let bytes = bytes_per_direction * 2;
    let mib = bytes as f64 / (1 << 20) as f64;
    let number = |n: Option<f64>| n.map_or_else(|| "null".into(), |n| format!("{n:.6}"));
    println!(
        concat!(
            "{{\"scenario\":\"{}\",\"workers\":{},\"flows\":{},\"bytes_per_direction\":{},",
            "\"payload_bytes\":{},\"chunk_bytes\":{},\"drop_every_data_packet\":{},",
            "\"dropped_up\":{},\"dropped_down\":{},\"mtu_dropped_up\":{},\"mtu_dropped_down\":{},",
            "\"pool_capacity\":{},\"pool_hits\":{},\"pool_misses\":{},\"pool_returned\":{},\"pool_discarded\":{},\"pool_retained_bytes\":{},",
            "\"tcp_mtu\":{},\"buffer_bytes\":{},\"congestion\":\"{:?}\",\"link_mtu\":{},\"link_delay_ms\":{},\"link_mbps\":{},",
            "\"pmtu_blackholes\":{},",
            "\"peak_link_queue_packets\":{},\"peak_wire_wait_us\":{},",
            "\"rto\":{},\"retransmitted_bytes\":{},\"wall_s\":{:.6},\"goodput_mib_s\":{:.3},",
            "\"cpu_s\":{},\"cpu_s_per_gib\":{},\"peak_rss_kib\":{},",
            "\"alloc_calls\":{},\"alloc_calls_per_mib\":{:.3}}}"
        ),
        if loss { "loss" } else { "clean" },
        workers,
        flows,
        bytes_per_direction,
        bytes,
        CHUNK,
        if loss { DROP_EVERY } else { 0 },
        up.dropped,
        down.dropped,
        up.mtu_dropped,
        down.mtu_dropped,
        options.pool_capacity,
        hits,
        misses,
        returned,
        pool_discarded,
        retained_bytes,
        options.mtu,
        options.buffer_bytes,
        options.congestion,
        options.link_mtu,
        options.link_delay_ms,
        options.link_mbps,
        recovery.pmtu_blackholes,
        up.peak_queue_packets.max(down.peak_queue_packets),
        up.peak_wire_wait_us.max(down.peak_wire_wait_us),
        recovery.rto,
        recovery.retransmitted_bytes,
        elapsed,
        mib / elapsed,
        number(cpu),
        number(cpu.map(|v| v * 1024.0 / mib)),
        rss.map_or_else(|| "null".into(), |v| v.to_string()),
        alloc_count,
        alloc_count as f64 / mib,
    );
    Ok(())
}
