//! Native iperf3 TCP client. A caller-supplied connector applies the same route to
//! the control connection and every data stream. Dropping `run` closes all sockets.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    future::Future,
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    task::JoinSet,
    time::{Instant, timeout},
};

pub const DEFAULT_PORT: u16 = 5201;
const MAX_JSON: usize = 64 * 1024;
const BLOCK: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Direction {
    Upload,
    Bidirectional,
    #[default]
    Download,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Options {
    pub direction: Direction,
    pub duration_secs: u64,
    pub streams: usize,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            direction: Direction::Download,
            duration_secs: 10,
            streams: 1,
        }
    }
}
impl Options {
    pub fn validate(&self) -> io::Result<()> {
        if !(1..=30).contains(&self.duration_secs) || !(1..=8).contains(&self.streams) {
            return Err(invalid("duration must be 1..=30 seconds and streams 1..=8"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Interval {
    pub start_secs: f64,
    pub end_secs: f64,
    pub bytes: u64,
    pub bits_per_second: f64,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Transfer {
    pub bytes: u64,
    /// Local socket throughput: accepted writes for upload, received bytes for download.
    pub bits_per_second: f64,
    pub intervals: Vec<Interval>,
    /// Peer measurement, kept separate from local socket measurements.
    pub peer_bytes: Option<u64>,
    pub peer_bits_per_second: Option<f64>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub elapsed_secs: f64,
    pub upload: Option<Transfer>,
    pub download: Option<Transfer>,
}
fn direction_for(options: &Options, index: usize) -> Direction {
    if options.direction == Direction::Bidirectional {
        if index < options.streams {
            Direction::Upload
        } else {
            Direction::Download
        }
    } else {
        options.direction
    }
}
impl Report {
    fn transfer_mut(&mut self, direction: Direction) -> &mut Transfer {
        match direction {
            Direction::Upload => self.upload.as_mut(),
            Direction::Download => self.download.as_mut(),
            Direction::Bidirectional => unreachable!("a stream has one direction"),
        }
        .expect("active direction")
    }
}
// iperf3 preserves a historical numbering gap: 1, 3, 4, ...
fn stream_id(index: usize) -> u64 {
    if index == 0 { 1 } else { (index + 2) as u64 }
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
async fn bounded<T>(wait: Duration, future: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout(wait, future)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "iperf3 handshake timed out"))?
}
async fn read_json<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Value> {
    let len = stream.read_u32().await? as usize;
    if len == 0 || len > MAX_JSON {
        return Err(invalid("iperf3 JSON exceeds limit"));
    }
    let mut data = vec![0; len];
    stream.read_exact(&mut data).await?;
    serde_json::from_slice(&data).map_err(|_| invalid("invalid iperf3 JSON"))
}
async fn write_json<S: AsyncWrite + Unpin>(stream: &mut S, value: Value) -> io::Result<()> {
    let data = serde_json::to_vec(&value)?;
    stream.write_u32(data.len() as u32).await?;
    stream.write_all(&data).await
}
async fn decode_state<S: AsyncRead + Unpin>(stream: &mut S, value: u8) -> io::Result<u8> {
    match value {
        255 => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "iperf3 server is busy",
        )),
        254 => {
            let code = stream.read_u32().await?;
            let system = stream.read_u32().await?;
            Err(io::Error::other(format!(
                "iperf3 server error {code} (system {system})"
            )))
        }
        11 => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "iperf3 server terminated the test",
        )),
        value => Ok(value),
    }
}
async fn expect<S: AsyncRead + Unpin>(
    stream: &mut S,
    expected: u8,
    wait: Duration,
) -> io::Result<()> {
    let received = bounded(wait, async {
        let value = stream.read_u8().await?;
        decode_state(stream, value).await
    })
    .await?;
    if received != expected {
        return Err(invalid("unexpected iperf3 state"));
    }
    Ok(())
}
fn sample_transfer(report: &mut Transfer, end: f64, counters: &[Arc<AtomicU64>]) {
    let previous_end = report.intervals.last().map_or(0., |i| i.end_secs);
    let bytes = counters.iter().map(|c| c.load(Ordering::Relaxed)).sum();
    // Merge a tiny final timer fragment into the preceding interval. Otherwise
    // scheduler jitter can turn a few microseconds into a misleading rate spike.
    let merge_tail = end - previous_end < 0.01 && !report.intervals.is_empty();
    let (previous, delta) = if merge_tail {
        let last = report.intervals.pop().expect("nonempty intervals");
        (last.start_secs, bytes - report.bytes + last.bytes)
    } else {
        (previous_end, bytes - report.bytes)
    };
    if end > previous {
        report.intervals.push(Interval {
            start_secs: previous,
            end_secs: end,
            bytes: delta,
            bits_per_second: delta as f64 * 8. / (end - previous),
        });
    }
    report.bytes = bytes;
    report.bits_per_second = bytes as f64 * 8. / end.max(f64::EPSILON);
}

fn sample(report: &mut Report, start: Instant, counters: &[Arc<AtomicU64>], options: &Options) {
    report.elapsed_secs = start.elapsed().as_secs_f64();
    let split = if options.direction == Direction::Bidirectional {
        options.streams
    } else {
        counters.len()
    };
    match options.direction {
        Direction::Upload => sample_transfer(
            report.upload.as_mut().unwrap(),
            report.elapsed_secs,
            counters,
        ),
        Direction::Download => sample_transfer(
            report.download.as_mut().unwrap(),
            report.elapsed_secs,
            counters,
        ),
        Direction::Bidirectional => {
            sample_transfer(
                report.upload.as_mut().unwrap(),
                report.elapsed_secs,
                &counters[..split],
            );
            sample_transfer(
                report.download.as_mut().unwrap(),
                report.elapsed_secs,
                &counters[split..],
            );
        }
    }
}

/// Connect to a standard `iperf3 -s` server. TCP upload and reverse/download,
/// 1–8 streams per direction, including simultaneous bidirectional mode. UDP and authentication are not supported.
/// Progress contains actual 250 ms measurement intervals, excluding setup and result exchange.
/// Connector calls and protocol operations are bounded by `wait`; the transfer by `duration_secs`.
pub async fn run<S, F, C>(
    options: Options,
    wait: Duration,
    mut connect: C,
    mut progress: impl FnMut(&Report),
) -> io::Result<Report>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = io::Result<S>>,
    C: FnMut() -> F,
{
    options.validate()?;
    if wait.is_zero() || wait > Duration::from_secs(15) {
        return Err(invalid("invalid handshake timeout"));
    }
    let mut cookie = [0u8; 37];
    let mut random = [0u8; 18];
    getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
    const HEX: &[u8] = b"0123456789abcdef";
    for (i, b) in random.iter().enumerate() {
        cookie[2 * i] = HEX[(b >> 4) as usize];
        cookie[2 * i + 1] = HEX[(b & 15) as usize];
    }
    let mut control = bounded(wait, connect()).await?;
    bounded(wait, control.write_all(&cookie)).await?;
    expect(&mut control, 9, wait).await?;
    let mut params = json!({"tcp": true, "omit": 0, "time": options.duration_secs, "parallel": options.streams, "len": BLOCK, "client_version": "Cage"});
    if options.direction == Direction::Download {
        params["reverse"] = json!(true);
    }
    if options.direction == Direction::Bidirectional {
        params["bidirectional"] = json!(true);
    }
    bounded(wait, write_json(&mut control, params)).await?;
    expect(&mut control, 10, wait).await?;
    let mut streams = Vec::new();
    let stream_count = options.streams
        * if options.direction == Direction::Bidirectional {
            2
        } else {
            1
        };
    for _ in 0..stream_count {
        let mut stream = bounded(wait, connect()).await?;
        bounded(wait, stream.write_all(&cookie)).await?;
        streams.push(stream);
    }
    expect(&mut control, 1, wait).await?;
    expect(&mut control, 2, wait).await?;
    let start = Instant::now();
    let end = start + Duration::from_secs(options.duration_secs);
    let mut workers = JoinSet::new();
    let counters: Vec<_> = streams
        .iter()
        .map(|_| Arc::new(AtomicU64::new(0)))
        .collect();
    for (index, (mut stream, count)) in streams.into_iter().zip(&counters).enumerate() {
        let count = count.clone();
        let direction = direction_for(&options, index);
        workers.spawn(async move {
            let mut block = vec![0u8; BLOCK];
            // Random payload avoids measuring compression of a repeated zero block.
            getrandom::fill(&mut block).map_err(|e| io::Error::other(e.to_string()))?;
            loop {
                let operation = async {
                    if direction == Direction::Upload { stream.write(&block).await }
                    else { stream.read(&mut block).await }
                };
                tokio::select! { biased;
                    _ = tokio::time::sleep_until(end) => break,
                    result = operation => {
                        let n = result?;
                        if n == 0 { return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "iperf3 data stream closed early")); }
                        count.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }
            Ok::<_, io::Error>(stream)
        });
    }
    let mut report = Report {
        upload: (options.direction != Direction::Download).then(Transfer::default),
        download: (options.direction != Direction::Upload).then(Transfer::default),
        ..Default::default()
    };
    let mut tick = tokio::time::interval_at(
        start + Duration::from_millis(250),
        Duration::from_millis(250),
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut held = Vec::new();
    loop {
        tokio::select! { biased;
            _ = tokio::time::sleep_until(end) => break,
            result = workers.join_next(), if !workers.is_empty() => {
                held.push(result.expect("worker exists").map_err(io::Error::other)??);
            }
            result = control.read_u8() => {
                let value = result?;
                bounded(wait, decode_state(&mut control, value)).await?;
                return Err(invalid("unexpected iperf3 state during transfer"));
            }
            _ = tick.tick() => { sample(&mut report, start, &counters, &options); progress(&report); }
        }
    }
    while let Some(result) = workers.join_next().await {
        held.push(result.map_err(io::Error::other)??);
    }
    sample(&mut report, start, &counters, &options);
    progress(&report);
    bounded(wait, control.write_u8(4)).await?;
    expect(&mut control, 13, wait).await?;
    let stream_results: Vec<_> = counters.iter().enumerate().map(|(i, count)| json!({
        "id": stream_id(i), "bytes": count.load(Ordering::Relaxed), "retransmits": -1,
        "jitter": 0, "errors": 0, "packets": 0, "start_time": 0, "end_time": report.elapsed_secs
    })).collect();
    bounded(wait, write_json(&mut control, json!({"cpu_util_total": 0, "cpu_util_user": 0,
        "cpu_util_system": 0, "sender_has_retransmits": if options.direction == Direction::Download {-1} else {0},
        "streams": stream_results}))).await?;
    let peer = bounded(wait, read_json(&mut control)).await?;
    let peer_streams = peer["streams"]
        .as_array()
        .filter(|s| s.len() == stream_count)
        .ok_or_else(|| invalid("invalid iperf3 peer streams"))?;
    for (i, stream) in peer_streams.iter().enumerate() {
        if stream["id"].as_u64() != Some(stream_id(i)) {
            return Err(invalid("invalid iperf3 stream id"));
        }
        let bytes = stream["bytes"]
            .as_u64()
            .ok_or_else(|| invalid("invalid peer byte count"))?;
        let secs = stream["end_time"]
            .as_f64()
            .zip(stream["start_time"].as_f64())
            .map(|(e, s)| e - s)
            .filter(|s| s.is_finite() && *s > 0.)
            .ok_or_else(|| invalid("invalid peer duration"))?;
        let transfer = report.transfer_mut(direction_for(&options, i));
        transfer.peer_bytes = Some(
            transfer
                .peer_bytes
                .unwrap_or(0)
                .checked_add(bytes)
                .ok_or_else(|| invalid("peer byte count overflow"))?,
        );
        transfer.peer_bits_per_second =
            Some(transfer.peer_bits_per_second.unwrap_or(0.) + bytes as f64 * 8. / secs);
    }
    expect(&mut control, 14, wait).await?;
    bounded(wait, control.write_u8(16)).await?;
    progress(&report);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn rejects_unbounded_frames_and_invalid_options() {
        let mut data = &b"\xff\xff\xff\xff"[..];
        assert_eq!(
            read_json(&mut data).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(
            Options {
                streams: 9,
                ..Options::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            Options {
                duration_secs: 0,
                ..Options::default()
            }
            .validate()
            .is_err()
        );
    }
    #[tokio::test]
    async fn busy_server_and_stalled_handshake_are_bounded() {
        let (client, mut server) = tokio::io::duplex(128);
        let worker = tokio::spawn(async move {
            let mut cookie = [0; 37];
            server.read_exact(&mut cookie).await.unwrap();
            assert_eq!(cookie[36], 0);
            server.write_u8(255).await.unwrap();
        });
        let mut client = Some(client);
        let result = run(
            Options::default(),
            Duration::from_millis(50),
            || std::future::ready(Ok(client.take().unwrap())),
            |_| {},
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        worker.await.unwrap();
        let (client, _server) = tokio::io::duplex(128);
        let mut client = Some(client);
        let result = run(
            Options::default(),
            Duration::from_millis(20),
            || std::future::ready(Ok(client.take().unwrap())),
            |_| {},
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
