//! CGB1 workload: shared target, byte patterns, timing boundaries, and verification across all protocols.
use outbound::{Exit, Outbound, Target};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::Instant,
};

const BLOCK: usize = 64 * 1024;
const MAGIC: &[u8; 4] = b"CGB1";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Load {
    pub proxy: std::net::SocketAddr,
    pub target: std::net::SocketAddr,
    pub workload: String,
    pub streams: usize,
    pub seconds: f64,
    pub warmup_seconds: f64,
    pub samples: usize,
    pub warmup_samples: usize,
    pub payload_bytes: usize,
    pub packets_per_second: u32,
    #[serde(default)]
    pub rate_bytes_per_second: u64,
    pub timeout_seconds: f64,
}
impl Load {
    pub fn validate(&self) -> io::Result<()> {
        if !matches!(self.workload.as_str(), "download" | "download-rate" | "upload" | "latency-stream" | "latency-open" | "udp-rate")
            || !(1..=64).contains(&self.streams)
            || !self.seconds.is_finite()
            || !(0.05..=3600.0).contains(&self.seconds)
            || !self.warmup_seconds.is_finite()
            || !(0.0..=60.0).contains(&self.warmup_seconds)
            || !(1..=1_000_000).contains(&self.samples)
            || self.warmup_samples > 100_000
            || !(8..=65507).contains(&self.payload_bytes)
            || self.packets_per_second == 0
            || self.seconds * self.packets_per_second as f64 > 1_000_000.0
            || (self.workload == "download-rate" && self.rate_bytes_per_second == 0)
            || !self.timeout_seconds.is_finite()
            || self.timeout_seconds < self.seconds + 2.0
        {
            return Err(io::Error::other("invalid load contract"));
        }
        Ok(())
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn pattern(tag: u8) -> Vec<u8> {
    let mut bytes: Vec<_> = (0..BLOCK).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11).wrapping_add(tag)).collect();
    number_block(&mut bytes, 0, tag);
    bytes
}
fn number_block(block: &mut [u8], sequence: u64, tag: u8) {
    block[..8].copy_from_slice(&((sequence << 8) | u64::from(tag)).to_be_bytes());
}
fn verify(data: &[u8], offset: u64, block: &[u8]) -> io::Result<()> {
    let mut at = 0;
    while at < data.len() {
        let absolute = offset + at as u64;
        let position = (absolute % BLOCK as u64) as usize;
        let count = (data.len() - at).min(BLOCK - position);
        let marker = (((absolute / BLOCK as u64) << 8) | u64::from(block[7])).to_be_bytes();
        let header_count = count.min(8usize.saturating_sub(position));
        if header_count > 0 && data[at..at + header_count] != marker[position..position + header_count] {
            return Err(invalid("stream tag or block sequence mismatch"));
        }
        if data[at + header_count..at + count] != block[position + header_count..position + count] {
            return Err(invalid("payload mismatch"));
        }
        at += count;
    }
    Ok(())
}
fn preamble(mode: u8, size: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(9);
    bytes.extend_from_slice(MAGIC);
    bytes.push(mode);
    bytes.extend_from_slice(&(size as u32).to_be_bytes());
    bytes
}
async fn header(stream: &mut outbound::BoxStream, mode: u8, size: usize) -> io::Result<()> {
    stream.write_all(&preamble(mode, size)).await
}
async fn target_connection(mut stream: TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let mut magic = [0; 4];
    stream.read_exact(&mut magic).await?;
    if &magic != MAGIC {
        return Err(invalid("bad workload version"));
    }
    let mode = stream.read_u8().await?;
    let size = stream.read_u32().await? as usize;
    if mode != 0 && !(1..=64).contains(&size) {
        return Err(invalid("invalid stream tag"));
    }
    let mut block = pattern(if mode == 0 { 0 } else { size as u8 });
    match mode {
        0 => {
            if !(8..=65507).contains(&size) {
                return Err(invalid("bad echo size"));
            }
            let mut buffer = vec![0; size];
            loop {
                match stream.read_exact(&mut buffer).await {
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                    result => {
                        result?;
                    }
                }
                verify(&buffer, 0, &block)?;
                stream.write_all(&buffer).await?;
            }
        }
        1 => {
            let mut sequence = 0;
            loop {
                number_block(&mut block, sequence, size as u8);
                stream.write_all(&block).await?;
                sequence += 1;
            }
        }
        2 => {
            let mut buffer = vec![0; BLOCK];
            let mut received = 0u64;
            loop {
                let len = stream.read_u32().await? as usize;
                if len == 0 {
                    break;
                }
                if len > BLOCK {
                    return Err(invalid("upload chunk too large"));
                }
                stream.read_exact(&mut buffer[..len]).await?;
                verify(&buffer[..len], received, &block)?;
                received += len as u64;
            }
            stream.write_u64(received).await?;
            stream.flush().await
        }
        _ => Err(invalid("bad workload mode")),
    }
}

pub async fn target() -> io::Result<(std::net::SocketAddr, tokio::task::JoinHandle<io::Result<()>>)> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let address = tcp.local_addr()?;
    let udp = UdpSocket::bind(address).await?;
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        let mut buffer = vec![0; 65535];
        loop {
            tokio::select! {
                connection = tcp.accept() => {
                    let (stream, _) = connection?;
                    connections.spawn(target_connection(stream));
                }
                packet = udp.recv_from(&mut buffer) => {
                    let (size, peer) = packet?;
                    udp.send_to(&buffer[..size], peer).await?;
                }
                result = connections.join_next(), if !connections.is_empty() => {
                    // Download receivers close the window proactively; per-connection errors do not stop other target connections.
                    if let Some(Err(error)) = result { return Err(io::Error::other(error)); }
                }
            }
        }
    });
    Ok((address, task))
}

pub async fn run(load: &Load, warmup: bool) -> io::Result<Value> {
    let mut config = load.clone();
    if warmup {
        config.seconds = config.warmup_seconds.max(0.05);
        config.samples = config.warmup_samples.max(1);
    }
    let proxy: Arc<dyn Outbound> =
        Arc::new(socks5::Client::new(Target { host: config.proxy.ip().to_string(), port: config.proxy.port() }));
    let target = Target { host: config.target.ip().to_string(), port: config.target.port() };
    tokio::time::timeout(Duration::from_secs_f64(config.timeout_seconds), async {
        match config.workload.as_str() {
            "download" | "download-rate" | "upload" => bulk(&config, proxy, target).await,
            "latency-stream" | "latency-open" => latency(&config, proxy, target).await,
            "udp-rate" => udp_rate(&config, proxy, target).await,
            _ => Err(invalid("unknown workload")),
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "workload deadline exceeded"))?
}

async fn bulk(config: &Load, proxy: Arc<dyn Outbound>, target: Target) -> io::Result<Value> {
    let mut streams = Vec::with_capacity(config.streams);
    for tag in 1..=config.streams {
        let stream = proxy
            .connect_tcp(&target, Exit::default())
            .await
            .map_err(|error| io::Error::other(format!("{error:?}")))?;
        streams.push((stream, tag as u8));
    }
    let upload = config.workload == "upload";
    let mode = if upload { 2 } else { 1 };
    let started = Instant::now();
    let deadline = started + Duration::from_secs_f64(config.seconds);
    let per_stream_rate = if config.workload == "download-rate" {
        Some((config.rate_bytes_per_second as f64 / config.streams as f64).max(1.0))
    } else {
        None
    };
    let mut tasks = tokio::task::JoinSet::new();
    for (mut stream, tag) in streams {
        tasks.spawn(async move {
            header(&mut stream, mode, usize::from(tag)).await?;
            let block = pattern(tag);
            let mut framed = Vec::with_capacity(4 + BLOCK);
            framed.extend_from_slice(&(BLOCK as u32).to_be_bytes());
            framed.extend_from_slice(&block);
            let mut buffer = vec![0; BLOCK];
            let mut bytes = 0u64;
            while Instant::now() < deadline {
                if upload {
                    number_block(&mut framed[4..], bytes / BLOCK as u64, tag);
                    stream.write_all(&framed).await?;
                    bytes += BLOCK as u64;
                } else {
                    let count = match tokio::time::timeout_at(deadline, stream.read(&mut buffer)).await {
                        Ok(result) => result?,
                        Err(_) => break,
                    };
                    if count == 0 {
                        return Err(invalid("download ended early"));
                    }
                    verify(&buffer[..count], bytes, &block)?;
                    bytes += count as u64;
                    if let Some(rate) = per_stream_rate {
                        let target_time = started + Duration::from_secs_f64(bytes as f64 / rate);
                        let now = Instant::now();
                        if target_time > now {
                            tokio::time::sleep_until(target_time.min(deadline)).await;
                        }
                    }
                }
            }
            if upload {
                stream.write_all(&0u32.to_be_bytes()).await?;
                stream.flush().await?;
                if stream.read_u64().await? != bytes {
                    return Err(invalid("upload acknowledgement mismatch"));
                }
            }
            Ok::<_, io::Error>(bytes)
        });
    }
    let mut bytes = 0u64;
    while let Some(result) = tasks.join_next().await {
        bytes += result.map_err(io::Error::other)??;
    }
    let seconds = started.elapsed().as_secs_f64();
    Ok(json!({"bytes":bytes, "verified_bytes":bytes, "duration_seconds":seconds,
        "goodput_bytes_per_second":bytes as f64 / seconds,
        "setup_in_timed_window":false, "completion":"receiver-verified"}))
}

async fn latency(config: &Load, proxy: Arc<dyn Outbound>, target: Target) -> io::Result<Value> {
    let persistent = config.workload == "latency-stream";
    let mut existing = None;
    if persistent {
        let mut stream = proxy
            .connect_tcp(&target, Exit::default())
            .await
            .map_err(|error| io::Error::other(format!("{error:?}")))?;
        header(&mut stream, 0, config.payload_bytes).await?;
        existing = Some(stream);
    }
    let block = pattern(0);
    let request = &block[..config.payload_bytes];
    let mut response = vec![0; config.payload_bytes];
    if let Some(stream) = existing.as_mut() {
        // Complete one warm-up request on the same measured stream so stream-setup responses are excluded from timing.
        stream.write_all(request).await?;
        stream.read_exact(&mut response).await?;
        if response != request {
            return Err(invalid("warm echo mismatch"));
        }
    }
    let mut samples = Vec::with_capacity(config.samples);
    let mut initial = preamble(0, config.payload_bytes);
    initial.extend_from_slice(request);
    for _ in 0..config.samples {
        let started = Instant::now();
        let mut stream = match existing.take() {
            Some(stream) => stream,
            None => {
                let mut stream = proxy
                    .connect_tcp(&target, Exit::default())
                    .await
                    .map_err(|error| io::Error::other(format!("{error:?}")))?;
                stream.write_all(&initial).await?;
                stream
            }
        };
        let elapsed = if persistent {
            stream.write_all(request).await?;
            stream.read_exact(&mut response).await?;
            started.elapsed()
        } else {
            stream.read_exact(&mut response[..1]).await?;
            let elapsed = started.elapsed();
            stream.read_exact(&mut response[1..]).await?;
            elapsed
        };
        if response != request {
            return Err(invalid("echo mismatch"));
        }
        samples.push(elapsed.as_secs_f64());
        if persistent {
            existing = Some(stream);
        }
    }
    Ok(json!({"requests":samples.len(), "succeeded":samples.len(), "samples_seconds":samples,
        "arrival_model":"closed-loop", "completion":"receiver-verified"}))
}

async fn udp_rate(config: &Load, proxy: Arc<dyn Outbound>, target: Target) -> io::Result<Value> {
    let flow: Arc<dyn outbound::Datagrams> =
        Arc::from(proxy.udp_session(Exit::default()).await.map_err(|error| io::Error::other(format!("{error:?}")))?);
    let count = (config.seconds * config.packets_per_second as f64).floor() as usize;
    let started = Instant::now();
    let sender = flow.clone();
    let destination = target.clone();
    let size = config.payload_bytes;
    let rate = config.packets_per_second;
    let upload = tokio::spawn(async move {
        let mut data = vec![37; size];
        let mut max_lag = 0f64;
        for sequence in 0..count {
            let intended = started + Duration::from_secs_f64(sequence as f64 / rate as f64);
            tokio::time::sleep_until(intended).await;
            max_lag = max_lag.max(Instant::now().duration_since(intended).as_secs_f64());
            data[..8].copy_from_slice(&(sequence as u64).to_be_bytes());
            sender.send_to(&destination, &data).await?;
        }
        Ok::<_, io::Error>(max_lag)
    });
    let deadline = started + Duration::from_secs_f64(config.seconds + 1.0);
    let mut samples = vec![None; count];
    let (mut duplicates, mut reordered, mut highest, mut within, mut unique) = (0, 0, 0usize, 0usize, 0usize);
    loop {
        let (source, data) = match tokio::time::timeout_at(deadline, flow.recv_from()).await {
            Ok(result) => result?,
            Err(_) => break,
        };
        if source != target || data.len() != size || !data[8..].iter().all(|b| *b == 37) {
            return Err(invalid("UDP payload mismatch"));
        }
        let sequence = u64::from_be_bytes(data[..8].try_into().unwrap()) as usize;
        if sequence >= count {
            return Err(invalid("UDP sequence out of range"));
        }
        if samples[sequence].is_some() {
            duplicates += 1;
            continue;
        }
        if sequence < highest {
            reordered += 1;
        }
        highest = highest.max(sequence);
        let elapsed = started.elapsed().as_secs_f64();
        if elapsed <= config.seconds {
            within += 1;
        }
        samples[sequence] = Some(elapsed - sequence as f64 / rate as f64);
        unique += 1;
        if unique == count {
            break;
        }
    }
    let max_lag = upload.await.map_err(|error| io::Error::other(format!("{error:?}")))??;
    let received = samples.iter().flatten().count();
    Ok(json!({"sent":count, "received":received, "received_within_window":within,
        "loss_fraction":(count - received) as f64 / count.max(1) as f64,
        "duplicates":duplicates, "reordered":reordered, "samples_seconds":samples,
        "sender_max_lag_seconds":max_lag, "arrival_model":"scheduled-from-intended-time",
        "drain_seconds":1, "completion":"receiver-verified"}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_whole_block_duplicates_and_cross_stream_data_even_when_pattern_repeats() {
        let first = pattern(1);
        assert!(verify(&first, 0, &first).is_ok());
        assert!(verify(&first, BLOCK as u64, &first).is_err());
        assert!(verify(&pattern(2), 0, &first).is_err());
        let mut second = first.clone();
        number_block(&mut second, 1, 1);
        for split in [1, 7, 8, 1024, BLOCK - 1] {
            assert!(verify(&second[..split], BLOCK as u64, &first).is_ok());
            assert!(verify(&second[split..], (BLOCK + split) as u64, &first).is_ok());
        }
        second[700] ^= 1;
        assert!(verify(&second, BLOCK as u64, &first).is_err());
    }
}
