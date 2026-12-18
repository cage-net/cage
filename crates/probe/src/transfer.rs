use crate::{RateSample, Transfer, wire::CHUNK};
use std::{io, sync::OnceLock, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::Instant,
};

struct Meter {
    started: Instant,
    last: Instant,
    bucket: Instant,
    bytes: u64,
    bucket_bytes: u64,
    samples: Vec<RateSample>,
    pauses: u32,
    longest: f64,
}
impl Meter {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            started: now,
            last: now,
            bucket: now,
            bytes: 0,
            bucket_bytes: 0,
            samples: Vec::new(),
            pauses: 0,
            longest: 0.0,
        }
    }
    fn add(&mut self, bytes: usize) {
        let now = Instant::now();
        let gap = (now - self.last).as_secs_f64() * 1000.0;
        if self.bytes > 0 && gap > 500.0 {
            self.pauses += 1;
            self.longest = self.longest.max(gap);
        }
        self.last = now;
        self.bytes += bytes as u64;
        self.bucket_bytes += bytes as u64;
        if now - self.bucket >= Duration::from_millis(250) {
            self.sample(now);
        }
    }
    fn sample(&mut self, now: Instant) {
        let duration_ms = (now - self.bucket).as_secs_f64() * 1000.0;
        if duration_ms > 0.0 {
            self.samples.push(RateSample {
                elapsed_ms: (now - self.started).as_secs_f64() * 1000.0,
                bytes: self.bucket_bytes,
                duration_ms,
                mbps: self.bucket_bytes as f64 * 8.0 / duration_ms / 1000.0,
            });
        }
        self.bucket = now;
        self.bucket_bytes = 0;
    }
    fn finish(mut self, limit: u64) -> Transfer {
        let now = Instant::now();
        self.sample(now);
        let duration_ms = (now - self.started).as_secs_f64() * 1000.0;
        Transfer {
            bytes: self.bytes,
            duration_ms,
            mbps: self.bytes as f64 * 8.0 / duration_ms.max(0.001) / 1000.0,
            samples: self.samples,
            pauses: self.pauses,
            longest_pause_ms: self.longest,
            byte_limit_reached: self.bytes >= limit,
            error: None,
        }
    }
}
fn fill_buffer() -> &'static [u8] {
    static FILL: OnceLock<Vec<u8>> = OnceLock::new();
    FILL.get_or_init(|| {
        let mut buf = vec![0u8; CHUNK];
        getrandom::fill(&mut buf).expect("random probe fill buffer");
        buf
    })
}

pub(crate) async fn send(
    io: &mut (impl AsyncWrite + Unpin + ?Sized),
    seconds: u32,
    limit: u64,
) -> io::Result<()> {
    let start = Instant::now();
    let buffer = fill_buffer();
    let mut bytes = 0;
    while start.elapsed() < Duration::from_secs(seconds as u64) && bytes < limit {
        let len = ((limit - bytes) as usize).min(CHUNK);
        tokio::time::timeout(Duration::from_secs(5), async {
            io.write_u32(len as u32).await?;
            io.write_all(&buffer[..len]).await
        })
        .await
        .map_err(|_| io::Error::other("transfer stall timeout"))??;
        bytes += len as u64;
    }
    io.write_u32(0).await?;
    io.flush().await
}
pub(crate) async fn receive(
    io: &mut (impl AsyncRead + Unpin + ?Sized),
    seconds: u32,
    limit: u64,
) -> io::Result<Transfer> {
    let mut meter = Meter::new();
    let mut buffer = vec![0; CHUNK];
    let deadline = Instant::now() + Duration::from_secs(seconds as u64 + 10);
    let outcome: io::Result<()> = async {
        loop {
            let len = tokio::time::timeout_at(deadline, io.read_u32())
                .await
                .map_err(|_| io::Error::other("transfer timeout"))?? as usize;
            if len == 0 {
                break;
            }
            if len > CHUNK || meter.bytes + len as u64 > limit {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "transfer size exceeds limit"));
            }
            let mut remaining = len;
            while remaining > 0 {
                let n = tokio::time::timeout_at(
                    deadline.min(Instant::now() + Duration::from_secs(5)),
                    io.read(&mut buffer[..remaining]),
                )
                .await
                .map_err(|_| {
                    io::Error::other(if Instant::now() >= deadline {
                        "transfer timeout"
                    } else {
                        "transfer stall timeout"
                    })
                })??;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "transfer interrupted"));
                }
                remaining -= n;
                meter.add(n);
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = &outcome {
        if e.kind() == io::ErrorKind::InvalidData {
            return Err(io::Error::new(e.kind(), e.to_string()));
        }
        let gap = meter.last.elapsed().as_secs_f64() * 1000.0;
        if meter.bytes > 0 && gap > 500.0 {
            meter.pauses += 1;
            meter.longest = meter.longest.max(gap);
        }
    }
    let mut result = meter.finish(limit);
    result.error = outcome.err().map(|e| e.to_string());
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn receiver_rejects_payload_beyond_negotiated_budget() {
        let (mut client, mut server) = tokio::io::duplex(16);
        client.write_u32(1025).await.unwrap();
        assert!(
            receive(&mut server, 1, 1024)
                .await
                .unwrap_err()
                .to_string()
                .contains("exceeds limit")
        );
    }
    #[tokio::test]
    async fn receiver_rejects_premature_eof_instead_of_counting_success() {
        let (mut client, mut server) = tokio::io::duplex(32);
        client.write_u32(10).await.unwrap();
        client.write_all(&[0; 5]).await.unwrap();
        drop(client);
        let transfer = receive(&mut server, 1, 1024).await.unwrap();
        assert_eq!(transfer.bytes, 5);
        assert!(transfer.error.unwrap().contains("transfer interrupted"));
    }
}

#[cfg(test)]
mod timeout_tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn stalled_receiver_preserves_partial_bytes_and_marks_idle_timeout() {
        let (mut sender, mut receiver) = tokio::io::duplex(64);
        sender.write_u32(16).await.unwrap();
        sender.write_all(&[0]).await.unwrap();
        let transfer = receive(&mut receiver, 1, 64).await.unwrap();
        assert_eq!(transfer.bytes, 1);
        assert_eq!(transfer.error.as_deref(), Some("transfer stall timeout"));
        assert_eq!(transfer.pauses, 1);
    }
    #[tokio::test(start_paused = true)]
    async fn slow_receiver_distinguishes_total_deadline_from_idle_timeout() {
        let (mut sender, mut receiver) = tokio::io::duplex(64);
        let task = tokio::spawn(async move {
            sender.write_u32(16).await.unwrap();
            for _ in 0..16 {
                sender.write_all(&[0]).await.unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let transfer = receive(&mut receiver, 1, 64).await.unwrap();
        task.abort();
        assert!(transfer.bytes > 0 && transfer.bytes < 16);
        assert_eq!(transfer.error.as_deref(), Some("transfer timeout"));
    }
}
