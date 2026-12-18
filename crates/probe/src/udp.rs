use crate::{PacketStats, UdpDirection, percentile, wire::UDP_PACKET_LEN};
use serde::{Deserialize, Serialize};
use std::{future::Future, io, time::Duration};
use tokio::time::{Instant, sleep_until, timeout_at};

pub(crate) const MIN_PACKET_BYTES: usize = 128;
pub(crate) const MAX_PACKET_BYTES: usize = 1472;
pub(crate) const REGISTER: u8 = 3;
pub(crate) const CHALLENGE: u8 = 4;
pub(crate) const CONFIRM: u8 = 5;
pub(crate) const MEASURE_UP: u8 = 6;
pub(crate) const MEASURE_DOWN: u8 = 7;
pub(crate) const CONFIRMED: u8 = 8;
pub(crate) const MAX_STAGES: u16 = 16;
const MAX_PACKETS: u16 = 2048;
const MAX_RATE_MBPS: u32 = 50;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Train {
    pub count: u16,
    pub packet_bytes: u16,
    pub interval_us: u32,
}

impl Train {
    pub fn rate(mbps: u16) -> Self {
        let packet_bytes = UDP_PACKET_LEN as u16;
        let interval_us = (u32::from(packet_bytes) * 8).div_ceil(u32::from(mbps));
        let count = (1_000_000 / interval_us).clamp(2, u32::from(MAX_PACKETS)) as u16;
        Self {
            count,
            packet_bytes,
            interval_us,
        }
    }

    pub fn size(packet_bytes: u16) -> Self {
        Self {
            count: 5,
            packet_bytes,
            interval_us: 20_000,
        }
    }

    pub fn valid(self) -> bool {
        (2..=MAX_PACKETS).contains(&self.count)
            && (MIN_PACKET_BYTES..=MAX_PACKET_BYTES).contains(&usize::from(self.packet_bytes))
            && self.interval_us >= (u32::from(self.packet_bytes) * 8).div_ceil(MAX_RATE_MBPS)
            && self.interval_us <= 100_000
            && u64::from(self.interval_us) * u64::from(self.count) <= 2_000_000
    }

    pub fn requested_mbps(self) -> f64 {
        f64::from(self.packet_bytes) * 8.0 / f64::from(self.interval_us)
    }
}

pub(crate) fn sequence(stage: u16, index: u16) -> u32 {
    (u32::from(stage) << 16) | u32::from(index)
}

pub(crate) fn split_sequence(sequence: u32) -> (u16, u16) {
    ((sequence >> 16) as u16, sequence as u16)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Sent {
    pub count: u16,
    pub duration_us: u64,
    pub error: Option<String>,
}

pub(crate) async fn send<F: Future<Output = io::Result<()>> + Send>(
    train: Train,
    mut send_packet: impl FnMut(u16) -> F + Send,
) -> Sent {
    let start = Instant::now();
    let end = start + Duration::from_secs(5);
    let interval = Duration::from_micros(u64::from(train.interval_us));
    let mut due = start;
    let mut summary = Sent::default();
    for index in 0..train.count {
        if due > Instant::now() {
            sleep_until(due).await;
        }
        // Allow batching catch-up within timer resolution, but do not burst after long scheduling stalls.
        let now = Instant::now();
        if now.saturating_duration_since(due) > Duration::from_millis(2) {
            due = now;
        }
        due += interval;
        match timeout_at(end, send_packet(index)).await {
            Ok(Ok(())) => summary.count += 1,
            Ok(Err(error)) => {
                summary.error = Some(error.to_string());
                break;
            }
            Err(_) => {
                summary.error = Some("UDP send timeout".into());
                break;
            }
        }
        if Instant::now() >= end && summary.count < train.count {
            summary.error = Some("UDP send timeout".into());
            break;
        }
    }
    summary.duration_us = start.elapsed().as_micros() as u64;
    summary
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Capture {
    pub samples: Vec<(u16, u32)>,
    pub truncated: bool,
}

#[derive(Default)]
pub(crate) struct Receiver {
    first: Option<Instant>,
    pub capture: Capture,
}

impl Receiver {
    pub fn record(&mut self, seq: u16, count: u16) {
        if seq >= count {
            return;
        }
        if self.capture.samples.len() >= (usize::from(count) * 2).min(3000) {
            self.capture.truncated = true;
            return;
        }
        let instant = Instant::now();
        let start = self.first.get_or_insert(instant);
        self.capture.samples.push((
            seq,
            (instant - *start).as_micros().min(u128::from(u32::MAX)) as u32,
        ));
    }
}

pub(crate) fn summarize(packet_bytes: u16, sent: Sent, capture: Option<&Capture>) -> UdpDirection {
    let samples = capture.map(|capture| &capture.samples);
    let mut seen = vec![false; usize::from(sent.count)];
    let mut previous = None;
    let mut intervals = Vec::new();
    for &(seq, at) in samples.into_iter().flatten() {
        if let Some(received) = seen.get_mut(usize::from(seq))
            && !*received
        {
            *received = true;
            if let Some(last) = previous {
                intervals.push(f64::from(at.saturating_sub(last)) / 1000.0);
            }
            previous = Some(at);
        }
    }
    let longest = seen
        .split(|received| *received)
        .map(<[bool]>::len)
        .max()
        .unwrap_or(0);
    UdpDirection {
        sent: u32::from(sent.count),
        packets: samples.map(|samples| {
            let sequences: Vec<_> = samples.iter().map(|&(seq, _)| u32::from(seq)).collect();
            PacketStats::new(u32::from(sent.count), &sequences)
        }),
        duration_ms: (sent.count > 0).then_some(sent.duration_us as f64 / 1000.0),
        send_mbps: (sent.count >= 2 && sent.duration_us > 0).then(|| {
            f64::from(packet_bytes) * 8.0 * f64::from(sent.count - 1) / sent.duration_us as f64
        }),
        longest_loss_run: (sent.count > 0 && samples.is_some()).then_some(longest as u32),
        interarrival_p95_ms: percentile(&intervals, 0.95),
        error: match (sent.error, capture.is_some_and(|capture| capture.truncated)) {
            (Some(error), true) => Some(format!("{error}; UDP receive sample limit reached")),
            (None, true) => Some("UDP receive sample limit reached".into()),
            (error, false) => error,
        },
    }
}
