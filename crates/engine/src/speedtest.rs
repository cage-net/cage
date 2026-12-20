//! Standalone single-proxy speed test. All HTTPS requests go through the specified outbound without changing routing config.
use crate::ProxyConfig;
use bytes::Bytes;
use http::{Request, header};
use http_body_util::BodyExt;
use hyper::{
    body::{Body, Frame, Incoming, SizeHint},
    client::conn::http1::SendRequest,
};
use hyper_util::rt::TokioIo;
use outbound::{BoxStream, Exit, Outbound, Target};
use serde::{Deserialize, Serialize};
use std::{
    convert::Infallible,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::watch, task::JoinHandle, time::Instant};

const HOST: &str = "speed.cloudflare.com";
const LATENCY_COUNT: usize = 10;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(120);
const MIB: usize = 1024 * 1024;
const DOWNLOAD_SIZES: [usize; 3] = [MIB, 4 * MIB, 16 * MIB];
const UPLOAD_SIZES: [usize; 3] = [MIB / 4, MIB, 4 * MIB];
/// Sustained transfer after short-object tests: bounded by time and size, computing rate over the second half to exclude TTFB and ramp-up.
const SUSTAIN: Sustain = Sustain {
    duration: Duration::from_secs(8),
    download: 200_000_000,
    upload: 50_000_000,
};
const UPLOAD_CHUNK: usize = 64 * 1024;
/// Window duration for the throughput time series.
const SERIES_INTERVAL_MS: f64 = 250.0;

#[derive(Clone, Copy)]
struct Sustain {
    duration: Duration,
    download: u64,
    upload: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BandwidthSample {
    pub bytes: u64,
    pub duration_ms: f64,
    pub mbps: f64,
}

/// Throughput over one interval of a sustained transfer; `elapsed_ms` is the end timestamp of the interval.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RatePoint {
    pub elapsed_ms: f64,
    pub mbps: f64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInfo {
    pub client_ip: Option<String>,
    pub asn: Option<u32>,
    pub as_organization: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub colo: Option<ServerLocation>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ServerLocation {
    pub iata: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub cca2: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub id: String,
    pub name: String,
    pub running: bool,
    pub phase: String,
    pub connection_ms: Option<f64>,
    pub latency_samples: Vec<Option<f64>>,
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    /// Short-object speed samples; their rates include request overhead and ramp-up, reflecting startup speed only.
    pub download_samples: Vec<BandwidthSample>,
    pub upload_samples: Vec<BandwidthSample>,
    pub download_startup_mbps: Option<f64>,
    pub upload_startup_mbps: Option<f64>,
    /// Download uses the steady window. Upload includes complete POST round trips.
    pub download_sustained: Option<BandwidthSample>,
    pub upload_sustained: Option<BandwidthSample>,
    /// Fixed-interval throughput time series across the entire sustained transfer.
    pub download_series: Vec<RatePoint>,
    pub upload_series: Vec<RatePoint>,
    pub downloaded_bytes: u64,
    pub uploaded_bytes: u64,
    pub elapsed_ms: u64,
    pub server_location: Option<String>,
    pub network: Option<NetworkInfo>,
    pub errors: Vec<String>,
    pub error: Option<String>,
}

struct Active {
    snapshot: Arc<Mutex<Snapshot>>,
    cancel: watch::Sender<bool>,
    started: Instant,
}
static ACTIVE: OnceLock<Mutex<Option<Active>>> = OnceLock::new();
fn active() -> &'static Mutex<Option<Active>> {
    ACTIVE.get_or_init(|| Mutex::new(None))
}

fn median(values: impl Iterator<Item = f64>) -> Option<f64> {
    let mut values: Vec<_> = values.filter(|value| value.is_finite()).collect();
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.is_empty() {
        None
    } else if values.len() % 2 == 0 {
        Some((values[mid - 1] + values[mid]) / 2.0)
    } else {
        Some(values[mid])
    }
}

fn latency_summary(snapshot: &mut Snapshot) {
    snapshot.latency_ms = median(snapshot.latency_samples.iter().filter_map(|value| *value));
    let differences: Vec<_> = snapshot
        .latency_samples
        .windows(2)
        .filter_map(|pair| Some((pair[1]? - pair[0]?).abs()))
        .collect();
    snapshot.jitter_ms = (!differences.is_empty())
        .then(|| differences.iter().sum::<f64>() / differences.len() as f64);
}

/// Only one speed test runs per process; the final snapshot is retained for inspection after completion.
pub fn start(config: ProxyConfig, name: String) -> Result<Snapshot, String> {
    let config = config.effective()?.into_owned();
    let mut slot = active().lock().unwrap();
    if slot
        .as_ref()
        .is_some_and(|test| test.snapshot.lock().unwrap().running)
    {
        return Err("A speed test is already running; stop it or wait for it to finish".into());
    }
    let identity = config
        .proxies
        .iter()
        .position(|proxy| proxy.name.eq_ignore_ascii_case(&name))
        .and_then(|index| config.quality_identities().get(index).cloned());
    let outbound = config.proxy_outbound(&name)?;
    let mut exit = config.dns_exit()?;
    exit.dscp = (config.bypass_dscp != 0).then_some(config.bypass_dscp);
    let snapshot = Snapshot {
        id: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .to_string(),
        name,
        running: true,
        phase: "connecting".into(),
        ..Snapshot::default()
    };
    let state = Arc::new(Mutex::new(snapshot.clone()));
    let (cancel, mut cancelled) = watch::channel(false);
    let started = Instant::now();
    *slot = Some(Active {
        snapshot: state.clone(),
        cancel,
        started,
    });
    tokio::spawn(async move {
        // `None` indicates cancellation.
        let result = tokio::select! {
            biased;
            _ = cancelled.changed() => None,
            result = tokio::time::timeout(TOTAL_TIMEOUT, run(outbound, exit, state.clone())) =>
                Some(result.unwrap_or_else(|_| Err("Speed test timed out".into()))),
        };
        let mut snapshot = state.lock().unwrap();
        snapshot.running = false;
        snapshot.elapsed_ms = started.elapsed().as_millis() as u64;
        let completed = matches!(&result, Some(Ok(())));
        if completed && let Some(identity) = identity {
            publish_bandwidth(&identity, &snapshot);
        }
        match result {
            None => snapshot.phase = "cancelled".into(),
            Some(Ok(())) => snapshot.phase = "complete".into(),
            Some(Err(error)) => {
                snapshot.phase = "failed".into();
                snapshot.error = Some(error);
            }
        }
    });
    Ok(snapshot)
}

fn publish_bandwidth(identity: &outbound::QualityIdentity, snapshot: &Snapshot) {
    let rate = |sample: &Option<BandwidthSample>| {
        sample
            .as_ref()
            .filter(|sample| {
                sample.duration_ms.is_finite()
                    && sample.duration_ms >= 2000.0
                    && sample.mbps.is_finite()
                    && sample.mbps > 0.0
            })
            .map_or(0, |sample| (sample.mbps * 1_000_000.0 / 8.0) as u64)
    };
    let upload = rate(&snapshot.upload_sustained);
    let download = rate(&snapshot.download_sustained);
    if upload > 0 || download > 0 {
        outbound::bandwidth::node(identity).observe(
            upload,
            download,
            outbound::bandwidth::Source::Speedtest,
            outbound::bandwidth::now(),
        );
    }
}

pub fn get(id: &str) -> Result<Snapshot, String> {
    let slot = active().lock().unwrap();
    let test = slot.as_ref().ok_or("Speed test not found")?;
    let mut snapshot = test.snapshot.lock().unwrap().clone();
    if snapshot.id != id {
        return Err("Speed test has already finished; please start a new one".into());
    }
    if snapshot.running {
        snapshot.elapsed_ms = test.started.elapsed().as_millis() as u64;
    }
    Ok(snapshot)
}

pub fn cancel(id: &str) -> Result<(), String> {
    let slot = active().lock().unwrap();
    let test = slot.as_ref().ok_or("Speed test not found")?;
    let mut snapshot = test.snapshot.lock().unwrap();
    if snapshot.id != id {
        return Err("Speed test has already finished".into());
    }
    if !snapshot.running {
        return Ok(());
    }
    snapshot.running = false;
    snapshot.phase = "cancelled".into();
    snapshot.elapsed_ms = test.started.elapsed().as_millis() as u64;
    let _ = test.cancel.send(true);
    Ok(())
}

/// Request body: one-shot bytes or repeated upload chunks; `sent` tracks cumulative bytes handed to the connection.
struct Payload {
    chunk: Bytes,
    remaining: u64,
    sent: Option<Arc<AtomicU64>>,
}
impl Payload {
    fn stream(bytes: u64, sent: Arc<AtomicU64>) -> Self {
        Self {
            chunk: Bytes::from(vec![0x5a; UPLOAD_CHUNK]),
            remaining: bytes,
            sent: Some(sent),
        }
    }
}
impl From<Bytes> for Payload {
    fn from(chunk: Bytes) -> Self {
        Self {
            remaining: chunk.len() as u64,
            chunk,
            sent: None,
        }
    }
}
impl Body for Payload {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let len = this.remaining.min(this.chunk.len() as u64);
        this.remaining -= len;
        if let Some(sent) = &this.sent {
            sent.fetch_add(len, Ordering::Relaxed);
        }
        Poll::Ready(Some(Ok(Frame::data(this.chunk.slice(..len as usize)))))
    }
    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

struct HttpConnection {
    sender: SendRequest<Payload>,
    driver: JoinHandle<()>,
    invalid: bool,
}
impl Drop for HttpConnection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
impl HttpConnection {
    /// Abort any in-flight transfer and disconnect; the next operation will reconnect.
    fn close(&mut self) {
        self.driver.abort();
        self.invalid = true;
    }
    async fn connect(outbound: &dyn Outbound, exit: Exit) -> Result<Self, String> {
        let target = Target {
            host: HOST.into(),
            port: 443,
        };
        let stream = crate::latency::probe_tls(outbound, &target, exit, HOST).await?;
        Self::from_stream(stream).await
    }
    async fn from_stream(stream: BoxStream) -> Result<Self, String> {
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| "Connection failed")?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self {
            sender,
            driver,
            invalid: false,
        })
    }
    async fn request(
        &mut self,
        upload: bool,
        bytes: usize,
        nonce: usize,
    ) -> Result<hyper::Response<Incoming>, String> {
        let path = if upload {
            format!("/__up?cage={nonce}")
        } else {
            format!("/__down?bytes={bytes}&cage={nonce}")
        };
        let body = if upload {
            Bytes::from(vec![0x5a; bytes])
        } else {
            Bytes::new()
        };
        self.send(if upload { "POST" } else { "GET" }, &path, body)
            .await
    }

    async fn send(
        &mut self,
        method: &str,
        path: &str,
        body: impl Into<Payload>,
    ) -> Result<hyper::Response<Incoming>, String> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, HOST)
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::USER_AGENT, "Mozilla/5.0 Cage/0.1")
            .header(header::REFERER, "https://speed.cloudflare.com/")
            .body(body.into())
            .map_err(|_| "Request failed")?;
        let response = self
            .sender
            .send_request(request)
            .await
            .map_err(|_| "Request failed")?;
        if response.status() != http::StatusCode::OK {
            return Err(format!(
                "Unexpected probe response status ({})",
                response.status().as_u16()
            ));
        }
        Ok(response)
    }
}

async fn drain(
    mut response: hyper::Response<Incoming>,
    limit: u64,
    state: Option<&Arc<Mutex<Snapshot>>>,
) -> Result<u64, String> {
    let mut received = 0;
    while let Some(frame) = response.body_mut().frame().await {
        let frame = frame.map_err(|_| "Transfer interrupted")?;
        if let Some(data) = frame.data_ref() {
            received += data.len() as u64;
            if received > limit {
                return Err("Unexpected probe response".into());
            }
            if let Some(state) = state {
                state.lock().unwrap().downloaded_bytes += data.len() as u64;
            }
        }
    }
    Ok(received)
}

async fn run(
    outbound: Arc<dyn Outbound>,
    exit: Exit,
    state: Arc<Mutex<Snapshot>>,
) -> Result<(), String> {
    let connected = Instant::now();
    let connection = timed(HttpConnection::connect(outbound.as_ref(), exit)).await?;
    {
        let mut snapshot = state.lock().unwrap();
        snapshot.connection_ms = Some(connected.elapsed().as_secs_f64() * 1000.0);
        snapshot.phase = "metadata".into();
    }
    run_connected(connection, outbound, exit, state, SUSTAIN).await
}

async fn run_connected(
    mut connection: HttpConnection,
    outbound: Arc<dyn Outbound>,
    exit: Exit,
    state: Arc<Mutex<Snapshot>>,
    sustain: Sustain,
) -> Result<(), String> {
    let metadata = timed(async {
        let mut response = connection.send("GET", "/meta", Bytes::new()).await?;
        let mut body = Vec::new();
        while let Some(frame) = response.body_mut().frame().await {
            let frame = frame.map_err(|_| "Failed to query egress info")?;
            if let Some(data) = frame.data_ref() {
                if body.len() + data.len() > 64 * 1024 {
                    return Err("Invalid egress info response".into());
                }
                body.extend_from_slice(data);
            }
        }
        let info = serde_json::from_slice::<NetworkInfo>(&body)
            .map_err(|_| "Invalid egress info response".to_owned())?;
        if info
            .client_ip
            .as_deref()
            .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
            .is_none()
        {
            return Err("Invalid egress info response".into());
        }
        Ok(info)
    })
    .await;
    {
        let mut snapshot = state.lock().unwrap();
        match metadata {
            Ok(info) => {
                snapshot.server_location = info.colo.as_ref().and_then(|colo| colo.city.clone());
                snapshot.network = Some(info);
            }
            Err(error) => {
                connection.invalid = true;
                snapshot.errors.push(format!("Egress info: {error}"));
            }
        }
        snapshot.phase = "latency".into();
    }
    for sample in 0..LATENCY_COUNT {
        let result = timed(async {
            // Exclude reconnect time from HTTP response latency; initial connection time is reported separately.
            if connection.invalid || connection.sender.is_closed() {
                connection = HttpConnection::connect(outbound.as_ref(), exit).await?;
            }
            let started = Instant::now();
            let response = connection.request(false, 0, sample).await?;
            let elapsed = started.elapsed().as_secs_f64() * 1000.0;
            if let Some(location) = response
                .headers()
                .get("cf-ray")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| {
                    value
                        .rsplit_once('-')
                        .map(|(_, location)| location.to_owned())
                })
            {
                let mut snapshot = state.lock().unwrap();
                if snapshot.server_location.is_none() {
                    snapshot.server_location = Some(location);
                }
            }
            drain(response, 4096, None).await?;
            Ok(elapsed)
        })
        .await;
        {
            let mut snapshot = state.lock().unwrap();
            match result {
                Ok(value) => snapshot.latency_samples.push(Some(value)),
                Err(error) => {
                    connection.invalid = true;
                    snapshot.latency_samples.push(None);
                    snapshot
                        .errors
                        .push(format!("Latency probe #{}: {error}", sample + 1));
                }
            }
            latency_summary(&mut snapshot);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if state.lock().unwrap().latency_ms.is_none() {
        return Err("Latency probe failed".into());
    }
    for upload in [false, true] {
        bandwidth(&mut connection, outbound.as_ref(), exit, upload, &state).await;
        let result = timed(sustained(
            &mut connection,
            outbound.as_ref(),
            exit,
            upload,
            sustain,
            &state,
        ))
        .await;
        let mut snapshot = state.lock().unwrap();
        match result {
            Ok(sample) if upload => snapshot.upload_sustained = sample,
            Ok(sample) => snapshot.download_sustained = sample,
            Err(error) => {
                connection.close();
                snapshot.errors.push(format!(
                    "Sustained {} test: {error}",
                    if upload { "upload" } else { "download" }
                ));
            }
        }
    }
    Ok(())
}

/// Use the entire second half, including stalls straddling the midpoint.
/// The most recent completed read is the byte count at the boundary.
/// `points` contains `(elapsed_ms, cumulative_bytes)` since start, starting with the origin.
fn steady(points: &[(f64, u64)]) -> Option<BandwidthSample> {
    let &(end, total) = points.last()?;
    let (start, base) = if end < SERIES_INTERVAL_MS {
        points[0]
    } else {
        let index = points.partition_point(|(elapsed, _)| *elapsed <= end / 2.0);
        (end / 2.0, points[index.saturating_sub(1)].1)
    };
    let duration_ms = end - start;
    (duration_ms > 0.0 && total > base).then(|| BandwidthSample {
        bytes: total - base,
        duration_ms,
        mbps: (total - base) as f64 * 8.0 / duration_ms / 1000.0,
    })
}

/// Compute fixed-interval throughput rates, linearly interpolating cumulative bytes between samples and dropping trailing tails shorter than half an interval.
fn series(points: &[(f64, u64)]) -> Vec<RatePoint> {
    let Some(&(end, _)) = points.last() else {
        return Vec::new();
    };
    let bytes_at = |time: f64| {
        let index = points.partition_point(|(elapsed, _)| *elapsed <= time);
        let Some(&(t0, b0)) = index.checked_sub(1).map(|index| &points[index]) else {
            return points[0].1 as f64;
        };
        match points.get(index) {
            Some(&(t1, b1)) if t1 > t0 => b0 as f64 + (b1 - b0) as f64 * (time - t0) / (t1 - t0),
            _ => b0 as f64,
        }
    };
    let mut result = Vec::new();
    let mut start = 0.0;
    while end - start >= SERIES_INTERVAL_MS / 2.0 {
        let stop = (start + SERIES_INTERVAL_MS).min(end);
        result.push(RatePoint {
            elapsed_ms: stop,
            mbps: (bytes_at(stop) - bytes_at(start)) * 8.0 / (stop - start) / 1000.0,
        });
        start = stop;
    }
    result
}

fn publish_series(state: &Mutex<Snapshot>, upload: bool, points: &[(f64, u64)]) {
    let value = series(points);
    let mut snapshot = state.lock().unwrap();
    if upload {
        snapshot.upload_series = value;
    } else {
        snapshot.download_series = value;
    }
}

/// Run a single-connection sustained transfer until the time or byte limit; close the connection if incomplete so leftover data does not occupy the link.
/// HTTP body polling measures local queue capacity. Only a complete successful
/// response advances the upload series. Interpolate within each POST because
/// the endpoint does not expose incremental acknowledgements.
async fn confirmed_upload(
    connection: &mut HttpConnection,
    sustain: Sustain,
    state: &Mutex<Snapshot>,
) -> Result<BandwidthSample, String> {
    let (base, mut rate) = {
        let snapshot = state.lock().unwrap();
        (
            snapshot.uploaded_bytes,
            snapshot.upload_startup_mbps.unwrap_or(4.0),
        )
    };
    let started = Instant::now();
    let deadline = started + sustain.duration;
    let mut points = vec![(0.0, 0)];
    let mut confirmed = 0;
    while confirmed < sustain.upload {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if confirmed > 0 && remaining < Duration::from_secs(1) {
            break;
        }
        // Aim for two seconds per request, leaving room for variation near the deadline.
        let seconds = (remaining.as_secs_f64() * 0.65).min(2.0);
        let bytes = ((rate * 125_000.0 * seconds) as u64)
            .clamp(UPLOAD_CHUNK as u64, 16 * MIB as u64)
            .min(sustain.upload - confirmed);
        let sent = Arc::new(AtomicU64::new(0));
        let start = Instant::now();
        let transfer = async {
            let response = connection
                .send(
                    "POST",
                    "/__up?cage=200",
                    Payload::stream(bytes, sent.clone()),
                )
                .await?;
            drain(response, 64 * 1024, None).await?;
            if sent.load(Ordering::Relaxed) != bytes {
                return Err("Early upload response".to_owned());
            }
            Ok(())
        };
        let mut transfer = std::pin::pin!(tokio::time::timeout_at(deadline, transfer));
        let mut ticks = tokio::time::interval(Duration::from_millis(100));
        let result = loop {
            tokio::select! {
                result = &mut transfer => break result,
                _ = ticks.tick() => {
                    // Traffic estimate only. Never use queued bytes for throughput.
                    state.lock().unwrap().uploaded_bytes = base + confirmed + sent.load(Ordering::Relaxed);
                }
            }
        };
        state.lock().unwrap().uploaded_bytes = base + confirmed + sent.load(Ordering::Relaxed);
        match result {
            Ok(result) => result?,
            Err(_) => {
                return Err("Upload response timed out".to_owned());
            }
        }
        confirmed += bytes;
        tracing::debug!(
            bytes,
            confirmed,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "confirmed speedtest upload"
        );
        rate = bytes as f64 * 8.0 / start.elapsed().as_secs_f64().max(0.001) / 1e6;
        points.push((started.elapsed().as_secs_f64() * 1000.0, confirmed));
        publish_series(state, true, &points);
    }
    let duration_ms = points.last().unwrap().0;
    if confirmed == 0 || duration_ms <= 0.0 {
        return Err("No confirmed upload".into());
    }
    Ok(BandwidthSample {
        bytes: confirmed,
        duration_ms,
        mbps: confirmed as f64 * 8.0 / duration_ms / 1000.0,
    })
}

async fn sustained(
    connection: &mut HttpConnection,
    outbound: &dyn Outbound,
    exit: Exit,
    upload: bool,
    sustain: Sustain,
    state: &Arc<Mutex<Snapshot>>,
) -> Result<Option<BandwidthSample>, String> {
    if connection.invalid || connection.sender.is_closed() {
        *connection = HttpConnection::connect(outbound, exit).await?;
    }
    let mut points = vec![(0.0, 0)];
    // Update the throughput time series after each completed interval for live UI display.
    let mut next_series = SERIES_INTERVAL_MS;
    let complete;
    if upload {
        let result = confirmed_upload(connection, sustain, state).await;
        if result.is_err() {
            connection.close();
        }
        return result.map(Some);
    } else {
        let mut response = connection
            .request(false, sustain.download as usize, 201)
            .await?;
        let started = Instant::now();
        let deadline = started + sustain.duration;
        let mut received = 0;
        complete = loop {
            match tokio::time::timeout_at(deadline, response.body_mut().frame()).await {
                Err(_) => break false,
                Ok(None) if received == sustain.download => break true,
                Ok(None) => return Err("Incomplete download data".into()),
                Ok(Some(frame)) => {
                    let frame = frame.map_err(|_| "Transfer interrupted")?;
                    let Some(data) = frame.data_ref() else {
                        continue;
                    };
                    received += data.len() as u64;
                    if received > sustain.download {
                        return Err("Unexpected probe response".into());
                    }
                    state.lock().unwrap().downloaded_bytes += data.len() as u64;
                    points.push((started.elapsed().as_secs_f64() * 1000.0, received));
                    if points.last().unwrap().0 >= next_series {
                        publish_series(state, false, &points);
                        next_series += SERIES_INTERVAL_MS;
                    }
                }
            }
        };
        points.push((started.elapsed().as_secs_f64() * 1000.0, received));
    }
    publish_series(state, upload, &points);
    if !complete {
        connection.close();
    }
    steady(&points)
        .map(Some)
        .ok_or_else(|| "No download progress in the measurement window".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    #[test]
    fn median_and_jitter_keep_failures_out_of_statistics() {
        assert_eq!(median([10.0, 500.0, 20.0].into_iter()), Some(20.0));
        let mut snapshot = Snapshot {
            latency_samples: vec![Some(10.0), Some(20.0), None, Some(100.0), Some(120.0)],
            ..Snapshot::default()
        };
        latency_summary(&mut snapshot);
        assert_eq!(snapshot.latency_ms, Some(60.0));
        assert_eq!(snapshot.jitter_ms, Some(15.0));
        snapshot.latency_samples = vec![None, Some(10.0), None];
        latency_summary(&mut snapshot);
        assert_eq!(snapshot.jitter_ms, None);
    }

    #[test]
    fn completed_sustained_result_updates_shared_estimate_but_short_samples_do_not() {
        let identity = outbound::QualityIdentity {
            id: "speedtest-estimate".into(),
            revision: "one".into(),
            name: "test".into(),
            protocol: "socks5".into(),
            core_version: "test".into(),
        };
        let mut snapshot = Snapshot {
            download_sustained: Some(BandwidthSample {
                bytes: 30_000_000,
                duration_ms: 4000.0,
                mbps: 60.0,
            }),
            upload_sustained: Some(BandwidthSample {
                bytes: 10_000,
                duration_ms: 100.0,
                mbps: 900.0,
            }),
            ..Default::default()
        };
        publish_bandwidth(&identity, &snapshot);
        let view = outbound::bandwidth::node(&identity).snapshot(outbound::bandwidth::now());
        assert_eq!(view.download.unwrap().sample.bytes_per_second, 7_500_000);
        assert!(view.upload.is_none());
        snapshot.download_sustained.as_mut().unwrap().mbps = f64::NAN;
        publish_bandwidth(&identity, &snapshot);
        assert_eq!(
            outbound::bandwidth::node(&identity)
                .snapshot(outbound::bandwidth::now())
                .download
                .unwrap()
                .sample
                .samples,
            1
        );
    }

    #[tokio::test]
    async fn chunked_bodies_are_counted_and_oversized_replies_are_rejected() {
        for limit in [8, 7] {
            let (client, mut server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut server);
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).await.unwrap();
                    if line == "\r\n" {
                        break;
                    }
                }
                server.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n4\r\nefgh\r\n0\r\n\r\n").await.unwrap();
            });
            let mut connection = HttpConnection::from_stream(Box::new(client)).await.unwrap();
            let response = connection.request(false, 8, 0).await.unwrap();
            let result = drain(response, limit, None).await;
            if limit == 8 {
                assert_eq!(result.unwrap(), 8);
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[tokio::test]
    async fn full_test_reuses_connection_reports_metadata_and_limits_transfer_volume() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let fixture = tokio::spawn(async move {
            let mut reader = BufReader::new(server);
            let mut requests = Vec::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let request = line.clone();
                let mut content_length = 0;
                loop {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            content_length = value.trim().parse::<usize>().unwrap();
                        }
                    }
                }
                let mut body = vec![0; content_length];
                reader.read_exact(&mut body).await.unwrap();
                let bytes = if request.contains(" /meta ") {
                    br#"{"clientIp":"203.0.113.1","asn":64500,"asOrganization":"Example Network","country":"US","city":"Example City","colo":{"iata":"TEST","city":"Edge City","cca2":"US"}}"#.to_vec()
                } else if request.starts_with("POST") {
                    b"{}".to_vec()
                } else {
                    let size = request
                        .split("bytes=")
                        .nth(1)
                        .unwrap()
                        .split('&')
                        .next()
                        .unwrap()
                        .parse::<usize>()
                        .unwrap();
                    vec![0x42; size]
                };
                reader
                    .get_mut()
                    .write_all(
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", bytes.len())
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                reader.get_mut().write_all(&bytes).await.unwrap();
                requests.push(request);
            }
            requests
        });
        let connection = HttpConnection::from_stream(Box::new(client)).await.unwrap();
        let state = Arc::new(Mutex::new(Snapshot::default()));
        let sustain = Sustain {
            duration: Duration::from_secs(5),
            download: 2 * MIB as u64,
            upload: MIB as u64,
        };
        run_connected(
            connection,
            Arc::new(outbound::Direct),
            Exit::default(),
            state.clone(),
            sustain,
        )
        .await
        .unwrap();
        let requests = fixture.await.unwrap();
        let snapshot = state.lock().unwrap();
        assert_eq!(snapshot.latency_samples.len(), LATENCY_COUNT);
        assert!(snapshot.latency_samples.iter().all(Option::is_some));
        assert!(snapshot.download_startup_mbps.unwrap() > 0.0);
        assert!(snapshot.upload_startup_mbps.unwrap() > 0.0);
        assert!(snapshot.download_sustained.as_ref().unwrap().mbps > 0.0);
        assert!(snapshot.upload_sustained.as_ref().unwrap().mbps > 0.0);
        assert!(snapshot.downloaded_bytes <= 44 * MIB as u64);
        assert!(snapshot.uploaded_bytes <= (11 * MIB + MIB / 2) as u64);
        assert_eq!(snapshot.network.as_ref().unwrap().asn, Some(64500));
        assert_eq!(snapshot.server_location.as_deref(), Some("Edge City"));
        assert!(snapshot.errors.is_empty());
        assert_eq!(
            requests.len(),
            3 + LATENCY_COUNT + snapshot.download_samples.len() + snapshot.upload_samples.len()
        );
    }

    #[test]
    fn steady_rate_excludes_first_byte_wait_and_ramp_up() {
        // First 4s only delivers 1 MB, next 4s sustains 10 MB/s: overall average ~41 Mbps, sustained rate should be 80 Mbps.
        let points = [
            (0.0, 0),
            (2000.0, 100_000),
            (4000.0, 1_000_000),
            (6000.0, 21_000_000),
            (8000.0, 41_000_000),
        ];
        let sample = steady(&points).unwrap();
        assert_eq!(sample.bytes, 40_000_000);
        assert_eq!(sample.duration_ms, 4000.0);
        assert_eq!(sample.mbps, 80.0);
        assert_eq!(steady(&[(0.0, 0), (30.0, 3_000_000)]).unwrap().mbps, 800.0);
        assert!(steady(&[(0.0, 0)]).is_none());
        // Very short transfers may finish sending before the response arrives; do not treat zero trailing delta as missing results.
        let short = steady(&[(0.0, 0), (5.0, 1_000_000), (8.0, 1_000_000)]).unwrap();
        assert_eq!(short.bytes, 1_000_000);
        assert_eq!(short.duration_ms, 8.0);
        let stalled = steady(&[
            (0.0, 0),
            (3000.0, 1_000_000),
            (7900.0, 2_000_000),
            (8000.0, 2_100_000),
        ])
        .unwrap();
        assert_eq!(stalled.duration_ms, 4000.0);
        assert_eq!(stalled.bytes, 1_100_000);
        assert!(steady(&[(0.0, 0), (3000.0, 1234), (8000.0, 1234)]).is_none());
    }

    #[test]
    fn series_interpolates_between_sparse_points_and_drops_short_tail() {
        // 1 MB at steady rate over 0.5s, then 0.5s idle, with a 0.1s tail shorter than half an interval.
        let points = [
            (0.0, 0),
            (500.0, 1_000_000),
            (1000.0, 1_000_000),
            (1100.0, 1_000_000),
        ];
        let rates: Vec<_> = series(&points)
            .iter()
            .map(|point| (point.elapsed_ms, point.mbps))
            .collect();
        assert_eq!(
            rates,
            [(250.0, 16.0), (500.0, 16.0), (750.0, 0.0), (1000.0, 0.0)]
        );
        assert!(series(&[(0.0, 0)]).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn upload_rate_includes_the_wait_for_the_complete_response() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let mut connection = HttpConnection::from_stream(Box::new(client)).await.unwrap();
        let state = Mutex::new(Snapshot::default());
        let peer = async {
            let mut reader = BufReader::new(server);
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap() > 0 {
                if line == "\r\n" {
                    break;
                }
                line.clear();
            }
            reader.read_exact(&mut vec![0; UPLOAD_CHUNK]).await.unwrap();
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(state.lock().unwrap().upload_series.is_empty());
            reader.get_mut().write_all(b"{}").await.unwrap();
        };
        let settings = Sustain {
            duration: Duration::from_secs(2),
            download: 0,
            upload: UPLOAD_CHUNK as u64,
        };
        let (result, ()) = tokio::join!(confirmed_upload(&mut connection, settings, &state), peer);
        let sample = result.unwrap();
        assert_eq!(sample.bytes, UPLOAD_CHUNK as u64);
        assert!(sample.duration_ms >= 1000.0);
        assert!(sample.mbps <= 0.525);
    }

    #[tokio::test(start_paused = true)]
    async fn unacknowledged_upload_times_out_without_a_bandwidth_sample() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let reader = tokio::spawn(async move {
            let mut buffer = vec![0; 64 * 1024];
            let mut total = 0;
            loop {
                match server.read(&mut buffer).await.unwrap() {
                    0 => return total,
                    n => total += n,
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let mut connection = HttpConnection::from_stream(Box::new(client)).await.unwrap();
        let state = Arc::new(Mutex::new(Snapshot::default()));
        let sustain = Sustain {
            duration: Duration::from_secs(2),
            download: 0,
            upload: 1 << 40,
        };
        let sample = sustained(
            &mut connection,
            &outbound::Direct,
            Exit::default(),
            true,
            sustain,
            &state,
        )
        .await;
        assert_eq!(sample.unwrap_err(), "Upload response timed out");
        assert!(connection.invalid);
        let total = tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .unwrap()
            .unwrap() as u64;
        let uploaded = state.lock().unwrap().uploaded_bytes;
        assert!(total <= uploaded + 4096 && uploaded < 4 * MIB as u64);
        assert!(state.lock().unwrap().upload_series.is_empty());
    }

    #[tokio::test]
    async fn only_one_test_runs_and_cancellation_closes_the_proxy_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"proxies":[{"name":"test", "type":"socks5", "server":"127.0.0.1", "port":port}]})).unwrap();
        let snapshot = start(config.clone(), "test".into()).unwrap();
        assert!(start(config, "test".into()).is_err());
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        cancel(&snapshot.id).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while get(&snapshot.id).unwrap().running {
                tokio::task::yield_now().await;
            }
            assert_eq!(get(&snapshot.id).unwrap().phase, "cancelled");
            assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        })
        .await
        .unwrap();
        assert!(get("unknown").is_err());
    }

    #[tokio::test]
    #[ignore = "hits live Cloudflare endpoints; run explicitly when benchmarking"]
    async fn live_cloudflare_https_metadata_download_and_upload() {
        let mut connection = timed(HttpConnection::connect(&outbound::Direct, Exit::default()))
            .await
            .unwrap();
        let response = timed(connection.send("GET", "/meta", Bytes::new()))
            .await
            .unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let info: NetworkInfo = serde_json::from_slice(&body).unwrap();
        assert!(info.client_ip.unwrap().parse::<std::net::IpAddr>().is_ok());
        assert!(info.asn.is_some());
        let response = timed(connection.request(false, 64 * 1024, 1))
            .await
            .unwrap();
        assert_eq!(
            timed(drain(response, 64 * 1024, None)).await.unwrap(),
            64 * 1024
        );
        let response = timed(connection.request(true, 16 * 1024, 2)).await.unwrap();
        timed(drain(response, 64 * 1024, None)).await.unwrap();
        let state = Arc::new(Mutex::new(Snapshot::default()));
        let sustain = Sustain {
            duration: Duration::from_secs(3),
            ..SUSTAIN
        };
        for upload in [false, true] {
            let sample = sustained(
                &mut connection,
                &outbound::Direct,
                Exit::default(),
                upload,
                sustain,
                &state,
            )
            .await
            .unwrap()
            .unwrap();
            eprintln!(
                "sustained {}: {sample:?}",
                if upload { "upload" } else { "download" }
            );
        }
    }
}

async fn timed<T>(
    operation: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout(REQUEST_TIMEOUT, operation)
        .await
        .map_err(|_| "Probe timed out".to_owned())?
}

async fn bandwidth(
    connection: &mut HttpConnection,
    outbound: &dyn Outbound,
    exit: Exit,
    upload: bool,
    state: &Arc<Mutex<Snapshot>>,
) {
    state.lock().unwrap().phase = if upload { "upload" } else { "download" }.into();
    let sizes = if upload { UPLOAD_SIZES } else { DOWNLOAD_SIZES };
    for (round, bytes) in sizes.into_iter().enumerate() {
        let mut durations = Vec::new();
        for repeat in 0..2 {
            let result = timed(async {
                if connection.invalid || connection.sender.is_closed() {
                    *connection = HttpConnection::connect(outbound, exit).await?;
                }
                if upload {
                    state.lock().unwrap().uploaded_bytes += bytes as u64;
                }
                let started = Instant::now();
                let response = connection
                    .request(upload, bytes, 100 + round * 2 + repeat)
                    .await?;
                let received = drain(
                    response,
                    if upload { 64 * 1024 } else { bytes as u64 },
                    (!upload).then_some(state),
                )
                .await?;
                if !upload && received != bytes as u64 {
                    return Err("Incomplete download data".into());
                }
                let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
                Ok(BandwidthSample {
                    bytes: bytes as u64,
                    duration_ms,
                    mbps: bytes as f64 * 8.0 / duration_ms.max(0.001) / 1000.0,
                })
            })
            .await;
            let mut snapshot = state.lock().unwrap();
            match result {
                Ok(sample) => {
                    durations.push(sample.duration_ms);
                    let samples = if upload {
                        &mut snapshot.upload_samples
                    } else {
                        &mut snapshot.download_samples
                    };
                    samples.push(sample);
                    let value = median(
                        samples
                            .iter()
                            .filter(|sample| sample.bytes == bytes as u64)
                            .map(|sample| sample.mbps),
                    );
                    if upload {
                        snapshot.upload_startup_mbps = value;
                    } else {
                        snapshot.download_startup_mbps = value;
                    }
                }
                Err(error) => {
                    connection.invalid = true;
                    snapshot.errors.push(format!(
                        "Startup {} test: {error}",
                        if upload { "upload" } else { "download" }
                    ));
                    return;
                }
            }
        }
        if median(durations.into_iter()).is_some_and(|duration| duration >= 1000.0) {
            break;
        }
    }
}
