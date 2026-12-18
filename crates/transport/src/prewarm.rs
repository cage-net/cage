//! On-demand TCP + TLS connection prewarming. Protocols supporting sequential reuse may configure recycle capacity separately.
use crate::{Client, Transport, vision};
pub use config_model::Prewarm;
use outbound::{BoxStream, Error, Exit};
use std::{
    future::{Future, poll_fn},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{io::ReadBuf, sync::Notify, task::JoinHandle, time::Instant};

pub struct Prepared {
    pub stream: BoxStream,
    pub vision: Option<vision::Control>,
}
pub trait PoolEntry: Send + 'static {
    fn stream(&mut self) -> &mut dyn outbound::Stream;
    /// Optional authenticated absolute expiry, fixed by the protocol owner.
    fn idle_expires(&self) -> Option<Instant> {
        None
    }
    /// On an authenticated idle shutdown, wait for new demand before
    /// replacing this connection. A single EOF says nothing about other peers.
    fn pause_warming_on_close(&self) -> bool {
        false
    }
    /// Recycled carriers are preferred to first-use standby connections.
    fn reuse_priority(&self) -> bool {
        false
    }
}

impl PoolEntry for Prepared {
    fn stream(&mut self) -> &mut dyn outbound::Stream {
        &mut *self.stream
    }
}

type Connector<T> =
    Arc<dyn Fn(Exit) -> Pin<Box<dyn Future<Output = Result<T, Error>> + Send>> + Send + Sync>;

struct Idle<T> {
    prepared: T,
    expires: Instant,
}
impl<T: PoolEntry> Idle<T> {
    fn status(&mut self, cx: &mut Context<'_>, now: Instant) -> IdleStatus {
        if now >= self.expires {
            return IdleStatus::Expired;
        }
        // TLS control messages are consumed by the TLS layer. EOF, errors and application data
        // on an idle connection all make it unusable.
        let mut byte = [0];
        let mut read = ReadBuf::new(&mut byte);
        match Pin::new(self.prepared.stream()).poll_read(cx, &mut read) {
            Poll::Pending => IdleStatus::Usable,
            Poll::Ready(Ok(()))
                if read.filled().is_empty() && self.prepared.pause_warming_on_close() =>
            {
                IdleStatus::Retired
            }
            Poll::Ready(_) => IdleStatus::Failed,
        }
    }
}
enum IdleStatus {
    Usable,
    Expired,
    Retired,
    Failed,
}
struct State<T> {
    demand: Option<(Exit, Instant)>,
    last_clock: Option<(Instant, std::time::SystemTime)>,
    idle: Vec<Idle<T>>,
    desired: usize,
    running: bool,
    generation: u64,
    cooldown_until: Option<Instant>,
}

impl<T: PoolEntry> State<T> {
    fn detect_sleep_jump(&mut self, now: Instant) -> bool {
        let wall_now = std::time::SystemTime::now();
        let jumped = self.last_clock.is_some_and(|(prev_mono, prev_wall)| {
            let mono_elapsed = now.saturating_duration_since(prev_mono);
            match wall_now.duration_since(prev_wall) {
                Ok(wall_elapsed) => wall_elapsed > mono_elapsed + Duration::from_secs(5),
                Err(backward) => backward.duration() > Duration::from_secs(5),
            }
        });
        self.last_clock = Some((now, wall_now));
        jumped
    }

    fn prune(&mut self, cx: &mut Context<'_>) {
        let now = Instant::now();
        let mut failed = false;
        self.idle.retain_mut(|idle| match idle.status(cx, now) {
            IdleStatus::Usable => true,
            IdleStatus::Expired => false,
            IdleStatus::Retired => {
                self.desired = 0;
                false
            }
            IdleStatus::Failed => {
                failed = true;
                false
            }
        });
        if failed {
            self.cooldown_until = Some(now + Duration::from_secs(1));
        }
    }

    fn idle_deadline(&self) -> Option<Instant> {
        self.idle.iter().map(|idle| idle.expires).min()
    }
}

/// Refills only for the most recently used exit. Background prewarming is bounded by `capacity`; recycling does not increase the prewarm target.
/// Clears idle spares whenever the exit changes to avoid mixing interface, DSCP, or routing marks; active connections are unaffected.
pub struct Pool<T = Prepared> {
    connector: Connector<T>,
    config: Prewarm,
    min_idle: usize,
    recycle_capacity: usize,
    state: Arc<Mutex<State<T>>>,
    wake: Arc<Notify>,
    task: Mutex<Option<JoinHandle<()>>>,
}
impl<T> Drop for Pool<T> {
    fn drop(&mut self) {
        if let Some(task) = self.task.get_mut().unwrap().take() {
            task.abort();
        }
        self.state.lock().unwrap().idle.clear();
    }
}
impl Pool<Prepared> {
    pub fn new(client: Arc<Client>, config: Prewarm, vision: bool) -> Result<Self, String> {
        config.validate()?;
        if !matches!(client.transport, Transport::Tcp) || client.connector.is_none() {
            return Err("prewarmed connections require TCP + TLS".into());
        }
        let min_idle = config.capacity;
        let connector: Connector<Prepared> = Arc::new(move |exit| {
            let client = client.clone();
            Box::pin(async move { open(&client, exit, vision).await })
        });
        Ok(Self::with_connector(config, min_idle, connector))
    }

    pub async fn connect(&self, exit: Exit) -> Result<Prepared, Error> {
        let prepared = match self.checkout(exit).await {
            Some(prepared) => prepared,
            None => (self.connector)(exit).await?,
        };
        self.activate();
        if let Some(control) = &prepared.vision {
            control.gate_records();
        }
        Ok(prepared)
    }
}

impl<T: PoolEntry> Pool<T> {
    pub fn with_connector(config: Prewarm, min_idle: usize, connector: Connector<T>) -> Self {
        let min_idle = min_idle.min(config.capacity);
        Self {
            connector,
            recycle_capacity: config.capacity,
            config,
            min_idle,
            state: Arc::new(Mutex::new(State {
                demand: None,
                last_clock: None,
                idle: Vec::new(),
                desired: min_idle,
                running: false,
                generation: 0,
                cooldown_until: None,
            })),
            wake: Arc::new(Notify::new()),
            task: Mutex::new(None),
        }
    }

    /// Maximum number of protocol-approved returns, independent of warm-up.
    /// Standby and recycled entries share slots, with priority for returns.
    pub fn with_recycle_capacity(mut self, capacity: usize) -> Self {
        self.recycle_capacity = capacity;
        self
    }

    /// Evict all idle carriers and advance the pool generation (e.g., on host network change).
    pub fn invalidate(&self) {
        let mut state = self.state.lock().unwrap();
        state.idle.clear();
        state.generation = state.generation.wrapping_add(1);
        state.desired = self.min_idle;
        state.cooldown_until = None;
        state.last_clock = Some((Instant::now(), std::time::SystemTime::now()));
        drop(state);
        self.wake.notify_one();
    }

    pub async fn checkout(&self, exit: Exit) -> Option<T> {
        self.checkout_with_generation(exit).await.0
    }

    pub async fn checkout_with_generation(&self, exit: Exit) -> (Option<T>, u64) {
        let cached = poll_fn(|cx| {
            let mut state = self.state.lock().unwrap();
            let now = Instant::now();
            let slept = state.detect_sleep_jump(now);
            if slept
                || state.demand.is_some_and(|(previous, last)| {
                    previous != exit || now >= last + Duration::from_millis(self.config.active_ms)
                })
            {
                state.idle.clear();
                state.generation = state.generation.wrapping_add(1);
                state.desired = self.min_idle;
                state.cooldown_until = None;
            }
            state.demand = Some((exit, now));
            state.prune(cx);
            state.desired = state.desired.max(self.min_idle);
            let cached = state
                .idle
                .iter()
                .rposition(|entry| entry.prepared.reuse_priority())
                .map(|i| state.idle.remove(i))
                .or_else(|| state.idle.pop())
                .map(|idle| idle.prepared);
            if cached.is_none() && state.running && self.min_idle != 0 {
                state.desired = (state.desired + 1).min(self.config.capacity);
            }
            Poll::Ready((cached, state.generation))
        })
        .await;
        self.wake.notify_one();
        cached
    }

    /// Return an explicitly completed and protocol-approved carrier to the
    /// same pool generation. A changed route or expired grant cannot be revived.
    pub fn recycle(&self, exit: Exit, generation: u64, prepared: T) -> bool {
        let now = Instant::now();
        let Some(expires) = prepared.idle_expires() else {
            return false;
        };
        let expires = expires.min(now + jitter_idle_ms(self.config.max_idle_ms));
        let mut state = self.state.lock().unwrap();
        if generation != state.generation
            || expires <= now
            || !state.demand.is_some_and(|(current, last)| {
                current == exit && now < last + Duration::from_millis(self.config.active_ms)
            })
        {
            return false;
        }
        if self.recycle_capacity == 0 {
            return false;
        }
        if state.idle.len() >= self.recycle_capacity {
            // At the READY limit, replace the oldest return. Otherwise a
            // full shared pool has a standby entry that can yield its slot.
            let ready = state
                .idle
                .iter()
                .filter(|entry| entry.prepared.reuse_priority())
                .count();
            let replace_ready = ready >= self.recycle_capacity;
            if replace_ready || state.idle.len() >= self.config.capacity {
                let slot = state
                    .idle
                    .iter()
                    .position(|entry| entry.prepared.reuse_priority() == replace_ready)
                    .unwrap();
                state.idle.remove(slot);
            }
        }
        state.idle.push(Idle { prepared, expires });
        drop(state);
        self.wake.notify_one();
        true
    }

    pub fn activate(&self) {
        let mut state = self.state.lock().unwrap();
        if !state.running && state.demand.is_some() {
            state.running = true;
            let task = tokio::spawn(maintain(
                self.connector.clone(),
                self.config.clone(),
                self.state.clone(),
                self.wake.clone(),
            ));
            *self.task.lock().unwrap() = Some(task);
        }
        self.wake.notify_one();
    }
}
async fn open(client: &Client, exit: Exit, vision: bool) -> Result<Prepared, Error> {
    if vision {
        let (stream, control) = client.open_vision(exit, false).await?;
        Ok(Prepared {
            stream,
            vision: Some(control),
        })
    } else {
        Ok(Prepared {
            stream: client.connect(exit).await?,
            vision: None,
        })
    }
}

async fn wait_for_idle_change<T: PoolEntry>(state: &Mutex<State<T>>, expires: Option<Instant>) {
    let Some(expires) = expires else {
        return std::future::pending().await;
    };
    tokio::select! {
        biased;
        _ = poll_fn(|cx| {
            let mut state = state.lock().unwrap();
            let before = state.idle.len();
            state.prune(cx);
            if state.idle.len() == before {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }) => {}
        _ = tokio::time::sleep_until(expires) => {}
    }
}

async fn maintain<T: PoolEntry>(
    connector: Connector<T>,
    config: Prewarm,
    state: Arc<Mutex<State<T>>>,
    wake: Arc<Notify>,
) {
    let mut retry_at = Instant::now();
    let mut backoff = Duration::from_millis(500);
    loop {
        let next = poll_fn(|cx| {
            let mut state = state.lock().unwrap();
            let (exit, last) = state.demand.expect("started on demand");
            let until = last + Duration::from_millis(config.active_ms);
            if Instant::now() >= until {
                state.idle.clear();
                state.running = false;
                return Poll::Ready(None);
            }
            state.prune(cx);
            Poll::Ready(Some((
                exit,
                until,
                state.generation,
                state.idle.len() < state.desired,
                state.cooldown_until,
                state.idle_deadline(),
            )))
        })
        .await;
        let Some((exit, until, generation, missing, cooldown, idle_deadline)) = next else {
            return;
        };
        let retry = retry_at.max(cooldown.unwrap_or(retry_at));
        if !missing || Instant::now() < retry {
            let wake_at = if missing { until.min(retry) } else { until };
            tokio::select! {
                _ = wake.notified() => {},
                _ = tokio::time::sleep_until(wake_at) => {},
                _ = wait_for_idle_change(&state, idle_deadline) => {},
            }
            continue;
        }
        let started = Instant::now();
        let expires = started + jitter_idle_ms(config.max_idle_ms);
        // Cancel dialing when the exit changes; at most one background handshake runs at a time.
        let connect = connector(exit);
        tokio::pin!(connect);
        let deadline = expires.min(started + Duration::from_millis(config.connect_timeout_ms));
        let result = loop {
            // New streams may extend the active window, but not this spare connection's lifetime or handshake timeout.
            let (active_deadline, idle_deadline) = {
                let state = state.lock().unwrap();
                if state.generation != generation || state.idle.len() >= state.desired {
                    break None;
                }
                (
                    state.demand.expect("started on demand").1 + Duration::from_millis(config.active_ms),
                    state.idle_deadline(),
                )
            };
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline.min(active_deadline)) => break None,
                _ = wake.notified() => {
                    if state.lock().unwrap().generation != generation {
                        break None;
                    }
                },
                _ = wait_for_idle_change(&state, idle_deadline) => {},
                result = &mut connect => break result.ok(),
            }
        };
        let mut state = state.lock().unwrap();
        if state.generation != generation || state.idle.len() >= state.desired {
            retry_at = Instant::now();
            backoff = Duration::from_millis(500);
            continue;
        }
        if let Some(prepared) = result {
            let expires = prepared
                .idle_expires()
                .map_or(expires, |protocol| expires.min(protocol));
            if state.demand.is_some_and(|(current, last)| {
                current == exit && Instant::now() < last + Duration::from_millis(config.active_ms)
            }) && Instant::now() < expires
            {
                state.idle.push(Idle { prepared, expires });
            }
            retry_at = Instant::now() + stagger_refill_delay(config.max_idle_ms);
            backoff = Duration::from_millis(500);
        } else {
            retry_at = Instant::now() + backoff;
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }
    }
}

fn jitter_idle_ms(max_idle_ms: u64) -> Duration {
    if max_idle_ms < 4_000 {
        return Duration::from_millis(max_idle_ms);
    }
    let mut raw = [0u8; 2];
    let _ = getrandom::fill(&mut raw);
    let pct = 75 + u64::from(u16::from_le_bytes(raw) % 26);
    Duration::from_millis(max_idle_ms.saturating_mul(pct) / 100)
}

fn stagger_refill_delay(max_idle_ms: u64) -> Duration {
    if max_idle_ms < 4_000 {
        return Duration::ZERO;
    }
    let mut raw = [0u8; 1];
    let _ = getrandom::fill(&mut raw);
    Duration::from_millis(25 + u64::from(raw[0] % 101))
}

#[cfg(test)]
mod tests {
    use super::*;
    use outbound::{Connecting, Outbound, Target};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::mpsc,
    };
    use tokio_rustls::{TlsAcceptor, rustls};

    #[derive(Default)]
    struct Dialer {
        exits: Mutex<Vec<Exit>>,
        // 0: normal; 1: fail; 2: hang forever.
        mode: AtomicUsize,
    }
    impl Outbound for Dialer {
        fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
            Box::pin(async move {
                self.exits.lock().unwrap().push(exit);
                match self.mode.load(Ordering::SeqCst) {
                    1 => Err(Error::Connect(std::io::ErrorKind::ConnectionRefused.into())),
                    2 => std::future::pending().await,
                    _ => Ok(Box::new(
                        TcpStream::connect((target.host.as_str(), target.port))
                            .await
                            .map_err(Error::Connect)?,
                    ) as BoxStream),
                }
            })
        }
    }
    struct Fixture {
        client: Arc<Client>,
        dialer: Arc<Dialer>,
        peers: mpsc::UnboundedReceiver<tokio_rustls::server::TlsStream<TcpStream>>,
        listener: JoinHandle<()>,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.listener.abort();
        }
    }
    impl Fixture {
        async fn new() -> Self {
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = socket.local_addr().unwrap().port();
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
            let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into())
            .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(tls));
            let (tx, peers) = mpsc::unbounded_channel();
            let listener = tokio::spawn(async move {
                let mut handshakes = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        accepted = socket.accept() => {
                            let (stream, _) = accepted.unwrap();
                            stream.set_nodelay(true).unwrap();
                            let acceptor = acceptor.clone();
                            let tx = tx.clone();
                            handshakes.spawn(async move {
                                if let Ok(stream) = acceptor.accept(stream).await { let _ = tx.send(stream); }
                            });
                        },
                        _ = handshakes.join_next(), if !handshakes.is_empty() => {},
                    }
                }
            });
            let dialer = Arc::new(Dialer::default());
            let client = Arc::new(
                Client::new(
                    Target {
                        host: "127.0.0.1".into(),
                        port,
                    },
                    Some(crate::Tls {
                        client_fingerprint: None,
                        server_name: Some("localhost".into()),
                        skip_cert_verify: true,
                        alpn: vec![],
                        ..crate::Tls::default()
                    }),
                    Transport::Tcp,
                    Some(dialer.clone()),
                )
                .unwrap(),
            );
            Self {
                client,
                dialer,
                peers,
                listener,
            }
        }
        fn pool(&self, config: Prewarm, vision: bool) -> Pool {
            Pool::new(self.client.clone(), config, vision).unwrap()
        }
        fn calls(&self) -> usize {
            self.dialer.exits.lock().unwrap().len()
        }
    }
    async fn ready(pool: &Pool, count: usize) {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if pool.state.lock().unwrap().idle.len() == count {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("spare connection not ready");
    }
    async fn stopped(pool: &Pool) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while pool.state.lock().unwrap().running {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn lazy_handshake_only_single_use_and_vision_control() {
        for vision in [false, true] {
            let mut fixture = Fixture::new().await;
            let pool = fixture.pool(Prewarm::default(), vision);
            assert_eq!(fixture.calls(), 0);
            let first = pool.connect(Exit::default()).await.unwrap();
            let _first_peer = fixture.peers.recv().await.unwrap();
            ready(&pool, 1).await;
            let mut spare = fixture.peers.recv().await.unwrap();
            // No request header, probe preamble, or payload data; TLS control messages are still processed normally.
            let mut byte = [0];
            assert!(
                tokio::time::timeout(Duration::from_millis(20), spare.read(&mut byte))
                    .await
                    .is_err()
            );
            fixture.dialer.mode.store(2, Ordering::SeqCst);
            let mut hit =
                tokio::time::timeout(Duration::from_millis(200), pool.connect(Exit::default()))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(hit.vision.is_some(), vision);
            hit.stream.write_all(b"x").await.unwrap();
            hit.stream.flush().await.unwrap();
            spare.read_exact(&mut byte).await.unwrap();
            assert_eq!(&byte, b"x");
            drop(first);
            drop(hit);
            // Used streams are never returned to the pool; subsequent streams must dial independently.
            assert!(
                tokio::time::timeout(Duration::from_millis(30), pool.connect(Exit::default()))
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn rejects_closed_and_unsolicited_connections_before_checkout() {
        for (unsolicited, vision) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut fixture = Fixture::new().await;
            let pool = fixture.pool(Prewarm::default(), vision);
            let _first = pool.connect(Exit::default()).await.unwrap();
            let _first_peer = fixture.peers.recv().await.unwrap();
            ready(&pool, 1).await;
            let mut spare = fixture.peers.recv().await.unwrap();
            fixture.dialer.mode.store(1, Ordering::SeqCst);
            if unsolicited {
                spare.write_all(b"unexpected").await.unwrap();
                spare.flush().await.unwrap();
            } else {
                spare.shutdown().await.unwrap();
            }
            ready(&pool, 0).await;
            assert!(pool.connect(Exit::default()).await.is_err());
            assert!(pool.state.lock().unwrap().idle.is_empty());
        }
    }

    #[tokio::test]
    async fn expires_from_dial_start_and_stops_when_inactive() {
        let fixture = Fixture::new().await;
        let pool = fixture.pool(
            Prewarm {
                enabled: true,
                max_idle_ms: 50,
                active_ms: 180,
                ..Prewarm::default()
            },
            false,
        );
        let _first = pool.connect(Exit::default()).await.unwrap();
        ready(&pool, 1).await;
        let expires = pool.state.lock().unwrap().idle[0].expires;
        fixture.dialer.mode.store(1, Ordering::SeqCst);
        tokio::time::sleep_until(expires).await;
        // With refilling disabled, expired connections must not be handed out.
        assert!(pool.connect(Exit::default()).await.is_err());
        stopped(&pool).await;
        assert!(pool.state.lock().unwrap().idle.is_empty());
        let calls = fixture.calls();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(calls, fixture.calls());
    }

    #[tokio::test]
    async fn exit_change_discards_spares_and_uses_all_exit_attributes() {
        let fixture = Fixture::new().await;
        let pool = fixture.pool(Prewarm::default(), false);
        let _first = pool.connect(Exit::default()).await.unwrap();
        ready(&pool, 1).await;
        let exit = Exit {
            interface_index: Some(42),
            dscp: Some(8),
            tcp_not_sent_lowat: Some(256 * 1024),
            #[cfg(target_os = "linux")]
            mark: Some(5),
            ..Exit::default()
        };
        let _second = pool.connect(exit).await.unwrap();
        ready(&pool, 1).await;
        assert_eq!(&fixture.dialer.exits.lock().unwrap()[2..], &[exit, exit]);
        assert_eq!(pool.state.lock().unwrap().demand.unwrap().0, exit);
    }

    #[tokio::test]
    async fn concurrent_burst_does_not_duplicate_or_overfill_spares() {
        let fixture = Fixture::new().await;
        let pool = Arc::new(fixture.pool(
            Prewarm {
                enabled: true,
                capacity: 2,
                ..Prewarm::default()
            },
            false,
        ));
        let _first = pool.connect(Exit::default()).await.unwrap();
        ready(&pool, 2).await;
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..12 {
            let pool = pool.clone();
            tasks.spawn(async move { pool.connect(Exit::default()).await.unwrap() });
        }
        let mut streams = Vec::new();
        while let Some(stream) = tasks.join_next().await {
            streams.push(stream.unwrap());
        }
        ready(&pool, 2).await;
        assert_eq!(streams.len(), 12);
        assert_eq!(fixture.calls(), 15); // 13 active connections + 2 spare connections.
    }

    #[tokio::test]
    async fn background_failures_back_off_and_hung_handshakes_are_cancelled_on_drop() {
        let fixture = Fixture::new().await;
        let pool = fixture.pool(
            Prewarm {
                enabled: true,
                active_ms: 700,
                connect_timeout_ms: 30,
                ..Prewarm::default()
            },
            false,
        );
        let _first = pool.connect(Exit::default()).await.unwrap();
        fixture.dialer.mode.store(1, Ordering::SeqCst);
        stopped(&pool).await;
        assert_eq!(fixture.calls(), 3); // initial + immediate failure + one retry after 500ms.
        fixture.dialer.mode.store(0, Ordering::SeqCst);
        let _next = pool.connect(Exit::default()).await.unwrap();
        fixture.dialer.mode.store(2, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(10)).await;
        let state = pool.state.clone();
        let task = pool.task.lock().unwrap().as_ref().unwrap().abort_handle();
        drop(pool);
        tokio::task::yield_now().await;
        assert!(task.is_finished());
        assert!(state.lock().unwrap().idle.is_empty());
    }

    #[tokio::test]
    async fn cold_failure_does_not_start_background_work() {
        let fixture = Fixture::new().await;
        let pool = fixture.pool(Prewarm::default(), false);
        fixture.dialer.mode.store(1, Ordering::SeqCst);
        assert!(pool.connect(Exit::default()).await.is_err());
        assert!(pool.task.lock().unwrap().is_none());
        assert_eq!(fixture.calls(), 1);
    }
}

#[cfg(test)]
mod recycle_tests {
    use super::*;
    struct Entry {
        stream: tokio::io::DuplexStream,
        expires: Instant,
        reused: bool,
    }
    impl PoolEntry for Entry {
        fn stream(&mut self) -> &mut dyn outbound::Stream {
            &mut self.stream
        }
        fn idle_expires(&self) -> Option<Instant> {
            Some(self.expires)
        }
        fn pause_warming_on_close(&self) -> bool {
            true
        }
        fn reuse_priority(&self) -> bool {
            self.reused
        }
    }
    #[tokio::test]
    async fn ready_returns_do_not_raise_standby_target_and_clean_close_pauses_refill() {
        let (tx, mut peers) = tokio::sync::mpsc::unbounded_channel();
        let pool = Pool::with_connector(
            Prewarm {
                capacity: 4,
                enabled: true,
                ..Prewarm::default()
            },
            2,
            Arc::new(move |_| {
                let (stream, peer) = tokio::io::duplex(32);
                tx.send(peer).unwrap();
                Box::pin(async move {
                    Ok(Entry {
                        stream,
                        expires: Instant::now() + Duration::from_secs(10),
                        reused: false,
                    })
                })
            }),
        )
        .with_recycle_capacity(16);
        let exit = Exit::default();
        let (_, generation) = pool.checkout_with_generation(exit).await;
        pool.activate();
        for _ in 0..16 {
            assert!(pool.checkout(exit).await.is_none());
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut standby = Vec::new();
            for _ in 0..4 {
                standby.push(peers.recv().await.unwrap());
            }
            let mut returned = Vec::new();
            for _ in 0..20 {
                let (stream, peer) = tokio::io::duplex(32);
                returned.push(peer);
                assert!(pool.recycle(
                    exit,
                    generation,
                    Entry {
                        stream,
                        expires: Instant::now() + Duration::from_secs(10),
                        reused: true
                    }
                ));
            }
            {
                let state = pool.state.lock().unwrap();
                assert_eq!(state.desired, 4);
                assert_eq!(state.idle.len(), 16);
                assert!(state.idle.iter().all(|entry| entry.prepared.reused));
            }
            // The background task must observe EOF without a checkout.
            drop(returned);
            while !pool.state.lock().unwrap().idle.is_empty() {
                tokio::task::yield_now().await;
            }
            assert_eq!(pool.state.lock().unwrap().desired, 0);
            assert!(peers.try_recv().is_err());
            assert!(pool.checkout(exit).await.is_none());
            let _new_standby = peers.recv().await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn recycle_preserves_expiry_priority_and_generation() {
        let pool = Pool::with_connector(
            Prewarm {
                enabled: true,
                capacity: 2,
                max_idle_ms: 1000,
                active_ms: 10000,
                connect_timeout_ms: 1000,
            },
            0,
            Arc::new(|_| Box::pin(async { Err(Error::Unsupported) })),
        );
        let exit = Exit::default();
        let (_, generation) = pool.checkout_with_generation(exit).await;
        let (mut peers, expires) = (Vec::new(), Instant::now() + Duration::from_secs(1));
        for reused in [true, false] {
            let (stream, peer) = tokio::io::duplex(32);
            peers.push(peer);
            assert!(pool.recycle(
                exit,
                generation,
                Entry {
                    stream,
                    expires,
                    reused
                }
            ));
        }
        assert!(pool.checkout(exit).await.unwrap().reused);
        assert!(!pool.checkout(exit).await.unwrap().reused);
        let (stream, _) = tokio::io::duplex(32);
        assert!(!pool.recycle(
            exit,
            generation,
            Entry {
                stream,
                expires: Instant::now(),
                reused: true
            }
        ));
        let _ = pool.checkout(Exit::bound(Some(7))).await;
        let (stream, _) = tokio::io::duplex(32);
        assert!(!pool.recycle(
            exit,
            generation,
            Entry {
                stream,
                expires,
                reused: true
            }
        ));
    }
}
