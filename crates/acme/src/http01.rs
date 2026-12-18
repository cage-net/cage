//! HTTP-01 challenge coordinator: supports on-demand temporary listeners, persistent port 80 listeners (with HTTPS redirect), and webroot directory mode.
use crate::solver::{BoxFuture, ChallengeGuard, ChallengeKind, ChallengeSolver, PendingChallenge};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
};

const CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";
const MAX_HTTP_CONNECTIONS: usize = 64;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Http01Mode {
    #[default]
    OnDemand,
    Persistent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http01Backend {
    Server {
        listen: Vec<SocketAddr>,
        mode: Http01Mode,
        redirect_to_https: bool,
    },
    Webroot {
        path: PathBuf,
    },
}

pub enum Http01Solver {
    Server(Arc<Http01Server>),
    Webroot(Arc<Http01Webroot>),
}

impl Http01Solver {
    pub fn new(backend: Http01Backend, allowed_hosts: HashSet<String>) -> Self {
        match backend {
            Http01Backend::Server {
                listen,
                mode,
                redirect_to_https,
            } => Self::Server(Arc::new(Http01Server::new(
                listen,
                mode,
                redirect_to_https,
                allowed_hosts,
            ))),
            Http01Backend::Webroot { path } => Self::Webroot(Arc::new(Http01Webroot { root: path })),
        }
    }

    pub async fn start_if_persistent(&self) -> Result<(), String> {
        if let Self::Server(server) = self
            && server.mode == Http01Mode::Persistent
        {
            server.ensure_started().await?;
        }
        Ok(())
    }

    pub async fn shutdown(&self) {
        if let Self::Server(server) = self {
            server.shutdown().await;
        }
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        match self {
            Self::Server(server) => server.local_addrs(),
            Self::Webroot(_) => Vec::new(),
        }
    }
}

impl ChallengeSolver for Http01Solver {
    fn supports(&self, kind: ChallengeKind) -> bool {
        kind == ChallengeKind::Http01
    }

    fn prepare<'a>(
        &'a self,
        challenges: &'a [PendingChallenge],
    ) -> BoxFuture<'a, Result<Box<dyn ChallengeGuard>, String>> {
        Box::pin(async move {
            match self {
                Self::Server(server) => server.prepare(challenges).await,
                Self::Webroot(webroot) => webroot.prepare(challenges).await,
            }
        })
    }
}

pub struct Http01Server {
    configured_listen: Vec<SocketAddr>,
    mode: Http01Mode,
    redirect_to_https: bool,
    allowed_hosts: Arc<RwLock<HashSet<String>>>,
    tokens: Arc<RwLock<HashMap<String, String>>>,
    state: Arc<Mutex<ServerRuntime>>,
    lifecycle_lock: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct ServerRuntime {
    active_guards: usize,
    stop_tx: Option<watch::Sender<bool>>,
    handle: Option<JoinHandle<()>>,
    bound_addrs: Vec<SocketAddr>,
}

impl Http01Server {
    pub fn new(
        listen: Vec<SocketAddr>,
        mode: Http01Mode,
        redirect_to_https: bool,
        allowed_hosts: HashSet<String>,
    ) -> Self {
        Self {
            configured_listen: listen,
            mode,
            redirect_to_https,
            allowed_hosts: Arc::new(RwLock::new(allowed_hosts)),
            tokens: Arc::new(RwLock::new(HashMap::new())),
            state: Arc::new(Mutex::new(ServerRuntime::default())),
            lifecycle_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn add_allowed_hosts(&self, hosts: impl IntoIterator<Item = String>) {
        self.allowed_hosts.write().unwrap().extend(hosts);
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.state.lock().unwrap().bound_addrs.clone()
    }

    pub async fn ensure_started(&self) -> Result<(), String> {
        let _guard = self.lifecycle_lock.lock().await;
        self.start_if_stopped_locked().await
    }

    async fn start_if_stopped_locked(&self) -> Result<(), String> {
        {
            let state = self.state.lock().unwrap();
            if state.handle.is_some() {
                return Ok(());
            }
        }
        let requires_ipv6 = self
            .allowed_hosts
            .read()
            .unwrap()
            .iter()
            .any(|h| h.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()));
        let listeners = bind_http_listeners(&self.configured_listen, requires_ipv6)?;
        let bound_addrs: Vec<SocketAddr> = listeners
            .iter()
            .filter_map(|l| l.local_addr().ok())
            .collect();
        let (stop_tx, stop_rx) = watch::channel(false);
        let tokens = self.tokens.clone();
        let allowed_hosts = self.allowed_hosts.clone();
        let redirect_to_https = self.redirect_to_https;
        let handle = tokio::spawn(run_http_listeners(
            listeners,
            tokens,
            allowed_hosts,
            redirect_to_https,
            stop_rx,
        ));
        let mut state = self.state.lock().unwrap();
        state.stop_tx = Some(stop_tx);
        state.handle = Some(handle);
        state.bound_addrs = bound_addrs.clone();
        tracing::info!(?bound_addrs, mode = ?self.mode, redirect_to_https, "ACME HTTP-01 listener started");
        Ok(())
    }

    async fn stop_locked(&self) {
        let (stop_tx, handle) = {
            let mut state = self.state.lock().unwrap();
            state.bound_addrs.clear();
            (state.stop_tx.take(), state.handle.take())
        };
        if let Some(tx) = stop_tx {
            let _ = tx.send(true);
        }
        if let Some(handle) = handle {
            let _ = handle.await;
            tracing::debug!("ACME HTTP-01 listener stopped");
        }
    }

    pub async fn shutdown(&self) {
        let _guard = self.lifecycle_lock.lock().await;
        self.tokens.write().unwrap().clear();
        self.stop_locked().await;
    }

    async fn prepare(
        self: &Arc<Self>,
        challenges: &[PendingChallenge],
    ) -> Result<Box<dyn ChallengeGuard>, String> {
        let mut inserted = Vec::with_capacity(challenges.len());
        {
            let mut tokens = self.tokens.write().unwrap();
            for challenge in challenges {
                if !is_valid_token(&challenge.token) {
                    return Err("invalid ACME HTTP-01 token format".into());
                }
                tokens.insert(challenge.token.clone(), challenge.key_authorization.clone());
                inserted.push(challenge.token.clone());
            }
        }
        let result = {
            let _guard = self.lifecycle_lock.lock().await;
            let res = self.start_if_stopped_locked().await;
            if res.is_ok() {
                self.state.lock().unwrap().active_guards += 1;
            }
            res
        };
        if let Err(error) = result {
            let mut tokens = self.tokens.write().unwrap();
            for token in &inserted {
                tokens.remove(token);
            }
            return Err(error);
        }
        Ok(Box::new(ServerChallengeGuard {
            server: Arc::clone(self),
            tokens: inserted,
            released: false,
        }))
    }

    async fn release_guard(&self, tokens: &[String]) {
        {
            let mut map = self.tokens.write().unwrap();
            for token in tokens {
                map.remove(token);
            }
        }
        let _guard = self.lifecycle_lock.lock().await;
        let should_stop = {
            let mut state = self.state.lock().unwrap();
            state.active_guards = state.active_guards.saturating_sub(1);
            self.mode == Http01Mode::OnDemand && state.active_guards == 0
        };
        if should_stop {
            self.stop_locked().await;
        }
    }
}

impl Drop for Http01Server {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.bound_addrs.clear();
            if let Some(tx) = state.stop_tx.take() {
                let _ = tx.send(true);
            }
            if let Some(handle) = state.handle.take() {
                handle.abort();
            }
        }
    }
}

struct ServerChallengeGuard {
    server: Arc<Http01Server>,
    tokens: Vec<String>,
    released: bool,
}

impl ChallengeGuard for ServerChallengeGuard {
    fn cleanup(mut self: Box<Self>) -> BoxFuture<'static, ()> {
        self.released = true;
        let server = self.server.clone();
        let tokens = std::mem::take(&mut self.tokens);
        Box::pin(async move {
            server.release_guard(&tokens).await;
        })
    }
}

impl Drop for ServerChallengeGuard {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let server = self.server.clone();
        let tokens = std::mem::take(&mut self.tokens);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                server.release_guard(&tokens).await;
            });
        } else {
            let mut map = server.tokens.write().unwrap();
            for token in &tokens {
                map.remove(token);
            }
        }
    }
}

pub struct Http01Webroot {
    root: PathBuf,
}

impl Http01Webroot {
    async fn prepare(&self, challenges: &[PendingChallenge]) -> Result<Box<dyn ChallengeGuard>, String> {
        let dir = self.root.join(".well-known").join("acme-challenge");
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|error| format!("failed to create HTTP-01 webroot directory: {error}"))?;
        let mut files = Vec::with_capacity(challenges.len());
        for challenge in challenges {
            if !is_valid_token(&challenge.token) {
                for path in &files {
                    let _ = tokio::fs::remove_file(path).await;
                }
                return Err("invalid ACME HTTP-01 token format".into());
            }
            let path = dir.join(&challenge.token);
            if let Err(error) = write_webroot_file(&path, challenge.key_authorization.as_bytes()).await
            {
                for written in &files {
                    let _ = tokio::fs::remove_file(written).await;
                }
                return Err(format!("failed to write HTTP-01 validation file: {error}"));
            }
            files.push(path);
        }
        Ok(Box::new(WebrootGuard { files }))
    }
}

async fn write_webroot_file(path: &Path, content: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    tokio::fs::write(&tmp, content).await?;
    tokio::fs::rename(&tmp, path).await
}

struct WebrootGuard {
    files: Vec<PathBuf>,
}

impl ChallengeGuard for WebrootGuard {
    fn cleanup(mut self: Box<Self>) -> BoxFuture<'static, ()> {
        let files = std::mem::take(&mut self.files);
        Box::pin(async move {
            for path in files {
                let _ = tokio::fs::remove_file(&path).await;
            }
        })
    }
}

impl Drop for WebrootGuard {
    fn drop(&mut self) {
        for path in self.files.drain(..) {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn bind_http_listeners(
    configured: &[SocketAddr],
    requires_ipv6: bool,
) -> Result<Vec<TcpListener>, String> {
    if !configured.is_empty() {
        return configured
            .iter()
            .map(|&addr| {
                bind_one_tcp(addr).map_err(|error| format!("failed to bind ACME HTTP-01 listener on {addr}: {error}"))
            })
            .collect();
    }
    let mut listeners = Vec::new();
    let v4 = SocketAddr::from(([0, 0, 0, 0], 80));
    listeners.push(
        bind_one_tcp(v4).map_err(|error| format!("failed to bind ACME HTTP-01 listener on {v4}: {error}"))?,
    );
    let v6 = SocketAddr::from(([0u16; 8], 80));
    match bind_one_tcp(v6) {
        Ok(listener) => listeners.push(listener),
        Err(error) => {
            if requires_ipv6 {
                return Err(format!(
                    "issuing an IPv6 certificate requires listening on {v6}, but bind failed: {error}"
                ));
            }
            tracing::debug!(%error, "could not bind [::]:80; HTTP-01 listening on IPv4 only");
        }
    }
    Ok(listeners)
}

fn bind_one_tcp(address: SocketAddr) -> io::Result<TcpListener> {
    let domain = socket2::Domain::for_address(address);
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&address.into())?;
    socket.listen(128)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

async fn run_http_listeners(
    listeners: Vec<TcpListener>,
    tokens: Arc<RwLock<HashMap<String, String>>>,
    allowed_hosts: Arc<RwLock<HashSet<String>>>,
    redirect_to_https: bool,
    stop_rx: watch::Receiver<bool>,
) {
    let semaphore = Arc::new(Semaphore::new(MAX_HTTP_CONNECTIONS));
    let mut tasks = JoinSet::new();
    for listener in listeners {
        let tokens = tokens.clone();
        let allowed_hosts = allowed_hosts.clone();
        let semaphore = semaphore.clone();
        let mut stop = stop_rx.clone();
        tasks.spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stop.changed() => {
                        if *stop.borrow() {
                            break;
                        }
                    }
                    _ = conns.join_next(), if !conns.is_empty() => {}
                    accepted = async {
                        let permit = semaphore.clone().acquire_owned().await.ok()?;
                        match listener.accept().await {
                            Ok((stream, _)) => Some((stream, permit)),
                            Err(_) => None,
                        }
                    } => {
                        let Some((stream, permit)) = accepted else { break };
                        let tokens = tokens.clone();
                        let allowed_hosts = allowed_hosts.clone();
                        conns.spawn(async move {
                            let _permit = permit;
                            let service = service_fn(move |req| {
                                let tokens = tokens.clone();
                                let allowed_hosts = allowed_hosts.clone();
                                async move {
                                    Ok::<_, std::convert::Infallible>(handle_http_request(
                                        req,
                                        &tokens.read().unwrap(),
                                        &allowed_hosts.read().unwrap(),
                                        redirect_to_https,
                                    ))
                                }
                            });
                            let _ = tokio::time::timeout(
                                CONNECTION_TIMEOUT,
                                hyper::server::conn::http1::Builder::new()
                                    .keep_alive(false)
                                    .serve_connection(TokioIo::new(stream), service),
                            )
                            .await;
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });
    }
    while tasks.join_next().await.is_some() {}
}

pub(crate) fn handle_http_request<B>(
    req: Request<B>,
    tokens: &HashMap<String, String>,
    allowed_hosts: &HashSet<String>,
    redirect_to_https: bool,
) -> Response<Full<Bytes>> {
    let path = req.uri().path();
    if let Some(token) = path.strip_prefix(CHALLENGE_PREFIX) {
        if !matches!(*req.method(), Method::GET | Method::HEAD) {
            return plain_response(StatusCode::METHOD_NOT_ALLOWED, Bytes::new());
        }
        if !is_valid_token(token) {
            return plain_response(StatusCode::NOT_FOUND, Bytes::new());
        }
        return match tokens.get(token) {
            Some(key_auth) => {
                let body = if *req.method() == Method::HEAD {
                    Bytes::new()
                } else {
                    Bytes::from(key_auth.as_bytes().to_vec())
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header(header::CONNECTION, "close")
                    .body(Full::new(body))
                    .unwrap()
            }
            None => plain_response(StatusCode::NOT_FOUND, Bytes::new()),
        };
    }

    if redirect_to_https && matches!(*req.method(), Method::GET | Method::HEAD) {
        if let Some(location) = build_https_redirect(&req, allowed_hosts) {
            return Response::builder()
                .status(StatusCode::MOVED_PERMANENTLY)
                .header(header::LOCATION, location)
                .header(header::CONTENT_LENGTH, "0")
                .header(header::CONNECTION, "close")
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
    }

    plain_response(StatusCode::NOT_FOUND, Bytes::new())
}

fn plain_response(status: StatusCode, body: Bytes) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_LENGTH, body.len())
        .header(header::CONNECTION, "close")
        .body(Full::new(body))
        .unwrap()
}

fn build_https_redirect<B>(req: &Request<B>, allowed_hosts: &HashSet<String>) -> Option<String> {
    let raw_host = req
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| req.uri().authority().map(|auth| auth.as_str()))?;
    let host = normalize_host_header(raw_host)?;
    if !allowed_hosts.contains(&host) {
        return None;
    }
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    if !path_and_query.starts_with('/') || path_and_query.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let authority = if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
        format!("[{host}]")
    } else {
        host
    };
    Some(format!("https://{authority}{path_and_query}"))
}

pub(crate) fn normalize_host_header(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(['@', '/', '\\', '?']) {
        return None;
    }
    let host = if let Some(after) = trimmed.strip_prefix('[') {
        let (addr, rest) = after.split_once(']')?;
        if !rest.is_empty() {
            let port = rest.strip_prefix(':')?;
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        addr.parse::<IpAddr>().ok()?.to_string()
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        // If the entire string is a bare IPv6 address, do not split off a port.
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            ip.to_string()
        } else {
            if h.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if let Ok(ip) = h.parse::<IpAddr>() {
                ip.to_string()
            } else {
                h.trim_end_matches('.').to_ascii_lowercase()
            }
        }
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        ip.to_string()
    } else {
        trimmed.trim_end_matches('.').to_ascii_lowercase()
    };
    Some(host)
}

pub fn is_valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 256
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
