//! Local runtime instance discovery and connection control. Management ports bind to loopback only, with a distinct random token per instance.
use crate::{ConnectionSnapshot, SessionManager, instance_id};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAX_REQUEST: u64 = 4096;
const MAX_RESPONSE: u64 = 32 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Endpoint {
    instance_id: String,
    name: String,
    pid: u32,
    address: SocketAddr,
    token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pipe: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "action")]
enum Action {
    #[cfg(feature = "connection-history")]
    History { request: serde_json::Value },
    Snapshot,
    Stats,
    Close { id: u64 },
    CloseAll,
}

impl Action {
    fn read(full: bool) -> Self {
        if full { Self::Snapshot } else { Self::Stats }
    }
}

#[derive(Serialize, Deserialize)]
struct Request {
    token: String,
    #[serde(flatten)]
    action: Action,
}

#[derive(Serialize, Deserialize)]
struct Response {
    #[cfg(feature = "connection-history")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    answer: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot: Option<ConnectionSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Set `CAGE_RUNTIME_DIR` to share a private directory between a service account and the desktop app.
pub fn runtime_directory() -> PathBuf {
    if let Some(path) = std::env::var_os("CAGE_RUNTIME_DIR") {
        return path.into();
    }
    #[cfg(unix)]
    {
        let uid = owner_uid();
        PathBuf::from(format!("/tmp/cage-runtimes-{uid}"))
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir().join("cage-runtimes")
    }
}

#[cfg(unix)]
fn owner_uid() -> u32 {
    let uid = unsafe { libc::getuid() };
    if uid == 0 {
        std::env::var("SUDO_UID")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(uid)
    } else {
        uid
    }
}

fn prepare_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt},
        };
        let created = match fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
            Err(e) => return Err(e),
        };
        if created && unsafe { libc::getuid() } == 0 && owner_uid() != 0 {
            let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
            if unsafe { libc::chown(path.as_ptr(), owner_uid(), u32::MAX) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.uid() != owner_uid() || metadata.mode() & 0o077 != 0 {
            return Err(io::Error::other("runtime instance directory must be private to the current user"));
        }
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)?;
        if !fs::symlink_metadata(path)?.is_dir() {
            return Err(io::Error::other("invalid runtime instance directory"));
        }
    }
    Ok(())
}

#[cfg(windows)]
#[path = "management_pipe.rs"]
mod pipe;
#[cfg(windows)]
use pipe::request_pipe;

pub struct RuntimeServer {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    registration: PathBuf,
}

impl RuntimeServer {
    pub fn start(manager: Arc<SessionManager>, name: &str) -> io::Result<Self> {
        Self::start_in(manager, name, &runtime_directory())
    }

    pub fn start_in(manager: Arc<SessionManager>, name: &str, directory: &Path) -> io::Result<Self> {
        prepare_directory(directory)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let endpoint = Endpoint {
            instance_id: manager.instance_id.clone(),
            name: name.into(),
            pid: std::process::id(),
            address: listener.local_addr()?,
            token: format!("{}{}", instance_id(), instance_id()),
            pipe: None,
        };
        let registration = directory.join(format!("{}.json", endpoint.instance_id));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&registration)?;
        let written = (|| {
            serde_json::to_writer(&mut file, &endpoint)?;
            file.flush()?;
            #[cfg(unix)]
            if unsafe { libc::getuid() } == 0 && owner_uid() != 0 {
                use std::os::fd::AsRawFd;
                if unsafe { libc::fchown(file.as_raw_fd(), owner_uid(), u32::MAX) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok::<(), io::Error>(())
        })();
        if let Err(error) = written {
            let _ = fs::remove_file(&registration);
            return Err(error);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let closing = stop.clone();
        let worker = thread::spawn(move || {
            let pending = Arc::new(AtomicUsize::new(0));
            let mut workers = Vec::new();
            while !closing.load(Ordering::Acquire) {
                let mut index = 0;
                while index < workers.len() {
                    if JoinHandle::is_finished(&workers[index]) {
                        let _ = workers.swap_remove(index).join();
                    } else {
                        index += 1;
                    }
                }
                match listener.accept() {
                    Ok((socket, _)) if pending.load(Ordering::Relaxed) < 32 => {
                        pending.fetch_add(1, Ordering::Relaxed);
                        let pending = pending.clone();
                        let manager = manager.clone();
                        let token = endpoint.token.clone();
                        workers.push(thread::spawn(move || {
                            let _ = serve_request(socket, &token, &manager);
                            pending.fetch_sub(1, Ordering::Relaxed);
                        }));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => break,
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });
        Ok(Self {
            stop,
            worker: Some(worker),
            registration,
        })
    }
}

impl Drop for RuntimeServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.registration);
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn serve_request(mut socket: TcpStream, token: &str, manager: &SessionManager) -> io::Result<()> {
    // On macOS/BSD, accept() inherits the listener's non-blocking flag; switch back to blocking mode for timed I/O.
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut line = String::new();
    BufReader::new((&mut socket).take(MAX_REQUEST + 1)).read_line(&mut line)?;
    if line.len() as u64 > MAX_REQUEST || !line.ends_with('\n') {
        return Err(io::Error::other("invalid management request"));
    }
    let request: Request = serde_json::from_str(&line)?;
    let response = response_for(manager, token, request)?;
    serde_json::to_writer(&mut socket, &response)?;
    socket.write_all(b"\n")
}

fn response_for(manager: &SessionManager, token: &str, request: Request) -> io::Result<Response> {
    // Authentication precedes every action, including snapshots.
    if request.token != token {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid management token",
        ));
    }
    Ok(match request.action {
        #[cfg(feature = "connection-history")]
        Action::History { request } => {
            let handler = manager.history.handler.lock().unwrap().clone();
            let result = handler.ok_or_else(|| "connection history is not supported by the current backend".to_owned()).and_then(|handler| handler(request));
            Response { snapshot: None, answer: result.as_ref().ok().cloned(), error: result.err() }
        }
        Action::Snapshot => Response {
            #[cfg(feature = "connection-history")]
            answer: None,
            snapshot: Some(manager.snapshot()),
            error: None,
        },
        Action::Stats => Response {
            #[cfg(feature = "connection-history")]
            answer: None,
            snapshot: Some(manager.summary()),
            error: None,
        },
        Action::Close { id } => Response {
            #[cfg(feature = "connection-history")]
            answer: None,
            snapshot: None,
            error: (!manager.abort(id)).then(|| "connection already closed".into()),
        },
        Action::CloseAll => {
            manager.abort_all();
            Response {
                #[cfg(feature = "connection-history")]
                answer: None,
                snapshot: None,
                error: None,
            }
        }
    })
}

fn request(endpoint: &Endpoint, action: Action) -> io::Result<Response> {
    if let Some(pipe) = &endpoint.pipe {
        #[cfg(windows)]
        {
            return request_pipe(endpoint, pipe, action);
        }
        #[cfg(not(windows))]
        {
            let _ = pipe;
            return Err(io::Error::other("invalid management channel"));
        }
    }
    if endpoint.address.ip() != std::net::Ipv4Addr::LOCALHOST || endpoint.address.port() == 0 {
        return Err(io::Error::other("invalid management address"));
    }
    let mut socket = TcpStream::connect_timeout(&endpoint.address, Duration::from_millis(300))?;
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    serde_json::to_writer(
        &mut socket,
        &Request {
            token: endpoint.token.clone(),
            action,
        },
    )?;
    socket.write_all(b"\n")?;
    let mut line = String::new();
    BufReader::new(socket.take(MAX_RESPONSE + 1)).read_line(&mut line)?;
    if line.len() as u64 > MAX_RESPONSE || !line.ends_with('\n') {
        return Err(io::Error::other("invalid management response"));
    }
    let response: Response = serde_json::from_str(&line)?;
    if let Some(error) = &response.error {
        return Err(io::Error::other(error.clone()));
    }
    Ok(response)
}

fn discover(directory: &Path) -> Vec<Endpoint> {
    let Ok(files) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut files: Vec<_> = files.filter_map(|entry| entry.ok()).collect();
    files.sort_by_key(|entry| {
        std::cmp::Reverse(
            entry
                .metadata()
                .and_then(|metadata| metadata.modified())
                .ok(),
        )
    });
    files
        .into_iter()
        .filter_map(|entry| {
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).ok()?;
            if !metadata.is_file() || metadata.len() > 8192 {
                return None;
            }
            let endpoint: Endpoint = serde_json::from_slice(&fs::read(&path).ok()?).ok()?;
            if !valid_id(&endpoint.instance_id)
                || path.file_stem()?.to_str()? != endpoint.instance_id
            {
                return None;
            }
            Some(endpoint)
        })
        .take(128)
        .collect()
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

/// Queries only the specified platform-private directory while preserving instance token and pipe access checks.
#[cfg(feature = "connection-history")]
pub fn history_in(directory: &Path, value: serde_json::Value) -> Result<serde_json::Value, String> {
    let mut last = "background service is not running".to_owned();
    for endpoint in discover(directory) {
        match request(&endpoint, Action::History { request: value.clone() }) {
            Ok(reply) => return reply.answer.ok_or_else(|| reply.error.unwrap_or_else(|| "invalid history response".into())),
            Err(error) => last = error.to_string(),
        }
    }
    Err(last)
}

#[derive(Default)]
pub struct ConnectionHub {
    samples: HashMap<String, (Instant, u64, u64)>,
    legacy_rates: std::collections::VecDeque<crate::RateSample>,
}

impl ConnectionHub {
    /// External providers (such as macOS XPC) supply the same snapshot model so IPC details stay out of the UI.
    /// When `full` is false, instances return stats only while throughput rates continue to be computed.
    pub fn snapshot(
        &mut self,
        external: Vec<(String, ConnectionSnapshot)>,
        full: bool,
    ) -> ConnectionSnapshot {
        self.snapshot_in(&runtime_directory(), external, full)
    }

    /// Collects additional platform-private directories and aggregates them after deduplicating against regular CLI instances.
    pub fn snapshot_with_directories(
        &mut self,
        directories: &[PathBuf],
        mut external: Vec<(String, ConnectionSnapshot)>,
        full: bool,
    ) -> ConnectionSnapshot {
        for directory in directories {
            external.extend(discover(directory).into_iter().filter_map(|endpoint| {
                let snapshot = request(&endpoint, Action::read(full)).ok()?.snapshot?;
                (snapshot.instance_id == endpoint.instance_id).then_some((endpoint.name, snapshot))
            }));
        }
        self.snapshot(external, full)
    }

    /// Lists currently reachable foreground instances in the runtime directory as `(instance_id, name)`.
    pub fn live_instances() -> Vec<(String, String)> {
        Self::live_instances_in(&runtime_directory())
    }

    pub fn live_instances_in(directory: &Path) -> Vec<(String, String)> {
        let mut instances = Self::raw_snapshots_in(directory, false)
            .into_iter()
            .map(|(name, snapshot)| (snapshot.instance_id, name))
            .collect::<Vec<_>>();
        let mut seen = std::collections::HashSet::new();
        instances.retain(|(id, _)| seen.insert(id.clone()));
        instances
    }

    /// Collects raw snapshots (without the `<instanceId>/` prefix) from all reachable foreground instances in the runtime directory.
    pub fn raw_snapshots(full: bool) -> Vec<(String, ConnectionSnapshot)> {
        Self::raw_snapshots_in(&runtime_directory(), full)
    }

    pub fn raw_snapshots_in(directory: &Path, full: bool) -> Vec<(String, ConnectionSnapshot)> {
        let endpoints = discover(directory);
        thread::scope(|scope| {
            let workers: Vec<_> = endpoints
                .into_iter()
                .map(|endpoint| {
                    scope.spawn(move || {
                        let response = request(&endpoint, Action::read(full)).ok()?;
                        let snapshot = response.snapshot?;
                        if snapshot.instance_id != endpoint.instance_id {
                            return None;
                        }
                        Some((endpoint.name, snapshot))
                    })
                })
                .collect();
            workers
                .into_iter()
                .filter_map(|worker| worker.join().ok().flatten())
                .collect()
        })
    }

    /// Normalizes a single instance snapshot by adding the `<instanceId>/` prefix to connection IDs while keeping the root `instanceId`.
    pub fn normalize_snapshot(name: &str, mut snapshot: ConnectionSnapshot) -> ConnectionSnapshot {
        let id = snapshot.instance_id.clone();
        for item in snapshot.active.iter_mut().chain(&mut snapshot.closed) {
            item.id = format!("{id}/{}", item.id);
            item.instance_id = id.clone();
            item.runtime_name = name.to_owned();
        }
        snapshot
            .active
            .sort_by_key(|item| std::cmp::Reverse(item.start_time));
        snapshot
            .closed
            .sort_by_key(|item| std::cmp::Reverse(item.start_time));
        snapshot.closed.truncate(200);
        snapshot
    }

    /// Merges only the caller-provided instance snapshots without scanning the runtime directory.
    pub fn merge_snapshots(
        &mut self,
        snapshots: Vec<(String, ConnectionSnapshot)>,
        full: bool,
    ) -> ConnectionSnapshot {
        let now = Instant::now();
        let mut merged = ConnectionSnapshot::default();
        let mut rate_history = std::collections::BTreeMap::<u64, crate::RateSample>::new();
        let mut merge_rate = |point: crate::RateSample| {
            let combined = rate_history.entry(point.time / 1000).or_default();
            combined.time = combined.time.max(point.time);
            combined.upload = combined.upload.saturating_add(point.upload);
            combined.download = combined.download.saturating_add(point.download);
        };
        let wall_time = crate::now_millis();
        let mut legacy = crate::RateSample { time: wall_time, ..Default::default() };
        let mut sampled_legacy = false;
        let mut seen = std::collections::HashSet::new();
        for (name, mut snapshot) in snapshots {
            if !valid_id(&snapshot.instance_id) || !seen.insert(snapshot.instance_id.clone()) {
                continue;
            }
            let id = &snapshot.instance_id;
            let stats = &snapshot.stats;
            if let Some(rates) = snapshot.rate_history.take() {
                if full {
                    merged.rate_history.get_or_insert_with(Vec::new);
                }
                merged.stats.upload_speed += stats.upload_speed;
                merged.stats.download_speed += stats.download_speed;
                for point in rates {
                    merge_rate(point);
                }
            } else if let Some((time, up, down)) = self.samples.get(id) {
                let seconds = now.duration_since(*time).as_secs_f64();
                if seconds >= 0.05 {
                    legacy.upload += (stats.total_upload_bytes.saturating_sub(*up) as f64 / seconds) as u64;
                    legacy.download += (stats.total_download_bytes.saturating_sub(*down) as f64 / seconds) as u64;
                    sampled_legacy = true;
                }
            }
            self.samples.insert(
                id.clone(),
                (now, stats.total_upload_bytes, stats.total_download_bytes),
            );
            merged.stats.total_proxied_requests += stats.total_proxied_requests;
            merged.stats.active_proxied_connections += stats.active_proxied_connections;
            merged.stats.total_direct_requests += stats.total_direct_requests;
            merged.stats.total_blocked_requests += stats.total_blocked_requests;
            merged.stats.total_upload_bytes += stats.total_upload_bytes;
            merged.stats.total_download_bytes += stats.total_download_bytes;
            merged.stats.merge_breakdown(stats);
            for item in snapshot.active.iter_mut().chain(&mut snapshot.closed) {
                item.id = format!("{id}/{}", item.id);
                item.instance_id = id.clone();
                item.runtime_name = name.clone();
            }
            merged.active.extend(snapshot.active);
            merged.closed.extend(snapshot.closed);
        }
        self.samples.retain(|id, _| seen.contains(id));
        self.legacy_rates.retain(|point| point.time > wall_time.saturating_sub(300_000) && point.time <= wall_time);
        if sampled_legacy && self.legacy_rates.back().is_none_or(|point| point.time / 1000 != wall_time / 1000) {
            self.legacy_rates.push_back(legacy);
        }
        merged.stats.upload_speed += legacy.upload;
        merged.stats.download_speed += legacy.download;
        if full && (merged.rate_history.is_some() || !self.legacy_rates.is_empty()) {
            for &point in &self.legacy_rates {
                merge_rate(point);
            }
            merged.rate_history = Some(rate_history.into_values().collect());
        }
        merged
            .active
            .sort_by_key(|item| std::cmp::Reverse(item.start_time));
        merged
            .closed
            .sort_by_key(|item| std::cmp::Reverse(item.start_time));
        merged.closed.truncate(200);
        merged
    }

    fn snapshot_in(
        &mut self,
        directory: &Path,
        mut snapshots: Vec<(String, ConnectionSnapshot)>,
        full: bool,
    ) -> ConnectionSnapshot {
        snapshots.extend(Self::raw_snapshots_in(directory, full));
        self.merge_snapshots(snapshots, full)
    }

    pub fn close(id: &str) -> Result<(), String> {
        Self::close_in(&runtime_directory(), id)
    }

    pub fn close_in(directory: &Path, id: &str) -> Result<(), String> {
        let (instance, local) = split_connection_id(id)?;
        let endpoint = discover(directory)
            .into_iter()
            .find(|e| e.instance_id == instance)
            .ok_or_else(|| format!("runtime instance '{instance}' not found"))?;
        request(&endpoint, Action::Close { id: local }).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Attempts to close a single connection on the given foreground instance; returns `Ok(false)` if the instance is not in the runtime directory.
    pub fn try_close_local(instance: &str, local: u64) -> Result<bool, String> {
        let Some(endpoint) = discover(&runtime_directory())
            .into_iter()
            .find(|e| e.instance_id == instance)
        else {
            return Ok(false);
        };
        request(&endpoint, Action::Close { id: local }).map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Attempts to close all connections on the given foreground instance; returns `Ok(false)` if the instance is not in the runtime directory.
    pub fn try_close_all_instance(instance: &str) -> Result<bool, String> {
        let Some(endpoint) = discover(&runtime_directory())
            .into_iter()
            .find(|e| e.instance_id == instance)
        else {
            return Ok(false);
        };
        request(&endpoint, Action::CloseAll).map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn close_all() -> Result<(), String> {
        Self::close_all_in(&runtime_directory())
    }

    pub fn close_all_in(directory: &Path) -> Result<(), String> {
        let endpoints = discover(directory);
        let errors = thread::scope(|scope| {
            let workers: Vec<_> = endpoints
                .into_iter()
                .map(|endpoint| {
                    scope.spawn(move || {
                        // Unresponsive registrations may be left behind by forced termination; send control commands only to live instances.
                        if request(&endpoint, Action::Snapshot).is_err() {
                            return None;
                        }
                        request(&endpoint, Action::CloseAll)
                            .err()
                            .map(|error| format!("{}: {error}", endpoint.name))
                    })
                })
                .collect();
            workers
                .into_iter()
                .filter_map(|worker| worker.join().ok().flatten())
                .collect::<Vec<_>>()
        });
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

pub fn split_connection_id(id: &str) -> Result<(&str, u64), String> {
    let (instance, local) = id
        .split_once('/')
        .ok_or("invalid connection ID, expected '<instance>/<id>'")?;
    if !valid_id(instance) {
        return Err("invalid runtime instance ID".into());
    }
    let local = local
        .parse()
        .map_err(|_| "invalid connection ID, expected '<instance>/<id>'")?;
    Ok((instance, local))
}

/// Platform management channel adapter. Snapshots and control share this boundary so frontends remain agnostic to IPC type.
pub trait ConnectionProvider: Send + Sync {
    fn name(&self) -> &str;
    fn snapshot(&self) -> Result<ConnectionSnapshot, String>;
    /// Stats-only snapshot; defaults to reading the full snapshot when not implemented separately.
    fn summary(&self) -> Result<ConnectionSnapshot, String> {
        self.snapshot()
    }
    fn close(&self, local_id: u64) -> Result<(), String>;
    fn close_all(&self) -> Result<(), String>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConnectionMeta;

    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("cage-management-test-{}", instance_id())))
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn aggregates_instances_and_routes_authenticated_control() {
        let directory = Directory::new();
        let first = Arc::new(SessionManager::default());
        let second = Arc::new(SessionManager::default());
        let a = first.create_active(flow::Transport::Tcp, ConnectionMeta::default(), "DIRECT", false);
        let b = second.create_active(flow::Transport::Udp, ConnectionMeta::default(), "proxy", true);
        assert_eq!(a.id, b.id);
        a.record_upload(b"hello", &first);
        b.record_download(9, &second);
        let server_a = RuntimeServer::start_in(first.clone(), "first", &directory.0).unwrap();
        let server_b = RuntimeServer::start_in(second.clone(), "second", &directory.0).unwrap();
        let mut hub = ConnectionHub::default();
        let snapshot = hub.snapshot_in(
            &directory.0,
            vec![("duplicate".into(), first.snapshot())],
            true,
        );
        assert_eq!(snapshot.active.len(), 2);
        assert_ne!(snapshot.active[0].id, snapshot.active[1].id);
        assert_eq!(snapshot.stats.total_upload_bytes, 5);
        assert_eq!(snapshot.stats.total_download_bytes, 9);
        let summary = hub.snapshot_in(&directory.0, vec![], false);
        assert!(summary.active.is_empty() && summary.closed.is_empty());
        assert_eq!(summary.stats.total_upload_bytes, 5);
        assert_eq!(summary.stats.active_proxied_connections, 1);
        let endpoints = discover(&directory.0);
        let endpoint = endpoints
            .iter()
            .find(|e| e.instance_id == first.instance_id)
            .unwrap();
        let mut invalid = endpoint.clone();
        invalid.token = "invalid".into();
        assert!(request(&invalid, Action::CloseAll).is_err());
        assert!(!a.is_cancelled());
        let item = snapshot
            .active
            .iter()
            .find(|i| i.instance_id == first.instance_id)
            .unwrap();
        let (instance, local) = split_connection_id(&item.id).unwrap();
        assert_eq!(instance, first.instance_id);
        request(endpoint, Action::Close { id: local }).unwrap();
        assert!(a.is_cancelled());
        assert!(!b.is_cancelled());
        let endpoint_b = endpoints
            .iter()
            .find(|e| e.instance_id == second.instance_id)
            .unwrap();
        request(endpoint_b, Action::CloseAll).unwrap();
        assert!(b.is_cancelled());
        drop(server_a);
        assert_eq!(hub.snapshot_in(&directory.0, vec![], true).active.len(), 1);
        drop(server_b);
        assert!(discover(&directory.0).is_empty());
        assert!(
            hub.snapshot_in(&directory.0, vec![], true)
                .active
                .is_empty()
        );
    }

    #[test]
    fn platform_directory_discovery_deduplicates_and_routes_control() {
        let directory = Directory::new();
        let manager = Arc::new(SessionManager::default());
        let active = manager.create_active(flow::Transport::Tcp, ConnectionMeta::default(), "DIRECT", false);
        #[cfg(windows)]
        let server = RuntimeServer::start_pipe(manager.clone(), "vpn", &directory.0).unwrap();
        #[cfg(not(windows))]
        let server = RuntimeServer::start_in(manager.clone(), "vpn", &directory.0).unwrap();
        let mut invalid = discover(&directory.0).pop().unwrap();
        invalid.token = "invalid".into();
        assert!(request(&invalid, Action::CloseAll).is_err());
        assert!(!active.is_cancelled());
        let mut hub = ConnectionHub::default();
        let snapshot = hub.snapshot_with_directories(
            &[directory.0.clone(), directory.0.clone()],
            vec![],
            true,
        );
        let items: Vec<_> = snapshot
            .active
            .iter()
            .filter(|item| item.instance_id == manager.instance_id)
            .collect();
        assert_eq!(items.len(), 1);
        ConnectionHub::close_in(&directory.0, &items[0].id).unwrap();
        assert!(active.is_cancelled());
        drop(server);
        assert!(discover(&directory.0).is_empty());
    }

    #[test]
    fn unavailable_provider_does_not_hide_other_connections_or_spike_rates() {
        let directory = Directory::new();
        let manager = SessionManager::default();
        let active = manager.create_active(flow::Transport::Tcp, ConnectionMeta::default(), "DIRECT", false);
        active.record_upload(&[0; 100], &manager);
        let mut hub = ConnectionHub::default();
        let now = Instant::now();
        hub.samples.insert(
            manager.instance_id.clone(),
            (now - Duration::from_secs(2), 40, 0),
        );
        let snapshot = hub.snapshot_in(
            &directory.0,
            vec![("external".into(), manager.snapshot())],
            true,
        );
        assert!(snapshot.stats.upload_speed > 0 && snapshot.stats.upload_speed <= 30);
        assert_eq!(snapshot.active.len(), 1);
        let restarted = SessionManager::default();
        restarted.create_active(flow::Transport::Tcp, ConnectionMeta::default(), "DIRECT", false);
        let snapshot = hub.snapshot_in(
            &directory.0,
            vec![("external".into(), restarted.snapshot())],
            true,
        );
        assert_eq!(snapshot.stats.upload_speed, 0);
        assert_eq!(hub.samples.len(), 1);
        assert!(split_connection_id("../1").is_err());
        assert!(split_connection_id("missing").is_err());
        assert!(split_connection_id("runtime/invalid").is_err());
    }

    #[test]
    fn combines_service_rate_histories_without_counting_duplicate_instances() {
        let directory = Directory::new();
        let sample_time = (crate::now_millis() / 1000).saturating_sub(1) * 1000;
        let service = |upload, download| {
            let mut snapshot = SessionManager::default().snapshot();
            snapshot.stats.upload_speed = upload;
            snapshot.stats.download_speed = download;
            snapshot.rate_history = Some(vec![crate::RateSample {
                time: sample_time,
                upload,
                download,
            }]);
            snapshot
        };
        let first = service(10, 20);
        let second = service(15, 30);
        let snapshot = ConnectionHub::default().snapshot_in(
            &directory.0,
            vec![
                ("first".into(), first.clone()),
                ("second".into(), second),
                ("duplicate".into(), first),
            ],
            true,
        );
        assert_eq!(snapshot.stats.upload_speed, 25);
        assert_eq!(snapshot.stats.download_speed, 50);
        assert_eq!(snapshot.rate_history, Some(vec![crate::RateSample {
            time: sample_time,
            upload: 25,
            download: 50,
        }]));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_shared_or_symlinked_registration_directories() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = Directory::new();
        fs::create_dir(&directory.0).unwrap();
        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(prepare_directory(&directory.0).is_err());
        let link = Directory::new();
        symlink(&directory.0, &link.0).unwrap();
        assert!(prepare_directory(&link.0).is_err());
        fs::remove_file(&link.0).unwrap();
    }
}
