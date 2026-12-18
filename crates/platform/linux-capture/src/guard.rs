use crate::{Metadata, config::ResolvedConfig, loader::Loader, routing::Routing};
use config_model::ApplicationFilter;
use ipnet::IpNet;
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    process::{Child, ChildStdout, Command, Stdio},
    sync::Arc,
    sync::atomic::{AtomicBool, Ordering},
};

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

/// Child process owns network resources; when the parent exits, stdin closes so cleanup runs even after SIGKILL.
pub struct Guard {
    child: Child,
    response: Option<BufReader<ChildStdout>>,
    metadata: Option<Arc<Metadata>>,
}

impl Guard {
    pub fn start(config: &ResolvedConfig) -> Result<Self, String> {
        config.validate()?;
        let mut guard = Self {
            child: Command::new(std::env::current_exe().map_err(|error| error.to_string())?)
                .args(["linux", "guard"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .map_err(|error| format!("failed to start capture guard daemon: {error}"))?,
            response: None,
            metadata: None,
        };
        let input = guard.child.stdin.as_mut().unwrap();
        serde_json::to_writer(&mut *input, config).map_err(|error| error.to_string())?;
        input.write_all(b"\n").map_err(|error| error.to_string())?;
        let mut ready = String::new();
        let mut response = BufReader::new(guard.child.stdout.take().unwrap());
        response
            .read_line(&mut ready)
            .map_err(|error| error.to_string())?;
        let Some(id) = ready
            .trim()
            .strip_prefix("READY ")
            .and_then(|id| id.parse().ok())
        else {
            return Err("Linux capture failed to start; see guard daemon output for details".into());
        };
        guard.metadata = Some(Arc::new(Metadata::from_map_id(id)?));
        guard.response = Some(response);
        Ok(guard)
    }

    pub fn metadata(&self) -> Arc<Metadata> {
        self.metadata.as_ref().unwrap().clone()
    }

    /// Enable capture only after the transparent inbound holds the map FD so the first connection has metadata.
    pub fn activate(&mut self) -> Result<(), String> {
        self.child
            .stdin
            .as_mut()
            .ok_or("guard daemon has stopped")?
            .write_all(b"ENABLE\n")
            .map_err(|error| error.to_string())?;
        let mut ready = String::new();
        self.response
            .as_mut()
            .unwrap()
            .read_line(&mut ready)
            .map_err(|error| error.to_string())?;
        if ready.trim() == "ENABLED" {
            Ok(())
        } else {
            Err("failed to enable Linux capture".into())
        }
    }

    /// Replace bypass CIDRs, bypass ports, and per-application capture filter at runtime.
    pub fn update(&mut self, scope: &Scope) -> Result<(), String> {
        let input = self.child.stdin.as_mut().ok_or("guard daemon has stopped")?;
        let line = serde_json::to_string(scope).map_err(|error| error.to_string())?;
        writeln!(input, "UPDATE {line}").map_err(|error| error.to_string())?;
        let mut reply = String::new();
        self.response
            .as_mut()
            .unwrap()
            .read_line(&mut reply)
            .map_err(|error| error.to_string())?;
        match reply.trim() {
            "UPDATED" => Ok(()),
            reply => Err(reply
                .strip_prefix("FAILED ")
                .unwrap_or("failed to update Linux capture scope")
                .to_owned()),
        }
    }

    pub fn exited(&mut self) -> Result<bool, String> {
        self.child
            .try_wait()
            .map(|status| status.is_some())
            .map_err(|error| error.to_string())
    }

    pub fn stop(&mut self) -> Result<(), String> {
        drop(self.child.stdin.take());
        let status = self.child.wait().map_err(|error| error.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("Linux capture guard daemon exited abnormally: {status}"))
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if self.child.stdin.is_some()
            && let Err(error) = self.stop()
        {
            eprintln!("{error}");
        }
    }
}

fn namespace_lock() -> Result<File, String> {
    let namespace = std::fs::metadata("/proc/self/ns/net")
        .map_err(|error| error.to_string())?
        .ino();
    let path = format!("/run/cage-linux-{namespace}.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| error.to_string())?;
    // SAFETY: lock is a valid FD; the lock is released when the file is closed.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("a capture guard process is already running in this network namespace".into());
    }
    Ok(lock)
}

pub fn run_guard() -> Result<(), String> {
    // SAFETY: the signal handler only sets an atomic flag and accesses no non-reentrant state.
    unsafe {
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, stop as *const () as libc::sighandler_t);
    }
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|error| error.to_string())?;
    let mut config: ResolvedConfig =
        serde_json::from_str(&line).map_err(|error| error.to_string())?;
    config.validate()?;
    let _lock = namespace_lock()?;
    crate::recovery::initialize()?;
    let mut loader = Loader::start(&config)?;
    let mut routing = Routing::start(&config)?;
    let map_id = loader.metadata_map_id()?;
    writeln!(std::io::stdout(), "READY {map_id}")
        .and_then(|_| std::io::stdout().flush())
        .map_err(|error| error.to_string())?;
    line.clear();
    reader
        .read_line(&mut line)
        .map_err(|error| error.to_string())?;
    if line.trim() != "ENABLE" || STOP.load(Ordering::Relaxed) {
        return Ok(());
    }
    loader.set_enabled(true)?;
    // Even if the readiness notification fails, disable capture before tearing down routing.
    let notification =
        writeln!(std::io::stdout(), "ENABLED").and_then(|_| std::io::stdout().flush());
    let mut refreshed = std::time::Instant::now();
    let mut refresh_error = None;
    let mut owner = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN | libc::POLLHUP,
        revents: 0,
    };
    while notification.is_ok() && !STOP.load(Ordering::Relaxed) {
        if refreshed.elapsed() >= std::time::Duration::from_secs(1) {
            if let Err(error) = loader.refresh_egress() {
                refresh_error = Some(error);
                break;
            }
            refreshed = std::time::Instant::now();
        }
        // SAFETY: owner is a valid pollfd; the timeout bounds wait time so termination signals are handled.
        let result = unsafe { libc::poll(&mut owner, 1, 250) };
        if result < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            break;
        }
        if result <= 0 {
            continue;
        }
        // The parent waits for each reply sequentially, leaving no buffered commands; exit on pipe EOF.
        line.clear();
        if !matches!(reader.read_line(&mut line), Ok(length) if length > 0) {
            break;
        }
        let reply = match line.trim().strip_prefix("UPDATE ") {
            Some(scope) => update(&mut config, scope, &mut loader, &routing)
                .map_or_else(|error| format!("FAILED {}", error.replace('\n', " ")), |()| "UPDATED".into()),
            None => "FAILED unknown command".into(),
        };
        if writeln!(std::io::stdout(), "{reply}")
            .and_then(|_| std::io::stdout().flush())
            .is_err()
        {
            break;
        }
    }
    let mut errors = Vec::new();
    if let Some(error) = refresh_error {
        errors.push(error);
    }
    if let Err(error) = notification {
        errors.push(format!("failed to send readiness notification: {error}"));
    }
    if let Err(error) = loader.set_enabled(false) {
        errors.push(error);
    }
    let counters = loader.counters();
    errors.extend(routing.cleanup());
    errors.extend(loader.detach());
    if let Ok([tcp, udp, bypass, dropped]) = counters {
        eprintln!(
            "{}",
            serde_json::json!({"ebpfCounters": {"tcp": tcp, "udp": udp, "bypass": bypass, "dropped": dropped}})
        );
    }
    if errors.is_empty() {
        crate::recovery::clear()?;
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Capture scope replaceable at runtime.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Scope {
    pub application_filter: ApplicationFilter,
    pub bypass_cidr: Vec<IpNet>,
    pub bypass_ports: Vec<u16>,
}

fn update(
    config: &mut ResolvedConfig,
    scope: &str,
    loader: &mut Loader,
    routing: &Routing,
) -> Result<(), String> {
    let scope: Scope = serde_json::from_str(scope).map_err(|error| error.to_string())?;
    let mut next = config.clone();
    next.application_filter = scope.application_filter;
    next.bypass_cidr = scope.bypass_cidr;
    next.bypass_ports = scope.bypass_ports;
    next.validate()?;
    loader.update_scope(&next)?;
    if next.bypass_ports != config.bypass_ports {
        routing.update(&next)?;
    }
    *config = next;
    Ok(())
}

/// Recover recorded capture resources in this namespace before service startup or after shutdown.
pub fn recover() -> Result<(), String> {
    let _lock = namespace_lock()?;
    crate::recovery::initialize()?;
    crate::recovery::clear()
}
