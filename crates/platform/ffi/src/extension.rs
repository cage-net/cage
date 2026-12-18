//! Network Extension runtime: manages configuration revisions, the control protocol, and the HTTP control endpoint, matching the Linux/Windows daemons.
//! Toggling the proxy installs or removes capture rules; the extension process runs for the lifetime of the transparent proxy session.
use engine::{BackendKind, Engine, LiveEngine};
use runtime::{Controller, Ready, Request};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    path::PathBuf,
    sync::{Arc, Mutex, atomic::AtomicBool, mpsc},
    time::Duration,
};

pub type Done = extern "C" fn(token: *mut c_void, result: i32);

/// Callbacks may be invoked from any thread. Ownership of the engine handle is transferred to the callback, which must free it with `engine_destroy`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RuntimeCallbacks {
    pub context: *mut c_void,
    /// Install capture rules and switch to the new engine; call `done(token, 0)` on success or a negative value on failure.
    pub activate:
        extern "C" fn(context: *mut c_void, engine: *mut c_void, token: *mut c_void, done: Done),
    /// Switch to a new engine revision while keeping existing capture rules unchanged.
    pub update: extern "C" fn(context: *mut c_void, engine: *mut c_void),
    /// Remove capture rules and release the engine; call `done(token, 0)` on completion.
    pub deactivate: extern "C" fn(context: *mut c_void, token: *mut c_void, done: Done),
}

struct Callbacks(RuntimeCallbacks);
// SAFETY: The caller guarantees callbacks may be invoked from any thread and `context` remains valid until `runtime_stop` returns.
unsafe impl Send for Callbacks {}
unsafe impl Sync for Callbacks {}

struct Running {
    controller: Arc<Controller>,
    _http: Option<Arc<control::Endpoint>>,
}

static RUNNING: Mutex<Option<Running>> = Mutex::new(None);

fn engine_handle(engine: Arc<Engine>) -> *mut c_void {
    Arc::into_raw(engine).cast_mut().cast()
}

extern "C" fn finish(token: *mut c_void, result: i32) {
    // SAFETY: `token` came from `Box::into_raw` in `wait` and is answered exactly once.
    let sender = unsafe { Box::from_raw(token.cast::<mpsc::SyncSender<i32>>()) };
    let _ = sender.send(result);
}

/// Waits for the extension to finish applying capture rule changes.
fn wait(call: impl FnOnce(*mut c_void)) -> Result<(), String> {
    let (sender, receiver) = mpsc::sync_channel(1);
    call(Box::into_raw(Box::new(sender)).cast());
    match receiver.recv_timeout(Duration::from_secs(15)) {
        Ok(0) => Ok(()),
        Ok(_) => Err("Failed to apply capture rules".into()),
        Err(_) => Err("Timed out applying capture rules".into()),
    }
}

fn backend(callbacks: Arc<Callbacks>) -> Arc<runtime::Backend> {
    Arc::new(move |config, live, stop, ready| {
        // Keep the listener service available even when the first inbound is added later.
        let callbacks = callbacks.clone();
        crate::session::runtime().block_on(server::serve_with_capture(
            config,
            live.clone(),
            stop.clone(),
            Some(ready),
            move |started| capture(&callbacks.0, live, stop, started),
        ))
    })
}

fn capture(
    callbacks: &RuntimeCallbacks,
    live: LiveEngine,
    stop: Arc<AtomicBool>,
    ready: Ready,
) -> Result<(), String> {
    let generation = live.snapshot();
    wait(|token| {
        (callbacks.activate)(
            callbacks.context,
            engine_handle(generation.engine.clone()),
            token,
            finish,
        )
    })?;
    ready.send(()).map_err(|e| e.to_string())?;
    let mut revision = generation.revision;
    while !runtime::stopped(&stop) {
        std::thread::sleep(Duration::from_millis(50));
        let current = live.snapshot();
        if current.revision != revision {
            revision = current.revision;
            (callbacks.update)(callbacks.context, engine_handle(current.engine));
        }
    }
    wait(|token| (callbacks.deactivate)(callbacks.context, token, finish))
}

fn text(pointer: *const c_char) -> Option<String> {
    if pointer.is_null() {
        return None;
    }
    // SAFETY: The caller passes a NUL-terminated UTF-8 string.
    unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

fn into_c(text: String) -> *mut c_char {
    CString::new(text).map_or(std::ptr::null_mut(), CString::into_raw)
}

fn current_build() -> runtime::BuildInfo {
    runtime::BuildInfo {
        features: crate::build_features()
            .into_iter()
            .map(String::from)
            .collect(),
        allocator: allocator::ALLOCATOR.into(),
    }
}

fn start(
    directory: String,
    callbacks: RuntimeCallbacks,
    backend_kind: BackendKind,
) -> Result<(), String> {
    let mut running = RUNNING.lock().unwrap();
    if running.is_some() {
        return Err("Runtime is already started".into());
    }
    runtime::logging::init(&PathBuf::from(&directory))?;
    let controller = Controller::new_with_backend_and_build(
        runtime::Storage::in_directory(&PathBuf::from(directory)),
        backend(Arc::new(Callbacks(callbacks))),
        backend_kind,
        current_build(),
    )?;
    // The HTTP control endpoint listens per configuration; an address conflict does not block proxying and is retried on the next config apply.
    let http = control::Endpoint::attach(&controller)
        .inspect_err(|error| tracing::error!(%error, "HTTP control endpoint failed to start"))
        .ok();
    // Restoring capture waits for an extension callback and must not block session startup.
    let restoring = controller.clone();
    std::thread::spawn(move || {
        if let Err(error) = restoring.restore() {
            tracing::error!(%error, "Failed to restore proxy");
        }
    });
    *running = Some(Running {
        controller,
        _http: http,
    });
    Ok(())
}

/// Starts the runtime using `directory` as the state directory.
/// Returns null on success, or an error string that must be freed with `free_string`.
///
/// # Safety
/// String arguments must be null or NUL-terminated UTF-8; see `RuntimeCallbacks` for callback requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn runtime_start(
    directory: *const c_char,
    callbacks: RuntimeCallbacks,
) -> *mut c_char {
    let Some(directory) = text(directory) else {
        return into_c("Invalid state directory".into());
    };
    match start(directory, callbacks, BackendKind::Macos) {
        Ok(()) => std::ptr::null_mut(),
        Err(error) => into_c(error),
    }
}

/// Starts the configuration and control runtime for the Packet Tunnel.
///
/// # Safety
/// `directory` and callback contracts match `runtime_start`.
#[cfg(feature = "tun")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn runtime_start_packet(
    directory: *const c_char,
    callbacks: RuntimeCallbacks,
) -> *mut c_char {
    let Some(directory) = text(directory) else {
        return into_c("Invalid state directory".into());
    };
    match start(directory, callbacks, BackendKind::MacosPacket) {
        Ok(()) => std::ptr::null_mut(),
        Err(error) => into_c(error),
    }
}

/// Handles a control request and returns a JSON response to be freed with `free_string`, or null if the runtime is not started.
///
/// # Safety
/// `request` must point to at least `length` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn runtime_handle(
    request: *const u8,
    length: usize,
    management_authorized: bool,
) -> *mut c_char {
    let Some(controller) = RUNNING
        .lock()
        .unwrap()
        .as_ref()
        .map(|running| running.controller.clone())
    else {
        return std::ptr::null_mut();
    };
    if request.is_null() || length == 0 || length > 4 * 1024 * 1024 {
        return std::ptr::null_mut();
    }
    // SAFETY: The caller guarantees the buffer is readable for the duration of the call.
    let bytes = unsafe { std::slice::from_raw_parts(request, length) };
    let Ok(request) = serde_json::from_slice::<Request>(bytes) else {
        return std::ptr::null_mut();
    };
    if request.action.requires_management_authority() && !management_authorized {
        return std::ptr::null_mut();
    }
    serde_json::to_string(&controller.handle(request)).map_or(std::ptr::null_mut(), into_c)
}

/// Stops the runtime while preserving the saved enable intent; must be called before the session ends.
#[unsafe(no_mangle)]
pub extern "C" fn runtime_stop() {
    let Some(running) = RUNNING.lock().unwrap().take() else {
        return;
    };
    if let Err(error) = running.controller.shutdown() {
        tracing::error!(%error, "Failed to stop proxy");
    }
    crate::session::runtime().block_on(engine::release_memory_devices());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener, TcpStream},
        sync::atomic::Ordering,
    };

    extern "C" fn release(_: *mut c_void, engine: *mut c_void) {
        // SAFETY: The callback owns the handle supplied by capture.
        unsafe { crate::engine_destroy(engine) }
    }

    extern "C" fn activate(
        context: *mut c_void,
        engine: *mut c_void,
        token: *mut c_void,
        done: Done,
    ) {
        release(context, engine);
        done(token, 0);
    }

    extern "C" fn deactivate(_: *mut c_void, token: *mut c_void, done: Done) {
        done(token, 0);
    }

    fn run(address: SocketAddr, stop: Arc<AtomicBool>, ready: Ready) -> Result<(), String> {
        let config = serde_json::from_value(serde_json::json!({
            "platforms": {"macos": {"inbounds": [
                {"name":"local","type":"mixed","listen":address.to_string()}
            ]}}
        }))
        .unwrap();
        let live = LiveEngine::prepare(Arc::new(Engine::new(&config)?), 1);
        test_backend()(config, live, stop, ready)
    }

    fn test_backend() -> Arc<runtime::Backend> {
        backend(Arc::new(Callbacks(RuntimeCallbacks {
            context: std::ptr::null_mut(),
            activate,
            update: release,
            deactivate,
        })))
    }

    #[test]
    fn mixed_listener_is_ready_with_capture_and_released_on_stop() {
        let address = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let signal = stop.clone();
        let (ready, started) = mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || run(address, signal, ready));
        let timeout = Duration::from_secs(5);
        started.recv_timeout(timeout).unwrap();
        let mut client = TcpStream::connect_timeout(&address, timeout).unwrap();
        client.set_read_timeout(Some(timeout)).unwrap();
        client.write_all(&[5, 1, 0]).unwrap();
        let mut reply = [0; 2];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [5, 0]);
        drop(client);
        stop.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        TcpListener::bind(address).unwrap();
    }

    #[test]
    fn occupied_listener_fails_before_reporting_ready() {
        let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        let (ready, started) = mpsc::sync_channel(1);
        let stop = Arc::new(AtomicBool::new(false));
        let signal = stop.clone();
        let worker = std::thread::spawn(move || run(address, signal, ready));
        let result = started.recv_timeout(Duration::from_secs(5));
        stop.store(true, Ordering::Release);
        let error = worker.join().unwrap().unwrap_err();
        assert!(error.contains(&address.to_string()), "{error}");
        assert_eq!(result, Err(mpsc::RecvTimeoutError::Disconnected));
    }

    #[test]
    fn apply_replaces_listeners_without_interrupting_an_established_tunnel() {
        use runtime::Action;
        use serde_json::json;
        let directory =
            std::env::temp_dir().join(format!("cage-reload-{}", ::session::instance_id()));
        let controller = Controller::new_with_backend(
            runtime::Storage::in_directory(&directory),
            test_backend(),
            BackendKind::Macos,
        )
        .unwrap();
        let call = |action| {
            controller.handle(Request {
                request_id: ::session::instance_id(),
                protocol_version: runtime::PROTOCOL_VERSION,
                action,
            })
        };
        let config = |inbounds| {
            serde_json::from_value(json!({
                "rules":["MATCH,DIRECT"], "inbounds":inbounds
            }))
            .unwrap()
        };
        let apply = |expected_revision, inbounds| {
            let response = call(Action::Apply {
                config: config(inbounds),
                expected_revision,
            });
            assert!(response.error.is_none(), "{:?}", response.error);
            assert!(response.status.enabled);
            assert_eq!(response.status.revision, expected_revision + 1);
        };
        let start = call(Action::Enable {
            config: Some(config(json!([]))),
            expected_revision: 0,
        });
        assert!(start.error.is_none(), "{:?}", start.error);
        let reserve = || TcpListener::bind("127.0.0.1:0").unwrap();
        let target = reserve();
        let occupied = reserve();
        let new = reserve();
        let first = reserve().local_addr().unwrap();
        let second = new.local_addr().unwrap();
        let mixed = |listen| json!([{"name":"local","type":"mixed","listen":listen}]);
        apply(1, mixed(json!(first)));
        let timeout = Some(Duration::from_secs(3));
        let mut tunnel = TcpStream::connect(first).unwrap();
        tunnel.set_read_timeout(timeout).unwrap();
        write!(
            tunnel,
            "CONNECT {} HTTP/1.1\r\n\r\n",
            target.local_addr().unwrap()
        )
        .unwrap();
        let mut response = [0; 39];
        tunnel.read_exact(&mut response).unwrap();
        assert_eq!(&response, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        let (mut peer, _) = target.accept().unwrap();
        peer.set_read_timeout(timeout).unwrap();

        drop(new);
        let failed = call(Action::Apply {
            expected_revision: 2,
            config: config(mixed(json!([second, occupied.local_addr().unwrap()]))),
        });
        assert!(failed.error.is_some());
        assert_eq!(failed.status.revision, 2);
        assert!(TcpStream::connect(first).is_ok());
        TcpListener::bind(second).unwrap();
        // Force storage failure after a successful bind, then retry the same address.
        let path = directory.join(runtime::CONFIG_FILE);
        let backup = directory.join("saved.json");
        std::fs::rename(&path, &backup).unwrap();
        std::fs::create_dir(&path).unwrap();
        let failed = call(Action::Apply {
            expected_revision: 2,
            config: config(mixed(json!(second))),
        });
        assert!(failed.error.is_some());
        assert_eq!(failed.status.revision, 2);
        assert!(TcpStream::connect(first).is_ok());
        TcpListener::bind(second).unwrap();
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(backup, path).unwrap();
        apply(2, mixed(json!(second)));
        assert!(TcpStream::connect(first).is_err());

        let negotiate = |expected| {
            let mut client = TcpStream::connect(second).unwrap();
            client.set_read_timeout(timeout).unwrap();
            client.write_all(&[5, 2, 0, 2]).unwrap();
            let mut reply = [0; 2];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(reply, [5, expected]);
        };
        negotiate(0);
        apply(
            3,
            json!([{"name":"local","type":"socks5","listen":second,
            "users":[{"username":"alice","password":"test-password"}]}]),
        );
        negotiate(2);
        apply(4, json!([]));
        assert!(TcpStream::connect(second).is_err());
        tunnel.write_all(b"ping").unwrap();
        let mut data = [0; 4];
        peer.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"ping");
        peer.write_all(b"pong").unwrap();
        tunnel.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"pong");
        controller.shutdown().unwrap();
        drop(controller);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
