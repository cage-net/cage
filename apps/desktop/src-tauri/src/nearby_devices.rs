use mdns_sd::{DaemonEvent, ServiceDaemon, ServiceEvent, ServiceInfo, instance_name_unescaped};
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::UdpSocket;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SERVICE: &str = "_cage-device._udp.local.";

#[derive(Clone, Serialize)]
pub struct Device {
    id: String,
    name: String,
    platform: &'static str,
}

impl Device {
    // The DNS-SD instance label is v1-<platform>-<12 hex digits>-<display name>.
    // Browsers can list devices using PTR records alone.
    fn from_instance(instance: &str) -> Option<Self> {
        let mut parts = instance.splitn(4, '-');
        if parts.next()? != "v1" {
            return None;
        }
        let platform = match parts.next()? {
            "android" => "android",
            "ios" => "ios",
            "macos" => "macos",
            "windows" => "windows",
            "linux" => "linux",
            _ => return None,
        };
        let id = parts.next()?;
        if id.len() != 12 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let name = parts.next()?.trim();
        if name.is_empty() || name.chars().any(char::is_control) {
            return None;
        }
        Some(Self {
            id: id.to_ascii_lowercase(),
            name: name.into(),
            platform,
        })
    }
}

#[derive(Default, Serialize)]
pub struct Snapshot {
    devices: Vec<Device>,
    unavailable: bool,
}

pub struct Discovery {
    state: Arc<Mutex<Snapshot>>,
    session: Option<Session>,
}

struct Session {
    daemon: ServiceDaemon,
    fullname: String,
    _socket: UdpSocket,
}

impl Discovery {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(Snapshot::default()));
        let session = match Session::start(state.clone()) {
            Ok(session) => Some(session),
            Err(error) => {
                log::warn!("Nearby device discovery could not start: {error}");
                state.lock().unwrap().unavailable = true;
                None
            }
        };
        Self { state, session }
    }

    pub fn stop(&self) {
        if let Some(session) = &self.session {
            if let Ok(status) = session.daemon.unregister(&session.fullname) {
                let _ = status.recv_timeout(Duration::from_millis(350));
            }
            if let Ok(status) = session.daemon.shutdown() {
                let _ = status.recv_timeout(Duration::from_millis(100));
            }
        }
    }
}

impl Session {
    fn start(state: Arc<Mutex<Snapshot>>) -> Result<Self, Box<dyn std::error::Error>> {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let id = id[..12].to_owned();
        let prefix = format!("v1-{}-{id}-", std::env::consts::OS);
        let hostname = hostname::get()
            .ok()
            .and_then(|name| name.into_string().ok());
        let name = hostname.as_deref().unwrap_or("Cage");
        let name: String = name
            .chars()
            .filter(|character| !character.is_control())
            .collect();
        let name = name.trim();
        let name = if name.is_empty() { "Cage" } else { name };
        // Reserve a few bytes for DNS-SD's automatic conflict suffix.
        let name = &name[..name.floor_char_boundary(name.len().min(58 - prefix.len()))];
        let instance = format!("{prefix}{}", name.trim_end());
        let socket = UdpSocket::bind("[::]:0").or_else(|_| UdpSocket::bind("0.0.0.0:0"))?;
        let local_host = format!("cage-{id}.local.");
        let service = ServiceInfo::new(
            SERVICE,
            &instance,
            &local_host,
            "",
            socket.local_addr()?.port(),
            None,
        )?
        .enable_addr_auto();
        let fullname = service.get_fullname().to_owned();
        let daemon = ServiceDaemon::new()?;
        let setup = (|| {
            let monitor = daemon.monitor()?;
            daemon.register(service)?;
            let events = daemon.browse(SERVICE)?;
            std::thread::Builder::new()
                .name("nearby-devices".into())
                .spawn(move || {
                    let mut services = BTreeMap::new();
                    loop {
                        while let Ok(event) = monitor.try_recv() {
                            match event {
                                DaemonEvent::Error(error) => {
                                    log::warn!("Nearby device discovery: {error}");
                                    state.lock().unwrap().unavailable = true;
                                }
                                DaemonEvent::Announce(..) => {
                                    state.lock().unwrap().unavailable = false
                                }
                                _ => {}
                            }
                        }
                        match events.recv_timeout(Duration::from_millis(500)) {
                            Ok(ServiceEvent::ServiceFound(_, fullname)) => {
                                if let Some(device) =
                                    Device::from_instance(&instance_name_unescaped(&fullname))
                                    && device.id != id
                                {
                                    services.insert(fullname, device);
                                }
                            }
                            Ok(ServiceEvent::ServiceRemoved(_, fullname)) => {
                                services.remove(&fullname);
                            }
                            Ok(ServiceEvent::SearchStopped(_))
                            | Err(mdns_sd::RecvTimeoutError::Disconnected) => break,
                            _ => continue,
                        }
                        let devices: BTreeMap<_, _> = services
                            .values()
                            .map(|device| (&device.id, device))
                            .collect();
                        state.lock().unwrap().devices = devices.into_values().cloned().collect();
                    }
                })?;
            Ok::<(), Box<dyn std::error::Error>>(())
        })();
        if let Err(error) = setup {
            let _ = daemon.shutdown();
            return Err(error);
        }
        Ok(Self {
            daemon,
            fullname,
            _socket: socket,
        })
    }
}

#[tauri::command]
pub fn nearby_devices(state: tauri::State<'_, Discovery>) -> Snapshot {
    let state = state.state.lock().unwrap();
    Snapshot {
        devices: state.devices.clone(),
        unavailable: state.unavailable,
    }
}
