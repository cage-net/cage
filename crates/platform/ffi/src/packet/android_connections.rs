use super::Callback;
use flow::{ApplicationIdentity, Transport};
use packet_relay::PacketMetadata;
use session::{ConnectionItem, SessionManager};
use std::{
    collections::{HashMap, HashSet},
    ffi::{CString, c_void},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(super) type OwnerLookup =
    extern "C" fn(*mut c_void, i32, *const u8, u16, *const u8, u16, usize, *mut u8, usize) -> i32;

#[derive(Clone, Copy)]
pub(super) struct Lookup {
    context: *mut c_void,
    callback: OwnerLookup,
}

// The JNI context stays alive until the packet runtime and its blocking worker both exit.
unsafe impl Send for Lookup {}
unsafe impl Sync for Lookup {}

impl Lookup {
    pub(super) fn new(output: &Callback, callback: OwnerLookup) -> Self {
        Self {
            context: output.context,
            callback,
        }
    }

    fn uid(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        transport: Transport,
        package: &mut [u8],
    ) -> Option<i32> {
        let addresses = match (source.ip(), destination.ip()) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                let mut bytes = [0; 32];
                bytes[..4].copy_from_slice(&source.octets());
                bytes[16..20].copy_from_slice(&destination.octets());
                (bytes, 4)
            }
            (IpAddr::V6(source), IpAddr::V6(destination)) => {
                let mut bytes = [0; 32];
                bytes[..16].copy_from_slice(&source.octets());
                bytes[16..].copy_from_slice(&destination.octets());
                (bytes, 16)
            }
            _ => return None,
        };
        let protocol = match transport {
            Transport::Tcp => 6,
            Transport::Udp => 17,
        };
        let uid = (self.callback)(
            self.context,
            protocol,
            addresses.0.as_ptr(),
            source.port(),
            addresses.0[16..].as_ptr(),
            destination.port(),
            addresses.1,
            package.as_mut_ptr(),
            package.len(),
        );
        (uid >= 0).then_some(uid)
    }
}

#[derive(Default)]
pub(super) struct AndroidConnections {
    manager: Arc<SessionManager>,
    owners: Mutex<HashMap<u64, i32>>,
}

impl AndroidConnections {
    pub(super) fn manager(&self) -> Arc<SessionManager> {
        self.manager.clone()
    }

    pub(super) fn track(self: &Arc<Self>, lookup: Option<Lookup>) -> PacketMetadata {
        let application = lookup.map(|lookup| {
            let slots = Arc::new(tokio::sync::Semaphore::new(16));
            let lookup_package: packet_relay::ApplicationLookup =
                Arc::new(move |source, destination, transport| {
                    let slots = slots.clone();
                    Box::pin(async move {
                        let permit = slots.try_acquire_owned().ok()?;
                        let task = tokio::task::spawn_blocking(move || {
                            let _permit = permit;
                            let mut package = [0u8; 256];
                            let uid = lookup.uid(source, destination, transport, &mut package)?;
                            let size = package
                                .iter()
                                .position(|byte| *byte == 0)
                                .unwrap_or(package.len());
                            let name = std::str::from_utf8(&package[..size]).ok()?.to_owned();
                            let name = (!name.is_empty()).then_some(name);
                            Some(ApplicationIdentity {
                                bundle_id: name.clone(),
                                owner_bundle_id: name,
                                executable: None,
                                signing_id: None,
                                pid: None,
                                uid: Some(uid as u32),
                                ancestors: Vec::new(),
                            })
                        });
                        tokio::time::timeout(Duration::from_millis(100), task)
                            .await
                            .ok()?
                            .ok()?
                    })
                });
            lookup_package
        });
        let on_connection = lookup.map(|lookup| {
            // Source attribution is best effort. Never wait for Android on a forwarding task.
            let (requests, mut pending) = tokio::sync::mpsc::channel(128);
            let connections = self.clone();
            tokio::task::spawn_blocking(move || {
                while let Some((id, source, destination, transport, queued_at)) =
                    pending.blocking_recv()
                {
                    if Instant::now().duration_since(queued_at) <= Duration::from_millis(500) {
                        if let Some(uid) = lookup.uid(source, destination, transport, &mut []) {
                            connections.record_owner(id, uid);
                        }
                    }
                }
            });
            let observe: packet_relay::ConnectionObserver =
                Arc::new(move |id, source, destination, transport| {
                    let _ = requests.try_send((id, source, destination, transport, Instant::now()));
                });
            observe
        });
        PacketMetadata {
            manager: Some(self.manager.clone()),
            on_connection,
            application,
            ..Default::default()
        }
    }

    fn record_owner(&self, id: u64, uid: i32) {
        let mut owners = self.owners.lock().unwrap();
        if owners.len() >= 8192 {
            let snapshot = self.manager.snapshot();
            let retained: HashSet<u64> = snapshot
                .active
                .iter()
                .chain(&snapshot.closed)
                .filter_map(|item| item.id.parse().ok())
                .collect();
            owners.retain(|id, _| retained.contains(id));
        }
        owners.insert(id, uid);
    }

    pub(super) fn snapshot(&self) -> Result<CString, Box<dyn std::error::Error>> {
        let mut snapshot = self.manager.snapshot();
        let owners = self.owners.lock().unwrap();
        for item in snapshot.active.iter_mut().chain(snapshot.closed.iter_mut()) {
            attach_owner(item, &owners);
        }
        drop(owners);
        Ok(CString::new(serde_json::to_string(&snapshot)?)?)
    }
}

fn attach_owner(item: &mut ConnectionItem, owners: &HashMap<u64, i32>) {
    let Some(uid) = item
        .id
        .parse::<u64>()
        .ok()
        .and_then(|id| owners.get(&id).copied())
        .and_then(|uid| u32::try_from(uid).ok())
    else {
        return;
    };
    match &mut item.flow.application {
        Some(application) => {
            if application.uid.is_none() {
                application.uid = Some(uid);
            }
        }
        None => {
            item.flow.application = Some(ApplicationIdentity {
                bundle_id: None,
                executable: None,
                signing_id: None,
                pid: None,
                uid: Some(uid),
                ancestors: Vec::new(),
                owner_bundle_id: None,
            });
        }
    }
}
