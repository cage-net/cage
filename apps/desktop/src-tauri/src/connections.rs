//! Aggregates local runtime instances and platform providers, routing control requests back to the owning instance.
use session::{
    ConnectionSnapshot,
    management::{ConnectionHub, ConnectionProvider, split_connection_id},
};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Reuses the previous sample within this interval. Menu bar/tray, log push, and the main window
/// each poll roughly once per second, so this coalesces them into a single backend query while staying under 1s to avoid duplicate reads by any single caller.
const REUSE: Duration = Duration::from_millis(900);

struct Sample {
    time: Instant,
    snapshot: ConnectionSnapshot,
    available: bool,
    /// Whether the sample includes the connection list; summary-only samples cannot satisfy a full read.
    full: bool,
}

#[derive(Default)]
struct State {
    hub: ConnectionHub,
    runtime: Option<runtime::RuntimeClient>,
    providers: Vec<Arc<dyn ConnectionProvider>>,
    last: Option<Sample>,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| {
        #[allow(unused_mut)]
        let mut state = State::default();
        #[cfg(target_os = "macos")]
        state.providers.push(Arc::new(crate::macos::Connections));
        Mutex::new(state)
    })
}

/// Pins sampling to the same endpoint controlled by the UI so a later-started service does not hijack sampling.
pub fn set_runtime_client(client: runtime::RuntimeClient) {
    let mut state = state().lock().unwrap();
    if state.runtime.as_ref().is_none_or(|current| current.endpoint != client.endpoint) {
        state.runtime = Some(client);
        state.last = None;
    }
}

pub fn clear_runtime_client() {
    let mut state = state().lock().unwrap();
    state.runtime = None;
    state.last = None;
}

/// Returns the aggregated snapshot and whether a platform provider delivered valid data.
pub fn sample() -> (ConnectionSnapshot, bool) {
    read(true)
}

/// Like [`sample`], but returns only statistics and rates without listing connections.
pub fn summary() -> (ConnectionSnapshot, bool) {
    read(false)
}

fn read(full: bool) -> (ConnectionSnapshot, bool) {
    let mut state = state().lock().unwrap();
    if let Some(last) = &state.last
        && last.time.elapsed() < REUSE
        && (last.full || !full)
    {
        return (last.snapshot.clone(), last.available);
    }
    let platform_count = state.providers.len();
    let mut providers = state.providers.clone();
    if let Some(client) = state.runtime.clone().or_else(|| runtime::RuntimeClient::discover().ok()) {
        providers.push(Arc::new(client));
    }
    let mut platform_available = false;
    let external = providers
        .iter()
        .enumerate()
        .filter_map(|(index, provider)| {
            let snapshot = if full {
                provider.snapshot()
            } else {
                provider.summary()
            }
            .ok()?;
            platform_available |= cfg!(target_os = "windows") || index < platform_count;
            Some((provider.name().to_owned(), snapshot))
        })
        .collect();
    #[cfg(windows)]
    let snapshot = state.hub.snapshot_with_directories(
        &crate::windows_vpn::management_directories(),
        external,
        full,
    );
    #[cfg(not(windows))]
    let snapshot = state.hub.snapshot(external, full);
    state.last = Some(Sample {
        time: Instant::now(),
        snapshot: snapshot.clone(),
        available: platform_available,
        full,
    });
    (snapshot, platform_available)
}

pub fn rates(instance_id: String, id: String) -> Result<Option<Vec<session::RateSample>>, String> {
    let id = if id.contains('/') {
        let (owner, local_id) = split_connection_id(&id)?;
        if owner != instance_id {
            return Err(crate::l10n::text("common.invalidConnectionId"));
        }
        local_id
    } else {
        id.parse()
            .map_err(|_| crate::l10n::text("common.invalidConnectionId"))?
    };
    #[cfg(target_os = "macos")]
    if let Ok(Some(series)) = crate::macos::connection_rates(id, instance_id.clone()) {
        return Ok(Some(series));
    }
    let client = state().lock().unwrap().runtime.clone();
    if let Some(client) = client.or_else(|| runtime::RuntimeClient::discover().ok()) {
        let response = client.call(runtime::Action::ConnectionRates { id, instance_id })
            .map_err(|error| error.to_string())?;
        return decode_rates(response);
    }
    Ok(None)
}

pub fn decode_rates(response: runtime::Response) -> Result<Option<Vec<session::RateSample>>, String> {
    let answer = response
        .answer
        .ok_or_else(|| crate::l10n::text("runtime.noConnectionRates"))?;
    serde_json::from_str(&answer).map_err(|_| crate::l10n::text("runtime.invalidConnectionRates"))
}

fn providers() -> Vec<Arc<dyn ConnectionProvider>> {
    let state = state().lock().unwrap();
    let mut providers = state.providers.clone();
    if let Some(client) = state.runtime.clone().or_else(|| runtime::RuntimeClient::discover().ok()) {
        providers.push(Arc::new(client));
    }
    providers
}

/// Invalidates the cached sample after closing connections so the next read reflects the change.
fn refreshed<T>(result: T) -> T {
    state().lock().unwrap().last = None;
    result
}

pub fn close(id: &str) -> Result<(), String> {
    refreshed(disconnect(id))
}

pub fn close_all() -> Result<(), String> {
    refreshed(disconnect_all())
}

fn disconnect(id: &str) -> Result<(), String> {
    let (instance, local) = split_connection_id(id)?;
    for provider in providers() {
        let Ok(snapshot) = provider.snapshot() else {
            continue;
        };
        if snapshot.instance_id != instance {
            continue;
        }
        let connection = snapshot
            .active
            .iter()
            .find(|item| item.id == local.to_string())
            .ok_or_else(|| crate::l10n::text("common.connectionClosed"))?;
        if !connection.capabilities.can_close {
            return Err(crate::l10n::text("common.connectionCannotClose"));
        }
        return provider.close(local);
    }
    #[cfg(windows)]
    for directory in crate::windows_vpn::management_directories() {
        if ConnectionHub::close_in(&directory, id).is_ok() {
            return Ok(());
        }
    }
    ConnectionHub::close(id)
}

fn disconnect_all() -> Result<(), String> {
    let mut errors = Vec::new();
    for provider in providers() {
        let Ok(snapshot) = provider.snapshot() else {
            continue;
        };
        if snapshot
            .active
            .iter()
            .any(|item| item.capabilities.can_close)
            && let Err(error) = provider.close_all()
        {
            errors.push(format!("{}: {error}", provider.name()));
        }
    }
    #[cfg(windows)]
    for directory in crate::windows_vpn::management_directories() {
        if let Err(error) = ConnectionHub::close_all_in(&directory) {
            errors.push(error);
        }
    }
    if let Err(error) = ConnectionHub::close_all() {
        errors.push(error);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}
