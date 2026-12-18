use crate::backend::ProxyLogEvent;
use std::collections::{HashMap, VecDeque};
use std::ffi::{CString, c_char, c_void};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tauri::ipc::Channel;

unsafe extern "C" {
    fn log_start_client(
        name: *const c_char,
        handler: extern "C" fn(*const u8, usize, *mut c_void),
        context: *mut c_void,
    );
}

#[derive(Default)]
pub struct LogState {
    events: Mutex<VecDeque<ProxyLogEvent>>,
    subscribers: Mutex<HashMap<u64, Channel<ProxyLogEvent>>>,
    next_id: AtomicU64,
}

impl LogState {
    pub fn start() -> Arc<Self> {
        let state = Arc::new(Self::default());
        // The XPC client is process-long; retain this reference for callbacks until exit.
        let context = Arc::into_raw(state.clone()) as *mut c_void;
        match crate::macos::log_service_name().and_then(|name| CString::new(name).ok()) {
            Some(name) => unsafe { log_start_client(name.as_ptr(), receive, context) },
            None => eprintln!("Cage could not read log service name; connection logs are unavailable"),
        }
        state
    }

    pub fn subscribe(&self, channel: Channel<ProxyLogEvent>) -> Result<u64, String> {
        let mut events = self.events.lock().unwrap();
        let cutoff = now_millis().saturating_sub(5 * 60 * 1000);
        events.retain(|event| event.timestamp >= cutoff);
        for event in events.iter() {
            channel
                .send(event.clone())
                .map_err(|error| error.to_string())?;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.subscribers.lock().unwrap().insert(id, channel);
        Ok(id)
    }

    pub fn unsubscribe(&self, id: u64) {
        self.subscribers.lock().unwrap().remove(&id);
    }

    fn publish(&self, event: ProxyLogEvent) {
        let mut events = self.events.lock().unwrap();
        let cutoff = now_millis().saturating_sub(5 * 60 * 1000);
        events.retain(|item| item.timestamp >= cutoff);
        // A matching id updates an existing record in place while preserving its position.
        match events.iter_mut().find(|item| item.id == event.id) {
            Some(existing) => *existing = event.clone(),
            None => events.push_back(event.clone()),
        }
        while events.len() > 200 {
            events.pop_front();
        }
        self.subscribers
            .lock()
            .unwrap()
            .retain(|_, channel| channel.send(event.clone()).is_ok());
    }
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

extern "C" fn receive(bytes: *const u8, length: usize, context: *mut c_void) {
    if bytes.is_null() || context.is_null() || length == 0 || length > 8192 {
        return;
    }
    let payload = unsafe { std::slice::from_raw_parts(bytes, length) };
    if let Ok(event) = serde_json::from_slice::<ProxyLogEvent>(payload) {
        let state = unsafe { &*(context as *const LogState) };
        state.publish(event);
    }
}
