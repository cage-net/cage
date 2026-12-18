//! Executes rule scripts with QuickJS.
//!
//! Scripts define a global `match(flow)` function returning a boolean. [`Script`] can be shared
//! across threads: each thread creates and caches its own runtime on first call, and cleans up
//! expired entries when creating subsequent runtimes after all handles are dropped. Runtimes are
//! bounded by memory, stack depth, and execution time limits; scripts have no file, network, or
//! timer APIs.

#[cfg(feature = "quickjs")]
mod instance;

#[cfg(feature = "quickjs")]
use std::cell::RefCell;
use std::fmt;
#[cfg(feature = "quickjs")]
use std::ptr;
#[cfg(feature = "quickjs")]
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
#[cfg(feature = "quickjs")]
use std::sync::{Arc, LazyLock, Mutex, Weak};
#[cfg(feature = "quickjs")]
use std::time::{Duration, Instant};
#[cfg(not(feature = "quickjs"))]
use std::time::Duration;

use flow::{FlowDescriptor, Tags};
use geo::GeoData;

#[cfg(feature = "quickjs")]
use instance::Instance;

pub const SUPPORTED: bool = cfg!(feature = "quickjs");

/// Pause the script after this many consecutive failures.
#[cfg(feature = "quickjs")]
const PAUSE_AFTER: u32 = 20;
#[cfg(feature = "quickjs")]
const PAUSE: Duration = Duration::from_secs(60);
/// Minimum interval between failure log entries for the same script.
#[cfg(feature = "quickjs")]
const REPORT_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum memory the runtime may allocate, in bytes.
    pub memory: usize,
    /// Maximum interpreter stack size, in bytes.
    pub stack: usize,
    /// Maximum duration for loading the script.
    pub load_timeout: Duration,
    /// Maximum duration for a single `match` invocation.
    pub call_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory: 8 << 20,
            stack: 256 << 10,
            load_timeout: Duration::from_millis(100),
            call_timeout: Duration::from_millis(2),
        }
    }
}

/// Script source and the geo data it declares permission to query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub code: String,
    /// Whether `geoip` may be called.
    pub geoip: bool,
    /// Uppercase geosite categories that `geosite` may query.
    pub geosite: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Syntax error or runtime exception, including line number when available.
    Script(String),
    Timeout,
    OutOfMemory,
    MissingMatch,
    /// `match` returned a non-boolean value.
    InvalidResult(String),
    /// The `script` feature is not enabled in this build.
    Disabled,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Script(message) => f.write_str(message),
            Self::Timeout => f.write_str("execution timed out"),
            Self::OutOfMemory => f.write_str("memory limit exceeded"),
            Self::MissingMatch => f.write_str("match function is not defined"),
            Self::InvalidResult(kind) => write!(f, "match must return true or false, got {kind}"),
            Self::Disabled => f.write_str("Feature 'script' is not enabled in this build"),
        }
    }
}

impl std::error::Error for Error {}

/// Loads the script and validates syntax, `match` definition, and load duration.
pub fn check(source: &Source) -> Result<(), Error> {
    #[cfg(feature = "quickjs")]
    {
        Instance::new(source, &Limits::default()).map(drop)
    }
    #[cfg(not(feature = "quickjs"))]
    {
        let _ = source;
        Err(Error::Disabled)
    }
}

#[cfg(feature = "quickjs")]
struct Shared {
    name: String,
    source: Source,
    limits: Limits,
    failures: AtomicU32,
    /// Milliseconds elapsed since [`EPOCH`].
    paused_until: AtomicU64,
    reported_at: AtomicU64,
}

#[cfg(feature = "quickjs")]
static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

#[cfg(feature = "quickjs")]
fn now_millis() -> u64 {
    u64::try_from(EPOCH.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Handles with identical content share runtimes and failure counters, avoiding reloads across rule recompilation or engine hot reloads.
#[cfg(feature = "quickjs")]
static REGISTRY: Mutex<Vec<Weak<Shared>>> = Mutex::new(Vec::new());

#[cfg(feature = "quickjs")]
thread_local! {
    static INSTANCES: RefCell<Vec<(Weak<Shared>, Instance)>> = const { RefCell::new(Vec::new()) };
}

#[cfg(feature = "quickjs")]
#[derive(Clone)]
pub struct Script(Arc<Shared>);

#[cfg(not(feature = "quickjs"))]
#[derive(Clone)]
pub struct Script;

impl fmt::Debug for Script {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(feature = "quickjs")]
        {
            f.debug_tuple("Script").field(&self.0.name).finish()
        }
        #[cfg(not(feature = "quickjs"))]
        {
            f.debug_tuple("Script").field(&"<disabled>").finish()
        }
    }
}

#[cfg(not(feature = "quickjs"))]
impl Script {
    pub fn new(_name: &str, _source: Source) -> Self {
        Self
    }

    pub fn with_limits(_name: &str, _source: Source, _limits: Limits) -> Self {
        Self
    }

    pub fn evaluate(&self, _flow: &FlowDescriptor, _geo: Option<&GeoData>) -> Result<bool, Error> {
        Err(Error::Disabled)
    }

    pub fn evaluate_with_tags(
        &self,
        _flow: &FlowDescriptor,
        _geo: Option<&GeoData>,
        _tags: &Tags,
    ) -> Result<bool, Error> {
        Err(Error::Disabled)
    }

    pub fn evaluate_dns(
        &self,
        _domain: &str,
        _record_type: &str,
        _geo: Option<&GeoData>,
    ) -> Result<bool, Error> {
        Err(Error::Disabled)
    }

    pub fn matches(&self, _flow: &FlowDescriptor, _geo: Option<&GeoData>) -> bool {
        false
    }

    pub fn matches_with_tags(
        &self,
        _flow: &FlowDescriptor,
        _geo: Option<&GeoData>,
        _tags: &Tags,
    ) -> bool {
        false
    }

    pub fn matches_dns(&self, _domain: &str, _record_type: &str, _geo: Option<&GeoData>) -> bool {
        false
    }
}

#[cfg(feature = "quickjs")]
impl Script {
    /// Obtains a handle to the script without loading it immediately. The script should already pass [`check`].
    pub fn new(name: &str, source: Source) -> Self {
        let mut registry = REGISTRY
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        registry.retain(|weak| weak.strong_count() > 0);
        if let Some(shared) = registry
            .iter()
            .filter_map(Weak::upgrade)
            .find(|shared| shared.name == name && shared.source == source)
        {
            return Self(shared);
        }
        let script = Self::with_limits(name, source, Limits::default());
        registry.push(Arc::downgrade(&script.0));
        script
    }

    /// Creates an isolated handle with custom limits, not shared with other handles.
    pub fn with_limits(name: &str, source: Source, limits: Limits) -> Self {
        Self(Arc::new(Shared {
            name: name.to_owned(),
            source,
            limits,
            failures: AtomicU32::new(0),
            paused_until: AtomicU64::new(0),
            reported_at: AtomicU64::new(0),
        }))
    }

    /// Invokes `match` and returns the result or error without incrementing failure counters.
    pub fn evaluate(&self, flow: &FlowDescriptor, geo: Option<&GeoData>) -> Result<bool, Error> {
        self.evaluate_with_tags(flow, geo, &flow.tags)
    }

    /// Evaluates `match` with caller-supplied classification tags exposed as read-only.
    pub fn evaluate_with_tags(
        &self,
        flow: &FlowDescriptor,
        geo: Option<&GeoData>,
        tags: &Tags,
    ) -> Result<bool, Error> {
        self.with_instance(|instance| instance.call(flow, geo, tags))
    }

    /// Evaluates an inline DNS condition whose input contains only the normalized domain and query type.
    pub fn evaluate_dns(
        &self,
        domain: &str,
        record_type: &str,
        geo: Option<&GeoData>,
    ) -> Result<bool, Error> {
        self.with_instance(|instance| instance.call_dns(domain, record_type, geo))
    }

    fn with_instance(
        &self,
        call: impl FnOnce(&Instance) -> Result<bool, Error>,
    ) -> Result<bool, Error> {
        INSTANCES
            .try_with(|instances| {
                let mut instances = instances.borrow_mut();
                let key = Arc::as_ptr(&self.0);
                let index = match instances
                    .iter()
                    .position(|(weak, _)| ptr::eq(weak.as_ptr(), key))
                {
                    Some(index) => index,
                    None => {
                        let instance = Instance::new(&self.0.source, &self.0.limits)?;
                        instances.retain(|(weak, _)| weak.strong_count() > 0);
                        instances.push((Arc::downgrade(&self.0), instance));
                        instances.len() - 1
                    }
                };
                call(&instances[index].1)
            })
            .unwrap_or_else(|_| Err(Error::Script("thread is exiting".into())))
    }

    /// Returns whether the script matches. Errors are treated as non-matches and logged; repeated failures pause the script temporarily, returning false during the pause.
    pub fn matches(&self, flow: &FlowDescriptor, geo: Option<&GeoData>) -> bool {
        self.matches_with_tags(flow, geo, &flow.tags)
    }

    pub fn matches_with_tags(
        &self,
        flow: &FlowDescriptor,
        geo: Option<&GeoData>,
        tags: &Tags,
    ) -> bool {
        self.matches_result(|| self.evaluate_with_tags(flow, geo, tags))
    }

    pub fn matches_dns(&self, domain: &str, record_type: &str, geo: Option<&GeoData>) -> bool {
        self.matches_result(|| self.evaluate_dns(domain, record_type, geo))
    }

    fn matches_result(&self, evaluate: impl FnOnce() -> Result<bool, Error>) -> bool {
        let shared = &*self.0;
        let now = now_millis();
        if now < shared.paused_until.load(Ordering::Relaxed) {
            return false;
        }
        let error = match evaluate() {
            Ok(matched) => {
                shared.failures.store(0, Ordering::Relaxed);
                return matched;
            }
            Err(error) => error,
        };
        let failures = shared.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if failures >= PAUSE_AFTER {
            shared.failures.store(0, Ordering::Relaxed);
            shared
                .paused_until
                .store(now + PAUSE.as_millis() as u64, Ordering::Relaxed);
            shared.reported_at.store(now, Ordering::Relaxed);
            tracing::warn!(
                "script '{}' failed {failures} times consecutively; pausing for {}s: {error}",
                shared.name,
                PAUSE.as_secs()
            );
            return false;
        }
        let reported = shared.reported_at.load(Ordering::Relaxed);
        if (reported == 0 || now >= reported + REPORT_INTERVAL.as_millis() as u64)
            && shared
                .reported_at
                .compare_exchange(reported, now.max(1), Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!("script '{}' failed, treating as non-match: {error}", shared.name);
        }
        false
    }
}

#[cfg(all(test, not(feature = "quickjs")))]
mod disabled_tests {
    use super::*;

    #[test]
    fn disabled_script_rejects_check_cleanly() {
        let source = Source {
            code: "function match(flow) { return true; }".into(),
            geoip: false,
            geosite: Vec::new(),
        };
        assert_eq!(check(&source), Err(Error::Disabled));
    }
}
