//! Runtime logging for the background daemon. Configured independently of proxy settings, rotated by size, and written without blocking forwarding tasks.
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};
use tracing_appender::non_blocking::{ErrorCounter, WorkerGuard};
use tracing_subscriber::{
    Layer, filter::LevelFilter, layer::SubscriberExt, reload, util::SubscriberInitExt,
};

const FILE_BYTES: u64 = 5 * 1024 * 1024;
const FILE_COUNT: usize = 4;
const READ_BYTES: u64 = 256 * 1024;

pub use runtime_api::logging::LogLevel;

fn level_filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Off => LevelFilter::OFF,
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub level: LogLevel,
    pub max_bytes: u64,
    pub dropped_lines: usize,
    pub write_error: Option<String>,
}

struct Logging {
    directory: PathBuf,
    level: Mutex<LogLevel>,
    filter: reload::Handle<LevelFilter, tracing_subscriber::Registry>,
    dropped: ErrorCounter,
    writer: Arc<Mutex<RollingWriter>>,
    // Keep the writer thread alive so the process-wide subscriber can be reused across service restarts.
    _guard: WorkerGuard,
}

static LOGGING: OnceLock<Logging> = OnceLock::new();

pub fn init(state_directory: &Path) -> Result<(), String> {
    init_inner(state_directory, true)
}

/// The desktop app already owns the `log` logger; register only the proxy runtime's `tracing` subscriber.
pub fn init_with_existing_logger(state_directory: &Path) -> Result<(), String> {
    init_inner(state_directory, false)
}

/// Creates a composable file logging layer for callers that install their own `tracing_subscriber` registry (such as `cage daemon`).
pub fn layer(
    state_directory: &Path,
) -> Result<Box<dyn Layer<tracing_subscriber::Registry> + Send + Sync>, String> {
    if LOGGING.get().is_some() {
        return Err("Runtime logging is already initialized".to_string());
    }
    let directory = state_directory.join("logs");
    fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    let settings = state_directory.join("logging.json");
    let level = match fs::read(&settings) {
        Ok(bytes) => serde_json::from_slice::<LogLevel>(&bytes).map_err(|e| e.to_string())?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => LogLevel::default(),
        Err(e) => return Err(e.to_string()),
    };
    let shared = Arc::new(Mutex::new(
        RollingWriter::new(directory.clone(), FILE_BYTES, FILE_COUNT).map_err(|e| e.to_string())?,
    ));
    let (writer, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .buffered_lines_limit(1024)
        .lossy(true)
        .finish(SharedWriter(shared.clone()));
    let dropped = writer.error_counter();
    let (filter, handle) = reload::Layer::new(level_filter(level));
    let file_layer = tracing_subscriber::fmt::layer()
        .json()
        .with_ansi(false)
        .with_writer(writer)
        .with_filter(filter);
    LOGGING
        .set(Logging {
            directory,
            level: Mutex::new(level),
            filter: handle,
            dropped,
            writer: shared,
            _guard: guard,
        })
        .map_err(|_| "Runtime logging is already initialized".to_string())?;
    Ok(Box::new(file_layer))
}

fn init_inner(state_directory: &Path, install_log_bridge: bool) -> Result<(), String> {
    if LOGGING.get().is_some() {
        return Ok(());
    }
    let subscriber = tracing_subscriber::registry().with(layer(state_directory)?);
    if install_log_bridge {
        subscriber.try_init().map_err(|e| e.to_string())?;
    } else {
        tracing::subscriber::set_global_default(subscriber).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn active() -> Result<&'static Logging, String> {
    LOGGING
        .get()
        .ok_or_else(|| "Current background service does not support runtime logs; update the background service".into())
}

pub fn settings(level: Option<LogLevel>) -> Result<Settings, String> {
    let logging = active()?;
    let mut current = logging.level.lock().unwrap();
    if let Some(level) = level {
        let path = logging.directory.parent().unwrap().join("logging.json");
        let temporary = path.with_extension("tmp");
        let mut file = private_file(&temporary, true).map_err(|e| e.to_string())?;
        file.write_all(&serde_json::to_vec(&level).unwrap())
            .map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        fs::rename(&temporary, &path).map_err(|e| e.to_string())?;
        logging
            .filter
            .reload(level_filter(level))
            .map_err(|e| e.to_string())?;
        *current = level;
    }
    let writer = logging.writer.lock().unwrap();
    Ok(Settings {
        level: *current,
        max_bytes: FILE_BYTES * FILE_COUNT as u64,
        dropped_lines: logging.dropped.dropped_lines() + writer.oversized,
        write_error: writer.last_error.clone(),
    })
}

/// Reads up to the latest 256 KiB across rotated files using independent file descriptors from the writer.
pub fn read() -> Result<String, String> {
    let logging = active()?;
    // Blocks only the background log writer thread to avoid duplicating or skipping files during rotation.
    let _writer = logging.writer.lock().unwrap();
    let mut remaining = READ_BYTES;
    let mut chunks = Vec::new();
    for index in 0..FILE_COUNT {
        let path = log_path(&logging.directory, index);
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.to_string()),
        };
        let length = file.metadata().map_err(|e| e.to_string())?.len();
        let count = length.min(remaining);
        file.seek(SeekFrom::Start(length - count))
            .map_err(|e| e.to_string())?;
        let mut bytes = Vec::new();
        file.take(count)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if length > count {
            // Skip the truncated leading line and avoid splitting a UTF-8 character.
            if let Some(end) = bytes.iter().position(|&b| b == b'\n') {
                bytes.drain(..=end);
            } else {
                bytes.clear();
            }
        }
        chunks.push(bytes);
        remaining -= count;
        if remaining == 0 {
            break;
        }
    }
    chunks.reverse();
    Ok(String::from_utf8_lossy(&chunks.concat()).into_owned())
}

fn log_path(directory: &Path, index: usize) -> PathBuf {
    directory.join(if index == 0 {
        "runtime.log".into()
    } else {
        format!("runtime.{index}.log")
    })
}

fn private_file(path: &Path, truncate: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .create(true)
        .write(true)
        .truncate(truncate)
        .append(!truncate);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

struct RollingWriter {
    directory: PathBuf,
    file: Option<File>,
    bytes: u64,
    limit: u64,
    count: usize,
    oversized: usize,
    last_error: Option<String>,
}

struct SharedWriter(Arc<Mutex<RollingWriter>>);

impl Write for SharedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut writer = self.0.lock().unwrap();
        let result = writer.write(bytes);
        match &result {
            Err(error) => writer.last_error = Some(error.to_string()),
            Ok(_) => writer.last_error = None,
        }
        result
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.lock().unwrap().flush()
    }
}

impl RollingWriter {
    fn new(directory: PathBuf, limit: u64, count: usize) -> io::Result<Self> {
        let file = private_file(&log_path(&directory, 0), false)?;
        let bytes = file.metadata()?.len();
        let mut writer = Self {
            directory,
            file: Some(file),
            bytes,
            limit,
            count,
            oversized: 0,
            last_error: None,
        };
        if bytes > limit {
            writer.rotate()?;
        }
        Ok(writer)
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.take();
        let oldest = log_path(&self.directory, self.count - 1);
        match fs::remove_file(oldest) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        for index in (1..self.count).rev() {
            match fs::rename(
                log_path(&self.directory, index - 1),
                log_path(&self.directory, index),
            ) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        self.file = Some(private_file(&log_path(&self.directory, 0), true)?);
        self.bytes = 0;
        Ok(())
    }
}

impl Write for RollingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Single records are also bounded by the file size limit; drop oversized entries to stay within the disk budget.
        if bytes.len() as u64 > self.limit {
            self.oversized += 1;
            return Ok(bytes.len());
        }
        if self.file.is_none() || self.bytes + bytes.len() as u64 > self.limit {
            self.rotate()?;
        }
        if let Err(error) = self.file.as_mut().unwrap().write_all(bytes) {
            self.bytes = self.file.as_ref().unwrap().metadata()?.len();
            return Err(error);
        }
        self.bytes += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(file) => file.flush(),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_is_bounded_across_restarts() {
        let directory = std::env::temp_dir().join(format!(
            "cage-logging-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir_all(&directory).unwrap();
        for _ in 0..3 {
            let mut writer = RollingWriter::new(directory.clone(), 32, 4).unwrap();
            for _ in 0..100 {
                writer.write_all(b"0123456789\n").unwrap();
            }
            writer.write_all(&[b'x'; 33]).unwrap();
        }
        let files: Vec<_> = fs::read_dir(&directory)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(files.len(), 4);
        assert!(
            files
                .iter()
                .all(|file| file.metadata().unwrap().len() <= 32)
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn default_error_filter_can_be_reloaded() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        struct Count(Arc<AtomicUsize>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Count {
            fn on_event(
                &self,
                _: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let count = Arc::new(AtomicUsize::new(0));
        let (filter, handle) = reload::Layer::new(level_filter(LogLevel::default()));
        let subscriber = tracing_subscriber::registry()
            .with(filter)
            .with(Count(count.clone()));
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("hidden");
            tracing::warn!("hidden");
            tracing::error!("visible");
            assert_eq!(count.load(Ordering::Relaxed), 1);
            handle.reload(LevelFilter::DEBUG).unwrap();
            tracing::debug!("visible");
            assert_eq!(count.load(Ordering::Relaxed), 2);
        });
    }
}
