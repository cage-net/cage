use super::cli::LogLevel;
use std::io::IsTerminal;
use tracing_subscriber::EnvFilter;

fn filter(level: Option<LogLevel>, environment: Option<String>) -> Result<EnvFilter, String> {
    let filter = match level {
        Some(level) => {
            let dependencies = if matches!(level, LogLevel::Debug | LogLevel::Trace) {
                "warn"
            } else {
                level.as_str()
            };
            format!(
                "{dependencies},cage={0},server={0},windows_capture={0},dns={0},outbound={0},tuic={0},cage_cable={0},cage_wire={0},runtime={0},packet_relay={0}",
                level.as_str()
            )
        }
        None => environment.unwrap_or_else(|| "info".into()),
    };
    // Explicit `off` silences all logs; other levels cap noisy dependencies at warn.
    let filter = if matches!(level, Some(LogLevel::Off)) {
        "off"
    } else {
        &filter
    };
    EnvFilter::try_new(filter).map_err(|error| error.to_string())
}

pub fn init(level: Option<LogLevel>) -> Result<(), String> {
    let filter = filter(level, std::env::var("RUST_LOG").ok())?;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .with_target(true)
        .try_init()
        .map_err(|error| error.to_string())
}

#[cfg(feature = "daemon")]
pub fn init_daemon(
    level: Option<LogLevel>,
    state_directory: &std::path::Path,
    stderr: bool,
) -> Result<(), String> {
    use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};

    let file_layer = runtime::logging::layer(state_directory)?;
    if stderr {
        let stderr_filter = filter(level, std::env::var("RUST_LOG").ok())?;
        let stderr_layer = tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_ansi(std::io::stderr().is_terminal())
            .with_target(true)
            .with_filter(stderr_filter);
        tracing_subscriber::registry()
            .with(file_layer)
            .with(stderr_layer)
            .try_init()
            .map_err(|error| error.to_string())
    } else {
        tracing_subscriber::registry()
            .with(file_layer)
            .try_init()
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct Writer(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn levels_filter_real_events_and_keep_dependency_noise_out() {
        for (level, expect_debug, expect_warn) in [
            (LogLevel::Debug, true, true),
            (LogLevel::Error, false, false),
            (LogLevel::Off, false, false),
        ] {
            let bytes = Arc::new(Mutex::new(Vec::new()));
            let writer = bytes.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_env_filter(filter(Some(level), None).unwrap())
                .with_writer(move || Writer(writer.clone()))
                .with_ansi(false)
                .without_time()
                .finish();
            tracing::subscriber::with_default(subscriber, || {
                tracing::debug!(target: "cage", "project-debug");
                tracing::debug!(target: "packet_relay", "packet-debug");
                tracing::warn!(target: "quinn", "dependency-warn");
                tracing::trace!(target: "quinn", "dependency-trace");
            });
            let output = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
            assert_eq!(output.contains("project-debug"), expect_debug);
            assert_eq!(output.contains("packet-debug"), expect_debug);
            assert_eq!(output.contains("dependency-warn"), expect_warn);
            assert!(!output.contains("dependency-trace"));
        }
    }
    #[test]
    fn explicit_level_overrides_environment_and_invalid_filters_fail() {
        let value = filter(Some(LogLevel::Debug), Some("off".into()))
            .unwrap()
            .to_string();
        assert!(value.contains("cage=debug"));
        assert_eq!(
            filter(Some(LogLevel::Off), Some("trace".into()))
                .unwrap()
                .to_string(),
            "off"
        );
        assert!(filter(None, Some("[invalid".into())).is_err());
        assert!(filter(None, None).unwrap().to_string().contains("info"));
    }
}
