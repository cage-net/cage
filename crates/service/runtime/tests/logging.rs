use runtime::logging::{self, LogLevel};
use std::{
    fs,
    process::Command,
    time::{Duration, Instant},
};

#[test]
fn persistent_runtime_logs() {
    const CHILD_DIRECTORY: &str = "CAGE_LOG_TEST_DIRECTORY";
    if let Some(directory) = std::env::var_os(CHILD_DIRECTORY) {
        // Simulate the desktop app's `log` logger already being registered; runtime logging must not take it over.
        struct DesktopLogger;
        impl log::Log for DesktopLogger {
            fn enabled(&self, _: &log::Metadata<'_>) -> bool {
                true
            }
            fn log(&self, _: &log::Record<'_>) {}
            fn flush(&self) {}
        }
        static LOGGER: DesktopLogger = DesktopLogger;
        log::set_logger(&LOGGER).unwrap();
        logging::init_with_existing_logger(std::path::Path::new(&directory)).unwrap();
        assert_eq!(logging::settings(None).unwrap().level, LogLevel::Debug);
        tracing::error!("after-restart");
        wait_for("after-restart");
        return;
    }
    let directory =
        std::env::temp_dir().join(format!("cage-log-integration-{}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    logging::init(&directory).unwrap();
    assert_eq!(logging::settings(None).unwrap().level, LogLevel::Error);
    tracing::warn!("hidden-warning");
    tracing::error!("saved-error");
    wait_for("saved-error");
    assert!(!logging::read().unwrap().contains("hidden-warning"));
    logging::settings(Some(LogLevel::Debug)).unwrap();
    tracing::debug!("saved-debug");
    wait_for("saved-debug");
    assert!(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "persistent_runtime_logs", "--nocapture"])
            .env(CHILD_DIRECTORY, &directory)
            .status()
            .unwrap()
            .success()
    );
    let content = logging::read().unwrap();
    assert!(content.contains("saved-error"));
    assert!(content.contains("saved-debug"));
    assert!(content.contains("after-restart"));
    let controller =
        runtime::Controller::new(directory.clone(), std::sync::Arc::new(|_, _, _, _| Ok(())))
            .unwrap();
    let request = runtime::Request {
        protocol_version: runtime::PROTOCOL_VERSION,
        request_id: "read-logs".into(),
        action: runtime::Action::ReadLogs,
    };
    let response = controller.handle(request);
    assert!(response.error.is_none());
    assert!(response.answer.unwrap().contains("after-restart"));
    let response = controller.handle(runtime::Request {
        protocol_version: runtime::PROTOCOL_VERSION,
        request_id: "set-level".into(),
        action: runtime::Action::LogSettings {
            level: Some(LogLevel::Error),
        },
    });
    assert!(response.error.is_none());
    assert!(!response.status.enabled);
    assert_eq!(response.status.revision, 0);
    let settings: logging::Settings = serde_json::from_str(&response.answer.unwrap()).unwrap();
    assert_eq!(settings.level, LogLevel::Error);
    logging::settings(Some(LogLevel::Off)).unwrap();
    tracing::error!("hidden-after-off");
    std::thread::sleep(Duration::from_millis(100));
    assert!(!logging::read().unwrap().contains("hidden-after-off"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(directory.join("logs/runtime.log"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    drop(controller);
    fs::remove_dir_all(directory).unwrap();
}

fn wait_for(message: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !logging::read().unwrap().contains(message) {
        assert!(Instant::now() < deadline, "missing log: {message}");
        std::thread::sleep(Duration::from_millis(10));
    }
}
