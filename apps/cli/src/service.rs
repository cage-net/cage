//! SCM only manages process lifecycle; proxy enable/disable is handled by the runtime protocol.
use crate::daemon::{Options, daemon};
use std::{
    ffi::OsString,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

const NAME: &str = "Cage";
static OPTIONS: OnceLock<Options> = OnceLock::new();
define_windows_service!(ffi_service_main, service_main);

pub fn run(options: Options) -> Result<(), String> {
    OPTIONS
        .set(options)
        .map_err(|_| "background service is already initialized")?;
    service_dispatcher::start(NAME, ffi_service_main).map_err(|e| e.to_string())
}

fn status(state: ServiceState, code: ServiceExitCode) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: code,
        checkpoint: if matches!(
            state,
            ServiceState::StartPending | ServiceState::StopPending
        ) {
            1
        } else {
            0
        },
        wait_hint: if matches!(
            state,
            ServiceState::StartPending | ServiceState::StopPending
        ) {
            Duration::from_secs(30)
        } else {
            Duration::ZERO
        },
        process_id: None,
    }
}

fn service_main(_: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    let handle = match service_control_handler::register(NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            stopping.store(true, Ordering::Release);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) {
        Ok(handle) => handle,
        Err(_) => return,
    };
    let _ = handle.set_service_status(status(
        ServiceState::StartPending,
        ServiceExitCode::Win32(0),
    ));
    let result = daemon(OPTIONS.get().unwrap().clone(), stop, || {
        handle
            .set_service_status(status(ServiceState::Running, ServiceExitCode::Win32(0)))
            .map_err(|e| e.to_string())
    });
    if let Err(error) = &result {
        tracing::warn!("{error}");
    }
    let _ = handle.set_service_status(status(
        ServiceState::Stopped,
        if result.is_ok() {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(1)
        },
    ));
}
