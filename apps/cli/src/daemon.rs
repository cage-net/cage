use super::*;
use runtime::Storage;
use runtime_api::{Action, RuntimeClient, service_endpoint};
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

/// Startup options for the background daemon, written to the service definition by the installer or passed manually when starting the daemon.
#[derive(Clone)]
pub struct Options {
    pub storage: Storage,
    pub endpoint: String,
    pub allowed_sid: Option<String>,
    pub parent_stdio: bool,
    pub fallback_backend: engine::BackendKind,
}

/// Default paths for the system service: on Linux, configuration lives under `/etc` and state under `/var/lib`; on Windows, both live in the same directory.
fn default_storage() -> Storage {
    #[cfg(windows)]
    {
        Storage::in_directory(
            &std::path::PathBuf::from(
                std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()),
            )
            .join("Cage"),
        )
    }
    #[cfg(not(windows))]
    {
        Storage {
            config: "/etc/cage/config.json".into(),
            state: "/var/lib/cage/state.json".into(),
        }
    }
}

impl From<cli::Daemon> for Options {
    fn from(args: cli::Daemon) -> Self {
        let defaults = default_storage();
        Self {
            storage: Storage {
                config: args.config.unwrap_or(defaults.config),
                state: args.state.unwrap_or(defaults.state),
            },
            endpoint: args.endpoint.unwrap_or_else(service_endpoint),
            #[cfg(windows)]
            allowed_sid: args.allowed_sid,
            #[cfg(not(windows))]
            allowed_sid: None,
            parent_stdio: args.parent_stdio,
            fallback_backend: proxy_host::default_backend(),
        }
    }
}

pub fn state_directory(args: &cli::Daemon) -> std::path::PathBuf {
    let state = args
        .state
        .clone()
        .unwrap_or_else(|| default_storage().state);
    state.parent().unwrap_or(Path::new(".")).to_path_buf()
}

pub async fn daemon_command(args: cli::Daemon) -> Result<(), String> {
    if args.preflight {
        let storage = Options::from(args).storage;
        return blocking(move || preflight(&storage)).await;
    }
    #[cfg(windows)]
    let service = args.service;
    let options = Options::from(args);
    #[cfg(windows)]
    if service {
        return blocking(move || crate::service::run(options)).await;
    }
    blocking(move || daemon(options, Arc::new(AtomicBool::new(false)), notify_ready)).await
}

// The current daemon still owns the listeners, driver and state files. Do not
// create a Controller here: it can persist changes and start background jobs.
fn preflight(storage: &Storage) -> Result<(), String> {
    let directory = storage.state.parent().unwrap_or(Path::new("."));
    geo::set_data_directory(directory.join("geo"));
    let saved = storage.load_with_providers()?;
    if let Some(config) = saved.config {
        let effective = config.effective()?;
        let backend = cli::resolve_backend_kind(effective.backend.as_deref())?;
        // Disabled services resolve capture settings but do not start an engine.
        if saved.enabled {
            validate_engine(&effective, backend)?;
        }
    } else if saved.enabled {
        return Err("No proxy configuration is saved yet.".into());
    }
    println!(r#"{{"valid":true}}"#);
    Ok(())
}

pub async fn ctl_command(args: cli::Ctl) -> Result<(), String> {
    blocking(move || control(args)).await
}

/// Both the daemon and control interface are blocking calls; offload them from the async runtime.
async fn blocking(
    task: impl FnOnce() -> Result<(), String> + Send + 'static,
) -> Result<(), String> {
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|e| e.to_string())?
}

fn control(args: cli::Ctl) -> Result<(), String> {
    use cli::CtlAction;
    let explicit_endpoint = args.endpoint.clone();
    let client = RuntimeClient::resolve(args.endpoint).map_err(|e| e.to_string())?;
    let call = |action: Action| {
        client.call(action).map_err(|error| {
            if let Some(endpoint) = explicit_endpoint.as_deref().map(str::trim) {
                format!("failed to connect to control endpoint '{endpoint}': {error}")
            } else {
                error.to_string()
            }
        })
    };
    let config = |path: &Path| -> Result<ProxyConfig, String> {
        serde_json::from_slice(
            &std::fs::read(path).map_err(|e| format!("failed to read configuration: {e}"))?,
        )
        .map_err(|e| format!("invalid configuration format: {e}"))
    };
    // Include current revision on mutating operations to avoid clobbering concurrent updates.
    let revision = || call(Action::Status).map(|reply| reply.status.revision);
    let action = match args.action {
        CtlAction::SetManagementPassword => {
            let password =
                rpassword::prompt_password("Management password: ").map_err(|e| e.to_string())?;
            let confirmation = rpassword::prompt_password("Confirm management password: ")
                .map_err(|e| e.to_string())?;
            if password != confirmation {
                return Err("management passwords do not match".into());
            }
            call(Action::SetManagementPassword { password })?;
            println!("Management password updated.");
            return Ok(());
        }
        CtlAction::Acme(cli::CtlAcme::Status) => Action::Acme {
            request: serde_json::json!({ "operation": "status" }),
        },
        CtlAction::Acme(cli::CtlAcme::Renew { id }) => Action::Acme {
            request: serde_json::json!({ "operation": "renew", "id": id }),
        },
        CtlAction::Mitm { request } => Action::TlsCapture {
            request: serde_json::from_str(&request).map_err(|e| e.to_string())?,
        },
        CtlAction::ApplicationUsage { request } => Action::ApplicationUsage {
            request: serde_json::from_str(&request).map_err(|e| e.to_string())?,
        },
        CtlAction::RuleUsage { request } => Action::RuleUsage {
            request: serde_json::from_str(&request).map_err(|e| e.to_string())?,
        },
        CtlAction::DnsQuality { query, reset } => {
            if reset {
                Action::ResetDnsQuality
            } else {
                Action::DnsQuality {
                    query: serde_json::from_str(&query).map_err(|e| e.to_string())?,
                }
            }
        }
        CtlAction::DnsRecords { request } => Action::DnsRecords {
            request: serde_json::from_str(&request).map_err(|e| e.to_string())?,
        },
        CtlAction::History { request } => Action::History {
            request: serde_json::from_str(&request).map_err(|e| e.to_string())?,
        },
        CtlAction::Status => Action::Status,
        CtlAction::Start { config: path } => Action::Enable {
            config: path.as_deref().map(config).transpose()?,
            expected_revision: revision()?,
        },
        CtlAction::Apply(path) => Action::Apply {
            config: config(&path.path)?,
            expected_revision: revision()?,
        },
        CtlAction::Validate(path) => Action::Validate {
            config: config(&path.path)?,
        },
        CtlAction::Stop => Action::Disable {
            expected_revision: revision()?,
        },
        CtlAction::Shutdown => Action::Shutdown,
    };
    println!(
        "{}",
        serde_json::to_string(&call(action)?).map_err(|e| e.to_string())?
    );
    Ok(())
}

pub fn daemon(
    options: Options,
    stop: Arc<AtomicBool>,
    ready: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let features = crate::cli::build_features()
        .into_iter()
        .map(String::from)
        .collect();
    let mut host = proxy_host::Host::start_with_backend(
        options.storage,
        options.endpoint,
        options.allowed_sid,
        proxy_host::BuildInfo {
            features,
            allocator: allocator::ALLOCATOR.into(),
        },
        options.fallback_backend,
    )?;
    let controller = host.controller.clone();
    ready()?;
    if options.parent_stdio {
        let controller = controller.clone();
        std::thread::spawn(move || {
            use std::io::Read;
            let mut buffer = [0; 16];
            loop {
                match std::io::stdin().read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    _ => {}
                }
            }
            controller.shutdown.store(true, Ordering::Release);
        });
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let failure = runtime.block_on(async {
        tokio::select! {
            _ = shutdown_signal() => None,
            _ = runtime::wait_stop(&stop) => None,
            _ = runtime::wait_stop(&controller.shutdown) => None,
            error = async {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if let Some(error) = host.failure() { return error; }
                }
            } => Some(error),
        }
    });
    // The shutdown flag only stops the control listener; background resources must still be cleaned up explicitly.
    let cleanup = host.shutdown().err();
    failure.or(cleanup).map_or(Ok(()), Err)
}

fn notify_ready() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    if let Some(path) = std::env::var_os("NOTIFY_SOCKET") {
        use std::os::{
            linux::net::SocketAddrExt,
            unix::{
                ffi::OsStrExt,
                net::{SocketAddr, UnixDatagram},
            },
        };
        let bytes = path.as_bytes();
        let address = if bytes.first() == Some(&b'@') {
            SocketAddr::from_abstract_name(&bytes[1..])
        } else {
            SocketAddr::from_pathname(path)
        }
        .map_err(|e| e.to_string())?;
        UnixDatagram::unbound()
            .and_then(|socket| socket.send_to_addr(b"READY=1", &address))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
