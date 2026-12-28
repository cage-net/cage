use allocator as _;

#[cfg(all(windows, feature = "serve", feature = "netfilter"))]
use engine::LiveEngine;
#[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
use engine::Engine;
#[cfg(any(
    feature = "serve",
    feature = "daemon",
    feature = "acme",
    feature = "tun"
))]
use engine::ProxyConfig;
#[cfg(any(feature = "serve", feature = "daemon"))]
use flow::Transport;
#[cfg(any(
    feature = "serve",
    feature = "daemon",
    feature = "agent",
    all(
        any(target_os = "linux", target_os = "windows", target_os = "macos"),
        feature = "tun"
    )
))]
use std::sync::Arc;
#[cfg(any(feature = "serve", feature = "agent"))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(feature = "daemon", feature = "agent"))]
use std::time::Duration;

#[cfg(feature = "probe")]
mod probe;
#[cfg(feature = "bench")]
mod benchmark;
mod cli;
#[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
mod connections;
#[cfg(feature = "daemon")]
mod daemon;
mod logging;
#[cfg(any(feature = "serve", feature = "daemon"))]
mod test_cmd;
#[cfg(any(feature = "serve", feature = "daemon"))]
mod rule_test;
#[cfg(all(windows, feature = "daemon"))]
mod service;

#[cfg(all(
    any(target_os = "linux", target_os = "windows", target_os = "macos"),
    feature = "tun"
))]
mod tun_backend;

#[tokio::main]
async fn main() {
    let args = <cli::Cli as clap::Parser>::parse();
    // Connection logs from the in-process proxy interfere with benchmark output and measurements.
    #[cfg(feature = "bench")]
    let log_level = args
        .log_level
        .or(matches!(args.command, cli::Command::Bench(_)).then_some(cli::LogLevel::Off));
    #[cfg(not(feature = "bench"))]
    let log_level = args.log_level;
    #[cfg(feature = "daemon")]
    let init_logging = if let cli::Command::Daemon(ref daemon_args) = args.command
        && !daemon_args.preflight
    {
        let state_dir = daemon::state_directory(daemon_args);
        #[cfg(windows)]
        let stderr = !daemon_args.service;
        #[cfg(not(windows))]
        let stderr = true;
        logging::init_daemon(log_level, &state_dir, stderr)
    } else {
        logging::init(log_level)
    };
    #[cfg(not(feature = "daemon"))]
    let init_logging = logging::init(log_level);
    if let Err(error) = init_logging {
        eprintln!("failed to initialize logging: {error}");
        std::process::exit(1);
    }
    #[cfg(target_os = "linux")]
    raise_open_files_limit();
    if let Err(error) = run(args.command).await {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

/// Default soft limits under systemd and similar environments are often 1024. In gateway mode,
/// each UDP session consumes both reply and outbound sockets, so a few hundred sessions can
/// exhaust the limit and block new TCP connections and UDP sessions. Raise the soft limit to
/// the hard limit, capped at the typical kernel `nr_open` ceiling when unlimited.
#[cfg(target_os = "linux")]
fn raise_open_files_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, exclusively owned `rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }
    let target = limit.rlim_max.min(1 << 20);
    if limit.rlim_cur >= target {
        return;
    }
    let current = limit.rlim_cur;
    limit.rlim_cur = target;
    // SAFETY: Same as above.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
        tracing::warn!(
            current,
            error = %std::io::Error::last_os_error(),
            "failed to raise open-files limit"
        );
    }
}

async fn run(command: cli::Command) -> Result<(), String> {
    use cli::Command;
    match command {
        #[cfg(feature = "serve")]
        Command::Serve(args) => serve(args).await,
        #[cfg(feature = "agent")]
        Command::Agent(args) => agent(args).await,
        #[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
        Command::Config(cli::ConfigCommand::Validate { config, json }) => {
            validate_config(&config.path, json)
        }
        #[cfg(feature = "acme")]
        Command::Acme(cli::Acme::Prepare {
            config,
            certificate,
            eab_file,
            data_dir,
        }) => prepare_acme(config, certificate, eab_file, data_dir).await,
        #[cfg(feature = "serve")]
        Command::UserUsage { data_dir, user_id } => {
            let usage =
                session::traffic::read(&data_dir, user_id.as_deref()).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&usage).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        #[cfg(feature = "probe")]
        Command::Probe(command) => probe::run(command).await,
        #[cfg(all(
            any(target_os = "linux", target_os = "windows", target_os = "macos"),
            feature = "tun"
        ))]
        Command::Tun(args) => tun_backend::run(args).await,
        #[cfg(any(feature = "serve", feature = "daemon"))]
        Command::Lookup { config, name, kind } => {
            lookup(&config.path, &name, kind.as_deref()).await
        }
        #[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
        Command::Connections(args) => connections::run(args).await,
        #[cfg(any(feature = "serve", feature = "daemon"))]
        Command::Test(command) => test_cmd::run(command).await,
        #[cfg(feature = "daemon")]
        Command::Daemon(args) => daemon::daemon_command(args).await,
        #[cfg(feature = "daemon")]
        Command::Ctl(args) => daemon::ctl_command(args).await,
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        Command::Linux(cli::Linux::Recover) => linux_capture::recover(),
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        Command::Linux(cli::Linux::Guard) => linux_capture::run_guard(),
        #[cfg(feature = "bench")]
        Command::Bench(args) => std::thread::spawn(move || benchmark::run(args))
            .join()
            .map_err(|_| "benchmark terminated unexpectedly".to_string())?,
        Command::Version { json } => {
            let features = cli::build_features();
            #[cfg(feature = "daemon")]
            let protocol_version = Some(runtime_api::PROTOCOL_VERSION);
            #[cfg(not(feature = "daemon"))]
            let protocol_version: Option<u32> = None;
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "coreBuild": engine::CORE_BUILD,
                        "target": engine::BUILD_TARGET,
                        "allocator": allocator::ALLOCATOR,
                        "protocolVersion": protocol_version,
                        "features": features,
                    })
                );
            } else {
                println!("cage {}", env!("CARGO_PKG_VERSION"));
                println!(
                    "Core build: {} ({})",
                    engine::CORE_BUILD,
                    engine::BUILD_TARGET
                );
                println!("Allocator: {}", allocator::ALLOCATOR);
                if let Some(protocol) = protocol_version {
                    println!("Protocol version: {protocol}");
                }
                println!(
                    "Features: {}",
                    if features.is_empty() {
                        "none".into()
                    } else {
                        features.join(", ")
                    }
                );
            }
            Ok(())
        }
    }
}

#[cfg(feature = "agent")]
async fn agent(args: cli::Agent) -> Result<(), String> {
    let url = args.control_url.trim();
    if url.is_empty() {
        return Err("set CAGE_CONTROL_URL or pass --control-url".into());
    }
    let token = args.node_token.trim();
    if token.is_empty() {
        return Err("set CAGE_NODE_TOKEN or pass --node-token".into());
    }
    server::agent::run(
        url,
        token,
        &args.data_dir,
        Duration::from_secs(args.poll_secs),
        Duration::from_secs(args.report_secs),
        stop_on_signal(),
    )
    .await
}

#[cfg(any(feature = "serve", feature = "daemon", feature = "tun", feature = "acme"))]
fn default_data_dir(config_path: &std::path::Path) -> std::path::PathBuf {
    match config_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("data"),
        _ => std::path::PathBuf::from("data"),
    }
}

#[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
fn validate_engine(effective: &ProxyConfig, backend: engine::BackendKind) -> Result<(), String> {
    #[cfg_attr(not(any(target_os = "linux", windows)), allow(unused_variables))]
    let engine = Engine::from_effective_config(effective)?;
    effective.application_filter.validate_backend(backend)?;
    #[cfg(target_os = "linux")]
    if backend == engine::BackendKind::Linux {
        let capture = effective
            .capture
            .as_ref()
            .ok_or("Linux capture requires a `capture` section in the configuration")?;
        if !capture.is_object() {
            return Err("invalid capture scope: `capture.ebpf` must be a JSON object".into());
        }
        if engine.bypass_cidr().len() > 64 {
            return Err("Linux native bypass supports at most 64 CIDR entries".into());
        }
    }
    #[cfg(windows)]
    if backend == engine::BackendKind::Netfilter {
        engine.netfilter_process_rules()?;
    }
    Ok(())
}

#[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
fn validate_config(path: &std::path::Path, json: bool) -> Result<(), String> {
    geo::set_data_directory(default_data_dir(path).join("geo"));
    let check = || -> Result<serde_json::Value, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|error| format!("failed to read configuration: {error}"))?;
        let config: ProxyConfig = serde_json::from_str(&raw)
            .map_err(|error| format!("invalid configuration format: {error}"))?;
        let effective = config.effective()?;
        let backend = cli::resolve_backend_kind(effective.backend.as_deref())?;
        validate_engine(&effective, backend)?;
        Ok(serde_json::json!({
            "valid": true,
            "path": path.display().to_string(),
            "platform": std::env::consts::OS,
            "backend": backend.as_str(),
            "inbounds": effective.inbounds.len(),
            "proxies": effective.proxies.len(),
            "endpoints": effective.endpoints.len(),
            "proxyGroups": effective.proxy_groups.len(),
            "rules": effective.rules.len(),
        }))
    };
    match check() {
        Ok(summary) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&summary).map_err(|error| error.to_string())?
                );
            } else {
                println!(
                    "Configuration valid: {} (platform: {}, backend: {}, inbounds: {}, proxies: {}, endpoints: {}, groups: {}, rules: {})",
                    path.display(),
                    summary["platform"].as_str().unwrap_or(""),
                    summary["backend"].as_str().unwrap_or(""),
                    summary["inbounds"],
                    summary["proxies"],
                    summary["endpoints"],
                    summary["proxyGroups"],
                    summary["rules"],
                );
            }
            Ok(())
        }
        Err(error) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "valid": false,
                        "path": path.display().to_string(),
                        "error": error,
                    }))
                    .map_err(|serialize_error| serialize_error.to_string())?
                );
            }
            Err(error)
        }
    }
}

#[cfg(feature = "acme")]
async fn prepare_acme(
    config_path: cli::ConfigArg,
    certificate: String,
    eab_file: Option<std::path::PathBuf>,
    data_dir: Option<std::path::PathBuf>,
) -> Result<(), String> {
    let json = std::fs::read_to_string(&config_path.path)
        .map_err(|error| format!("failed to read configuration: {error}"))?;
    let config: ProxyConfig = serde_json::from_str(&json)
        .map_err(|error| format!("invalid configuration format: {error}"))?;
    let config = config.effective()?;
    let configured = config
        .server_certificates()
        .find(|(id, _)| {
            id.strip_prefix("certs:") == Some(certificate.as_str()) || id == &certificate
        })
        .and_then(|(_, cert)| cert.acme.as_ref())
        .ok_or_else(|| format!("certificate '{certificate}' does not configure ACME"))?;
    let order = engine::resolve_inbound_acme(&certificate, configured, config.acme.as_ref())?;
    if order.challenge != engine::EffectiveChallenge::DnsPersist01 {
        return Err(format!(
            "certificate '{certificate}' must use DNS-PERSIST-01"
        ));
    }
    let eab = match eab_file {
        Some(path) => {
            let bytes = std::fs::read(path)
                .map_err(|error| format!("failed to read EAB credentials: {error}"))?;
            Some(
                serde_json::from_slice::<engine::AcmeEab>(&bytes)
                    .map_err(|_| "EAB credentials file must contain `kid` and `hmacKey`")?,
            )
        }
        None => order.eab,
    };
    let data_dir = data_dir.unwrap_or_else(|| default_data_dir(&config_path.path));
    acme::set_data_dir(Some(data_dir));
    let storage = acme::resolve_storage_dir(order.storage.as_deref());
    let hosts = order
        .hosts
        .iter()
        .map(|host| acme::HostId::parse(host))
        .collect::<Result<Vec<_>, _>>()?;
    let client = acme::AcmeClient::new(acme::ClientOptions {
        account_ref: order.account_ref,
        directory_url: order.directory,
        email: order.email,
        eab: eab.map(|creds| acme::EabCredentials {
            kid: creds.kid,
            hmac_key: creds.hmac_key,
        }),
        profile: order.profile,
        challenge_kind: acme::ChallengeKind::DnsPersist01,
        exit: outbound::Exit::default(),
    })?;
    for record in client.prepare_dns_persist(&storage, &hosts).await? {
        println!("{record}");
    }
    Ok(())
}

#[cfg(feature = "serve")]
async fn serve(args: cli::Serve) -> Result<(), String> {
    use cli::Capture;
    let path = &args.config;
    let json = std::fs::read_to_string(path)
        .map_err(|error| format!("failed to read configuration: {error}"))?;
    let config: ProxyConfig = serde_json::from_str(&json)
        .map_err(|error| format!("invalid configuration format: {error}"))?;
    let data_dir = args
        .data_dir
        .clone()
        .unwrap_or_else(|| default_data_dir(path));
    geo::set_data_directory(data_dir.join("geo"));
    engine::providers::prepare_geo(&config, None).await?;
    let config = config.effective()?.into_owned();
    let capture = Capture::resolve(config.backend.as_deref())?;
    let user_ledger = session::traffic::LocalLedger::start(&data_dir, args.traffic_multiplier)
        .map_err(|e| format!("failed to load user traffic ledger: {e}"))?;
    engine::set_data_dir(Some(data_dir.clone()));
    #[cfg(feature = "acme")]
    acme::set_data_dir(Some(data_dir));
    tracing::info!(backend = ?capture, config = %path.display(), "starting foreground proxy");
    tracing::debug!(
        inbounds = config.inbounds.len(),
        proxies = config.proxies.len(),
        endpoints = config.endpoints.len(),
        rules = config.rules.len(),
        "configuration loaded"
    );
    let result = match capture {
        Capture::Listeners => {
            #[cfg(windows)]
            if args.app.is_some() {
                return Err("--app is only supported with Windows capture".into());
            }
            server::serve(config, None, None, stop_on_signal(), None).await
        }
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        Capture::Linux => {
            let capture = config
                .capture
                .clone()
                .ok_or("Linux capture requires a `capture` section in the configuration")?;
            server::serve(config, Some(&capture), None, stop_on_signal(), None).await
        }
        #[cfg(all(windows, feature = "netfilter"))]
        Capture::Netfilter => serve_windows(config, args.app).await,
    };
    engine::release_memory_devices().await;
    user_ledger
        .finish()
        .map_err(|e| format!("failed to save user traffic ledger: {e}"))?;
    result
}

/// Foreground Windows capture; stops when `stop` is read from stdin or on a termination signal.
#[cfg(all(windows, feature = "serve", feature = "netfilter"))]
async fn serve_windows(
    config: ProxyConfig,
    application: Option<std::path::PathBuf>,
) -> Result<(), String> {
    let stop = stop_on_signal();
    let input_stop = stop.clone();
    std::thread::spawn(move || {
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_ok() && line.trim() == "stop" {
            input_stop.store(true, std::sync::atomic::Ordering::Release);
        }
    });
    let live = LiveEngine::new(
        Arc::new(Engine::new_with_default_dns(
            &config,
            engine::DefaultDns::Transparent,
        )?),
        0,
    );
    let _management = session::management::RuntimeServer::start(
        session::SessionManager::global().clone(),
        "Cage CLI",
    )
    .map_err(|error| format!("failed to start connection management server: {error}"))?;
    let backend_config = config.clone();
    let backend_live = live.clone();
    let backend_stop = stop.clone();
    server::serve_with_capture(config, live, stop, None, move |ready| {
        windows_capture::netfilter::serve_live_scoped(
            backend_config,
            backend_live,
            application.as_deref(),
            backend_stop,
            ready,
        )
    })
    .await
}

#[cfg(any(feature = "serve", feature = "daemon"))]
async fn lookup(path: &std::path::Path, name: &str, kind: Option<&str>) -> Result<(), String> {
    let json = std::fs::read_to_string(path)
        .map_err(|error| format!("failed to read configuration: {error}"))?;
    let config: ProxyConfig = serde_json::from_str(&json)
        .map_err(|error| format!("invalid configuration format: {error}"))?;
    let engine = Engine::new(&config)?;
    let service = engine.dns().ok_or("DNS is not enabled in configuration")?;
    let request = dns::lookup::request(name, kind)?;
    let context = dns::QueryContext {
        transport: Transport::Tcp,
        exit: config.dns_exit()?,
    };
    engine.activate_network_settings();
    let response = service
        .exchange_diagnostic(context, &request)
        .await
        .map_err(|error| format!("DNS lookup failed: {error}"))?;
    print!(
        "{}",
        dns::lookup::render(&response).map_err(|error| format!("invalid DNS response: {error}"))?
    );
    Ok(())
}

#[cfg(any(
    feature = "serve",
    feature = "daemon",
    feature = "agent",
    feature = "probe",
    all(
        any(target_os = "linux", target_os = "windows", target_os = "macos"),
        feature = "tun"
    )
))]
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("failed to register SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Sets the stop flag on a termination signal so inbounds and capture can clean up and return.
#[cfg(any(feature = "serve", feature = "agent"))]
fn stop_on_signal() -> Arc<AtomicBool> {
    let stop = Arc::new(AtomicBool::new(false));
    let signal_stop = stop.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        signal_stop.store(true, Ordering::Release);
    });
    stop
}
