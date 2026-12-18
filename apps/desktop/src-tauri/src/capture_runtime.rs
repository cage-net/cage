//! Runs configured inbounds on the local host and enables system traffic diversion once listeners are ready.
use crate::{
    capture_platform::{self, Changes},
    capture_settings::{self, Mode, Settings},
};
use engine::{InboundConfig, InboundKind, LiveEngine, ProxyConfig};
use std::{
    net::{Ipv4Addr, TcpListener},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

pub fn serve(
    settings: &Settings,
    config: ProxyConfig,
    live: LiveEngine,
    stop: Arc<AtomicBool>,
    ready: runtime::Ready,
    proxy_journal: &Path,
) -> Result<(), String> {
    let mut config = config.effective()?.into_owned();
    let legacy_inbound = config
        .capture
        .as_ref()
        .and_then(|capture| capture.get("inbound"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    config.inbounds.retain(|inbound| {
        inbound.kind != InboundKind::Transparent || Some(&inbound.name) != legacy_inbound.as_ref()
    });
    let choices = capture_settings::choices(&config)?;
    let mut options = server::InboundOptions::default();

    let action = match settings.mode {
        Some(Mode::SystemProxy) => {
            let address = if let Some(endpoint) = choices.system_proxy(&settings.system_proxy) {
                endpoint.connect_address()
            } else {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                    .map_err(|error| {
                        crate::l10n::format(
                            "capture.inboundOpenFailed",
                            &[("detail", &error.to_string())],
                        )
                    })?;
                listener
                    .set_nonblocking(true)
                    .map_err(|error| error.to_string())?;
                let address = listener.local_addr().map_err(|error| error.to_string())?;
                let name = unused_name(&config, "system-proxy");
                config.inbounds.push(make_inbound(serde_json::json!({
                    "name": name, "type": "mixed", "listen": address,
                }))?);
                options.listener = Some((address, listener));
                address
            };
            SystemAction::Proxy(address)
        }
        Some(Mode::Tun) => {
            if !cfg!(feature = "tun") {
                return Err(engine::feature_disabled("tun"));
            }
            live.snapshot().engine.validate_packet_rules()?;
            let index = if let Some(name) = choices.tun(&settings.tun) {
                config
                    .inbounds
                    .iter()
                    .position(|inbound| inbound.name == name)
                    .unwrap()
            } else {
                let name = unused_name(&config, "tun");
                let interface = unused_interface(&config)?;
                let mut value = serde_json::json!({"name":name,"type":"tun","interfaceName":interface,"bypass":{"type":"interface"}});
                #[cfg(target_os = "linux")]
                {
                    value["bypassMark"] = 0x43414745u32.into();
                }
                #[cfg(not(target_os = "linux"))]
                {
                    value["bypassInterface"] = capture_platform::default_exit()?.device.into();
                }
                let index = config.inbounds.len();
                config.inbounds.push(make_inbound(value)?);
                index
            };
            let selected = &config.inbounds[index];
            if settings.tun.configure_routes {
                #[cfg(target_os = "linux")]
                {
                    options.exit = Some(outbound::Exit {
                        mark: selected.bypass_mark,
                        ..Default::default()
                    });
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let index = selected
                        .bypass_interface
                        .as_deref()
                        .and_then(outbound::interface_index)
                        .ok_or_else(|| crate::l10n::text("capture.egressInterfaceMissing"))?;
                    options.exit = Some(outbound::Exit::bound(Some(index)));
                }
            }
            SystemAction::Routes(
                selected
                    .interface_name
                    .clone()
                    .ok_or_else(|| crate::l10n::text("capture.tunInterfaceMissing"))?,
            )
        }
        _ => return Err(crate::l10n::text("common.invalidCaptureMode")),
    };

    let worker_stop = Arc::new(AtomicBool::new(false));
    let (started, startup) = std::sync::mpsc::sync_channel(1);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    let mut worker = runtime.spawn(server::serve_managed(
        config.clone(),
        live,
        worker_stop.clone(),
        started,
        options,
    ));

    let result = (|| {
        loop {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            match startup.recv_timeout(Duration::from_millis(25)) {
                Ok(()) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(crate::l10n::text("capture.inboundStartFailed"));
                }
            }
        }
        if stop.load(Ordering::Acquire) || worker.is_finished() {
            return Err(crate::l10n::text("capture.inboundStopped"));
        }
        let mut changes = match action {
            SystemAction::Proxy(address) => {
                capture_platform::recover_system_proxy(proxy_journal)?;
                capture_platform::system_proxy(
                    address,
                    &settings.system_proxy.exclude,
                    proxy_journal,
                )?
            }
            SystemAction::Routes(ref interface) => {
                capture_platform::tun_routes(interface, &settings.tun, &config)?
            }
        };
        finish(&stop, &mut changes, ready, || worker.is_finished())
    })();
    worker_stop.store(true, Ordering::Release);
    let worker_result = runtime
        .block_on(&mut worker)
        .map_err(|error| error.to_string())?;
    match (result, worker_result) {
        (Ok(()), result) | (Err(_), result @ Err(_)) => result,
        (Err(error), Ok(())) => Err(error),
    }
}

fn finish(
    stop: &AtomicBool,
    changes: &mut Changes,
    ready: runtime::Ready,
    worker_finished: impl Fn() -> bool,
) -> Result<(), String> {
    ready.send(()).map_err(|error| error.to_string())?;
    while !stop.load(Ordering::Acquire) && !worker_finished() {
        std::thread::sleep(Duration::from_millis(25));
    }
    changes.restore()
}

enum SystemAction {
    Proxy(std::net::SocketAddr),
    Routes(String),
}

fn make_inbound(value: serde_json::Value) -> Result<InboundConfig, String> {
    serde_json::from_value(value).map_err(|error| error.to_string())
}

fn unused_name(config: &ProxyConfig, base: &str) -> String {
    (0..)
        .map(|index| {
            if index == 0 {
                base.to_owned()
            } else {
                format!("{base}-{index}")
            }
        })
        .find(|name| !config.inbounds.iter().any(|inbound| inbound.name == *name))
        .unwrap()
}

fn unused_interface(config: &ProxyConfig) -> Result<String, String> {
    (0..256)
        .map(|index| {
            if cfg!(target_os = "macos") {
                format!("utun{}", index + 16)
            } else {
                format!("cage{index}")
            }
        })
        .find(|name| {
            outbound::interface_index(name).is_none()
                && !config.inbounds.iter().any(|inbound| {
                    inbound
                        .interface_name
                        .as_ref()
                        .is_some_and(|interface| name.eq_ignore_ascii_case(interface))
                })
        })
        .ok_or_else(|| crate::l10n::text("capture.noTunName"))
}
