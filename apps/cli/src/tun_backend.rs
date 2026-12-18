//! `tun` command: runs configured rules and outbounds over a standalone TUN interface.
use super::*;
use flow::InboundProtocol;
use outbound::Exit;
use server::tun::Listener;

pub async fn run(args: cli::Tun) -> Result<(), String> {
    let exit = exit(&args)?;
    let name = args.name.as_str();
    let json = std::fs::read_to_string(&args.config.path)
        .map_err(|e| format!("failed to read configuration: {e}"))?;
    let config: ProxyConfig =
        serde_json::from_str(&json).map_err(|e| format!("invalid configuration format: {e}"))?;
    geo::set_data_directory(default_data_dir(&args.config.path).join("geo"));
    engine::providers::prepare_geo(&config, None).await?;
    let mut engine = Engine::new_with_default_dns(&config, engine::DefaultDns::Packet)?;
    engine.start_dns_listeners(exit)?;
    let engine = Arc::new(engine);
    let listener = Listener::create(name, name, exit, InboundProtocol::Transparent)?;
    #[cfg(target_os = "linux")]
    let listener =
        listener.with_source_mac_interfaces(&config.effective()?.source_mac_interfaces)?;
    let _management = session::management::RuntimeServer::start(
        session::SessionManager::global().clone(),
        "Cage CLI",
    )
    .map_err(|error| format!("failed to start connection management server: {error}"))?;
    #[cfg(target_os = "windows")]
    let shutdown = async {
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line).is_ok() && line.trim() == "stop" {
                let _ = stop_tx.send(());
            }
        });
        tokio::select! {
            _ = shutdown_signal() => {},
            result = stop_rx => { if result.is_err() { shutdown_signal().await; } }
        }
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    tokio::select! {
        _ = &mut shutdown => Ok(()),
        result = listener.serve(engine) => result.map_err(|e| e.to_string()),
    }
}

fn exit(args: &cli::Tun) -> Result<Exit, String> {
    #[cfg(target_os = "linux")]
    return Ok(Exit {
        mark: Some(args.bypass_mark),
        ..Exit::default()
    });
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        if args.bypass_interface == args.name {
            return Err("bypass interface cannot be the same as the TUN interface".into());
        }
        let index = outbound::interface_index(&args.bypass_interface)
            .ok_or("bypass interface not found")?;
        Ok(Exit::bound(Some(index)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(name: &str, option: &str, value: &str) -> Result<cli::Tun, String> {
        let args = [
            "cage",
            "tun",
            "-c",
            "config.json",
            "--name",
            name,
            option,
            value,
        ];
        match <cli::Cli as clap::Parser>::try_parse_from(args).map_err(|e| e.to_string())? {
            cli::Cli {
                command: cli::Command::Tun(args),
                ..
            } => Ok(args),
            _ => unreachable!(),
        }
    }

    fn options(name: &str, option: &str, value: &str) -> Result<Exit, String> {
        exit(&parse(name, option, value)?)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_requires_native_utun_names_and_existing_exit() {
        let exit = options("utun200", "--bypass-interface", "lo0").unwrap();
        assert_eq!(exit.interface_index, outbound::interface_index("lo0"));
        assert!(options("utun200", "--bypass-interface", "pxmissing0").is_err());
        for name in ["packet-test", "utun", "utun01", "utun-1", "utun4294967295"] {
            assert!(
                Listener::create("main", name, Exit::default(), InboundProtocol::Tun)
                    .err()
                    .is_some_and(|error| error.contains("must be 'utun'"))
            );
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_exit_requires_existing_separate_interface() {
        let name = "packet-test";
        assert!(options(name, "--bypass-mark", "255").is_err());
        assert!(options(name, "--bypass-interface", name).is_err());
        assert!(options(name, "--bypass-interface", "px-missing-test").is_err());
        let exit = options(name, "--bypass-interface", "Loopback Pseudo-Interface 1").unwrap();
        assert_eq!(exit.interface_index, Some(1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_exit_requires_nonzero_mark() {
        let name = "packet-test";
        assert!(options(name, "--bypass-interface", "lo").is_err());
        assert!(options(name, "--bypass-mark", "0").is_err());
        assert!(options(name, "--bypass-mark", "invalid").is_err());
        assert!(options("packet test", "--bypass-mark", "255").is_err());
        assert!(options("packet-test-name", "--bypass-mark", "255").is_err());
        let exit = options(name, "--bypass-mark", "255").unwrap();
        assert_eq!(exit.mark, Some(255));
        assert_eq!(exit.interface_index, None);
    }
}
