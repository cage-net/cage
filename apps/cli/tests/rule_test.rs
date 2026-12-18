#![cfg(feature = "daemon")]
use std::{
    path::PathBuf,
    process::{Child, Command},
    time::{Duration, Instant},
};

struct Fixture {
    directory: PathBuf,
    daemon: Option<Child>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(child) = &mut self.daemon {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cage"))
}

#[test]
fn rule_test_cli_offline_and_daemon_use_same_result_and_reload() {
    let directory = std::env::temp_dir().join(format!("cage-rule-cli-{}", session::instance_id()));
    std::fs::create_dir_all(&directory).unwrap();
    let mut fixture = Fixture {
        directory,
        daemon: None,
    };
    let config = fixture.directory.join("config.json");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = listener.local_addr().unwrap().to_string();
    drop(listener);
    let mut configured = serde_json::json!({"rules":["DOMAIN,example.com,REJECT"],"inbounds":[{"name":"test","type":"mixed","listen":listen}]});
    std::fs::write(&config, serde_json::to_vec(&configured).unwrap()).unwrap();
    let offline = command()
        .args(["test", "rule", "example.com", "--json", "-c"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(
        offline.status.success(),
        "{}",
        String::from_utf8_lossy(&offline.stderr)
    );
    let offline: serde_json::Value = serde_json::from_slice(&offline.stdout).unwrap();
    assert_eq!(offline["source"], "file");
    assert_eq!(offline["results"][0]["matches"][0]["route"], "blocked");
    #[cfg(unix)]
    let endpoint = fixture
        .directory
        .join("control.sock")
        .to_string_lossy()
        .into_owned();
    #[cfg(windows)]
    let endpoint = format!(r"\\.\pipe\cage-rule-cli-{}", session::instance_id());
    fixture.daemon = Some(
        command()
            .args(["daemon", "--endpoint", &endpoint, "--config"])
            .arg(&config)
            .arg("--state")
            .arg(fixture.directory.join("state.json"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let client = runtime::RuntimeClient::new(endpoint.clone());
    let deadline = Instant::now() + Duration::from_secs(10);
    while client.status().is_err() {
        assert!(Instant::now() < deadline, "daemon did not start");
        assert!(
            fixture
                .daemon
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none(),
            "daemon exited early"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let status = client.status().unwrap();
    let tested = command()
        .args([
            "test",
            "rule",
            "example.com",
            "--json",
            "--endpoint",
            &endpoint,
        ])
        .output()
        .unwrap();
    assert!(
        tested.status.success(),
        "{}",
        String::from_utf8_lossy(&tested.stderr)
    );
    let tested: serde_json::Value = serde_json::from_slice(&tested.stdout).unwrap();
    assert_eq!(tested["results"], offline["results"]);
    assert_eq!(tested["revision"], status.revision);
    assert_eq!(
        tested["source"],
        if status.enabled { "running" } else { "saved" }
    );
    assert_eq!(client.status().unwrap().revision, status.revision);
    configured["rules"] = serde_json::json!(["MATCH,PASS"]);
    let enabled = client
        .call(runtime::Action::Enable {
            config: Some(serde_json::from_value(configured.clone()).unwrap()),
            expected_revision: status.revision,
        })
        .unwrap();
    let before = serde_json::to_value(
        client
            .call(runtime::Action::Snapshot)
            .unwrap()
            .snapshot
            .unwrap(),
    )
    .unwrap();
    let tested = command()
        .args([
            "test",
            "rule",
            "example.com",
            "--json",
            "--endpoint",
            &endpoint,
        ])
        .output()
        .unwrap();
    assert!(
        tested.status.success(),
        "{}",
        String::from_utf8_lossy(&tested.stderr)
    );
    let tested: serde_json::Value = serde_json::from_slice(&tested.stdout).unwrap();
    assert_eq!(tested["source"], "running");
    assert_eq!(tested["revision"], enabled.status.revision);
    assert_eq!(tested["results"][0]["matches"][0]["route"], "pass");
    let rendered = command()
        .args(["test", "rule", "example.com", "--endpoint", &endpoint])
        .output()
        .unwrap();
    assert!(rendered.status.success());
    let rendered = String::from_utf8(rendered.stdout).unwrap();
    assert!(rendered.contains("running backend"));
    assert!(rendered.contains("MATCH,PASS"));
    assert!(!rendered.contains("conditional"));
    assert_eq!(
        serde_json::to_value(
            client
                .call(runtime::Action::Snapshot)
                .unwrap()
                .snapshot
                .unwrap()
        )
        .unwrap(),
        before
    );
    configured["rules"] = serde_json::json!(["MATCH,REJECT"]);
    let applied = client
        .call(runtime::Action::Apply {
            config: serde_json::from_value(configured).unwrap(),
            expected_revision: enabled.status.revision,
        })
        .unwrap();
    let tested = command()
        .args([
            "test",
            "rule",
            "example.com",
            "--json",
            "--endpoint",
            &endpoint,
        ])
        .output()
        .unwrap();
    assert!(tested.status.success());
    let tested: serde_json::Value = serde_json::from_slice(&tested.stdout).unwrap();
    assert_eq!(tested["source"], "running");
    assert_eq!(tested["revision"], applied.status.revision);
    assert_eq!(tested["results"][0]["matches"][0]["route"], "blocked");
    // Saved configuration can still be tested after the proxy is disabled, and the command must not enable the proxy.
    client
        .call(runtime::Action::Disable {
            expected_revision: applied.status.revision,
        })
        .unwrap();
    let stopped = client.status().unwrap();
    let tested = command()
        .env("CAGE_CONTROL_ENDPOINT", &endpoint)
        .args(["test", "rule", "example.com", "--json"])
        .output()
        .unwrap();
    assert!(tested.status.success());
    let tested: serde_json::Value = serde_json::from_slice(&tested.stdout).unwrap();
    assert_eq!(tested["source"], "saved");
    let after = client.status().unwrap();
    assert!(!after.enabled);
    assert_eq!(after.revision, stopped.revision);
    client.call(runtime::Action::Shutdown).unwrap();
    assert!(fixture.daemon.as_mut().unwrap().wait().unwrap().success());
}

#[test]
fn rule_test_cli_rejects_ambiguous_options_and_unavailable_backend() {
    for args in [
        vec![
            "test",
            "rule",
            "example.com",
            "--ip",
            "192.0.2.1",
            "--resolve",
        ],
        vec![
            "test",
            "rule",
            "example.com",
            "--endpoint",
            "missing",
            "-c",
            "missing.json",
        ],
        vec!["test", "rule", "example.com", "--port", "0"],
        vec!["test", "rule", "example.com", "--protocol", "quic"],
        vec!["test", "rule", "https://example.com"],
        vec![
            "test",
            "rule",
            "example.com",
            "--endpoint",
            "unavailable-rule-test-backend",
        ],
    ] {
        assert!(
            !command().args(&args).output().unwrap().status.success(),
            "{args:?}"
        );
    }
}
