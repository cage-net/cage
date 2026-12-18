#![cfg(all(unix, feature = "serve"))]
use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
struct Fixture {
    directory: PathBuf,
    child: Option<Child>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cage"))
}
fn stop(fixture: &mut Fixture) {
    let child = fixture.child.as_mut().unwrap();
    unsafe {
        assert_eq!(libc::kill(child.id() as i32, libc::SIGTERM), 0);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "service did not exit cleanly");
        std::thread::sleep(Duration::from_millis(10));
    }
    fixture.child.take();
}
fn usage(fixture: &Fixture) -> serde_json::Value {
    let output = command()
        .arg("user-usage")
        .arg("--data-dir")
        .arg(&fixture.directory)
        .args(["--user-id", "alice"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
#[test]
fn local_traffic_survives_restart_and_multiplier_change() {
    let mut fixture = Fixture {
        directory: std::env::temp_dir().join(format!("cage-user-cli-{}", session::instance_id())),
        child: None,
    };
    std::fs::create_dir_all(&fixture.directory).unwrap();
    for (factor, expected_rx, expected_tx, expected_bill) in [("1.25", 3, 7, 13), ("2", 6, 14, 33)]
    {
        let reserve = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = reserve.local_addr().unwrap();
        drop(reserve);
        let config = fixture.directory.join("config.json");
        std::fs::write(&config, serde_json::to_vec(&serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"local","type":"vless","listen":listen,"users":[{"id":"alice","uuid":"11111111-1111-1111-1111-111111111111"}]}]})).unwrap()).unwrap();
        fixture.child = Some(
            command()
                .args([
                    "serve",
                    "--traffic-multiplier",
                    factor,
                    "-c",
                ])
                .arg(&config)
                .arg("--data-dir")
                .arg(&fixture.directory)
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut client = loop {
            if let Ok(client) = TcpStream::connect(listen) {
                break client;
            }
            assert!(
                fixture
                    .child
                    .as_mut()
                    .unwrap()
                    .try_wait()
                    .unwrap()
                    .is_none(),
                "service exited prematurely"
            );
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        };
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = target.local_addr().unwrap().port();
        let echo = std::thread::spawn(move || {
            let (mut stream, _) = target.accept().unwrap();
            let mut data = [0; 3];
            stream.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"req");
            stream.write_all(b"reply!!").unwrap();
        });
        let mut header = vec![0];
        header.extend_from_slice(&[0x11; 16]);
        header.extend_from_slice(&[0, 1]);
        header.extend_from_slice(&port.to_be_bytes());
        header.extend_from_slice(&[1, 127, 0, 0, 1]);
        client.write_all(&header).unwrap();
        client.write_all(b"req").unwrap();
        let mut reply = [0; 9];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..2], &[0, 0]);
        assert_eq!(&reply[2..], b"reply!!");
        let _ = client.shutdown(Shutdown::Both);
        drop(client);
        echo.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            let rows = usage(&fixture);
            if rows[0]["billedBytes"] == expected_bill {
                break;
            }
            assert!(Instant::now() < deadline, "running ledger was not published periodically");
            std::thread::sleep(Duration::from_millis(50));
        }
        stop(&mut fixture);
        let rows = usage(&fixture);
        assert_eq!(rows[0]["rxBytes"], expected_rx);
        assert_eq!(rows[0]["txBytes"], expected_tx);
        assert_eq!(rows[0]["billedBytes"], expected_bill);
    }
}
