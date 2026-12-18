use super::*;
use runtime::{Action, RuntimeClient};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};

fn proxy_request(address: std::net::SocketAddr) {
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = target.local_addr().unwrap().port();
    let peer = std::thread::spawn(move || {
        let (mut socket, _) = target.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = [0; 512];
        let count = socket.read(&mut request).unwrap();
        assert!(request[..count].starts_with(b"GET / HTTP/1.1"));
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });
    let mut socket = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0; 2];
    socket.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    let [high, low] = target_port.to_be_bytes();
    socket
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, high, low])
        .unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    assert!(response.ends_with("\r\n\r\nok"), "{response}");
    peer.join().unwrap();
}

#[test]
fn embedded_host_forwards_restores_and_releases_owned_resources() {
    let directory = std::env::temp_dir().join(format!("cage-host-{}", session::instance_id()));
    let storage = Storage::in_directory(&directory);
    #[cfg(windows)]
    let endpoint = format!(r"\\.\pipe\cage-host-{}", session::instance_id());
    #[cfg(unix)]
    let endpoint = directory
        .join("control.sock")
        .to_string_lossy()
        .into_owned();
    let reserve = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reserve.local_addr().unwrap();
    drop(reserve);
    let config = serde_json::from_value(serde_json::json!({
        "inbounds":[{"name":"local", "type":"mixed", "listen":address.to_string()}],
        "rules":["MATCH,DIRECT"]
    }))
    .unwrap();
    runtime::save_state(
        &storage,
        &runtime::SavedState {
            revision: 0,
            enabled: false,
            config: Some(config),
        },
    )
    .unwrap();
    let host = Host::start(storage.clone(), endpoint.clone(), None, BuildInfo::default()).unwrap();
    let client = RuntimeClient::new(endpoint.clone());
    assert!(!client.status().unwrap().enabled);
    client
        .call(Action::Enable {
            config: None,
            expected_revision: 0,
        })
        .unwrap();
    proxy_request(address);
    // A competing host cannot take over the endpoint or disturb the running proxy.
    assert!(Host::start(storage.clone(), endpoint.clone(), None, BuildInfo::default()).is_err());
    proxy_request(address);
    drop(host);
    assert!(matches!(
        client.status(),
        Err(runtime::ClientError::NotRunning)
    ));
    let listener = TcpListener::bind(address).unwrap();
    drop(listener);
    assert!(runtime::load_state(&storage).unwrap().enabled);
    let mut host = Host::start(storage.clone(), endpoint.clone(), None, BuildInfo::default()).unwrap();
    assert!(client.status().unwrap().enabled);
    proxy_request(address);
    client
        .call(Action::Disable {
            expected_revision: client.status().unwrap().revision,
        })
        .unwrap();
    host.shutdown().unwrap();
    drop(host);
    let mut host = Host::start(storage.clone(), endpoint.clone(), None, BuildInfo::default()).unwrap();
    assert!(!client.status().unwrap().enabled);
    // A failed restore must relinquish its control address before returning an error.
    host.shutdown().unwrap();
    drop(host);
    let mut saved = runtime::load_state(&storage).unwrap();
    saved.enabled = true;
    runtime::save_state(&storage, &saved).unwrap();
    let occupied = TcpListener::bind(address).unwrap();
    assert!(Host::start(storage.clone(), endpoint.clone(), None, BuildInfo::default()).is_err());
    assert!(matches!(
        client.status(),
        Err(runtime::ClientError::NotRunning)
    ));
    drop(occupied);
    let host = Host::start(storage, endpoint, None, BuildInfo::default()).unwrap();
    proxy_request(address);
    drop(host);
    std::fs::remove_dir_all(directory).unwrap();
}
