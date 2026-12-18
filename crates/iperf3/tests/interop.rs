//! Run explicitly with `cargo test -p iperf3 --test interop -- --ignored`.
//! Requires the official iperf3 executable; no public servers are used.
use iperf3::{Direction, Options};
use std::{
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::net::{TcpListener, TcpStream};
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
async fn server() -> (Server, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let child = Command::new("iperf3")
        .args(["-s", "-B", "127.0.0.1", "-p", &port.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("install official iperf3");
    let server = Server(child);
    tokio::time::sleep(Duration::from_millis(200)).await;
    (server, port)
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires official iperf3"]
async fn official_tcp_upload_download_and_parallel() {
    let (_server, port) = server().await;
    for direction in [
        Direction::Upload,
        Direction::Download,
        Direction::Bidirectional,
    ] {
        for streams in [1, 3] {
            let mut updates = 0;
            let report = iperf3::run(
                Options {
                    direction,
                    streams,
                    duration_secs: 1,
                },
                Duration::from_secs(3),
                || TcpStream::connect(("127.0.0.1", port)),
                |_| updates += 1,
            )
            .await
            .unwrap_or_else(|e| panic!("{direction:?} streams={streams}: {e}"));
            assert_eq!(report.upload.is_some(), direction != Direction::Download);
            assert_eq!(report.download.is_some(), direction != Direction::Upload);
            for transfer in report.upload.iter().chain(&report.download) {
                assert!(transfer.bytes > 0);
                assert!(transfer.peer_bytes.unwrap() > 0);
                assert!(transfer.peer_bits_per_second.unwrap() > 0.);
                assert_eq!(
                    transfer.intervals.iter().map(|s| s.bytes).sum::<u64>(),
                    transfer.bytes
                );
                assert!(
                    (transfer.intervals.last().unwrap().end_secs - report.elapsed_secs).abs()
                        < 0.001
                );
            }
            assert!(updates >= 3);
            assert!((1.0..1.5).contains(&report.elapsed_secs));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires official iperf3"]
async fn cancellation_releases_server_for_next_test() {
    let (_server, port) = server().await;
    let run = iperf3::run(
        Options::default(),
        Duration::from_secs(3),
        || TcpStream::connect(("127.0.0.1", port)),
        |_| {},
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(600), run)
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let report = iperf3::run(
        Options {
            duration_secs: 1,
            ..Options::default()
        },
        Duration::from_secs(3),
        || TcpStream::connect(("127.0.0.1", port)),
        |_| {},
    )
    .await
    .unwrap();
    assert!(report.download.unwrap().bytes > 0);
}
