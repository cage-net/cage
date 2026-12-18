//! Local sing-box interoperability; blocks subsequent dials to prove the second stream comes from the prewarm pool.
use super::*;
use std::{
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

struct Server {
    child: Child,
    directory: std::path::PathBuf,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
struct Gate(AtomicBool);
impl Outbound for Gate {
    fn connect_tcp<'a>(&'a self, target: &'a Target, _: Exit) -> Connecting<'a> {
        Box::pin(async move {
            if self.0.load(Ordering::SeqCst) {
                return Err(Error::Connect(std::io::ErrorKind::ConnectionRefused.into()));
            }
            Ok(Box::new(
                TcpStream::connect((target.host.as_str(), target.port))
                    .await
                    .map_err(Error::Connect)?,
            ) as BoxStream)
        })
    }
}

#[tokio::test]
#[ignore = "requires sing-box; set CAGE_SING_BOX to its executable"]
async fn prewarmed_vless_and_vision_interoperate_with_sing_box() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for vision in [false, true] {
            let directory = std::env::temp_dir().join(format!("cage-prewarm-{}-{vision}", std::process::id()));
            std::fs::create_dir(&directory).unwrap();
            let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            std::fs::write(directory.join("cert.pem"), certificate.cert.pem()).unwrap();
            std::fs::write(directory.join("key.pem"), certificate.signing_key.serialize_pem()).unwrap();
            let vacant = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = vacant.local_addr().unwrap().port();
            drop(vacant);
            let flow = if vision { VISION } else { "" };
            let config = format!(r#"{{"log":{{"level":"error"}},"inbounds":[{{"type":"vless","listen":"127.0.0.1","listen_port":{port},"users":[{{"uuid":"00000000-0000-0000-0000-000000000007","flow":"{flow}"}}],"tls":{{"enabled":true,"certificate_path":"{}/cert.pem","key_path":"{}/key.pem"}}}}],"outbounds":[{{"type":"direct"}}]}}"#, directory.display(), directory.display());
            std::fs::write(directory.join("config.json"), config).unwrap();
            let log = std::fs::File::create(directory.join("server.log")).unwrap();
            let child = Command::new(std::env::var("CAGE_SING_BOX").unwrap_or_else(|_| "sing-box".into()))
                .arg("run").arg("-c").arg(directory.join("config.json"))
                .stdout(Stdio::from(log.try_clone().unwrap())).stderr(Stdio::from(log)).spawn().unwrap();
            let mut server = Server { child, directory };
            loop {
                assert!(server.child.try_wait().unwrap().is_none(), "sing-box exited: {}", std::fs::read_to_string(server.directory.join("server.log")).unwrap());
                if TcpStream::connect(("127.0.0.1", port)).await.is_ok() { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = Target { host: "127.0.0.1".into(), port: echo.local_addr().unwrap().port() };
            let echo = tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut stream, _) = echo.accept().await.unwrap();
                    let (mut read, mut write) = stream.split();
                    tokio::io::copy(&mut read, &mut write).await.unwrap();
                    write.shutdown().await.unwrap();
                }
            });
            let gate = Arc::new(Gate(AtomicBool::new(false)));
            let proxy = Vless::with_dialer(Config {
                server: Target { host: "127.0.0.1".into(), port },
                uuid: { let mut id = [0; 16]; id[15] = 7; id },
                flow: vision.then(|| VISION.into()),
                tls: Some(Tls { client_fingerprint: None, server_name: Some("localhost".into()), verify_name: None, skip_cert_verify: true, alpn: vec![], ech: None }),
                transport: Transport::Tcp,
            }, Some(gate.clone())).unwrap().with_prewarm(transport::prewarm::Prewarm::default()).unwrap();
            let mut cold = proxy.connect_tcp(&target, Exit::default()).await.unwrap();
            cold.write_all(b"cold").await.unwrap();
            cold.flush().await.unwrap();
            let mut bytes = [0; 4];
            cold.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"cold");
            cold.shutdown().await.unwrap();
            cold.read_to_end(&mut Vec::new()).await.unwrap();
            // Allow the background handshake to proceed, then block new dials so only the in-flight standby handshake can finish.
            tokio::time::sleep(Duration::from_millis(100)).await;
            gate.0.store(true, Ordering::SeqCst);
            let mut warm = loop {
                match proxy.connect_tcp(&target, Exit::default()).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                }
            };
            let payload: Vec<u8> = (0..65_536).map(|i| (i % 251) as u8).collect();
            let expected = payload.clone();
            let (mut read, mut write) = tokio::io::split(warm);
            let writer = tokio::spawn(async move {
                write.write_all(&payload).await.unwrap();
                write.flush().await.unwrap();
                write
            });
            let mut received = vec![0; expected.len()];
            read.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            warm = read.unsplit(writer.await.unwrap());
            warm.shutdown().await.unwrap();
            warm.read_to_end(&mut Vec::new()).await.unwrap();
            echo.await.unwrap();
        }
    }).await.unwrap();
}
