//! Standalone local SOCKS5 TCP/UDP relay for verifying actual hop-by-hop paths.
use outbound::Target;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};

pub async fn proxy() -> (Target, Arc<Mutex<Vec<Target>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                assert_eq!(stream.read_u8().await.unwrap(), 5);
                let count = stream.read_u8().await.unwrap();
                let mut methods = vec![0; count as usize];
                stream.read_exact(&mut methods).await.unwrap();
                stream.write_all(&[5, 0]).await.unwrap();
                let mut header = [0; 4];
                stream.read_exact(&mut header).await.unwrap();
                let host = match header[3] {
                    1 => {
                        let mut ip = [0; 4];
                        stream.read_exact(&mut ip).await.unwrap();
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    3 => {
                        let len = stream.read_u8().await.unwrap();
                        let mut name = vec![0; len as usize];
                        stream.read_exact(&mut name).await.unwrap();
                        String::from_utf8(name).unwrap()
                    }
                    _ => panic!("unexpected address"),
                };
                let port = stream.read_u16().await.unwrap();
                if header[1] == 1 {
                    log.lock().unwrap().push(Target {
                        host: host.clone(),
                        port,
                    });
                    let mut upstream = TcpStream::connect((host.as_str(), port)).await.unwrap();
                    stream
                        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                } else {
                    assert_eq!(header[1], 3);
                    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let port = relay.local_addr().unwrap().port();
                    // Reply with an unspecified address to cover client-side server address completion.
                    let mut reply = vec![5, 0, 0, 1, 0, 0, 0, 0];
                    reply.extend_from_slice(&port.to_be_bytes());
                    stream.write_all(&reply).await.unwrap();
                    let mut client = None;
                    let mut input = vec![0; 65536];
                    let mut output = vec![0; 65536];
                    let mut control = [0];
                    loop {
                        tokio::select! {
                            received = relay.recv_from(&mut input) => {
                                let (len, source) = received.unwrap();
                                client = Some(source);
                                assert_eq!(&input[..4], &[0,0,0,1]);
                                let target = SocketAddr::new(std::net::Ipv4Addr::new(input[4],input[5],input[6],input[7]).into(), u16::from_be_bytes([input[8],input[9]]));
                                log.lock().unwrap().push(Target { host: target.ip().to_string(), port: target.port() });
                                remote.send_to(&input[10..len], target).await.unwrap();
                            }
                            received = remote.recv_from(&mut output) => {
                                let (len, source) = received.unwrap();
                                let std::net::IpAddr::V4(ip) = source.ip() else { panic!() };
                                let mut reply = vec![0,0,0,1];
                                reply.extend_from_slice(&ip.octets());
                                reply.extend_from_slice(&source.port().to_be_bytes());
                                reply.extend_from_slice(&output[..len]);
                                relay.send_to(&reply, client.unwrap()).await.unwrap();
                            }
                            _ = stream.read(&mut control) => return,
                        }
                    }
                }
            });
        }
    });
    (
        Target {
            host: address.ip().to_string(),
            port: address.port(),
        },
        seen,
    )
}
