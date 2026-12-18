//! Test server supporting VLESS, TLS, and WebSocket.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha1::{Digest, Sha1};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls;

pub const UUID: [u8; 16] = [0x42; 16];

/// Server transcript: requested targets per connection plus WebSocket upgrade `Host` and path.
#[derive(Default)]
pub struct Seen {
    pub targets: Mutex<Vec<String>>,
    /// Targets requested by connections using the UDP command.
    pub udp_targets: Mutex<Vec<String>>,
    pub udp_closed: std::sync::atomic::AtomicUsize,
    pub websocket: Mutex<Vec<(String, String)>>,
}

pub struct Options {
    pub tls: bool,
    pub websocket: bool,
}

pub async fn spawn(options: Options) -> (u16, Arc<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let acceptor = options.tls.then(acceptor);
    let recorded = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, seen) = (acceptor.clone(), recorded.clone());
            tokio::spawn(async move {
                match (acceptor, options.websocket) {
                    (None, false) => serve(tcp, &seen).await,
                    (Some(acceptor), false) => {
                        if let Ok(tls) = acceptor.accept(tcp).await {
                            serve(tls, &seen).await;
                        }
                    }
                    (None, true) => {
                        if let Some(app) = accept_websocket(tcp, &seen).await {
                            serve(app, &seen).await;
                        }
                    }
                    (Some(acceptor), true) => {
                        if let Ok(tls) = acceptor.accept(tcp).await
                            && let Some(app) = accept_websocket(tls, &seen).await
                        {
                            serve(app, &seen).await;
                        }
                    }
                }
            });
        }
    });
    (port, seen)
}

fn acceptor() -> TlsAcceptor {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key.into())
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

/// Parse the request, verify UUID, send the response header, then echo data (or datagram frames for UDP). Closes immediately on UUID mismatch.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, seen: &Seen) {
    let mut head = [0u8; 18];
    if stream.read_exact(&mut head).await.is_err() {
        return;
    }
    let addons = usize::from(head[17]);
    let mut skipped = vec![0u8; addons];
    let mut command = [0u8; 4];
    if stream.read_exact(&mut skipped).await.is_err()
        || stream.read_exact(&mut command).await.is_err()
    {
        return;
    }
    let port = u16::from_be_bytes([command[1], command[2]]);
    let host = match command[3] {
        1 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await.unwrap();
            std::net::Ipv4Addr::from(octets).to_string()
        }
        2 => {
            let length = stream.read_u8().await.unwrap();
            let mut name = vec![0u8; usize::from(length)];
            stream.read_exact(&mut name).await.unwrap();
            String::from_utf8(name).unwrap()
        }
        other => panic!("unexpected address type {other}"),
    };
    if head[0] != 0 || head[1..17] != UUID || !matches!(command[0], 1 | 2) {
        return;
    }
    let udp = command[0] == 2;
    let record = if udp {
        &seen.udp_targets
    } else {
        &seen.targets
    };
    record.lock().unwrap().push(format!("{host}:{port}"));
    // Response header: version 0, addons length 0.
    stream.write_all(&[0, 0]).await.unwrap();
    if udp {
        while let Ok(length) = stream.read_u16().await {
            let mut payload = vec![0u8; usize::from(length)];
            if stream.read_exact(&mut payload).await.is_err() {
                break;
            }
            let mut frame = length.to_be_bytes().to_vec();
            frame.extend_from_slice(&payload);
            if stream.write_all(&frame).await.is_err() {
                break;
            }
        }
        seen.udp_closed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _ = stream.shutdown().await;
        return;
    }
    let mut buffer = [0u8; 4096];
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                if stream.write_all(&buffer[..count]).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = stream.shutdown().await;
}

fn server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x80 | opcode];
    match payload.len() {
        length if length < 126 => frame.push(length as u8),
        length => {
            frame.push(126);
            frame.extend_from_slice(&(length as u16).to_be_bytes());
        }
    }
    frame.extend_from_slice(payload);
    frame
}

/// Complete the WebSocket upgrade and bridge frame payloads to the returned byte stream.
async fn accept_websocket<S>(mut net: S, seen: &Seen) -> Option<DuplexStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut request = Vec::new();
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        let mut chunk = [0u8; 1024];
        let count = net.read(&mut chunk).await.ok()?;
        if count == 0 {
            return None;
        }
        request.extend_from_slice(&chunk[..count]);
    }
    let text = String::from_utf8(request).ok()?;
    let path = text.lines().next()?.split_whitespace().nth(1)?.to_owned();
    let header = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::to_owned)
    };
    seen.websocket
        .lock()
        .unwrap()
        .push((header("Host: ")?, path));
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        STANDARD.encode(Sha1::digest(
            format!(
                "{}258EAFA5-E914-47DA-95CA-C5AB0DC85B11",
                header("Sec-WebSocket-Key: ")?
            )
            .as_bytes()
        ))
    );
    net.write_all(response.as_bytes()).await.ok()?;

    let (application, pipe) = duplex(64 * 1024);
    let (mut net_read, mut net_write) = tokio::io::split(net);
    let (mut pipe_read, mut pipe_write) = tokio::io::split(pipe);
    tokio::spawn(async move {
        while let Some((opcode, data)) = read_client_frame(&mut net_read).await {
            match opcode {
                0x0 | 0x2 => {
                    if pipe_write.write_all(&data).await.is_err() {
                        break;
                    }
                }
                0x8 => break,
                0x9 | 0xA => {}
                _ => break,
            }
        }
        let _ = pipe_write.shutdown().await;
    });
    tokio::spawn(async move {
        let mut chunk = [0u8; 8192];
        loop {
            match pipe_read.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    if net_write
                        .write_all(&server_frame(0x2, &chunk[..count]))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
        let _ = net_write
            .write_all(&server_frame(0x8, &1000u16.to_be_bytes()))
            .await;
        let _ = net_write.shutdown().await;
    });
    Some(application)
}

/// Independent test peer reading masked client frames without reusing the parser under test.
async fn read_client_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Option<(u8, Vec<u8>)> {
    let mut head = [0; 2];
    stream.read_exact(&mut head).await.ok()?;
    assert_ne!(head[1] & 0x80, 0, "client frames must be masked");
    let length = match head[1] & 0x7f {
        126 => u64::from(stream.read_u16().await.ok()?),
        127 => stream.read_u64().await.ok()?,
        length => u64::from(length),
    };
    assert!(length <= 16 * 1024 * 1024);
    let mut mask = [0; 4];
    stream.read_exact(&mut mask).await.ok()?;
    let mut data = vec![0; length as usize];
    stream.read_exact(&mut data).await.ok()?;
    for (index, byte) in data.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    Some((head[0] & 0x0f, data))
}
