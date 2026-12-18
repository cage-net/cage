//! CONNECT-IP over HTTP/2: standard CONNECT with the `cf-connect-proto` request header specifying the protocol;
//! IP packets are written to the request stream as DATAGRAM capsules (type 0) without a Context ID.
use super::h3::{get_varint, put_varint};
use crate::stack::copy_packet;
use bytes::{Bytes, BytesMut};
use outbound::BoxStream;
use rustls::pki_types::ServerName;
use std::{future::poll_fn, io, sync::Arc};
use tokio::sync::mpsc;
use weft::packet_pool::PacketPool;

pub struct Tunnel {
    pub send: h2::SendStream<Bytes>,
    pub body: h2::RecvStream,
    pub driver: tokio::task::JoinHandle<()>,
}

/// Returns `Err(None)` on TLS handshake failure so the caller can retry without SNI.
pub async fn connect(
    stream: BoxStream,
    server_name: ServerName<'static>,
    tls: rustls::ClientConfig,
    authority: &str,
) -> Result<Tunnel, Option<io::Error>> {
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(server_name, stream)
        .await
        .map_err(|error| {
            tracing::debug!(%error, "WARP HTTP/2 TLS handshake failed");
            None
        })?;
    // When SNI is omitted the server does not negotiate ALPN; proceed as HTTP/2 in that case.
    let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    if alpn.as_deref().is_some_and(|alpn| alpn != b"h2") {
        return Err(Some(io::Error::other("server did not select HTTP/2")));
    }
    let (client, connection) = h2::client::Builder::new()
        .initial_window_size(8 << 20)
        .initial_connection_window_size(16 << 20)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(|error| Some(io::Error::other(error)))?;
    let driver = tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::debug!(%error, "WARP HTTP/2 connection ended");
        }
    });
    let request = async {
        let mut client = client.ready().await?;
        let request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(authority)
            .header("cf-connect-proto", "cf-connect-ip")
            .header("pq-enabled", "false")
            .body(())
            .unwrap();
        let (response, send) = client.send_request(request, false)?;
        Ok::<_, h2::Error>((response.await?, send))
    };
    let (response, send) = match request.await {
        Ok(result) => result,
        Err(error) => {
            driver.abort();
            return Err(Some(io::Error::other(error)));
        }
    };
    if !response.status().is_success() {
        driver.abort();
        return Err(Some(io::Error::other(format!(
            "CONNECT response status {}",
            response.status()
        ))));
    }
    Ok(Tunnel {
        send,
        body: response.into_body(),
        driver,
    })
}

/// Encapsulates outgoing IP packets as capsules, waiting on HTTP/2 flow control so the stack is backpressured by the send window.
pub async fn write(
    mut send: h2::SendStream<Bytes>,
    mut packets: mpsc::Receiver<Vec<u8>>,
    pool: Option<PacketPool>,
    wake: impl Fn(),
) {
    while let Some(packet) = packets.recv().await {
        let mut capsule = Vec::with_capacity(packet.len() + 4);
        put_varint(&mut capsule, 0);
        put_varint(&mut capsule, packet.len() as u64);
        capsule.extend_from_slice(&packet);
        if let Some(pool) = &pool {
            pool.recycle(packet);
        }
        send.reserve_capacity(capsule.len());
        while send.capacity() < capsule.len() {
            match poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(_)) => {}
                _ => return,
            }
        }
        if send.send_data(capsule.into(), false).is_err() {
            return;
        }
        wake();
    }
}

/// Extracts DATAGRAM capsules from the response stream and forwards them to the stack; ignores other capsule types.
pub async fn read(
    mut body: h2::RecvStream,
    packets: mpsc::Sender<Vec<u8>>,
    pool: Option<PacketPool>,
) {
    let mut buf = BytesMut::new();
    while let Some(Ok(chunk)) = body.data().await {
        let _ = body.flow_control().release_capacity(chunk.len());
        buf.extend_from_slice(&chunk);
        loop {
            let mut rest = &buf[..];
            let (Some(kind), Some(len)) = (get_varint(&mut rest), get_varint(&mut rest)) else {
                break;
            };
            let header = buf.len() - rest.len();
            if len > 1 << 16 {
                return;
            }
            if rest.len() < len as usize {
                break;
            }
            let capsule = buf.split_to(header + len as usize);
            if kind == 0
                && packets
                    .send(copy_packet(&capsule[header..], pool.as_ref()))
                    .await
                    .is_err()
            {
                return;
            }
        }
    }
}
