//! Shared TCP dialing and stream forwarding after inbound adaptation completes.
use crate::Connection;
use outbound::{BoxStream, Connected, Exit, Outbound, Target};
use std::{future::Future, io, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite};

pub const RELAY_BUFFER: usize = outbound::relay::DEFAULT_BUFFER;

#[derive(Debug)]
pub enum ConnectError {
    Timeout,
    Outbound(outbound::Error),
}

/// All inbounds share the same stage timing; cancellation, target fallback, and error presentation are handled by callers.
pub async fn connect_tcp(
    conn: &Connection,
    outbound: &dyn Outbound,
    target: &Target,
    exit: Exit,
    timeout: Duration,
) -> Result<Connected<BoxStream>, ConnectError> {
    connect_tcp_with_initial(conn, outbound, target, exit, &[], timeout).await
}

/// Submits already-buffered initial uplink data during connect; framing boundaries are determined by the outbound protocol.
pub async fn connect_tcp_with_initial(
    conn: &Connection,
    outbound: &dyn Outbound,
    target: &Target,
    exit: Exit,
    initial_upload: &[u8],
    timeout: Duration,
) -> Result<Connected<BoxStream>, ConnectError> {
    connect_tcp_with_policy(conn,outbound,target,exit,initial_upload,timeout,outbound::confirmation::Policy::ConfirmBeforeSuccess).await
}

/// The caller owns the relay and must await remote confirmation before reporting success.
pub async fn connect_tcp_pending_with_initial(
    conn:&Connection,outbound:&dyn Outbound,target:&Target,exit:Exit,initial_upload:&[u8],timeout:Duration,
)->Result<Connected<BoxStream>,ConnectError>{
    connect_tcp_with_policy(conn,outbound,target,exit,initial_upload,timeout,outbound::confirmation::Policy::PipelinedPending).await
}

async fn connect_tcp_with_policy(
    conn:&Connection,outbound:&dyn Outbound,target:&Target,exit:Exit,initial_upload:&[u8],timeout:Duration,policy:outbound::confirmation::Policy,
)->Result<Connected<BoxStream>,ConnectError>{
    let connected=connect(
        conn,timeout,outbound::confirmation::scope(policy,outbound.connect_tcp_with_initial(target,exit,initial_upload)),
    )
    .await?;
    #[cfg(feature = "mitm")]
    let connected = Connected { io: tls_capture::wrap(connected.io, conn.id, target.port), info: connected.info };
    Ok(connected)
}

#[derive(Debug)]
pub enum PendingRelayError {
    Confirm(io::Error),
    Transfer(io::Error),
}

pub async fn await_remote_confirm(confirm:outbound::RemoteConfirm,deadline:tokio::time::Instant)->io::Result<()> {
    tokio::time::timeout_at(deadline,confirm).await.map_err(|_|io::ErrorKind::TimedOut)?
        .map_err(|_|io::ErrorKind::UnexpectedEof)?
}

/// Keep upload and download progressing while a protocol independently
/// resolves its remote OPEN. Report actual success only after confirmation.
pub async fn relay_with_confirmation<F,T>(
    confirm:Option<outbound::RemoteConfirm>,
    deadline:tokio::time::Instant,
    relay:F,
    on_confirmed:impl FnOnce(),
)->Result<T,PendingRelayError>
where F:Future<Output=io::Result<T>> {
    let Some(confirm)=confirm else{on_confirmed();return relay.await.map_err(PendingRelayError::Transfer);};
    tokio::pin!(relay);
    let confirmation=await_remote_confirm(confirm,deadline);
    tokio::pin!(confirmation);
    tokio::select!{
        biased;
        result=&mut confirmation=>{
            result.map_err(PendingRelayError::Confirm)?;
            on_confirmed();
            relay.await.map_err(PendingRelayError::Transfer)
        }
        result=&mut relay=>{
            // In a conforming pending stream no downstream EOF can precede
            // successful confirmation. A local cancellation remains a
            // pre-confirmation failure and never reports success.
            let value=result.map_err(PendingRelayError::Confirm)?;
            confirmation.await.map_err(PendingRelayError::Confirm)?;
            on_confirmed();
            Ok(value)
        }
    }
}

/// UDP association setup shares the same origin, timing, and timeout accounting as TCP dialing.
pub async fn connect_udp<T>(
    conn: &Connection,
    timeout: Duration,
    setup: impl Future<Output = Result<T, outbound::Error>>,
) -> Result<T, ConnectError> {
    connect(conn, timeout, setup).await
}

/// Supply a queued packet without waiting for one. None means the
/// association has no packet yet, Some(&[]) is one empty datagram.
pub async fn connect_udp_with_initial(
    conn: &Connection,
    outbound: &dyn Outbound,
    target: &Target,
    exit: Exit,
    timeout: Duration,
    first: Option<&[u8]>,
) -> Result<Connected<Box<dyn outbound::Datagrams>>, ConnectError> {
    let setup = match first {
        Some(packet) => outbound.connect_udp_with_initial(outbound::UdpAssociation::Multi, target, exit, packet),
        None => outbound.udp_session_with_info(exit),
    };
    connect_udp(conn, timeout, setup).await
}

async fn connect<T>(
    conn: &Connection,
    timeout: Duration,
    setup: impl Future<Output = Result<T, outbound::Error>>,
) -> Result<T, ConnectError> {
    conn.timing.scope(outbound::timing::measure("outbound", async {
        tokio::time::timeout(timeout, conn.with_origin(setup))
            .await
            .map_err(|_| {
                conn.mark_connect_timeout();
                ConnectError::Timeout
            })?
            .map_err(ConnectError::Outbound)
    })).await
}

/// Upon EOF in either direction, only shuts down the corresponding write half so the other direction continues; reclaims after continuous half-close idle timeout.
/// Plain HTTP proxy response termination is handled separately by the inbound layer, not for transparent byte streams.
pub async fn relay_tcp<C, U>(client: &mut C, upstream: &mut U) -> io::Result<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin + ?Sized,
    U: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    relay_tcp_with_buffer_size(client, upstream, None).await
}

pub async fn relay_tcp_with_buffer_size<C, U>(
    client: &mut C,
    upstream: &mut U,
    size: Option<usize>,
) -> io::Result<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin + ?Sized,
    U: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let size = size.unwrap_or(RELAY_BUFFER);
    outbound::relay::copy_bidirectional_with_timeout(
        client,
        upstream,
        size,
        size,
        outbound::relay::HALF_CLOSE_IDLE,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConnectionMeta, SessionManager};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn pending_relay_progresses_before_confirm_but_reports_only_confirmed() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let confirmed = AtomicBool::new(false);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let result = relay_with_confirmation(
            Some(rx), tokio::time::Instant::now() + Duration::from_secs(1),
            async {
                assert!(!confirmed.load(Ordering::Relaxed));
                tx.send(Ok(())).unwrap();
                Ok(42)
            },
            || confirmed.store(true, Ordering::Relaxed),
        ).await.unwrap();
        assert_eq!(result, 42);
        assert!(confirmed.load(Ordering::Relaxed));
        let (tx, rx) = tokio::sync::oneshot::channel();
        tx.send(Err(io::ErrorKind::ConnectionRefused.into())).unwrap();
        assert!(matches!(relay_with_confirmation(
            Some(rx), tokio::time::Instant::now() + Duration::from_secs(1),
            std::future::pending::<io::Result<()>>(),
            || panic!("refusal is not success"),
        ).await, Err(PendingRelayError::Confirm(_))));
    }

    // Both directions must support half-close; the client can keep sending even after the server sends EOF first.
    async fn half_close(server_first: bool) {
        let (mut client, mut accepted) = tokio::io::duplex(8);
        let (mut upstream, mut server) = tokio::io::duplex(8);
        let relay = tokio::spawn(async move { relay_tcp(&mut accepted, &mut upstream).await });
        let (first, second) = if server_first {
            (&mut server, &mut client)
        } else {
            (&mut client, &mut server)
        };
        first.write_all(b"first").await.unwrap();
        first.shutdown().await.unwrap();
        let mut data = Vec::new();
        second.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"first");
        assert!(!relay.is_finished());
        second.write_all(b"second").await.unwrap();
        second.shutdown().await.unwrap();
        data.clear();
        first.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"second");
        let counts = relay.await.unwrap().unwrap();
        assert_eq!(counts, if server_first { (6, 5) } else { (5, 6) });
    }

    #[tokio::test]
    async fn preserves_both_half_close_orders() {
        tokio::time::timeout(Duration::from_secs(1), async {
            half_close(true).await;
            half_close(false).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn buffered_upload_flushes_under_backpressure_without_client_eof() {
        let (mut client, mut accepted) = tokio::io::duplex(64);
        let (upstream, mut server) = tokio::io::duplex(64);
        let relay = tokio::spawn(async move {
            let mut upstream = tokio::io::BufStream::new(upstream);
            relay_tcp(&mut accepted, &mut upstream).await
        });
        let target = tokio::spawn(async move {
            let mut data = vec![0; 65537];
            server.read_exact(&mut data).await.unwrap();
            assert!(data.iter().all(|byte| *byte == 37));
            server.write_all(b"ok").await.unwrap();
            server.shutdown().await.unwrap();
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            client.write_all(&vec![37; 65537]).await.unwrap();
            let mut data = Vec::new();
            client.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"ok");
            client.shutdown().await.unwrap();
            target.await.unwrap();
            assert_eq!(relay.await.unwrap().unwrap(), (65537, 2));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_relay_releases_streams_and_session() {
        let manager = std::sync::Arc::new(SessionManager::default());
        let active = manager.create_active(flow::Transport::Tcp, ConnectionMeta::default(), "proxy", true);
        let (mut client, accepted) = tokio::io::duplex(8);
        let (mut upstream, mut server) = tokio::io::duplex(8);
        let (ready, started) = tokio::sync::oneshot::channel();
        let owner = manager.clone();
        let relay = tokio::spawn(async move {
            let _guard = crate::SessionGuard::new(&owner, active.clone());
            let mut accepted = crate::TrackedStream::new(accepted, active, &owner);
            ready.send(()).unwrap();
            relay_tcp(&mut accepted, &mut upstream).await
        });
        started.await.unwrap();
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(1), async {
            assert_eq!(
                client.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert_eq!(
                server.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        })
        .await
        .unwrap();
        let snapshot = manager.snapshot();
        assert!(snapshot.active.is_empty());
        assert_eq!(snapshot.closed.len(), 1);
    }

    struct TestOutbound {
        pending: bool,
    }
    impl Outbound for TestOutbound {
        fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> outbound::Connecting<'a> {
            Box::pin(async move {
                if self.pending {
                    std::future::pending().await
                } else {
                    Err(outbound::Error::Unsupported)
                }
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shared_connect_distinguishes_timeout_failure_and_cancellation() {
        const TIMEOUT: Duration = Duration::from_secs(15);
        let manager = SessionManager::default();
        let target = Target {
            host: "test.invalid".into(),
            port: 443,
        };
        for (pending, cancel, expected) in [
            (true, false, "failed"),
            (false, false, "failed"),
            (true, true, "cancelled"),
        ] {
            let active = manager.create_active(flow::Transport::Tcp, ConnectionMeta::default(), "proxy", true);
            let outbound = TestOutbound { pending };
            let connect = connect_tcp(&active, &outbound, &target, Exit::default(), TIMEOUT);
            if cancel {
                assert!(
                    tokio::time::timeout(Duration::from_millis(1), connect)
                        .await
                        .is_err()
                );
            } else if pending {
                assert!(matches!(connect.await, Err(ConnectError::Timeout)));
                assert!(active.timing.elapsed_ms() >= TIMEOUT.as_secs_f64() * 1000.0);
            } else {
                assert!(matches!(
                    connect.await,
                    Err(ConnectError::Outbound(outbound::Error::Unsupported))
                ));
            }
            let snapshot = active.timing.snapshot();
            assert_eq!(snapshot.stages.len(), 1);
            assert_eq!(snapshot.stages[0].name, "outbound");
            assert_eq!(snapshot.stages[0].status, expected);
        }
    }
}
