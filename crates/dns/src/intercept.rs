use crate::{
    QueryContext, Service,
    records::{Source, Via},
};
use flow::Transport;
use outbound::{BoxStream, Connecting, Datagrams, Exit, Io, Outbound, Target, UdpConnecting};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::{Mutex, mpsc},
    task::{AbortHandle, JoinSet},
};

/// When hijacking, the target is the server originally queried by the app; for standalone listeners, it is the client address.
pub(crate) struct DnsOutbound(pub Arc<Service>, pub Source);
impl DnsOutbound {
    fn via(&self, target: &Target) -> Via {
        let address = crate::observe::endpoint(target);
        let (client, server) = match self.1 {
            Source::Listener => (Some(address), None),
            _ => (None, Some(address)),
        };
        Via {
            source: self.1,
            encrypted: None,
            origin: outbound::origin::current(),
            client,
            server,
        }
    }
}
impl Outbound for DnsOutbound {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(65536);
            let service = self.0.clone();
            let via = self.via(target);
            let task = tokio::spawn(async move {
                let _ = service.serve_tcp(server, exit, via).await;
            });
            Ok(Box::new(Stream {
                stream: client,
                task: task.abort_handle(),
            }) as BoxStream)
        })
    }
    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move {
            let capacity = self.0.config().max_inflight.min(64);
            let (requests, mut input) =
                mpsc::channel::<(Target, Vec<u8>, tokio::sync::OwnedSemaphorePermit)>(capacity);
            let (output, responses) = mpsc::channel(capacity);
            let service = self.0.clone();
            // Outbound spawns an internal task, so the origin must be captured when creating the session.
            let template = self.via(&Target { host: String::new(), port: 0 });
            let task = tokio::spawn(async move {
                let mut queries = JoinSet::new();
                loop {
                    tokio::select! {
                        request = input.recv(), if queries.len() < capacity => {
                            let Some((target, payload, permit)) = request else { break; };
                            let service = service.clone();
                            let address = crate::observe::endpoint(&target);
                            let via = match template.source {
                                Source::Listener => Via { client: Some(address), ..template.clone() },
                                _ => Via { server: Some(address), ..template.clone() },
                            };
                            queries.spawn(async move {
                                let reply = service.exchange_admitted(QueryContext { transport: Transport::Udp, exit }, &payload, permit, via).await;
                                (target, reply)
                            });
                        }
                        response = queries.join_next(), if !queries.is_empty() => {
                            if let Some(Ok((target, Ok(reply)))) = response
                                && output.send((target, reply)).await.is_err() { break; }
                        }
                    }
                }
            });
            Ok(Box::new(Session {
                service: self.0.clone(),
                requests,
                responses: Mutex::new(responses),
                task: task.abort_handle(),
            }) as Box<dyn Datagrams>)
        })
    }
}
struct Session {
    service: Arc<Service>,
    requests: mpsc::Sender<(Target, Vec<u8>, tokio::sync::OwnedSemaphorePermit)>,
    responses: Mutex<mpsc::Receiver<(Target, Vec<u8>)>>,
    task: AbortHandle,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Datagrams for Session {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if !(12..=65535).contains(&payload.len()) {
                return Ok(());
            }
            let Some(permit) = self.service.admit() else {
                return Ok(());
            };
            match self
                .requests
                .try_send((target.clone(), payload.to_vec(), permit))
            {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "DNS session closed"))
                }
            }
        })
    }
    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            self.responses
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "DNS session closed"))
        })
    }
}
struct Stream {
    stream: DuplexStream,
    task: AbortHandle,
}
impl Drop for Stream {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Intercepts DNS traffic before normal outbound dispatch; upstreams retain the unwrapped outbound to avoid recursive capture.
pub(crate) struct Intercept {
    pub service: Arc<Service>,
    pub inner: Arc<dyn Outbound>,
}
impl Outbound for Intercept {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move {
            if self.service.hijacks(Transport::Tcp, target.port) {
                DnsOutbound(self.service.clone(), Source::Hijacked)
                    .connect_tcp(target, exit)
                    .await
            } else {
                self.inner.connect_tcp(target, exit).await
            }
        })
    }
    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> outbound::ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            if self.service.hijacks(Transport::Tcp, target.port) {
                Ok(outbound::Connected {
                    io: DnsOutbound(self.service.clone(), Source::Hijacked)
                        .connect_tcp(target, exit)
                        .await?,
                    info: Default::default(),
                })
            } else {
                self.inner.connect_tcp_with_info(target, exit).await
            }
        })
    }
    fn connect_tcp_with_initial<'a>(&'a self, target: &'a Target, exit: Exit, initial: &'a [u8]) -> outbound::ConnectingWithInfo<'a, BoxStream> {
        if self.service.hijacks(Transport::Tcp, target.port) { self.connect_tcp_with_info(target, exit) }
        else { self.inner.connect_tcp_with_initial(target, exit, initial) }
    }

    fn connect_udp_target<'a>(
        &'a self, target: &'a Target, exit: Exit,
    ) -> outbound::ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        if self.service.hijacks(Transport::Udp, target.port) {
            return Box::pin(async move {
                DnsOutbound(self.service.clone(), Source::Hijacked)
                    .udp_session_with_info(exit).await
            });
        }
        self.inner.connect_udp_target(target, exit)
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move { self.udp_session_with_info(exit).await.map(|c| c.io) })
    }
    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> outbound::ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let connected = self.inner.udp_session_with_info(exit).await?;
            if !self.service.hijacks(Transport::Udp, 53) {
                return Ok(connected);
            }
            let dns = DnsOutbound(self.service.clone(), Source::Hijacked)
                .udp_session(exit)
                .await?;
            Ok(outbound::Connected {
                info: connected.info,
                io: Box::new(Mixed {
                    dns,
                    inner: connected.io,
                    hijack: self.service.hijacks(Transport::Udp, 53),
                }) as Box<dyn Datagrams>,
            })
        })
    }
}
struct Mixed {
    dns: Box<dyn Datagrams>,
    inner: Box<dyn Datagrams>,
    hijack: bool,
}
impl Datagrams for Mixed {
    fn supports_half_close(&self) -> bool {
        self.inner.supports_half_close()
    }
    fn shutdown_send(&self) -> Io<'_, ()> {
        self.inner.shutdown_send()
    }

    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        if self.hijack && target.port == 53 {
            self.dns.send_to(target, payload)
        } else {
            self.inner.send_to(target, payload)
        }
    }
    fn supports_send_batch(&self, port: u16) -> bool {
        !(self.hijack && port == 53) && self.inner.supports_send_batch(port)
    }
    fn send_batch<'a>(&'a self, target: &'a Target, payloads: &'a [&'a [u8]]) -> Io<'a, usize> {
        if self.hijack && target.port == 53 {
            self.dns.send_batch(target, payloads)
        } else {
            self.inner.send_batch(target, payloads)
        }
    }
    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            tokio::select! { reply = self.dns.recv_from() => reply, reply = self.inner.recv_from() => reply }
        })
    }
}
