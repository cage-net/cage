//! Passively observes port-53 DNS responses traversing outbounds to populate hints without modifying traffic.
//! Placed outside DNS interception so hijacked, direct, and proxied queries are all observed.
//! Unhijacked plaintext queries are also paired into query records; hijacked queries are recorded by the DNS service.
use crate::{Service, hints::Hints, records::Tracker};
use flow::Transport;
use outbound::{
    BoxStream, Connected, Connecting, ConnectingWithInfo, Datagrams, Exit, Io, Outbound, Target,
    UdpConnecting,
};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const PORT: u16 = 53;

/// `dns` is the DNS service wrapped inside `inner`; queries it hijacks are not recorded twice here.
pub fn observe(inner: Arc<dyn Outbound>, dns: Option<&Service>) -> Arc<dyn Outbound> {
    Arc::new(Observe {
        inner,
        record_udp: dns.is_none_or(|dns| !dns.hijacks(Transport::Udp, PORT)),
        record_tcp: dns.is_none_or(|dns| !dns.hijacks(Transport::Tcp, PORT)),
    })
}

struct Observe {
    inner: Arc<dyn Outbound>,
    record_udp: bool,
    record_tcp: bool,
}

impl Observe {
    fn wrap_stream(&self, target: &Target, stream: BoxStream) -> BoxStream {
        if target.port != PORT {
            return stream;
        }
        let tracker = self
            .record_tcp
            .then(|| Tracker::start(Transport::Tcp))
            .flatten();
        Box::new(Stream {
            inner: stream,
            pending: Vec::new(),
            server: tracker.as_ref().map(|_| endpoint(target)).unwrap_or_default(),
            outgoing: Vec::new(),
            tracker,
        })
    }
    fn wrap_datagrams(&self, inner: Box<dyn Datagrams>) -> Box<dyn Datagrams> {
        Box::new(Session {
            inner,
            tracker: self
                .record_udp
                .then(|| Tracker::start(Transport::Udp))
                .flatten(),
        })
    }
}

pub(crate) fn endpoint(target: &Target) -> String {
    if target.host.contains(':') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    }
}

impl Outbound for Observe {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move {
            let stream = self.inner.connect_tcp(target, exit).await?;
            Ok(self.wrap_stream(target, stream))
        })
    }
    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            let connected = self.inner.connect_tcp_with_info(target, exit).await?;
            Ok(Connected {
                io: self.wrap_stream(target, connected.io),
                info: connected.info,
            })
        })
    }
    fn connect_tcp_with_initial<'a>(&'a self, target: &'a Target, exit: Exit, initial: &'a [u8]) -> ConnectingWithInfo<'a, BoxStream> {
        // DNS observation needs to see the DNS wire bytes, so leave them to the normal write path.
        if target.port == PORT { self.connect_tcp_with_info(target, exit) }
        else { self.inner.connect_tcp_with_initial(target, exit, initial) }
    }

    fn connect_udp_target<'a>(
        &'a self, target: &'a Target, exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let mut connected = self.inner.connect_udp_target(target, exit).await?;
            if target.port == PORT {
                connected.io = self.wrap_datagrams(connected.io);
            }
            Ok(connected)
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move {
            let inner = self.inner.udp_session(exit).await?;
            Ok(self.wrap_datagrams(inner))
        })
    }
    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let connected = self.inner.udp_session_with_info(exit).await?;
            Ok(Connected {
                io: self.wrap_datagrams(connected.io),
                info: connected.info,
            })
        })
    }
}

struct Session {
    inner: Box<dyn Datagrams>,
    tracker: Option<Tracker>,
}

impl Datagrams for Session {
    fn supports_half_close(&self) -> bool {
        self.inner.supports_half_close()
    }
    fn shutdown_send(&self) -> Io<'_, ()> {
        self.inner.shutdown_send()
    }

    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        if target.port == PORT
            && let Some(tracker) = &self.tracker
        {
            tracker.request(endpoint(target), payload);
        }
        self.inner.send_to(target, payload)
    }

    fn supports_send_batch(&self, port: u16) -> bool {
        port != PORT && self.inner.supports_send_batch(port)
    }

    fn send_batch<'a>(&'a self, target: &'a Target, payloads: &'a [&'a [u8]]) -> Io<'a, usize> {
        if target.port == PORT {
            return Box::pin(async move {
                let Some(payload) = payloads.first() else {
                    return Ok(0);
                };
                self.send_to(target, payload).await?;
                Ok(1)
            });
        }
        self.inner.send_batch(target, payloads)
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let (source, payload) = self.inner.recv_from().await?;
            if source.port == PORT {
                Hints::global().ingest(&payload);
                if let Some(tracker) = &self.tracker {
                    tracker.response(&endpoint(&source), &payload);
                }
            }
            Ok((source, payload))
        })
    }
}

/// TCP DNS uses a 2-byte length prefix; incomplete frames are buffered, at most one frame per direction.
struct Stream {
    inner: BoxStream,
    pending: Vec<u8>,
    server: String,
    outgoing: Vec<u8>,
    tracker: Option<Tracker>,
}

/// Extracts each complete frame and passes it to `each`.
fn frames(buffer: &mut Vec<u8>, data: &[u8], mut each: impl FnMut(&[u8])) {
    buffer.extend_from_slice(data);
    while buffer.len() >= 2 {
        let length = usize::from(u16::from_be_bytes([buffer[0], buffer[1]]));
        if buffer.len() < 2 + length {
            break;
        }
        each(&buffer[2..2 + length]);
        buffer.drain(..2 + length);
    }
}

impl Stream {
    fn observe(&mut self, data: &[u8]) {
        let (tracker, server) = (&self.tracker, &self.server);
        frames(&mut self.pending, data, |frame| {
            Hints::global().ingest(frame);
            if let Some(tracker) = tracker {
                tracker.response(server, frame);
            }
        });
    }
    fn record(&mut self, data: &[u8]) {
        if let Some(tracker) = &self.tracker {
            let server = &self.server;
            frames(&mut self.outgoing, data, |frame| {
                tracker.request(server.clone(), frame)
            });
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            self.observe(&buf.filled()[start..]);
        }
        result
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = result {
            self.record(&buf[..written]);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
