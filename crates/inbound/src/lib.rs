//! Protocol-agnostic inbound request contract after decoding.
pub mod users;
pub use users::{DynamicUserRegistry, UserEntry};
pub use flow::InboundProtocol;
use outbound::{BoxStream, Datagrams, Io, Stream, Target};
use std::{io, net::SocketAddr, sync::Arc};

/// Outbound dial outcome, translated into a wire response by the protocol adapter.
#[derive(Clone, Copy)]
pub enum Outcome {
    Connected,
    Rejected,
    Failed,
}

#[derive(Clone, Copy, Default)]
pub struct TcpDialReport {
    pub dns: Option<std::time::Duration>,
    pub connect: Option<std::time::Duration>,
    pub peer: Option<SocketAddr>,
}

pub trait Responder: Send + Sync {
    fn supports_first_packet(&self) -> bool { false }
    fn connected_with_initial_download<'a>(&'a self, stream: &'a mut dyn Stream, local: Option<SocketAddr>, _download: Vec<u8>) -> Io<'a, ()> { self.connected(stream, local) }
    fn report_load_hint(&self, _load_hint: u32) {}
    fn wants_tcp_dial_report(&self) -> bool { false }
    fn tcp_dial_report(&self, _report: TcpDialReport) {}
    /// A signal cancels queued work or an in-progress dial. Closing the
    /// channel without a signal leaves the established flow unaffected.
    fn take_opening_cancellation(&self) -> Option<tokio::sync::oneshot::Receiver<()>> { None }
    /// A reservation acquired by the protocol before dispatch. The owning
    /// service consumes its own typed token exactly once.
    fn take_flow_admission(&self)->Option<Box<dyn std::any::Any+Send>>{None}
    fn pending_upload_limit(&self) -> Option<usize> { None }
    /// Inspect a bounded pre-dial prefix, which may end inside a frame.
    fn validate_pending_upload(&self, _bytes: &[u8]) -> io::Result<()> { Ok(()) }
    fn relay_buffer_size(&self) -> Option<usize> { None }
    fn prepare_relay(&self, stream: BoxStream) -> BoxStream { stream }
    /// Only called after successful bidirectional cleanup and release of the flow permit.
    fn flow_completed(&self, _clean: bool) {}
    #[cfg(target_os = "linux")]
    fn kernel_tls_pipe_size(&self) -> Option<usize> { None }
    #[cfg(target_os = "linux")]
    fn kernel_tls_tcp_not_sent_lowat(&self) -> Option<u32> { None }
    fn report(&self, _event: outbound::link::Event) -> Io<'_, ()> { Box::pin(async { Ok(()) }) }
    /// Preferred payload size for response-style downloads.
    fn download_buffer_size(&self) -> Option<usize> { None }
    fn respond<'a>(&'a self, stream: &'a mut dyn Stream, outcome: Outcome) -> Io<'a, ()>;
    fn connected<'a>(&'a self, stream: &'a mut dyn Stream, _local: Option<SocketAddr>) -> Io<'a, ()> {
        self.respond(stream, Outcome::Connected)
    }
    /// Optionally coalesce already-readable upstream payload with a successful TCP
    /// response. Never wait for the upstream to produce data; return the number
    /// of application bytes delivered so the caller can account for them.
    fn connected_with_upstream<'a>(
        &'a self,
        stream: &'a mut dyn Stream,
        local: Option<SocketAddr>,
        _upstream: &'a mut dyn Stream,
    ) -> Io<'a, usize> {
        Box::pin(async move {
            self.connected(stream, local).await?;
            Ok(0)
        })
    }
    fn connect_failed<'a>(&'a self, stream: &'a mut dyn Stream, _kind: io::ErrorKind) -> Io<'a, ()> {
        self.respond(stream, Outcome::Failed)
    }
    /// Local route selection failed before any external lookup, dial or handoff.
    fn proxy_unavailable<'a>(&'a self, stream: &'a mut dyn Stream) -> Io<'a, ()> {
        self.connect_failed(stream, io::ErrorKind::NotFound)
    }
    fn reject_overload<'a>(&'a self, stream: &'a mut dyn Stream) -> Io<'a, ()> {
        self.respond(stream, Outcome::Rejected)
    }
}

/// Datagram payloads preserve message boundaries; source and listen addresses are used for flow metadata and loopback checks.
pub trait DatagramIngress: Datagrams {
    /// Binds a separate remote endpoint per target; return packets must carry the actual source IP and port.
    fn requires_bound_peer(&self) -> bool { false }
    fn report<'a>(&'a self, _target: &'a Target, _event: outbound::link::Event) -> Io<'a, ()> { Box::pin(async { Ok(()) }) }
    fn wants_timing(&self) -> bool { false }
    fn report_timing<'a>(&'a self, _target: &'a Target, _trace: &'a outbound::timing::Trace, _final_record: bool) -> Io<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn local_addr(&self) -> io::Result<SocketAddr>;
    fn source_addr(&self) -> Option<SocketAddr>;
}

pub struct DatagramContext {
    pub listen: SocketAddr,
    pub peer: SocketAddr,
    pub local: SocketAddr,
}

/// A complete initial fixed-target UDP frame buffered before association setup.
/// `payload` covers only the UDP payload bytes while `frame_end` marks the start
/// of the next frame (including any trailing wire padding).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialDatagram {
    pub payload: std::ops::Range<usize>,
    pub frame_end: usize,
}

/// The protocol layer creates the association, sends the reply, and binds the control-channel lifecycle.
pub trait DatagramAcceptor: Send + Sync {
    /// Bind the OPEN target before accepting. Multi-target associations route each packet later.
    fn bind_before_open(&self) -> bool { false }

    /// For a fixed target, identify a complete datagram in the buffered
    /// prefix. `payload` covers only its UDP payload, and `frame_end` marks
    /// the start of the next frame.
    fn initial_datagram(&self, _bytes: &[u8]) -> io::Result<Option<InitialDatagram>> {
        Ok(None)
    }

    /// Record that the initial datagram returned by `initial_datagram` has
    /// been forwarded upstream and stripped from the stream prefix passed to `open`.
    fn consume_initial_datagram(&self) {}

    fn open(
        self: Box<Self>,
        control: BoxStream,
        context: DatagramContext,
    ) -> Io<'static, Arc<dyn DatagramIngress>>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Completion {
    /// Independent half-close in both directions.
    Bidirectional,
    /// Complete the request once the outbound read direction ends.
    Response,
}

pub enum Kind {
    Tcp {
        initial_upload: Vec<u8>,
        completion: Completion,
    },
    Bind,
    Datagrams(Box<dyn DatagramAcceptor>),
}

pub struct Request {
    pub authorization: Option<users::Authorization>,
    pub user_id: Option<String>,
    pub target: Target,
    pub protocol: flow::InboundProtocol,
    pub kind: Kind,
    pub responder: Box<dyn Responder>,
}

/// Completion policy for request-response connections; chosen by the protocol at handoff so shared handlers remain protocol-agnostic.
pub async fn relay_response<C, U>(
    client: C,
    upstream: U,
    download_buffer_size: Option<usize>,
) -> io::Result<()>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use outbound::relay::{HALF_CLOSE_IDLE, Progress, ProgressReader, finish_half_closed};
    use tokio::io::{AsyncWriteExt, BufReader};
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let download_progress = Progress::new();
    let upload = async {
        tokio::io::copy(&mut client_read, &mut upstream_write).await?;
        upstream_write.shutdown().await
    };
    let download = async {
        let mut tracked = ProgressReader::new(&mut upstream_read, &download_progress);
        let bytes = match download_buffer_size {
            Some(size) => {
                let mut buffered = BufReader::with_capacity(size, tracked);
                tokio::io::copy_buf(&mut buffered, &mut client_write).await?
            }
            None => tokio::io::copy(&mut tracked, &mut client_write).await?,
        };
        client_write.shutdown().await?;
        Ok::<u64, io::Error>(bytes)
    };
    tokio::pin!(upload, download);
    tokio::select! {
        result = &mut upload => {
            result?;
            finish_half_closed(download, &download_progress, HALF_CLOSE_IDLE).await?;
        }
        result = &mut download => { result?; }
    }
    Ok(())
}

/// Decoded request handed off per logical session, even when one transport connection multiplexes many.
pub struct Accepted {
    pub timing: Option<outbound::timing::Trace>,
    pub stream: BoxStream,
    pub request: Request,
    pub peer: SocketAddr,
    pub local: SocketAddr,
}

/// Protocol listener that only accepts, authenticates, and decodes requests; cancelling `serve` must terminate its owned tasks.
pub trait Listener: Send + Sync {
    fn local_addr(&self) -> io::Result<SocketAddr>;
    fn serve<'a>(&'a self, accepted: tokio::sync::mpsc::Sender<Accepted>) -> Io<'a, ()>;
}
