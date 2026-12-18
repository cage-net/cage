//! Connection logging: records source, destination, identified client process, inbound, matched rule, outbound, and failing side to aid troubleshooting.

#[cfg(any(test, target_os = "linux"))]
use flow::ApplicationIdentity;
use std::error::Error;
use std::fmt::{self, Write as _};
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(any(test, target_os = "linux"))]
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const TARGET: &str = "cage::connection";

/// Identifying metadata for a single connection.
pub struct ConnectionLog {
    pub transport: &'static str,
    pub source: SocketAddr,
    pub host: String,
    /// Original destination IP when the destination is identified by domain.
    pub address: Option<IpAddr>,
    pub port: u16,
    /// Local process initiating the connection; populated only when collected by a transparent inbound.
    pub process: Option<String>,
    pub inbound: String,
    pub rule: Option<String>,
    pub outbound: String,
}

impl fmt::Display for ConnectionLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} → ", self.transport, self.source)?;
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)?;
        } else {
            write!(f, "{}:{}", self.host, self.port)?;
        }
        if let Some(address) = self.address
            && self.host.parse() != Ok(address)
        {
            write!(f, " ({address})")?;
        }
        if let Some(process) = &self.process {
            write!(f, ", process {process}")?;
        }
        write!(f, ", inbound {}, ", self.inbound)?;
        match &self.rule {
            Some(rule) => write!(f, "rule {rule}")?,
            None => f.write_str("no rule matched")?,
        }
        write!(f, ", outbound {}", self.outbound)
    }
}

impl ConnectionLog {
    pub fn connected(&self, elapsed: Duration) {
        tracing::debug!(target: TARGET, trace_id = outbound::timing::current().map(|trace| trace.id()),
            elapsed_ms = elapsed.as_secs_f64() * 1000.0, "{self}: connected");
    }

    pub fn rejected(&self) {
        tracing::debug!(target: TARGET, "{self}: rejected");
    }

    pub fn connect_failed(&self, error: impl fmt::Display) {
        tracing::warn!(target: TARGET, "{self}: outbound connection failed ({error})");
    }

    pub fn connect_timed_out(&self, timeout: Duration) {
        tracing::warn!(target: TARGET, "{self}: outbound connection timed out (after {}s)", timeout.as_secs_f64());
    }

    /// Peer disconnects are normal relay terminations and logged at debug level; other errors are logged as warnings.
    pub fn relay_failed(&self, error: &io::Error) {
        let side = side(error).map_or("", Side::name);
        if is_disconnect(error) {
            tracing::debug!(target: TARGET, "{self}: {side}disconnected ({error})");
        } else {
            tracing::warn!(target: TARGET, "{self}: {side}relay failed ({error})");
        }
    }
}

/// Logs an inbound failure before connection establishment (e.g., invalid client request or early disconnect). Transparent inbounds also include the original destination and initiating process when known.
pub fn inbound_failed(
    transport: &str,
    source: SocketAddr,
    destination: Option<SocketAddr>,
    process: Option<&str>,
    inbound: &str,
    error: &io::Error,
) {
    let mut origin = format!("{transport} {source}");
    if let Some(destination) = destination {
        let _ = write!(origin, " → {destination}");
    }
    if let Some(process) = process {
        let _ = write!(origin, ", process {process}");
    }
    if is_disconnect(error) {
        tracing::debug!(target: TARGET, "{origin}, inbound {inbound}: client disconnected ({error})");
    } else {
        tracing::warn!(target: TARGET, "{origin}, inbound {inbound}: inbound handling failed ({error})");
    }
}

/// Formats a process as executable name and PID, or returns `None` when both are unknown.
#[cfg(any(test, target_os = "linux"))]
pub fn process(application: Option<&ApplicationIdentity>) -> Option<String> {
    let application = application?;
    let name = application.executable.as_deref().map(|executable| {
        Path::new(executable)
            .file_name()
            .map_or(executable.into(), |name| name.to_string_lossy())
    });
    match (name, application.pid) {
        (Some(name), Some(pid)) => Some(format!("{name} (PID {pid})")),
        (Some(name), None) => Some(name.into_owned()),
        (None, Some(pid)) => Some(format!("PID {pid}")),
        (None, None) => None,
    }
}

fn is_disconnect(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client,
    Outbound,
}

impl Side {
    fn name(self) -> &'static str {
        match self {
            Side::Client => "client ",
            Side::Outbound => "outbound ",
        }
    }
}

#[derive(Debug)]
struct Sided {
    side: Side,
    error: io::Error,
}

impl fmt::Display for Sided {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl Error for Sided {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.error)
    }
}

/// Tags an error with the side it originated from, leaving already-tagged errors unchanged.
pub fn tag(error: io::Error, side: Side) -> io::Error {
    if self::side(&error).is_some() {
        return error;
    }
    io::Error::new(error.kind(), Sided { side, error })
}

pub(crate) fn side(error: &io::Error) -> Option<Side> {
    error
        .get_ref()?
        .downcast_ref::<Sided>()
        .map(|sided| sided.side)
}

/// Tags read/write errors with their side so relay failures distinguish client vs. outbound errors.
pub struct Tagged<T> {
    inner: T,
    side: Side,
}

impl<T> Tagged<T> {
    pub fn new(inner: T, side: Side) -> Self {
        Self { inner, side }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn inner(&self) -> &T {
        &self.inner
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Tagged<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let side = self.side;
        Pin::new(&mut self.inner)
            .poll_read(cx, buf)
            .map_err(|error| tag(error, side))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Tagged<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let side = self.side;
        Pin::new(&mut self.inner)
            .poll_write(cx, buf)
            .map_err(|error| tag(error, side))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let side = self.side;
        Pin::new(&mut self.inner)
            .poll_write_vectored(cx, bufs)
            .map_err(|error| tag(error, side))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let side = self.side;
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(|error| tag(error, side))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let side = self.side;
        Pin::new(&mut self.inner)
            .poll_shutdown(cx)
            .map_err(|error| tag(error, side))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn relay_errors_keep_their_side_and_kind() {
        let (client, peer) = tokio::io::duplex(8);
        drop(peer);
        let mut client = Tagged::new(client, Side::Client);
        let error = client.write_all(b"data").await.unwrap_err();
        assert_eq!(side(&error), Some(Side::Client));
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(is_disconnect(&error));
        let retagged = tag(error, Side::Outbound);
        assert_eq!(side(&retagged), Some(Side::Client));
    }
}
