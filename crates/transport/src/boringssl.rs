//! Shared BoringSSL primitives used by `ech` and `tls-fingerprint`.
use btls::{error::ErrorStack, ssl::SslRef};
use btls_sys as ffi;
use foreign_types::ForeignTypeRef;
use std::io;

pub(super) const DEFAULT_GROUPS: &str = "X25519MLKEM768:X25519:P-384";

pub(crate) fn export_keying_material(
    ssl: &SslRef,
    output: &mut [u8],
    label: &[u8],
    context: Option<&[u8]>,
) -> io::Result<()> {
    let (ctx_ptr, ctx_len, use_ctx) = match context {
        Some(ctx) => (ctx.as_ptr(), ctx.len(), 1),
        None => (std::ptr::null(), 0, 0),
    };
    let status = unsafe {
        ffi::SSL_export_keying_material(
            ssl.as_ptr(),
            output.as_mut_ptr(),
            output.len(),
            label.as_ptr().cast(),
            label.len(),
            ctx_ptr,
            ctx_len,
            use_ctx,
        )
    };
    if status != 1 {
        return Err(io::Error::other(ErrorStack::get().to_string()));
    }
    Ok(())
}

#[cfg(feature = "internal-test-roots")]
mod test_roots_store {
    use btls::x509::X509;
    use std::sync::{Mutex, OnceLock};

    static ROOTS: OnceLock<Mutex<Vec<Vec<u8>>>> = OnceLock::new();

    /// Registers a BoringSSL/Rustls root certificate (DER) for local end-to-end tests.
    pub fn register_test_root_der(der: &[u8]) {
        tls::register_test_root_der(der);
        let store = ROOTS.get_or_init(|| Mutex::new(Vec::new()));
        let mut guard = store.lock().unwrap();
        if !guard.iter().any(|existing| existing.as_slice() == der) {
            guard.push(der.to_vec());
        }
    }

    pub(crate) fn test_roots() -> Vec<X509> {
        let Some(store) = ROOTS.get() else {
            return Vec::new();
        };
        store
            .lock()
            .unwrap()
            .iter()
            .filter_map(|der| X509::from_der(der).ok())
            .collect()
    }
}

#[cfg(feature = "internal-test-roots")]
pub use test_roots_store::register_test_root_der;
#[cfg(feature = "internal-test-roots")]
pub(crate) use test_roots_store::test_roots;

// btls::SslStream::read_uninit maps both ZERO_RETURN and a bare transport
// EOF (SYSCALL with no OS error) to zero bytes. A protocol using TLS EOF
// as a message boundary must distinguish them before erasing the TLS type.
use outbound::BoxStream;
use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

type TlsStream = tokio_btls::SslStream<BoxStream>;
struct StrictStream(Box<TlsStream>);

pub(crate) fn require_close_notify(stream: BoxStream) -> BoxStream {
    if !(&*stream as &dyn std::any::Any).is::<TlsStream>() {
        return stream;
    }
    let stream: Box<dyn std::any::Any + Send> = stream;
    Box::new(StrictStream(stream.downcast::<TlsStream>().unwrap()))
}

impl AsyncRead for StrictStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = dst.filled().len();
        ready!(Pin::new(&mut self.0).poll_read(cx, dst))?;
        if dst.filled().len() == before {
            // SAFETY: the live stream exclusively owns the SSL handle during this poll.
            let flags = unsafe { ffi::SSL_get_shutdown(self.0.ssl().as_ptr()) };
            if flags & ffi::SSL_RECEIVED_SHUTDOWN == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TLS stream closed without close_notify",
                )));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for StrictStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
