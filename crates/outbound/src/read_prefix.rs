use crate::BoxStream;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub fn with_read_prefix(stream: BoxStream, mut prefix: Vec<u8>) -> BoxStream {
    let (stream, tail) = take_read_prefix(stream);
    if !tail.is_empty() {
        prefix.extend_from_slice(&tail);
    }
    if prefix.is_empty() {
        return stream;
    }
    Box::new(PrefixedStream {
        stream,
        prefix,
        read: 0,
    })
}

pub fn take_read_prefix(mut stream: BoxStream) -> (BoxStream, Vec<u8>) {
    let mut combined = Vec::new();
    while (&*stream as &dyn std::any::Any).is::<PrefixedStream>() {
        let boxed: Box<dyn std::any::Any + Send> = stream;
        let PrefixedStream {
            stream: inner,
            mut prefix,
            read,
        } = *boxed.downcast().unwrap();
        prefix.drain(..read.min(prefix.len()));
        combined.extend_from_slice(&prefix);
        stream = inner;
    }
    (stream, combined)
}

pub(crate) struct PrefixedStream {
    pub(crate) stream: BoxStream,
    prefix: Vec<u8>,
    read: usize,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read < this.prefix.len() {
            let n = dst.remaining().min(this.prefix.len() - this.read);
            dst.put_slice(&this.prefix[this.read..][..n]);
            this.read += n;
            if this.read == this.prefix.len() {
                this.prefix = Vec::new();
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_read(cx, dst)
    }
}

impl AsyncWrite for PrefixedStream {
    fn is_write_vectored(&self)->bool{self.stream.is_write_vectored()}
    fn poll_write_vectored(mut self:Pin<&mut Self>,cx:&mut Context<'_>,bytes:&[io::IoSlice<'_>])->Poll<io::Result<usize>>{Pin::new(&mut self.stream).poll_write_vectored(cx,bytes)}
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub fn read_prefix_inner(stream:&dyn crate::Stream)->Option<&dyn crate::Stream>{
    (stream as &dyn std::any::Any).downcast_ref::<PrefixedStream>().map(|prefix|&*prefix.stream)
}
