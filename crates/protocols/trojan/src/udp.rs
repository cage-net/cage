use crate::codec;
use outbound::{BoxStream, Datagrams, Io, Target};
use std::io;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};

pub(crate) struct Udp {
    read: Mutex<Read>,
    write: Mutex<Write>,
}
struct Read {
    stream: ReadHalf<BoxStream>,
    pending: Vec<u8>,
}
struct Write {
    stream: WriteHalf<BoxStream>,
    pending: Vec<u8>,
    offset: usize,
}
impl Write {
    async fn drain(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        while self.offset < self.pending.len() {
            let n = self.stream.write(&self.pending[self.offset..]).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.offset += n;
        }
        self.stream.flush().await?;
        self.pending.clear();
        self.offset = 0;
        Ok(())
    }
}
impl Udp {
    pub(crate) fn new(stream: BoxStream) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            read: Mutex::new(Read {
                stream: read,
                pending: Vec::new(),
            }),
            write: Mutex::new(Write {
                stream: write,
                pending: Vec::new(),
                offset: 0,
            }),
        }
    }
}
impl Datagrams for Udp {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if payload.len() > u16::MAX as usize || target.port == 0 {
                return Ok(());
            }
            let Ok(mut frame) = codec::address(target) else {
                return Ok(());
            };
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            frame.extend_from_slice(b"\r\n");
            frame.extend_from_slice(payload);
            let mut write = self.write.lock().await;
            write.drain().await?;
            write.pending = frame;
            write.drain().await
        })
    }
    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut read = self.read.lock().await;
            loop {
                if let Some((target, payload, consumed)) = codec::packet(&read.pending)? {
                    read.pending.drain(..consumed);
                    return Ok((target, payload));
                }
                let mut buffer = [0; 4096];
                let n = read.stream.read(&mut buffer).await?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                read.pending.extend_from_slice(&buffer[..n]);
            }
        })
    }
}
