use bytes::{Buf, BytesMut};
use outbound::{BoxStream, Datagrams, Io, Target};
use std::io;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};

pub(crate) const SERVICE: &str = "sp.v2.udp-over-tcp.arpa";

pub(crate) struct Udp {
    read: Mutex<Reader>,
    write: Mutex<Writer>,
    connected: bool,
}

struct Reader {
    io: ReadHalf<BoxStream>,
    buffered: BytesMut,
    destination: Option<Target>,
}

impl Reader {
    fn address(&mut self) -> io::Result<Option<(Target, usize)>> {
        if let Some(destination) = &self.destination {
            return Ok(Some((destination.clone(), 0)));
        }
        let Some(&kind) = self.buffered.first() else {
            return Ok(None);
        };
        let socks_kind = match kind {
            0 => 1,
            1 => 4,
            2 => 3,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        self.buffered[0] = socks_kind;
        let address = socks5::parse_address(&self.buffered);
        self.buffered[0] = kind;
        let Some((target, offset)) = address else {
            // A domain with all its bytes present but invalid UTF-8 is malformed.
            if kind == 2
                && self
                    .buffered
                    .get(1)
                    .is_some_and(|size| self.buffered.len() >= usize::from(*size) + 4)
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return Ok(None);
        };
        Ok(Some((
            Target {
                host: target.host,
                port: target.port,
            },
            offset,
        )))
    }

    fn packet(&mut self) -> io::Result<Option<(Target, Vec<u8>)>> {
        let Some((target, offset)) = self.address()? else {
            return Ok(None);
        };
        let Some(length) = self.buffered.get(offset..offset + 2) else {
            return Ok(None);
        };
        let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
        let end = offset + 2 + length;
        if self.buffered.len() < end {
            return Ok(None);
        }
        let payload = self.buffered[offset + 2..end].to_vec();
        self.buffered.advance(end);
        Ok(Some((target, payload)))
    }

    async fn receive(&mut self) -> io::Result<(Target, Vec<u8>)> {
        loop {
            if let Some(packet) = self.packet()? {
                return Ok(packet);
            }
            self.buffered.reserve(4096);
            if self.io.read_buf(&mut self.buffered).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

struct Writer {
    io: WriteHalf<BoxStream>,
    pending: Vec<u8>,
    offset: usize,
}

impl Writer {
    async fn drain(&mut self) -> io::Result<()> {
        while self.offset < self.pending.len() {
            let written = self.io.write(&self.pending[self.offset..]).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.offset += written;
        }
        self.pending.clear();
        self.offset = 0;
        Ok(())
    }
}

impl Udp {
    pub(crate) fn new(stream: BoxStream) -> Self {
        Self::with_destination(stream, None)
    }

    pub(crate) fn with_destination(stream: BoxStream, destination: Option<Target>) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            connected: destination.is_some(),
            read: Mutex::new(Reader {
                io: read,
                buffered: BytesMut::new(),
                destination,
            }),
            write: Mutex::new(Writer {
                io: write,
                pending: Vec::new(),
                offset: 0,
            }),
        }
    }
}

impl Datagrams for Udp {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            let Ok(length) = u16::try_from(payload.len()) else {
                return Ok(());
            };
            if target.port == 0
                || (!self.connected && !(1..=usize::from(u8::MAX)).contains(&target.host.len()))
            {
                return Ok(());
            }
            let mut writer = self.write.lock().await;
            writer.drain().await?;
            let packet = &mut writer.pending;
            if !self.connected {
                if socks5::encode_address_into(packet, &target.host, target.port).is_err() {
                    return Ok(());
                }
                packet[0] = match packet[0] {
                    1 => 0,
                    4 => 1,
                    _ => 2,
                };
            }
            packet.reserve(2 + payload.len());
            packet.extend_from_slice(&length.to_be_bytes());
            packet.extend_from_slice(payload);
            writer.drain().await
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async { self.read.lock().await.receive().await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_send_keeps_its_frame_when_the_destination_changes() {
        let (wire, mut peer) = tokio::io::duplex(3);
        let udp = Udp::new(Box::new(wire));
        let first = Target {
            host: "127.0.0.1".into(),
            port: 53,
        };
        let second = Target {
            host: "a.io".into(),
            port: 80,
        };
        tokio::select! {
            biased;
            _ = udp.send_to(&first, b"ab") => panic!("expected a partial write"),
            _ = std::future::ready(()) => {}
        }
        let expected = [
            0, 127, 0, 0, 1, 0, 53, 0, 2, b'a', b'b', 2, 4, b'a', b'.', b'i', b'o', 0, 80, 0, 1,
            b'c',
        ];
        let mut received = [0; 22];
        let (sent, read) = tokio::join!(udp.send_to(&second, b"c"), peer.read_exact(&mut received));
        sent.unwrap();
        read.unwrap();
        assert_eq!(received, expected);
    }
}
