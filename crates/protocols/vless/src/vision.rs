//! XTLS Vision framing. See XTLS/Xray-core proxy/proxy.go.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use transport::vision::Control;

const MAX_CONTENT: usize = 16 * 1024;

pub(crate) struct Vision<S> {
    inner: S,
    control: Control,
    uuid: [u8; 16],
    first_write: bool,
    write_padding: bool,
    staged: Vec<u8>,
    written: usize,
    accepted: usize,
    switch_write: bool,
    read_header: Vec<u8>,
    first_read: bool,
    content: usize,
    padding: usize,
    command: u8,
    read_padding: bool,
    fallback: Vec<u8>,
    packets: u8,
    is_tls: bool,
    tls13: bool,
    server_hello: Vec<u8>,
    inspected: bool,
    /// The server sees the inner ServerHello in its own writes rather than in reads.
    server: bool,
    /// Raw bytes (the VLESS response header) sent before the first frame.
    prefix: Vec<u8>,
    prefix_written: usize,
}

impl<S> Vision<S> {
    /// Server side: `response` is written unframed ahead of the first padded frame,
    /// at the latest on flush; it is dropped if the stream shuts down before any write.
    pub(crate) fn server(inner: S, uuid: [u8; 16], control: Control, response: Vec<u8>) -> Self {
        Self {
            server: true,
            prefix: response,
            ..Self::new(inner, uuid, control)
        }
    }

    pub(crate) fn new(inner: S, uuid: [u8; 16], control: Control) -> Self {
        Self {
            server: false,
            prefix: Vec::new(),
            prefix_written: 0,
            inner,
            control,
            uuid,
            first_write: true,
            write_padding: true,
            staged: Vec::new(),
            written: 0,
            accepted: 0,
            switch_write: false,
            read_header: Vec::new(),
            first_read: true,
            content: 0,
            padding: 0,
            command: 0,
            read_padding: true,
            fallback: Vec::new(),
            packets: 8,
            is_tls: false,
            tls13: false,
            server_hello: Vec::new(),
            inspected: false,
        }
    }

    fn inspect_server(&mut self, data: &[u8]) {
        if self.inspected {
            return;
        }
        let room = 65540usize.saturating_sub(self.server_hello.len());
        self.server_hello
            .extend_from_slice(&data[..data.len().min(room)]);
        let b = &self.server_hello;
        if b.len() < 5 {
            return;
        }
        if b[..3] != [22, 3, 3] {
            self.inspected = true;
            return;
        }
        let length = u16::from_be_bytes([b[3], b[4]]) as usize + 5;
        if b.len() < length {
            return;
        }
        self.inspected = true;
        // TLS record + ServerHello handshake header + legacy version/random/session id.
        if length < 44 || b[5] != 2 {
            return;
        }
        self.is_tls = true;
        let mut offset = 44 + b[43] as usize;
        if offset + 5 > length {
            return;
        }
        let cipher = u16::from_be_bytes([b[offset], b[offset + 1]]);
        offset += 3; // cipher suite and compression
        let end = offset + 2 + u16::from_be_bytes([b[offset], b[offset + 1]]) as usize;
        offset += 2;
        if end > length {
            return;
        }
        while offset + 4 <= end {
            let kind = u16::from_be_bytes([b[offset], b[offset + 1]]);
            let n = u16::from_be_bytes([b[offset + 2], b[offset + 3]]) as usize;
            offset += 4;
            if offset + n > end {
                return;
            }
            if kind == 43 && n == 2 && b[offset..offset + n] == [3, 4] {
                self.tls13 = matches!(cipher, 0x1301..=0x1303);
            }
            offset += n;
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn truncated() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete Vision response")
}

impl<S: AsyncRead + Unpin> AsyncRead for Vision<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !this.fallback.is_empty() {
                let n = buf.remaining().min(this.fallback.len());
                buf.put_slice(&this.fallback[..n]);
                this.fallback.drain(..n);
                return Poll::Ready(Ok(()));
            }
            if !this.read_padding {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.content > 0 {
                let limit = this.content.min(buf.remaining());
                let mut part = ReadBuf::new(buf.initialize_unfilled_to(limit));
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
                let n = part.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(truncated()));
                }
                if !this.server {
                    this.inspect_server(part.filled());
                }
                this.content -= n;
                buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.padding > 0 {
                let mut scratch = [0u8; 2048];
                let n = this.padding.min(scratch.len());
                let mut part = ReadBuf::new(&mut scratch[..n]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
                let n = part.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(truncated()));
                }
                this.padding -= n;
                continue;
            }
            if this.command != 0 {
                this.read_padding = false;
                if this.command == 2 {
                    this.control.direct_read();
                }
                continue;
            }
            let needed = if this.first_read { 16 } else { 5 };
            while this.read_header.len() < needed {
                let mut scratch = [0u8; 16];
                let mut part = ReadBuf::new(&mut scratch[..needed - this.read_header.len()]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
                if part.filled().is_empty() {
                    // An empty response is valid at a frame boundary.
                    if this.read_header.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(truncated()));
                }
                this.read_header.extend_from_slice(part.filled());
                if this.first_read && !this.uuid.starts_with(&this.read_header) {
                    this.fallback = std::mem::take(&mut this.read_header);
                    this.read_padding = false;
                    break;
                }
            }
            if !this.read_padding {
                continue;
            }
            if this.first_read {
                this.first_read = false;
                this.read_header.clear();
                continue;
            }
            let h = &this.read_header;
            if h[0] > 2 {
                return Poll::Ready(Err(invalid("invalid Vision command")));
            }
            this.command = h[0];
            this.content = u16::from_be_bytes([h[1], h[2]]) as usize;
            this.padding = u16::from_be_bytes([h[3], h[4]]) as usize;
            this.read_header.clear();
            this.packets = this.packets.saturating_sub(1);
        }
    }
}

fn application_records(mut bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    while !bytes.is_empty() {
        if bytes.len() < 5 || bytes[..3] != [23, 3, 3] {
            return false;
        }
        let n = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
        if n == 0 || n + 5 > bytes.len() {
            return false;
        }
        bytes = &bytes[n + 5..];
    }
    true
}

impl<S: AsyncWrite + Unpin> Vision<S> {
    fn drive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.prefix_written < self.prefix.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.prefix[self.prefix_written..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.prefix_written += n;
        }
        while self.written < self.staged.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.staged[self.written..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += n;
        }
        if self.switch_write {
            // The final padded frame must leave rustls before any raw bytes are written.
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            self.control.direct_write();
            self.switch_write = false;
        }
        Poll::Ready(Ok(()))
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Vision<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.staged.is_empty() {
            if !this.write_padding {
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            // Inspect the entire write before splitting so a TLS record may span Vision frames.
            if this.server {
                this.inspect_server(buf);
            } else if buf.len() >= 6 && buf[..2] == [22, 3] && buf[5] == 1 {
                this.is_tls = true;
            }
            this.packets = this.packets.saturating_sub(1);
            let n = buf.len().min(64 * 1024);
            let buf = &buf[..n];
            let end =
                (this.is_tls && application_records(buf)) || (!this.is_tls && this.packets <= 1);
            let command = if end {
                if this.tls13 { 2 } else { 1 }
            } else {
                0
            };
            // Only switch after a complete application record, even when it spans writes.
            for (index, chunk) in buf.chunks(MAX_CONTENT).enumerate() {
                let mut random = [0u8; 2];
                getrandom::fill(&mut random).map_err(io::Error::other)?;
                let padding = if this.is_tls && chunk.len() < 900 {
                    900 - chunk.len() + u16::from_be_bytes(random) as usize % 500
                } else {
                    random[0] as usize
                };
                if this.first_write {
                    this.staged.extend_from_slice(&this.uuid);
                    this.first_write = false;
                }
                this.staged.push(if (index + 1) * MAX_CONTENT >= n {
                    command
                } else {
                    0
                });
                this.staged
                    .extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                this.staged
                    .extend_from_slice(&(padding as u16).to_be_bytes());
                this.staged.extend_from_slice(chunk);
                this.staged.resize(this.staged.len() + padding, 0);
            }
            this.accepted = n;
            this.written = 0;
            this.switch_write = command == 2;
            if command != 0 {
                this.write_padding = false;
            }
        }
        ready!(this.drive(cx))?;
        this.staged.clear();
        Poll::Ready(Ok(this.accepted))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drive(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // A rejected request closes without the success response.
        if this.first_write && this.prefix_written == 0 {
            this.prefix.clear();
        }
        ready!(this.drive(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    fn frame(command: u8, content: &[u8], padding: u16) -> Vec<u8> {
        let mut out = vec![command];
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.extend_from_slice(&padding.to_be_bytes());
        out.extend_from_slice(content);
        out.resize(out.len() + padding as usize, 0);
        out
    }

    #[tokio::test]
    async fn fragmented_padding_end_and_raw_response() {
        for capacity in [1, 3, 64] {
            for command in [1, 2] {
                let (client, mut server) = duplex(capacity);
                let control = Control::default();
                let mut client = Vision::new(client, [7; 16], control);
                let peer = tokio::spawn(async move {
                    let mut bytes = vec![7; 16];
                    bytes.extend(frame(0, b"hello", 31));
                    bytes.extend(frame(0, b"", 5));
                    bytes.extend(frame(command, b"world", 2));
                    bytes.extend(b"raw");
                    server.write_all(&bytes).await.unwrap();
                });
                let mut out = Vec::new();
                client.read_to_end(&mut out).await.unwrap();
                assert_eq!(out, b"helloworldraw");
                peer.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn rejects_truncated_frames_and_invalid_commands() {
        for bytes in [
            vec![7; 8],
            [vec![7; 16], vec![3, 0, 0, 0, 0]].concat(),
            [vec![7; 16], vec![1, 0, 2, 0, 0, 1]].concat(),
            [vec![7; 16], vec![1, 0, 0, 0, 1]].concat(),
        ] {
            let (client, mut server) = duplex(128);
            server.write_all(&bytes).await.unwrap();
            server.shutdown().await.unwrap();
            let mut client = Vision::new(client, [7; 16], Control::default());
            assert!(client.read_to_end(&mut Vec::new()).await.is_err());
        }
    }

    #[tokio::test]
    async fn unpadded_response_is_preserved() {
        let (client, mut server) = duplex(128);
        server.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
        server.shutdown().await.unwrap();
        let mut client = Vision::new(client, [7; 16], Control::default());
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"HTTP/1.1 200 OK\r\n");
    }

    #[tokio::test]
    async fn short_writes_preserve_frames_and_end_padding() {
        let (client, mut server) = duplex(1);
        let mut client = Vision::new(client, [7; 16], Control::default());
        let peer = tokio::spawn(async move {
            let mut uuid = [0; 16];
            server.read_exact(&mut uuid).await.unwrap();
            assert_eq!(uuid, [7; 16]);
            for index in 0..7 {
                let command = server.read_u8().await.unwrap();
                let n = server.read_u16().await.unwrap() as usize;
                let padding = server.read_u16().await.unwrap() as usize;
                let mut bytes = vec![0; n + padding];
                server.read_exact(&mut bytes).await.unwrap();
                assert_eq!(command, if index == 6 { 1 } else { 0 });
                assert_eq!(&bytes[..n], b"hello");
            }
            let mut raw = [0; 3];
            server.read_exact(&mut raw).await.unwrap();
            assert_eq!(&raw, b"raw");
        });
        for _ in 0..7 {
            client.write_all(b"hello").await.unwrap();
        }
        client.write_all(b"raw").await.unwrap();
        peer.await.unwrap();
    }
}
