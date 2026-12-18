//! TLS ClientHello: identify the protocol and extract SNI (the `server_name` extension).

use crate::{AppProtocol, MAX_BUFFER, Outcome, valid_host_name};

const RECORD_HEADER: usize = 5;
const MAX_RECORD_PAYLOAD: usize = 16 * 1024 + 2048;
pub(crate) const HANDSHAKE_CLIENT_HELLO: u8 = 1;
pub(crate) const EXTENSION_SERVER_NAME: usize = 0;
pub(crate) const NAME_TYPE_HOST: usize = 0;

/// Parse result for a complete ClientHello.
pub(crate) enum Hello {
    /// Hostname, or `None` if SNI is absent or malformed.
    Complete(Option<String>),
    Incomplete,
    /// Not a ClientHello.
    Invalid,
}

/// Inspect record-framed TLS (as carried over TCP).
pub(crate) fn probe(data: &[u8]) -> Outcome {
    match TcpClientHello::default().push(data) {
        Ok(Some(hello)) => Outcome::done(AppProtocol::Tls, server_name(hello)),
        Ok(None) => Outcome::Incomplete,
        Err(()) => Outcome::Unknown,
    }
}

/// Parse a raw handshake message without a record layer (as carried in QUIC CRYPTO streams).
pub(crate) fn handshake(data: &[u8]) -> Hello {
    match handshake_body(data) {
        Ok(Some(body)) => Hello::Complete(server_name(body)),
        Ok(None) => Hello::Incomplete,
        Err(()) => Hello::Invalid,
    }
}

pub(crate) fn handshake_body(data: &[u8]) -> Result<Option<&[u8]>, ()> {
    if data
        .first()
        .is_some_and(|&kind| kind != HANDSHAKE_CLIENT_HELLO)
    {
        return Err(());
    }
    let Some(header) = data.get(..4) else {
        return Ok(None);
    };
    let length = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
    if length + 4 > MAX_BUFFER {
        return Err(());
    }
    Ok(data.get(4..4 + length))
}

/// Reassemble the first TLS handshake message without rescanning processed records.
#[derive(Default)]
pub(crate) struct TcpClientHello {
    header: [u8; RECORD_HEADER],
    header_len: usize,
    remaining: usize,
    handshake: Vec<u8>,
    seen: usize,
}

impl TcpClientHello {
    pub(crate) fn push(&mut self, data: &[u8]) -> Result<Option<&[u8]>, ()> {
        let count = data.len().min(MAX_BUFFER - self.seen);
        self.seen += count;
        let mut data = &data[..count];
        while !data.is_empty() {
            if self.remaining == 0 {
                let count = data.len().min(RECORD_HEADER - self.header_len);
                let end = self.header_len + count;
                self.header[self.header_len..end].copy_from_slice(&data[..count]);
                self.header_len = end;
                data = &data[count..];
                if self.header[0] != 0x16 || (end >= 2 && self.header[1] != 3) {
                    return Err(());
                }
                if end < RECORD_HEADER {
                    break;
                }
                let length = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                if length == 0 || length > MAX_RECORD_PAYLOAD {
                    return Err(());
                }
                self.header_len = 0;
                self.remaining = length;
            }
            let count = data.len().min(self.remaining);
            self.handshake.extend_from_slice(&data[..count]);
            data = &data[count..];
            self.remaining -= count;
            if self.remaining == 0 && handshake_body(&self.handshake)?.is_some() {
                return handshake_body(&self.handshake);
            }
        }
        if self.seen == MAX_BUFFER {
            return Err(());
        }
        Ok(None)
    }
}

pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|bytes| usize::from(bytes[0]))
    }

    pub(crate) fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|bytes| usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
    }

    pub(crate) fn vec8(&mut self) -> Option<&'a [u8]> {
        let length = self.u8()?;
        self.take(length)
    }

    pub(crate) fn vec16(&mut self) -> Option<&'a [u8]> {
        let length = self.u16()?;
        self.take(length)
    }
}

fn server_name(hello: &[u8]) -> Option<String> {
    let mut reader = Reader(hello);
    reader.take(2 + 32)?; // legacy_version + random
    reader.vec8()?; // session_id
    reader.vec16()?; // cipher_suites
    reader.vec8()?; // compression_methods
    let mut extensions = Reader(reader.vec16()?);
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let body = extensions.vec16()?;
        if kind == EXTENSION_SERVER_NAME {
            return host_name(body);
        }
    }
    None
}

fn host_name(body: &[u8]) -> Option<String> {
    let mut list = Reader(Reader(body).vec16()?);
    while !list.0.is_empty() {
        let kind = list.u8()?;
        let name = list.vec16()?;
        if kind == NAME_TYPE_HOST {
            return valid_host_name(name);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{client_hello, extension, record, sni_extension};

    fn named(name: &str) -> Vec<u8> {
        record(&client_hello(&[
            extension(0x002b, &[2, 3, 4]),
            sni_extension(name),
        ]))
    }

    fn tls(host: Option<&str>) -> Outcome {
        Outcome::done(AppProtocol::Tls, host.map(Into::into))
    }

    #[test]
    fn extracts_server_name() {
        assert_eq!(probe(&named("Example.COM")), tls(Some("example.com")));
    }

    #[test]
    fn finds_name_when_extension_order_varies() {
        let data = record(&client_hello(&[
            extension(0x0010, &[0; 20]),
            sni_extension("a.example.org"),
            extension(0x0033, &[0; 40]),
        ]));
        assert_eq!(probe(&data), tls(Some("a.example.org")));
    }

    #[test]
    fn incomplete_at_every_prefix() {
        let data = named("example.com");
        for length in 0..data.len() {
            assert_eq!(
                probe(&data[..length]),
                Outcome::Incomplete,
                "first {length} bytes"
            );
        }
    }

    #[test]
    fn joins_hello_split_across_records() {
        let hello = client_hello(&[sni_extension("split.example.com")]);
        let (first, second) = hello.split_at(20);
        let mut data = record(first);
        assert_eq!(probe(&data), Outcome::Incomplete);
        data.extend(record(second));
        assert_eq!(probe(&data), tls(Some("split.example.com")));
    }

    #[test]
    fn identified_without_server_name() {
        assert_eq!(
            probe(&record(&client_hello(&[extension(0x002b, &[2, 3, 4])]))),
            tls(None)
        );
        assert_eq!(probe(&record(&client_hello(&[]))), tls(None));
        // server_name list length out of bounds.
        let mut hello = client_hello(&[sni_extension("example.com")]);
        let list_length = hello.len() - "example.com".len() - 5;
        hello[list_length..list_length + 2].copy_from_slice(&[0xff, 0xff]);
        assert_eq!(probe(&record(&hello)), tls(None));
    }

    #[test]
    fn unknown_for_non_tls_and_other_handshakes() {
        assert_eq!(probe(b"GET / HTTP/1.1\r\n"), Outcome::Unknown);
        assert_eq!(probe(&[0x16, 0x04, 0x01]), Outcome::Unknown);
        let mut hello = client_hello(&[sni_extension("example.com")]);
        hello[0] = 2;
        assert_eq!(probe(&record(&hello)), Outcome::Unknown);
    }

    #[test]
    fn rejects_invalid_host_names() {
        for name in ["1.2.3.4", "::1", "a b.com", "a..com", ".com", "café.com"] {
            assert_eq!(probe(&named(name)), tls(None), "{name}");
        }
        assert_eq!(probe(&named("example.com.")), tls(Some("example.com")));
    }
}
