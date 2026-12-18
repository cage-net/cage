//! JA4 fingerprints for visible TLS and QUIC client handshakes.
//! Algorithm: https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md

use std::fmt::Write;

use crate::tls::{self, Reader, TcpClientHello};
use ring::digest::{SHA256, digest};

/// Incremental capture for TLS over TCP. Drop it after the first terminal outcome.
#[derive(Default)]
pub struct TcpFingerprint(TcpClientHello);

pub enum Capture {
    Pending,
    Done(Option<String>),
}

impl TcpFingerprint {
    pub fn push(&mut self, bytes: &[u8]) -> Capture {
        match self.0.push(bytes) {
            Ok(None) => Capture::Pending,
            Ok(Some(hello)) => Capture::Done(fingerprint('t', hello)),
            Err(()) => Capture::Done(None),
        }
    }
}

/// Fingerprint a complete, reassembled QUIC ClientHello including its TLS handshake header.
pub fn quic(handshake: &[u8]) -> Option<String> {
    fingerprint('q', tls::handshake_body(handshake).ok()??)
}

fn fingerprint(transport: char, hello: &[u8]) -> Option<String> {
    let mut reader = Reader(hello);
    let mut version = reader.u16()?;
    reader.take(32)?;
    reader.vec8()?; // Session ID
    let mut ciphers: Vec<_> = ids(reader.vec16()?)?.collect();
    reader.vec8()?; // Compression methods
    let mut extensions = Reader(if reader.0.is_empty() {
        &[]
    } else {
        reader.vec16()?
    });
    if !reader.0.is_empty() {
        return None;
    }

    let mut extension_ids = Vec::new();
    let mut count = 0usize;
    let mut sni = 'i';
    let mut alpn = ['0', '0'];
    let mut signatures = None;
    while !extensions.0.is_empty() {
        let id = extensions.u16()?;
        let value = extensions.vec16()?;
        if is_grease(id) {
            continue;
        }
        count += 1;
        if !matches!(id, 0x0000 | 0x0010) {
            extension_ids.push(id);
        }
        let mut value = Reader(value);
        match id {
            0x0000 => sni = 'd',
            0x000d => signatures = Some(ids(value.vec16()?)?),
            0x0010 => {
                let mut protocols = Reader(value.vec16()?);
                alpn = alpn_chars(protocols.vec8().unwrap_or_default());
            }
            0x002b => version = ids(value.vec8()?)?.max().unwrap_or(0),
            _ => {}
        }
    }

    let cipher_count = ciphers.len().min(99);
    ciphers.sort_unstable();
    extension_ids.sort_unstable();
    let cipher_hash = hash_ids(&ciphers, None::<std::iter::Empty<usize>>);
    let extension_hash = hash_ids(&extension_ids, signatures);
    let [first, last] = alpn;
    let version = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        _ => "00",
    };
    let count = count.min(99);
    Some(format!(
        "{transport}{version}{sni}{cipher_count:02}{count:02}{first}{last}_{cipher_hash}_{extension_hash}"
    ))
}

fn is_grease(id: usize) -> bool {
    id & 0x0f0f == 0x0a0a && id >> 8 == id & 0xff
}

fn ids(bytes: &[u8]) -> Option<impl Iterator<Item = usize> + '_> {
    (bytes.len() % 2 == 0).then(|| {
        bytes
            .chunks_exact(2)
            .map(|chunk| usize::from(u16::from_be_bytes([chunk[0], chunk[1]])))
            .filter(|&id| !is_grease(id))
    })
}

fn alpn_chars(bytes: &[u8]) -> [char; 2] {
    match (bytes.first(), bytes.last()) {
        (Some(&first), Some(&last))
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() =>
        {
            [char::from(first), char::from(last)]
        }
        (Some(&first), Some(&last)) => {
            const HEX: &[u8] = b"0123456789abcdef";
            [
                char::from(HEX[usize::from(first >> 4)]),
                char::from(HEX[usize::from(last & 0x0f)]),
            ]
        }
        _ => ['0', '0'],
    }
}

fn hash_ids(ids: &[usize], signatures: Option<impl Iterator<Item = usize>>) -> String {
    if ids.is_empty() {
        return "000000000000".into();
    }
    let mut raw = String::with_capacity(ids.len() * 5);
    append_ids(&mut raw, ids.iter().copied());
    if let Some(mut signatures) = signatures.map(Iterator::peekable)
        && signatures.peek().is_some()
    {
        raw.push('_');
        append_ids(&mut raw, signatures);
    }
    let mut output = String::with_capacity(12);
    for byte in &digest(&SHA256, raw.as_bytes()).as_ref()[..6] {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn append_ids(output: &mut String, ids: impl Iterator<Item = usize>) {
    for (index, id) in ids.enumerate() {
        if index != 0 {
            output.push(',');
        }
        let _ = write!(output, "{id:04x}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{client_hello, extension, record, sni_extension};

    #[test]
    fn published_ja4_vector_for_tcp_and_quic() {
        let mut extensions = vec![
            sni_extension("example.com"),
            extension(0x0010, &[0, 3, 2, b'h', b'2']),
            extension(0x002b, &[6, 3, 3, 0x2a, 0x2a, 3, 4]),
            extension(
                0x000d,
                &[
                    0, 18, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1, 0x1a, 0x1a,
                ],
            ),
        ];
        extensions.extend(
            [
                0x001b, 0x0033, 0x4469, 0x0017, 0x002d, 0x0005, 0x0023, 0x0012, 0xff01, 0x000b,
                0x000a, 0x0015, 0x3a3a,
            ]
            .map(|id| extension(id, &[])),
        );

        for _ in 0..2 {
            let mut hello = client_hello(&extensions);
            let ciphers = [
                0x4a4a_u16, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
                0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ];
            let mut encoded = vec![0, (ciphers.len() * 2) as u8];
            encoded.extend(ciphers.into_iter().flat_map(u16::to_be_bytes));
            hello.splice(39..43, encoded);
            let len = (hello.len() as u32 - 4).to_be_bytes();
            hello[1..4].copy_from_slice(&len[1..]);
            assert_eq!(
                quic(&hello).as_deref(),
                Some("q13d1516h2_8daaf6152771_e5627efa2ab1")
            );

            // Split both the handshake header and the records across reads.
            let wire = [record(&hello[..3]), record(&hello[3..])].concat();
            let mut capture = TcpFingerprint::default();
            for byte in &wire[..wire.len() - 1] {
                assert!(matches!(capture.push(&[*byte]), Capture::Pending));
            }
            assert!(matches!(
                capture.push(&wire[wire.len() - 1..]),
                Capture::Done(Some(value)) if value == "t13d1516h2_8daaf6152771_e5627efa2ab1"
            ));
            extensions.reverse();
        }
    }

    #[test]
    fn non_ascii_alpn_and_no_extensions() {
        assert_eq!(alpn_chars(&[0xab, 0xcd]), ['a', 'd']);
        assert_eq!(alpn_chars(&[0x61, 0x20]), ['6', '0']);
        assert_eq!(alpn_chars(b"h"), ['h', 'h']);
        assert_eq!(
            quic(&client_hello(&[])).as_deref(),
            Some("q12i010000_0f2cb44170f4_000000000000")
        );
    }

    #[test]
    fn retains_scsv_and_signature_order_and_uses_only_the_first_alpn() {
        for (algorithms, hash) in [
            ([0x08, 0x04, 0x04, 0x03], "9cb16391150f"),
            ([0x04, 0x03, 0x08, 0x04], "ef5f37ab036a"),
        ] {
            let mut signatures = vec![0, 6, 0xca, 0xca];
            signatures.extend(algorithms);
            let mut hello = client_hello(&[
                extension(0x002b, &[6, 3, 4, 0xfa, 0xfa, 3, 3]),
                extension(0x0010, b"\x00\x0c\x08http/1.1\x02h2"),
                extension(0x000d, &signatures),
            ]);
            hello.splice(
                39..43,
                [
                    0, 12, 0x56, 0, 0xfe, 0, 0x2a, 0x2a, 0, 0xff, 0, 0x2f, 0x13, 1,
                ],
            );
            let len = (hello.len() as u32 - 4).to_be_bytes();
            hello[1..4].copy_from_slice(&len[1..]);
            let expected = format!("q13i0503h1_f97c167a70c4_{hash}");
            assert_eq!(quic(&hello).as_deref(), Some(expected.as_str()));
            assert!(quic(&hello[..hello.len() - 1]).is_none());
        }
    }
}
