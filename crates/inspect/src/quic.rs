//! Identifies QUIC client Initial packets and extracts the TLS SNI.
//!
//! Initial packet protection keys are derived solely from the public salt and Destination Connection ID (RFC 9001 §5.2),
//! allowing passive decryption to extract the ClientHello from CRYPTO frames.
//! Because a ClientHello may span multiple Initial packets, callers feed datagrams one by one into [`DatagramInspector::push`] until resolved.
//!
//! Supports QUIC v1 (RFC 9000) and v2 (RFC 9369) only. The real hostname is visible only when ECH is not used.

use crate::tls::{self, Hello};
use crate::{AppProtocol, Outcome};
use ring::aead::{self, quic};
use ring::hkdf;
use std::collections::BTreeMap;

/// Buffer cap for the CRYPTO stream (offset and total bytes). Exceeding it without a complete ClientHello yields no SNI.
const MAX_CRYPTO: usize = 16 * 1024;
/// Maximum Connection ID length (RFC 9000 §17.2).
const MAX_CONNECTION_ID: usize = 20;
const TAG_LENGTH: usize = 16;

struct Version {
    wire: u32,
    salt: [u8; 20],
    /// Long-header packet type bits for Initial packets.
    initial_type: u8,
    key_label: &'static str,
    iv_label: &'static str,
    hp_label: &'static str,
}

const VERSIONS: [Version; 2] = [
    Version {
        wire: 0x0000_0001,
        salt: [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ],
        initial_type: 0,
        key_label: "quic key",
        iv_label: "quic iv",
        hp_label: "quic hp",
    },
    Version {
        wire: 0x6b33_43cf,
        salt: [
            0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
            0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
        ],
        initial_type: 1,
        key_label: "quicv2 key",
        iv_label: "quicv2 iv",
        hp_label: "quicv2 hp",
    },
];

/// Stateful datagram-flow inspector (one instance per UDP flow). Currently detects QUIC only.
///
/// Inspects only the first QUIC packet in each datagram (client Initial always comes first).
#[derive(Default)]
pub struct DatagramInspector {
    connection: Option<Connection>,
    /// CRYPTO stream fragments keyed by stream offset.
    segments: BTreeMap<usize, Vec<u8>>,
}

struct Connection {
    version: &'static Version,
    dcid: Vec<u8>,
    keys: Keys,
}

impl DatagramInspector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed the next datagram.
    ///
    /// - Returns `Unknown` if the first datagram is not a decryptable client Initial;
    /// - Ignores subsequent datagrams unrelated to this connection (returning `Incomplete`);
    /// - Once decrypted, the flow is confirmed as QUIC; returns `Done` (possibly with `host: None`) when ClientHello completes or cannot be parsed further.
    pub fn push(&mut self, datagram: &[u8]) -> Outcome {
        let started = self.connection.is_some();
        let Some(payload) = self.open(datagram) else {
            return if started {
                Outcome::Incomplete
            } else {
                Outcome::Unknown
            };
        };
        if !collect_crypto(&payload, &mut self.segments) {
            return Outcome::done(AppProtocol::Quic, None);
        }
        match tls::handshake(&self.assembled()) {
            Hello::Complete(host) => Outcome::done(AppProtocol::Quic, host),
            Hello::Incomplete => Outcome::Incomplete,
            Hello::Invalid => Outcome::done(AppProtocol::Quic, None),
        }
    }

    /// Contiguous CRYPTO bytes starting from offset 0.
    fn assembled(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (&offset, data) in &self.segments {
            if offset > out.len() {
                break;
            }
            let skip = out.len() - offset;
            if skip < data.len() {
                out.extend_from_slice(&data[skip..]);
            }
        }
        out
    }

    /// Decrypt the first Initial packet in the datagram and return its frame payload.
    fn open(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        let header = Header::parse(datagram)?;
        let Some(connection) = &self.connection else {
            let keys = Keys::derive(header.version, header.dcid)?;
            let payload = keys.open(datagram, &header)?;
            self.connection = Some(Connection {
                version: header.version,
                dcid: header.dcid.to_vec(),
                keys,
            });
            return Some(payload);
        };
        if connection.version.wire != header.version.wire || connection.dcid != header.dcid {
            return None;
        }
        connection.keys.open(datagram, &header)
    }
}

/// Decryption-relevant fields of a QUIC long header.
struct Header<'a> {
    version: &'static Version,
    dcid: &'a [u8],
    /// Byte offset where the packet number field starts.
    pn_offset: usize,
    /// Total length of packet number plus payload (including authentication tag).
    length: usize,
}

impl<'a> Header<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        let first = *data.first()?;
        // Long header with fixed bit set to 1.
        if first & 0xc0 != 0xc0 {
            return None;
        }
        let mut cursor = Cursor(&data[1..]);
        let wire = u32::from_be_bytes(cursor.take(4)?.try_into().ok()?);
        let version = VERSIONS.iter().find(|version| version.wire == wire)?;
        if (first >> 4) & 0x3 != version.initial_type {
            return None;
        }
        let dcid = cursor.take_prefixed()?;
        cursor.take_prefixed()?; // scid
        if dcid.len() > MAX_CONNECTION_ID {
            return None;
        }
        let token = cursor.varint()?;
        cursor.take(token)?;
        let length = cursor.varint()?;
        let pn_offset = data.len() - cursor.0.len();
        if length > cursor.0.len() {
            return None;
        }
        Some(Self {
            version,
            dcid,
            pn_offset,
            length,
        })
    }
}

struct Keys {
    key: aead::LessSafeKey,
    iv: [u8; 12],
    hp: quic::HeaderProtectionKey,
}

/// Client Initial key material derived from the Connection ID.
struct Material {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

impl Material {
    fn derive(version: &Version, dcid: &[u8]) -> Option<Self> {
        let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, &version.salt).extract(dcid);
        let mut secret = [0u8; 32];
        expand_label(&initial, "client in", &mut secret)?;
        let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &secret);
        let mut material = Self {
            key: [0; 16],
            iv: [0; 12],
            hp: [0; 16],
        };
        expand_label(&client, version.key_label, &mut material.key)?;
        expand_label(&client, version.iv_label, &mut material.iv)?;
        expand_label(&client, version.hp_label, &mut material.hp)?;
        Some(material)
    }
}

impl Keys {
    fn derive(version: &Version, dcid: &[u8]) -> Option<Self> {
        let material = Material::derive(version, dcid)?;
        Some(Self {
            key: aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::AES_128_GCM, &material.key).ok()?,
            ),
            iv: material.iv,
            hp: quic::HeaderProtectionKey::new(&quic::AES_128, &material.hp).ok()?,
        })
    }

    /// Remove header protection, decrypt, and return the frame payload. Uses the truncated packet number directly, which holds for a connection's initial packets.
    fn open(&self, datagram: &[u8], header: &Header) -> Option<Vec<u8>> {
        let end = header.pn_offset + header.length;
        let sample_start = header.pn_offset + 4;
        if end < sample_start + TAG_LENGTH {
            return None;
        }
        let mask = self
            .hp
            .new_mask(&datagram[sample_start..sample_start + TAG_LENGTH])
            .ok()?;
        let mut packet = datagram[..end].to_vec();
        packet[0] ^= mask[0] & 0x0f;
        // Long-header reserved bits must be 0 after removing header protection.
        if packet[0] & 0x0c != 0 {
            return None;
        }
        let pn_length = usize::from(packet[0] & 0x03) + 1;
        if header.length < pn_length + TAG_LENGTH {
            return None;
        }
        let mut number = 0u64;
        for index in 0..pn_length {
            packet[header.pn_offset + index] ^= mask[1 + index];
            number = (number << 8) | u64::from(packet[header.pn_offset + index]);
        }
        let mut nonce = self.iv;
        for (byte, number) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
            *byte ^= number;
        }
        let (aad, payload) = packet.split_at_mut(header.pn_offset + pn_length);
        let plain = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(&*aad),
                payload,
            )
            .ok()?;
        Some(plain.to_vec())
    }
}

struct Length(usize);

impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// TLS 1.3 HKDF-Expand-Label with empty context.
fn expand_label(secret: &hkdf::Prk, label: &str, output: &mut [u8]) -> Option<()> {
    let length = (output.len() as u16).to_be_bytes();
    let full = [b"tls13 ", label.as_bytes()].concat();
    let label_length = [full.len() as u8];
    let info = [&length[..], &label_length, &full, &[0u8]];
    secret
        .expand(&info, Length(output.len()))
        .ok()?
        .fill(output)
        .ok()
}

/// Parse frame payload and store CRYPTO frames into `segments`. Returns `false` on malformed payload or buffer overflow.
fn collect_crypto(payload: &[u8], segments: &mut BTreeMap<usize, Vec<u8>>) -> bool {
    let mut cursor = Cursor(payload);
    while !cursor.0.is_empty() {
        let Some(kind) = cursor.varint() else {
            return false;
        };
        match kind {
            // PADDING, PING.
            0x00 | 0x01 => {}
            // ACK and ACK with ECN counts: skip.
            0x02 | 0x03 => {
                let (Some(_), Some(_), Some(ranges), Some(_)) = (
                    cursor.varint(),
                    cursor.varint(),
                    cursor.varint(),
                    cursor.varint(),
                ) else {
                    return false;
                };
                for _ in 0..ranges {
                    if cursor.varint().is_none() || cursor.varint().is_none() {
                        return false;
                    }
                }
                if kind == 0x03 && (0..3).any(|_| cursor.varint().is_none()) {
                    return false;
                }
            }
            0x06 => {
                let (Some(offset), Some(length)) = (cursor.varint(), cursor.varint()) else {
                    return false;
                };
                let Some(data) = cursor.take(length) else {
                    return false;
                };
                if offset.saturating_add(length) > MAX_CRYPTO {
                    return false;
                }
                let stored = segments.entry(offset).or_default();
                if stored.len() < data.len() {
                    *stored = data.to_vec();
                }
            }
            // Other frames are unexpected in client Initial; stop parsing with the data collected so far.
            _ => break,
        }
    }
    true
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(head)
    }

    /// Byte slice prefixed with a 1-byte length.
    fn take_prefixed(&mut self) -> Option<&'a [u8]> {
        let length = usize::from(*self.take(1)?.first()?);
        self.take(length)
    }

    /// QUIC variable-length integer (RFC 9000 §16).
    fn varint(&mut self) -> Option<usize> {
        let first = *self.0.first()?;
        let length = 1usize << (first >> 6);
        let bytes = self.take(length)?;
        let mut value = u64::from(bytes[0] & 0x3f);
        for byte in &bytes[1..] {
            value = (value << 8) | u64::from(*byte);
        }
        usize::try_from(value).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{client_hello, extension, sni_extension};

    const V1: &Version = &VERSIONS[0];
    const V2: &Version = &VERSIONS[1];
    const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    fn varint(value: usize) -> Vec<u8> {
        if value < 1 << 14 {
            (0x4000 | value as u16).to_be_bytes().to_vec()
        } else {
            (0x8000_0000 | value as u32).to_be_bytes().to_vec()
        }
    }

    fn crypto_frame(offset: usize, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x06];
        frame.extend(varint(offset));
        frame.extend(varint(data.len()));
        frame.extend(data);
        frame
    }

    /// Build a protected client Initial datagram padded to `size` bytes.
    fn initial(version: &Version, dcid: &[u8], number: u32, frames: &[u8], size: usize) -> Vec<u8> {
        let keys = Keys::derive(version, dcid).unwrap();
        let mut plain = frames.to_vec();
        plain.resize(size.max(frames.len()), 0);
        let mut header = vec![0xc0 | (version.initial_type << 4) | 0x03];
        header.extend(version.wire.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend(dcid);
        header.extend([4, 1, 2, 3, 4]); // scid
        header.push(0); // token
        header.extend(varint(4 + plain.len() + TAG_LENGTH));
        let pn_offset = header.len();
        header.extend(number.to_be_bytes());

        let mut nonce = keys.iv;
        for (byte, number) in nonce[4..].iter_mut().zip(u64::from(number).to_be_bytes()) {
            *byte ^= number;
        }
        let mut payload = plain;
        keys.key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(&header),
                &mut payload,
            )
            .unwrap();
        let mask = keys.hp.new_mask(&payload[..TAG_LENGTH]).unwrap();
        // Header-protection sample starts 4 bytes after packet number offset, i.e., at payload start.
        header[0] ^= mask[0] & 0x0f;
        for index in 0..4 {
            header[pn_offset + index] ^= mask[1 + index];
        }
        [header, payload].concat()
    }

    fn quic(host: Option<&str>) -> Outcome {
        Outcome::done(AppProtocol::Quic, host.map(Into::into))
    }

    fn hello(name: &str) -> Vec<u8> {
        client_hello(&[extension(0x002b, &[2, 3, 4]), sni_extension(name)])
    }

    #[test]
    fn derives_the_rfc9001_client_initial_keys() {
        // RFC 9001 Appendix A.1.
        let material = Material::derive(V1, &DCID).unwrap();
        assert_eq!(material.key, hex("1f369613dd76d5467730efcbe3b1a22d")[..]);
        assert_eq!(material.iv, hex("fa044b2f42a3fd3b46fb255c")[..]);
        assert_eq!(material.hp, hex("9f50449e04a0e810283a1e9933adedd2")[..]);
    }

    #[test]
    fn header_protection_matches_the_rfc9001_sample() {
        // RFC 9001 Appendix A.2.
        let hp = quic::HeaderProtectionKey::new(
            &quic::AES_128,
            &hex("9f50449e04a0e810283a1e9933adedd2"),
        )
        .unwrap();
        let mask = hp
            .new_mask(&hex("d1b1c98dd7689fb8ec11d242b123dc9b"))
            .unwrap();
        assert_eq!(mask, hex("437b9aec36")[..]);
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn extracts_server_name_from_v1_and_v2() {
        for version in [V1, V2] {
            let frames = crypto_frame(0, &hello("Example.COM"));
            let datagram = initial(version, &DCID, 0, &frames, 1200);
            assert_eq!(
                DatagramInspector::new().push(&datagram),
                quic(Some("example.com")),
                "{:#x}",
                version.wire
            );
        }
    }

    #[test]
    fn skips_ping_ack_and_padding_before_crypto() {
        let mut frames = vec![0x01, 0x00, 0x00];
        frames.extend([0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]); // ACK: one additional range
        frames.extend([0x03, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03]); // ACK with ECN counts
        frames.extend(crypto_frame(0, &hello("ack.example.org")));
        let datagram = initial(V1, &DCID, 7, &frames, 1200);
        assert_eq!(
            DatagramInspector::new().push(&datagram),
            quic(Some("ack.example.org"))
        );
    }

    #[test]
    fn joins_hello_split_across_datagrams_in_any_order() {
        let hello = hello("split.example.com");
        let (first, second) = hello.split_at(30);
        let one = initial(V1, &DCID, 0, &crypto_frame(0, first), 1200);
        let two = initial(V1, &DCID, 1, &crypto_frame(first.len(), second), 1200);

        let mut inspector = DatagramInspector::new();
        assert_eq!(inspector.push(&one), Outcome::Incomplete);
        assert_eq!(inspector.push(&two), quic(Some("split.example.com")));

        let mut inspector = DatagramInspector::new();
        assert_eq!(inspector.push(&two), Outcome::Incomplete);
        assert_eq!(inspector.push(&one), quic(Some("split.example.com")));
    }

    #[test]
    fn tolerates_duplicate_and_overlapping_crypto_frames() {
        let hello = hello("overlap.example.com");
        let mut frames = crypto_frame(0, &hello[..40]);
        frames.extend(crypto_frame(20, &hello[20..]));
        frames.extend(crypto_frame(0, &hello[..40]));
        let datagram = initial(V1, &DCID, 0, &frames, 1200);
        assert_eq!(
            DatagramInspector::new().push(&datagram),
            quic(Some("overlap.example.com"))
        );
    }

    #[test]
    fn ignores_datagrams_of_other_connections_once_started() {
        let hello = hello("first.example.com");
        let (first, second) = hello.split_at(30);
        let mut inspector = DatagramInspector::new();
        assert_eq!(
            inspector.push(&initial(V1, &DCID, 0, &crypto_frame(0, first), 1200)),
            Outcome::Incomplete
        );
        let other = initial(
            V1,
            &[9; 8],
            0,
            &crypto_frame(0, &self::hello("other.example.com")),
            1200,
        );
        assert_eq!(inspector.push(&other), Outcome::Incomplete);
        assert_eq!(inspector.push(b"not quic"), Outcome::Incomplete);
        assert_eq!(
            inspector.push(&initial(
                V1,
                &DCID,
                1,
                &crypto_frame(first.len(), second),
                1200
            )),
            quic(Some("first.example.com"))
        );
    }

    #[test]
    fn unknown_when_first_datagram_is_not_a_client_initial() {
        let datagram = initial(V1, &DCID, 0, &crypto_frame(0, &hello("example.com")), 1200);
        // Not QUIC.
        assert_eq!(
            DatagramInspector::new().push(b"GET / HTTP/1.1\r\n"),
            Outcome::Unknown
        );
        assert_eq!(DatagramInspector::new().push(&[]), Outcome::Unknown);
        assert_eq!(
            DatagramInspector::new().push(&[0x16, 0x03, 0x01, 0x00, 0x10]),
            Outcome::Unknown
        );
        // Short header.
        let mut short = datagram.clone();
        short[0] &= 0x7f;
        assert_eq!(DatagramInspector::new().push(&short), Outcome::Unknown);
        // Unsupported version.
        let mut unknown = datagram.clone();
        unknown[1..5].copy_from_slice(&0x1a2a_3a4au32.to_be_bytes());
        assert_eq!(DatagramInspector::new().push(&unknown), Outcome::Unknown);
        // v1 header carrying v2 type bits.
        let mut wrong_type = datagram.clone();
        wrong_type[0] ^= 0x10;
        assert_eq!(DatagramInspector::new().push(&wrong_type), Outcome::Unknown);
        // Truncated.
        assert_eq!(
            DatagramInspector::new().push(&datagram[..datagram.len() - 1]),
            Outcome::Unknown
        );
        assert_eq!(
            DatagramInspector::new().push(&datagram[..20]),
            Outcome::Unknown
        );
    }

    #[test]
    fn unknown_when_authentication_fails() {
        let mut datagram = initial(V1, &DCID, 0, &crypto_frame(0, &hello("example.com")), 1200);
        let last = datagram.len() - 1;
        datagram[last] ^= 1;
        assert_eq!(DatagramInspector::new().push(&datagram), Outcome::Unknown);
        // Tampered DCID causing key mismatch.
        let mut datagram = initial(V1, &DCID, 0, &crypto_frame(0, &hello("example.com")), 1200);
        datagram[6] ^= 1;
        assert_eq!(DatagramInspector::new().push(&datagram), Outcome::Unknown);
    }

    #[test]
    fn identified_without_server_name_or_beyond_limits() {
        let plain = client_hello(&[extension(0x002b, &[2, 3, 4])]);
        assert_eq!(
            DatagramInspector::new().push(&initial(V1, &DCID, 0, &crypto_frame(0, &plain), 1200)),
            quic(None)
        );
        // Handshake type is not ClientHello.
        let mut server_hello = hello("example.com");
        server_hello[0] = 2;
        assert_eq!(
            DatagramInspector::new().push(&initial(
                V1,
                &DCID,
                0,
                &crypto_frame(0, &server_hello),
                1200
            )),
            quic(None)
        );
        // Offset exceeds buffer limit.
        let far = initial(V1, &DCID, 0, &crypto_frame(MAX_CRYPTO, &[1; 8]), 1200);
        assert_eq!(DatagramInspector::new().push(&far), quic(None));
    }
}
