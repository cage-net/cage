use ring::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    hkdf, hmac,
};
use serde::{Serialize, de::DeserializeOwned};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const VERSION: u32 = 1;
pub const CHUNK: usize = 64 * 1024;
pub const SESSION_BYTES: u64 = 512 * 1024 * 1024;
pub const TCP_BYTES: u64 = 128 * 1024 * 1024;
pub const STEADY_TCP_BYTES: u64 = 1024 * 1024 * 1024;
/// Advertise only standard HTTP/1.1 ALPN so no custom protocol identifier is exposed in plaintext TLS ClientHello.
pub const ALPN: &[u8] = b"http/1.1";
/// RFC 5705 TLS exporter label used locally (never transmitted on the wire).
pub const AUTH_EXPORTER_LABEL: &[u8] = b"EXPORTER-cage-probe-auth-v1";
pub const AUTH_TAG_LEN: usize = 32;

pub const UDP_PACKET_LEN: usize = 1200;
const UDP_NONCE_LEN: usize = 12;
pub const SID_LEN: usize = 8;
pub const UDP_KEY_LEN: usize = 32;
const UDP_TAG_LEN: usize = 16;
const UDP_HEADER_LEN: usize = UDP_NONCE_LEN + SID_LEN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

fn hkdf_32(ikm: &[u8], salt: &[u8], info: &[&[u8]]) -> [u8; 32] {
    struct Len32;
    impl hkdf::KeyType for Len32 {
        fn len(&self) -> usize {
            32
        }
    }
    let mut out = [0u8; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(ikm)
        .expand(info, Len32)
        .and_then(|okm| okm.fill(&mut out))
        .expect("fixed 32-byte HKDF output");
    out
}

/// Derives the first-frame authentication tag from the TLS session exporter and shared token, binding it to the handshake context and preventing replay.
pub fn auth_tag(token: &str, exporter: &[u8; 32]) -> [u8; AUTH_TAG_LEN] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, token.as_bytes());
    hmac::sign(&key, exporter)
        .as_ref()
        .try_into()
        .expect("HMAC-SHA256 is 32 bytes")
}

pub fn verify_auth_tag(token: &str, exporter: &[u8; 32], candidate: &[u8]) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, token.as_bytes());
    hmac::verify(&key, exporter, candidate).is_ok()
}

/// Masks the 8-byte session ID per packet with randomness to avoid fixed magic bytes or repeated session identifiers in UDP headers.
pub struct UdpMaskKey {
    secret: [u8; UDP_KEY_LEN],
    key: hmac::Key,
}

impl UdpMaskKey {
    pub fn new(secret: [u8; UDP_KEY_LEN]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
            secret,
        }
    }

    pub fn secret(&self) -> &[u8; UDP_KEY_LEN] {
        &self.secret
    }

    fn mask(&self, nonce: &[u8; UDP_NONCE_LEN]) -> [u8; SID_LEN] {
        let tag = hmac::sign(&self.key, nonce);
        tag.as_ref()[..SID_LEN]
            .try_into()
            .expect("HMAC-SHA256 exceeds SID_LEN")
    }

    pub fn mask_sid(&self, sid: &[u8; SID_LEN], nonce: &[u8; UDP_NONCE_LEN]) -> [u8; SID_LEN] {
        let mask = self.mask(nonce);
        let mut out = [0u8; SID_LEN];
        for i in 0..SID_LEN {
            out[i] = sid[i] ^ mask[i];
        }
        out
    }

    pub fn unmask_sid(
        &self,
        wire_sid: &[u8; SID_LEN],
        nonce: &[u8; UDP_NONCE_LEN],
    ) -> [u8; SID_LEN] {
        self.mask_sid(wire_sid, nonce)
    }
}

/// Per-session bidirectional UDP AEAD cipher (ChaCha20-Poly1305) with direction-specific derived keys to prevent reflection attacks.
pub struct UdpCipher {
    c2s: LessSafeKey,
    s2c: LessSafeKey,
}

impl UdpCipher {
    pub fn new(udp_key: &[u8; UDP_KEY_LEN]) -> Self {
        let c2s = hkdf_32(udp_key, b"cage-probe-udp-aead-v1", &[b"c2s"]);
        let s2c = hkdf_32(udp_key, b"cage-probe-udp-aead-v1", &[b"s2c"]);
        Self {
            c2s: LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, &c2s).expect("32-byte ChaCha20 key"),
            ),
            s2c: LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, &s2c).expect("32-byte ChaCha20 key"),
            ),
        }
    }

    fn key(&self, direction: Direction) -> &LessSafeKey {
        match direction {
            Direction::ClientToServer => &self.c2s,
            Direction::ServerToClient => &self.s2c,
        }
    }

    /// Seals a fixed 1200-byte high-entropy encrypted UDP probe packet: `[12B Nonce][8B masked SID][1164B ciphertext][16B Poly1305 Tag]`.
    pub fn seal(
        &self,
        mask_key: &UdpMaskKey,
        sid: &[u8; SID_LEN],
        direction: Direction,
        kind: u8,
        seq: u32,
    ) -> io::Result<Vec<u8>> {
        self.seal_sized(mask_key, sid, direction, kind, seq, UDP_PACKET_LEN)
    }

    pub fn seal_sized(
        &self,
        mask_key: &UdpMaskKey,
        sid: &[u8; SID_LEN],
        direction: Direction,
        kind: u8,
        seq: u32,
        packet_bytes: usize,
    ) -> io::Result<Vec<u8>> {
        if !(crate::udp::MIN_PACKET_BYTES..=crate::udp::MAX_PACKET_BYTES).contains(&packet_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP packet size out of range",
            ));
        }
        let ciphertext_end = packet_bytes - UDP_TAG_LEN;
        let mut nonce_bytes = [0u8; UDP_NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|e| io::Error::other(e.to_string()))?;
        let wire_sid = mask_key.mask_sid(sid, &nonce_bytes);
        let mut bytes = vec![0u8; packet_bytes];
        bytes[..UDP_NONCE_LEN].copy_from_slice(&nonce_bytes);
        bytes[UDP_NONCE_LEN..UDP_HEADER_LEN].copy_from_slice(&wire_sid);
        bytes[UDP_HEADER_LEN] = kind;
        bytes[UDP_HEADER_LEN + 1..UDP_HEADER_LEN + 5].copy_from_slice(&seq.to_be_bytes());
        let tag = self
            .key(direction)
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&wire_sid),
                &mut bytes[UDP_HEADER_LEN..ciphertext_end],
            )
            .map_err(|_| io::Error::other("failed to encrypt UDP probe packet"))?;
        bytes[ciphertext_end..].copy_from_slice(tag.as_ref());
        Ok(bytes)
    }

    /// Recovers the 8-byte session ID in O(1) using `mask_key` and the per-packet random nonce for fast server session lookup.
    pub fn peek_sid(mask_key: &UdpMaskKey, bytes: &[u8]) -> Option<[u8; SID_LEN]> {
        if !(crate::udp::MIN_PACKET_BYTES..=crate::udp::MAX_PACKET_BYTES).contains(&bytes.len()) {
            return None;
        }
        let nonce: [u8; UDP_NONCE_LEN] = bytes[..UDP_NONCE_LEN].try_into().ok()?;
        let wire_sid: [u8; SID_LEN] = bytes[UDP_NONCE_LEN..UDP_HEADER_LEN].try_into().ok()?;
        Some(mask_key.unmask_sid(&wire_sid, &nonce))
    }

    /// Verifies the Poly1305 authentication tag and decrypts `(kind, seq)`; returns `None` for tampered, wrong-direction, or forged packets.
    pub fn open(&self, direction: Direction, bytes: &[u8]) -> Option<(u8, u32)> {
        if !(crate::udp::MIN_PACKET_BYTES..=crate::udp::MAX_PACKET_BYTES).contains(&bytes.len()) {
            return None;
        }
        let nonce: [u8; UDP_NONCE_LEN] = bytes[..UDP_NONCE_LEN].try_into().ok()?;
        let wire_sid = &bytes[UDP_NONCE_LEN..UDP_HEADER_LEN];
        let mut buffer = [0u8; crate::udp::MAX_PACKET_BYTES - UDP_HEADER_LEN];
        let ciphertext = &mut buffer[..bytes.len() - UDP_HEADER_LEN];
        ciphertext.copy_from_slice(&bytes[UDP_HEADER_LEN..]);
        let plaintext = self
            .key(direction)
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(wire_sid),
                ciphertext,
            )
            .ok()?;
        if plaintext.len() < 5 {
            return None;
        }
        let kind = plaintext[0];
        let seq = u32::from_be_bytes(plaintext[1..5].try_into().ok()?);
        Some((kind, seq))
    }
}

pub async fn write<T: Serialize>(
    stream: &mut (impl AsyncWrite + Unpin + ?Sized),
    value: &T,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > 65536 {
        return Err(io::Error::other("control message too large"));
    }
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await
}

pub async fn read<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin + ?Sized),
) -> io::Result<T> {
    let len = stream.read_u32().await? as usize;
    if len > 65536 {
        return Err(io::Error::other("control message too large"));
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    pub version: u32,
    pub session: Option<String>,
    pub command: Command,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Command {
    Open,
    Ping,
    Download {
        seconds: u32,
        bytes: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        steady: Option<bool>,
    },
    Upload {
        seconds: u32,
        bytes: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        steady: Option<bool>,
    },
    UdpTrain {
        count: u32,
        interval_ms: u32,
    },
    UdpStats,
    ReverseRoute {
        rounds: u8,
    },
    ReverseMtu,
    UdpPrepare {
        train: crate::udp::Train,
    },
    UdpMeasureDown {
        stage: u16,
    },
    UdpMeasureStats {
        stage: u16,
    },
    Close,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    pub version: u32,
    pub error: Option<String>,
    pub session: Option<String>,
    pub udp_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_mask_key: Option<String>,
    pub udp_port: u16,
    pub observed_peer: Option<String>,
    pub transfer: Option<crate::Transfer>,
    pub sequences: Vec<u32>,
    pub sent: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<crate::RouteReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_mtu: Option<crate::PathMtuReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_stage: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_received: Option<crate::udp::Capture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_sent: Option<crate::udp::Sent>,
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
        let high = char::from(pair[0]).to_digit(16)? as u8;
        let low = char::from(pair[1]).to_digit(16)? as u8;
        *byte = (high << 4) | low;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oversized_control_frame_is_rejected_before_body_allocation() {
        let (mut client, mut server) = tokio::io::duplex(16);
        client.write_u32(65537).await.unwrap();
        let result = read::<serde_json::Value>(&mut server).await;
        assert!(result.unwrap_err().to_string().contains("too large"));
    }

    #[test]
    fn wire_commands_use_camel_case_and_standard_alpn() {
        assert_eq!(ALPN, b"http/1.1");
        let req = serde_json::to_value(Request {
            version: VERSION,
            session: Some("0123456789abcdef".into()),
            command: Command::UdpTrain {
                count: 200,
                interval_ms: 20,
            },
        })
        .unwrap();
        assert_eq!(
            req,
            serde_json::json!({
                "version": 1,
                "session": "0123456789abcdef",
                "command": {
                    "type": "udpTrain",
                    "count": 200,
                    "intervalMs": 20,
                }
            })
        );
        assert!(req.get("token").is_none());
        assert!(
            serde_json::from_value::<Command>(serde_json::json!({
                "type": "udpTrain",
                "count": 200,
                "interval_ms": 20,
            }))
            .is_err()
        );
    }

    #[test]
    fn auth_tag_is_bound_to_token_and_tls_exporter() {
        let exporter_a = [0x11u8; 32];
        let exporter_b = [0x22u8; 32];
        let token = "a".repeat(32);
        let tag = auth_tag(&token, &exporter_a);
        assert!(verify_auth_tag(&token, &exporter_a, &tag));
        assert!(!verify_auth_tag(&token, &exporter_b, &tag));
        assert!(!verify_auth_tag(&"b".repeat(32), &exporter_a, &tag));
        assert!(!verify_auth_tag(&token, &exporter_a, &tag[..31]));
    }

    #[test]
    fn hex_decode_requires_two_ascii_hex_digits_per_byte() {
        assert_eq!(hex_decode::<2>("aB09"), Some([0xab, 9]));
        assert_eq!(hex_decode::<2>("abc"), None);
        assert_eq!(hex_decode::<1>("+1"), None);
        assert_eq!(hex_decode::<1>("é"), None);
    }

    #[test]
    fn encrypted_udp_packets_hide_metadata_and_reject_tampering_or_reflection() {
        let mask_key = UdpMaskKey::new([0x4b; UDP_KEY_LEN]);
        let sid = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18];
        let udp_key = [0x42u8; UDP_KEY_LEN];
        let cipher = UdpCipher::new(&udp_key);

        let pkt1 = cipher
            .seal(&mask_key, &sid, Direction::ClientToServer, 0, 42)
            .unwrap();
        let pkt2 = cipher
            .seal(&mask_key, &sid, Direction::ClientToServer, 0, 42)
            .unwrap();
        assert_eq!(pkt1.len(), UDP_PACKET_LEN);
        assert_eq!(pkt2.len(), UDP_PACKET_LEN);
        // Identical plaintext produces a distinct random nonce, masked SID, and ciphertext each time.
        assert_ne!(&pkt1[..UDP_NONCE_LEN], &pkt2[..UDP_NONCE_LEN]);
        assert_ne!(
            &pkt1[UDP_NONCE_LEN..UDP_HEADER_LEN],
            &pkt2[UDP_NONCE_LEN..UDP_HEADER_LEN]
        );
        assert_ne!(&pkt1[UDP_HEADER_LEN..], &pkt2[UDP_HEADER_LEN..]);
        // Contains no plaintext magic bytes, plaintext SID, or all-zero tail.
        for forbidden in [b"CGPR".as_slice(), b"CGLA", b"CAGE", &sid] {
            assert!(!pkt1.windows(forbidden.len()).any(|w| w == forbidden));
        }
        let zero_count = pkt1.iter().filter(|&&b| b == 0).count();
        assert!(
            zero_count < 32,
            "encrypted packet unexpectedly sparse: {zero_count} zeros"
        );

        // Normal routing and decryption.
        assert_eq!(UdpCipher::peek_sid(&mask_key, &pkt1), Some(sid));
        assert_eq!(cipher.open(Direction::ClientToServer, &pkt1), Some((0, 42)));
        // Direction isolation: server-to-client key cannot decrypt client-to-server packets, preventing reflection attacks.
        assert_eq!(cipher.open(Direction::ServerToClient, &pkt1), None);
        // Wrong mask key cannot recover the SID.
        let wrong_mask = UdpMaskKey::new([0x58; UDP_KEY_LEN]);
        assert_ne!(UdpCipher::peek_sid(&wrong_mask, &pkt1), Some(sid));
        // Tampering with nonce, masked SID, ciphertext, or tag is rejected by AEAD.
        for index in [0, UDP_NONCE_LEN, UDP_HEADER_LEN, UDP_PACKET_LEN - 1] {
            let mut tampered = pkt1.clone();
            tampered[index] ^= 0x01;
            assert_eq!(cipher.open(Direction::ClientToServer, &tampered), None);
        }
        // All-zero and truncated packets are rejected.
        assert_eq!(
            cipher.open(Direction::ClientToServer, &vec![0u8; UDP_PACKET_LEN]),
            None
        );
        assert_eq!(
            cipher.open(Direction::ClientToServer, &pkt1[..UDP_PACKET_LEN - 1]),
            None
        );
    }
}
