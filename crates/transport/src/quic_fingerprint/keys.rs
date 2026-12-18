use bytes::BytesMut;
use quinn_proto::crypto::{CryptoError, HeaderKey, PacketKey};
use ring::aead::{self, quic};
use tokio_rustls::rustls::crypto::{self, tls13::OkmBlock};
use tokio_rustls::rustls::quic::Version;

pub(super) struct Secret {
    cipher: Cipher,
    version: Version,
    value: OkmBlock,
}

#[derive(Clone, Copy)]
enum Cipher {
    Aes128,
    Aes256,
    ChaCha,
}

impl Secret {
    pub(super) fn new(version: Version, cipher: u16, secret: &[u8]) -> Option<Self> {
        let cipher = match (cipher, secret.len()) {
            (0x1301, 32) => Cipher::Aes128,
            (0x1302, 48) => Cipher::Aes256,
            (0x1303, 32) => Cipher::ChaCha,
            _ => return None,
        };
        Some(Self {
            cipher,
            version,
            value: OkmBlock::new(secret),
        })
    }

    fn expand(&self, label: &[u8], output: &mut [u8]) {
        let suite = match self.cipher {
            Cipher::Aes128 => crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
            Cipher::Aes256 => crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
            Cipher::ChaCha => crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        };
        let expander = suite
            .tls13()
            .unwrap()
            .hkdf_provider
            .expander_for_okm(&self.value);
        let length = (output.len() as u16).to_be_bytes();
        let prefix: &[u8] = if matches!(self.version, Version::V2) {
            b"tls13 quicv2 "
        } else {
            b"tls13 quic "
        };
        let label_length = [(prefix.len() + label.len()) as u8];
        expander
            .expand_slice(&[&length, &label_length, prefix, label, &[0]], output)
            .expect("QUIC HKDF outputs are within the HKDF length limit");
    }

    pub(super) fn next_packet(&mut self) -> Box<dyn PacketKey> {
        let mut storage = [0u8; 48];
        let next = &mut storage[..self.value.as_ref().len()];
        self.expand(b"ku", next);
        self.value = OkmBlock::new(next);
        self.packet()
    }

    pub(super) fn packet(&self) -> Box<dyn PacketKey> {
        let (algorithm, confidentiality, integrity) = match self.cipher {
            Cipher::Aes128 => (&aead::AES_128_GCM, 1 << 23, 1 << 52),
            Cipher::Aes256 => (&aead::AES_256_GCM, 1 << 23, 1 << 52),
            Cipher::ChaCha => (&aead::CHACHA20_POLY1305, u64::MAX, 1 << 36),
        };
        let mut storage = [0; 32];
        let key = &mut storage[..algorithm.key_len()];
        self.expand(b"key", key);
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(algorithm, key).unwrap());
        let mut iv = [0; 12];
        self.expand(b"iv", &mut iv);
        Box::new(PacketProtection {
            key,
            iv,
            confidentiality,
            integrity,
        })
    }

    pub(super) fn header(&self) -> Box<dyn HeaderKey> {
        let algorithm = match self.cipher {
            Cipher::Aes128 => &quic::AES_128,
            Cipher::Aes256 => &quic::AES_256,
            Cipher::ChaCha => &quic::CHACHA20,
        };
        let mut storage = [0; 32];
        let key = &mut storage[..algorithm.key_len()];
        self.expand(b"hp", key);
        Box::new(HeaderProtection(
            quic::HeaderProtectionKey::new(algorithm, key).unwrap(),
        ))
    }
}

struct PacketProtection {
    key: aead::LessSafeKey,
    iv: [u8; 12],
    confidentiality: u64,
    integrity: u64,
}

impl PacketProtection {
    fn nonce(&self, number: u64) -> aead::Nonce {
        let mut nonce = self.iv;
        for (byte, number) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
            *byte ^= number;
        }
        aead::Nonce::assume_unique_for_key(nonce)
    }
}

impl PacketKey for PacketProtection {
    fn encrypt(&self, number: u64, buffer: &mut [u8], header_length: usize) {
        let (header, payload) = buffer.split_at_mut(header_length);
        let (body, tag) = payload.split_at_mut(payload.len() - self.tag_len());
        let sealed = self
            .key
            .seal_in_place_separate_tag(self.nonce(number), aead::Aad::from(header), body)
            .expect("a QUIC packet fits within the AEAD input limit");
        tag.copy_from_slice(sealed.as_ref());
    }

    fn decrypt(
        &self,
        number: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let length = self
            .key
            .open_in_place(self.nonce(number), aead::Aad::from(header), payload)
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(length);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.key.algorithm().tag_len()
    }
    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality
    }
    fn integrity_limit(&self) -> u64 {
        self.integrity
    }
}

struct HeaderProtection(quic::HeaderProtectionKey);

impl HeaderProtection {
    fn apply(&self, offset: usize, packet: &mut [u8], decrypt: bool) {
        let (header, sample) = packet.split_at_mut(offset + 4);
        let mask = self.0.new_mask(&sample[..self.sample_size()]).unwrap();
        let first = header[0];
        header[0] ^= mask[0] & if first & 0x80 == 0 { 0x1f } else { 0x0f };
        let unmasked = if decrypt { header[0] } else { first };
        let number_len = usize::from(unmasked & 3) + 1;
        for (byte, mask) in header[offset..offset + number_len]
            .iter_mut()
            .zip(&mask[1..])
        {
            *byte ^= mask;
        }
    }
}

impl HeaderKey for HeaderProtection {
    fn decrypt(&self, offset: usize, packet: &mut [u8]) {
        self.apply(offset, packet, true);
    }
    fn encrypt(&self, offset: usize, packet: &mut [u8]) {
        self.apply(offset, packet, false);
    }
    fn sample_size(&self) -> usize {
        self.0.algorithm().sample_len()
    }
}
