//! Cage Cable v1 cryptographic primitives: HKDF-SHA256 key derivation, length-prefixed context binding, and inner ChaCha20-Poly1305 / AES-256-GCM record encryption/decryption.

use ring::{
    aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    hkdf,
};
use std::{io, mem::MaybeUninit};
use zeroize::Zeroizing;

pub use cage_proto::credentials::{PSK_LEN, put_lp};
pub use cage_proto::crypto::{KEY_LEN, Key};
use cage_proto::crypto::{derive, expand, expand_into, sha256};
pub const NONCE_LEN: usize = 16;
pub const TAG_LEN: usize = 16;
pub const EXPORTER_LEN: usize = 32;
pub const MAX_RECORD_SEQ: u64 = 1 << 32;
pub const AES_MAX_RECORD_SEQ: u64 = 1 << 20;
pub const MAX_RECORD_PLAIN_LEN: usize = 132 * 1024;

pub use config_model::CageCableInnerCipher as InnerCipher;

pub fn resolve_cipher(cipher: InnerCipher) -> InnerCipher {
    match cipher {
        InnerCipher::Auto => {
            #[cfg(target_arch = "x86_64")]
            let aes = std::arch::is_x86_feature_detected!("aes")
                && std::arch::is_x86_feature_detected!("pclmulqdq");
            #[cfg(target_arch = "aarch64")]
            let aes = std::arch::is_aarch64_feature_detected!("aes")
                && std::arch::is_aarch64_feature_detected!("pmull");
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            let aes = false;
            if aes {
                InnerCipher::Aes256Gcm
            } else {
                InnerCipher::Chacha20
            }
        }
        explicit => explicit,
    }
}

fn max_seq(cipher: InnerCipher) -> u64 {
    if resolve_cipher(cipher) == InnerCipher::Aes256Gcm {
        AES_MAX_RECORD_SEQ
    } else {
        MAX_RECORD_SEQ
    }
}

pub const EXPORTER_LABEL_STR: &str = "EXPORTER-cage-cable-v1";
pub const EXPORTER_LABEL: &[u8] = EXPORTER_LABEL_STR.as_bytes();
const USER_KEY_SALT: &[u8] = b"CCBL-v1-user";
const DIRECT_CTX_DOMAIN: &[u8] = b"CCBL-v1-direct\0";
const DIRECT_WS_CTX_DOMAIN: &[u8] = b"CCBL-v1-direct-ws\0";
const CDN_CTX_DOMAIN: &[u8] = b"CCBL-v1-cdn\0";
const CDN_WS_CTX_DOMAIN: &[u8] = b"CCBL-v1-cdn-ws\0";
const UID_MASK_SALT: &[u8] = b"CCBL-v1-uid";
const RECORD_AAD_PREFIX: &[u8] = b"CCBL-v1-rec\0";

const TAG_INFO_PREFIX: &[u8; 6] = b"CCBL1t";
const AUTH_INFO_PREFIX: &[u8; 6] = b"CCBL1a";
const SERVER_PROOF_INFO_PREFIX: &[u8; 6] = b"CCBL1p";
const C2S_INFO_PREFIX: &[u8; 6] = b"CCBL1c";
const S2C_INFO_PREFIX: &[u8; 6] = b"CCBL1s";
const KEY_INFO_PREFIX: &[u8; 6] = b"CCBL1k";
const UPD_INFO_PREFIX: &[u8; 6] = b"CCBL1u";

/// Derive the per-user key: `HKDF-SHA256(ikm=psk, salt="CCBL-v1-user", info=user_id_16B)`.
pub fn user_key(psk: &[u8; PSK_LEN], user_id: &[u8; 16]) -> Key {
    derive(psk, USER_KEY_SALT, &[user_id])
}

/// Direct H2/H3 and WSS use distinct exporter-bound contexts.
pub fn direct_ctx(
    service_id: &str,
    exporter: &[u8; EXPORTER_LEN],
) -> Result<Vec<u8>, &'static str> {
    exporter_ctx(DIRECT_CTX_DOMAIN, service_id, exporter)
}

pub fn direct_ws_ctx(
    service_id: &str,
    exporter: &[u8; EXPORTER_LEN],
) -> Result<Vec<u8>, &'static str> {
    exporter_ctx(DIRECT_WS_CTX_DOMAIN, service_id, exporter)
}

fn exporter_ctx(
    domain: &[u8],
    service_id: &str,
    exporter: &[u8; EXPORTER_LEN],
) -> Result<Vec<u8>, &'static str> {
    crate::validate_service_id(service_id)?;
    let mut ctx = Vec::with_capacity(domain.len() + 2 + service_id.len() + EXPORTER_LEN);
    ctx.extend_from_slice(domain);
    put_lp(&mut ctx, service_id.as_bytes())?;
    ctx.extend_from_slice(exporter);
    Ok(ctx)
}

/// CDN mode context: `"CCBL-v1-cdn\0" || lp(service_id) || lp(canonical_path)`.
pub fn cdn_ctx(service_id: &str, canonical_path: &str) -> Result<Vec<u8>, &'static str> {
    path_ctx(CDN_CTX_DOMAIN, service_id, canonical_path)
}

pub fn cdn_ws_ctx(service_id: &str, canonical_path: &str) -> Result<Vec<u8>, &'static str> {
    path_ctx(CDN_WS_CTX_DOMAIN, service_id, canonical_path)
}

fn path_ctx(
    domain: &[u8],
    service_id: &str,
    canonical_path: &str,
) -> Result<Vec<u8>, &'static str> {
    crate::validate_service_id(service_id)?;
    let mut ctx =
        Vec::with_capacity(domain.len() + 2 + service_id.len() + 2 + canonical_path.len());
    ctx.extend_from_slice(domain);
    put_lp(&mut ctx, service_id.as_bytes())?;
    put_lp(&mut ctx, canonical_path.as_bytes())?;
    Ok(ctx)
}

pub(crate) fn direct_hash(service: &str, exporter: &Key, ws: bool) -> Result<Key, &'static str> {
    let domain = if ws {
        DIRECT_WS_CTX_DOMAIN
    } else {
        DIRECT_CTX_DOMAIN
    };
    Ok(ctx_hash(&exporter_ctx(domain, service, exporter)?))
}

pub(crate) fn cdn_hash(service: &str, path: &str, ws: bool) -> Result<Key, &'static str> {
    let domain = if ws {
        CDN_WS_CTX_DOMAIN
    } else {
        CDN_CTX_DOMAIN
    };
    Ok(ctx_hash(&path_ctx(domain, service, path)?))
}

pub fn ctx_hash(ctx: &[u8]) -> Key {
    sha256(ctx)
}

pub(crate) fn user_prk(key: &Key) -> hkdf::Prk {
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, key)
}

pub(crate) fn is_direct_ws_context(ctx: &[u8]) -> bool {
    ctx.starts_with(DIRECT_WS_CTX_DOMAIN)
}

/// Bind the response to the *final* token (including the actual stream ID),
/// the Direct service and its TLS exporter. Never reuse the token AEAD key.
pub fn server_proof(
    user_key: &Key,
    ctx_hash: &Key,
    token: &[u8],
    status: http::StatusCode,
) -> cage_proto::proof::ServerProof {
    let key = zeroize::Zeroizing::new(expand::<32>(
        &user_prk(user_key),
        &[SERVER_PROOF_INFO_PREFIX, ctx_hash],
    ));
    cage_proto::proof::ServerProof::calculate(&key, token, &status.as_u16().to_be_bytes())
}

pub(crate) fn match_tag(prk: &hkdf::Prk, nonce: &[u8; NONCE_LEN], hash: &Key) -> [u8; TAG_LEN] {
    expand(prk, &[TAG_INFO_PREFIX, nonce, hash])
}

pub(crate) fn auth_key_hash(key: &Key, nonce: &[u8; NONCE_LEN], hash: &Key) -> Key {
    expand(&user_prk(key), &[AUTH_INFO_PREFIX, nonce, hash])
}

pub fn auth_key(key: &Key, nonce: &[u8; NONCE_LEN], ctx: &[u8]) -> Key {
    auth_key_hash(key, nonce, &ctx_hash(ctx))
}

pub(crate) fn uid_mask(exporter: &Key, nonce: &[u8; NONCE_LEN], hash: &Key) -> [u8; TAG_LEN] {
    derive(exporter, UID_MASK_SALT, &[nonce, hash])
}

pub(crate) use cage_proto::crypto::{open_auth_meta_in_place, seal_auth_meta_in_place, token_aad};

pub(crate) fn cdn_record_binding(cipher: InnerCipher) -> [u8; 2] {
    record_binding(cipher, false)
}

pub(crate) fn record_binding(cipher: InnerCipher, direct: bool) -> [u8; 2] {
    use crate::auth::*;
    let cipher_flag = if resolve_cipher(cipher) == InnerCipher::Aes256Gcm {
        FLAG_INNER_AES256_GCM
    } else {
        0
    };
    [
        PROTOCOL_VERSION,
        if direct {
            FLAG_SERVER_PROOF | FLAG_INNER_AEAD | cipher_flag
        } else {
            FLAG_MODE_CDN | FLAG_INNER_AEAD | cipher_flag
        },
    ]
}

/// Bind the first ten bytes of AuthMeta, including the CDN timestamp or Direct stream ID.
pub fn c2s_key(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    ctx: &[u8],
    binding: [u8; 2],
    ts_or_stream_id: u64,
) -> Key {
    c2s_key_hash(key, nonce, &ctx_hash(ctx), binding, ts_or_stream_id)
}

pub use c2s_key as direct_c2s_key;

pub(crate) fn c2s_key_hash(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    hash: &Key,
    binding: [u8; 2],
    ts_or_stream_id: u64,
) -> Key {
    expand(
        &user_prk(key),
        &[
            C2S_INFO_PREFIX,
            nonce,
            hash,
            &binding,
            &ts_or_stream_id.to_be_bytes(),
        ],
    )
}

/// Use the timestamp from the request Token, including for a deferred first response.
pub fn s2c_key(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
    ctx: &[u8],
    binding: [u8; 2],
    timestamp_s: u64,
) -> Key {
    s2c_key_hash(
        key,
        nonce,
        server_nonce,
        &ctx_hash(ctx),
        binding,
        timestamp_s,
    )
}

pub(crate) fn s2c_key_hash(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
    hash: &Key,
    binding: [u8; 2],
    timestamp_s: u64,
) -> Key {
    expand(
        &user_prk(key),
        &[
            S2C_INFO_PREFIX,
            nonce,
            server_nonce,
            hash,
            &binding,
            &timestamp_s.to_be_bytes(),
        ],
    )
}

/// AEAD-encrypt a single auth metadata blob (fixed 12-byte all-zero nonce with a unique per-request key).
pub fn seal_auth_meta(key: &Key, ctx: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(plaintext.len() + TAG_LEN);
    buf.extend_from_slice(plaintext);
    let tag = seal_auth_meta_in_place(key, ctx, &mut buf);
    buf.extend_from_slice(tag.as_ref());
    buf
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    ClientToServer = 0,
    ServerToClient = 1,
}

fn record_nonce(seq: u64) -> Nonce {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(nonce)
}

fn record_aad(
    dir: Direction,
    epoch: u64,
    seq: u64,
    salt: Option<[u8; NONCE_LEN]>,
) -> ([u8; 45], usize) {
    let mut aad = [0; 45];
    aad[..12].copy_from_slice(RECORD_AAD_PREFIX);
    aad[12] = dir as u8;
    aad[13..21].copy_from_slice(&epoch.to_be_bytes());
    aad[21..29].copy_from_slice(&seq.to_be_bytes());
    let len = if let Some(salt) = salt {
        aad[29..].copy_from_slice(&salt);
        45
    } else {
        29
    };
    (aad, len)
}

fn bad_record() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid inner AEAD record")
}

/// Ring stores these prepared keys inline. Keep their backing storage in a
/// zeroizing wrapper and reject types that need their own destructor.
struct RecordMaterial<T>(Zeroizing<MaybeUninit<T>>);

impl<T> RecordMaterial<T> {
    fn new(value: T) -> Self {
        const { assert!(!std::mem::needs_drop::<T>()) };
        Self(Zeroizing::new(MaybeUninit::new(value)))
    }

    fn get(&self) -> &T {
        // SAFETY: construction initializes the private storage exactly once.
        // Zeroize runs only after all shared references have ended.
        unsafe { self.0.assume_init_ref() }
    }
}

fn record_expand(secret: &Key, label: &[u8; 6], epoch: u64) -> Zeroizing<Key> {
    let prk = RecordMaterial::new(hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, secret));
    let mut result = Zeroizing::new([0; KEY_LEN]);
    expand_into(prk.get(), &[label, &epoch.to_be_bytes()], &mut *result);
    result
}

struct RecordKey {
    secret: Zeroizing<Key>,
    aead: Box<RecordMaterial<LessSafeKey>>,
    cipher: InnerCipher,
    epoch: u64,
    seq: u64,
    limit: u64,
}

impl RecordKey {
    fn new(secret: &Key, cipher: InnerCipher) -> Self {
        let cipher = resolve_cipher(cipher);
        Self {
            secret: Zeroizing::new(*secret),
            aead: Self::aead(secret, cipher, 0),
            cipher,
            epoch: 0,
            seq: 0,
            limit: max_seq(cipher),
        }
    }

    fn aead(secret: &Key, cipher: InnerCipher, epoch: u64) -> Box<RecordMaterial<LessSafeKey>> {
        let key = record_expand(secret, KEY_INFO_PREFIX, epoch);
        let algorithm = match cipher {
            InnerCipher::Aes256Gcm => &AES_256_GCM,
            _ => &CHACHA20_POLY1305,
        };
        let key = UnboundKey::new(algorithm, key.as_ref()).expect("32-byte AEAD key");
        Box::new(RecordMaterial::new(LessSafeKey::new(key)))
    }

    /// Return false at terminal counter exhaustion. The caller discards the key.
    fn advance(&mut self) -> bool {
        self.seq += 1;
        if self.seq < self.limit {
            return true;
        }
        let Some(epoch) = self.epoch.checked_add(1) else {
            return false;
        };
        let next = record_expand(&self.secret, UPD_INFO_PREFIX, self.epoch);
        self.aead = Self::aead(&next, self.cipher, epoch);
        self.secret = next;
        self.epoch = epoch;
        self.seq = 0;
        true
    }
}

pub struct RecordSealer {
    pub(crate) direct: bool,
    key: Option<RecordKey>,
    dir: Direction,
    first_salt: Option<[u8; NONCE_LEN]>,
}

impl RecordSealer {
    pub(crate) fn for_direct(mut self, direct: bool) -> Self {
        self.direct = direct;
        self
    }

    pub fn new(key: &Key, dir: Direction) -> Self {
        Self::with_cipher(key, dir, InnerCipher::Chacha20)
    }

    pub fn with_cipher(secret: &Key, dir: Direction, cipher: InnerCipher) -> Self {
        Self {
            direct: false,
            key: Some(RecordKey::new(secret, cipher)),
            dir,
            first_salt: None,
        }
    }

    pub fn new_s2c_with_salt(key: &Key, server_nonce: [u8; NONCE_LEN]) -> Self {
        Self::new_s2c_with_cipher(key, server_nonce, InnerCipher::Chacha20)
    }

    pub fn new_s2c_with_cipher(
        key: &Key,
        server_nonce: [u8; NONCE_LEN],
        cipher: InnerCipher,
    ) -> Self {
        let mut out = Self::with_cipher(key, Direction::ServerToClient, cipher);
        out.first_salt = Some(server_nonce);
        out
    }

    pub fn seq(&self) -> u64 {
        self.key.as_ref().map_or(0, |key| key.seq)
    }

    pub(crate) fn first_salt(&self) -> Option<[u8; NONCE_LEN]> {
        self.first_salt
    }

    pub(crate) fn invalidate(&mut self) {
        self.key = None;
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.key.is_none()
    }

    pub(crate) fn seal_aead_end(&mut self) -> io::Result<[u8; TAG_LEN]> {
        if !self.direct || self.dir != Direction::ClientToServer || self.seq() == 0 {
            return Err(bad_record());
        }
        let (tag, _) = self.seal_in_place_with_salt(&mut [])?;
        Ok(tag)
    }

    pub fn seal_with_salt(
        &mut self,
        plaintext: &[u8],
    ) -> io::Result<(Vec<u8>, Option<[u8; NONCE_LEN]>)> {
        let mut buf = plaintext.to_vec();
        let (tag, salt) = self.seal_in_place_with_salt(&mut buf)?;
        buf.extend_from_slice(&tag);
        Ok((buf, salt))
    }

    pub fn seal(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        if self.first_salt.is_some() {
            return Err(bad_record());
        }
        self.seal_with_salt(plaintext).map(|(sealed, _)| sealed)
    }

    pub(crate) fn seal_in_place_with_salt(
        &mut self,
        plaintext: &mut [u8],
    ) -> io::Result<([u8; TAG_LEN], Option<[u8; NONCE_LEN]>)> {
        if plaintext.len() > MAX_RECORD_PLAIN_LEN {
            self.invalidate();
            return Err(bad_record());
        }
        let key = self.key.as_mut().ok_or_else(bad_record)?;
        let salt = self.first_salt.take();
        let (aad, len) = record_aad(self.dir, key.epoch, key.seq, salt);
        let Ok(tag) = key.aead.get().seal_in_place_separate_tag(
            record_nonce(key.seq),
            Aad::from(&aad[..len]),
            plaintext,
        ) else {
            self.invalidate();
            return Err(bad_record());
        };
        if !key.advance() {
            self.invalidate();
        }
        Ok((tag.as_ref().try_into().unwrap(), salt))
    }
}

enum OpenerKey {
    Ready(RecordKey),
    DeferredS2c {
        user_key: Zeroizing<Key>,
        client_nonce: [u8; NONCE_LEN],
        ctx: Key,
        timestamp_s: u64,
        cipher: InnerCipher,
    },
}

pub struct RecordOpener {
    pub(crate) direct: bool,
    key: Option<OpenerKey>,
    dir: Direction,
}

impl RecordOpener {
    pub(crate) fn direct_upload(&self) -> bool {
        self.direct && matches!(self.dir, Direction::ClientToServer)
    }

    pub(crate) fn for_direct(mut self, direct: bool) -> Self {
        self.direct = direct;
        self
    }

    pub fn new(key: &Key, dir: Direction) -> Self {
        Self::with_cipher(key, dir, InnerCipher::Chacha20)
    }

    pub fn with_cipher(key: &Key, dir: Direction, cipher: InnerCipher) -> Self {
        Self {
            direct: false,
            key: Some(OpenerKey::Ready(RecordKey::new(key, cipher))),
            dir,
        }
    }

    pub fn new_deferred_s2c(
        user_key: Key,
        client_nonce: [u8; NONCE_LEN],
        ctx: Vec<u8>,
        timestamp_s: u64,
    ) -> Self {
        Self::new_deferred_s2c_with_cipher(
            user_key,
            client_nonce,
            ctx,
            timestamp_s,
            InnerCipher::Chacha20,
        )
    }

    pub fn new_deferred_s2c_with_cipher(
        user_key: Key,
        client_nonce: [u8; NONCE_LEN],
        ctx: Vec<u8>,
        timestamp_s: u64,
        cipher: InnerCipher,
    ) -> Self {
        Self::new_deferred_s2c_with_hash(
            user_key,
            client_nonce,
            ctx_hash(&ctx),
            timestamp_s,
            cipher,
        )
    }

    pub(crate) fn new_deferred_s2c_with_hash(
        user_key: Key,
        client_nonce: [u8; NONCE_LEN],
        ctx: Key,
        timestamp_s: u64,
        cipher: InnerCipher,
    ) -> Self {
        Self {
            direct: false,
            key: Some(OpenerKey::DeferredS2c {
                user_key: Zeroizing::new(user_key),
                client_nonce,
                ctx,
                timestamp_s,
                cipher,
            }),
            dir: Direction::ServerToClient,
        }
    }

    pub fn seq(&self) -> u64 {
        match &self.key {
            Some(OpenerKey::Ready(key)) => key.seq,
            _ => 0,
        }
    }

    pub(crate) fn expects_first_salt(&self) -> bool {
        matches!(self.key, Some(OpenerKey::DeferredS2c { .. }))
    }

    pub(crate) fn invalidate(&mut self) {
        self.key = None;
    }

    pub fn open_with_salt(
        &mut self,
        ciphertext_and_tag: &[u8],
        salt: Option<[u8; NONCE_LEN]>,
    ) -> io::Result<Vec<u8>> {
        let mut buf = ciphertext_and_tag.to_vec();
        let len = self.open_in_place_with_salt(&mut buf, salt)?;
        buf.truncate(len);
        Ok(buf)
    }

    pub fn open(&mut self, ciphertext_and_tag: &[u8]) -> io::Result<Vec<u8>> {
        self.open_with_salt(ciphertext_and_tag, None)
    }

    pub(crate) fn open_in_place_with_salt(
        &mut self,
        ciphertext_and_tag: &mut [u8],
        salt: Option<[u8; NONCE_LEN]>,
    ) -> io::Result<usize> {
        if !(TAG_LEN..=MAX_RECORD_PLAIN_LEN + TAG_LEN).contains(&ciphertext_and_tag.len()) {
            self.invalidate();
            return Err(bad_record());
        }
        match (&self.key, salt) {
            (
                Some(OpenerKey::DeferredS2c {
                    user_key,
                    client_nonce,
                    ctx,
                    timestamp_s,
                    cipher,
                }),
                Some(server_nonce),
            ) => {
                let secret = Zeroizing::new(s2c_key_hash(
                    user_key,
                    client_nonce,
                    &server_nonce,
                    ctx,
                    cdn_record_binding(*cipher),
                    *timestamp_s,
                ));
                self.key = Some(OpenerKey::Ready(RecordKey::new(&secret, *cipher)));
            }
            (Some(OpenerKey::Ready(_)), None) => {}
            _ => {
                self.invalidate();
                return Err(bad_record());
            }
        }
        let Some(OpenerKey::Ready(key)) = &mut self.key else {
            unreachable!()
        };
        let (aad, len) = record_aad(self.dir, key.epoch, key.seq, salt);
        let Ok(plain) = key.aead.get().open_in_place(
            record_nonce(key.seq),
            Aad::from(&aad[..len]),
            ciphertext_and_tag,
        ) else {
            self.invalidate();
            return Err(bad_record());
        };
        if !key.advance() {
            self.invalidate();
        }
        Ok(plain.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_id_bounds_apply_to_every_carrier_context() {
        let max = "€".repeat(21845);
        let too_long = format!("{max}x");
        for service in ["", "s", &max, &too_long] {
            let ok = matches!(service.len(), 1 | 65535);
            assert_eq!(direct_ctx(service, &[0; 32]).is_ok(), ok);
            assert_eq!(direct_ws_ctx(service, &[0; 32]).is_ok(), ok);
            assert_eq!(cdn_ctx(service, "/test").is_ok(), ok);
            assert_eq!(cdn_ws_ctx(service, "/test").is_ok(), ok);
        }
    }

    const CDN_TIMESTAMP: u64 = 1_700_000_000;

    #[test]
    fn cdn_rotation_counters_continue_through_data_and_fin() {
        use crate::grpc::{decode_wire_batch, encode_wire_body};
        use crate::proto::Event;

        let user = [1; KEY_LEN];
        let nonce = [2; NONCE_LEN];
        let salt = [3; NONCE_LEN];
        let ctx = [4; KEY_LEN];
        let cipher = InnerCipher::Chacha20;
        let secret = s2c_key_hash(
            &user,
            &nonce,
            &salt,
            &ctx,
            cdn_record_binding(cipher),
            CDN_TIMESTAMP,
        );
        let mut sender = RecordSealer::new_s2c_with_salt(&secret, salt);
        let mut receiver =
            RecordOpener::new_deferred_s2c_with_hash(user, nonce, ctx, CDN_TIMESTAMP, cipher);
        sender.key.as_mut().unwrap().limit = 2;
        let batches = [
            Event::open_ok(0),
            Event::Data(bytes::Bytes::from_static(b"a")),
            Event::Data(bytes::Bytes::from_static(b"b")),
            Event::Data(bytes::Bytes::from_static(b"c")),
            Event::Data(bytes::Bytes::from_static(b"d")),
            Event::Fin,
        ];
        for (index, event) in batches.into_iter().enumerate() {
            let key = sender.key.as_ref().unwrap();
            assert_eq!(
                (key.epoch, key.seq),
                ((index / 2) as u64, (index % 2) as u64)
            );
            let wire = encode_wire_body(std::slice::from_ref(&event), Some(&mut sender)).unwrap();
            if index == 0 {
                assert_eq!(&wire[..NONCE_LEN], &salt);
            }
            assert_eq!(
                decode_wire_batch(wire, Some(&mut receiver)).unwrap(),
                [event]
            );
            let Some(OpenerKey::Ready(key)) = &mut receiver.key else {
                unreachable!()
            };
            if index == 0 {
                key.limit = 2;
            }
            assert_eq!(key.epoch, ((index + 1) / 2) as u64);
        }
    }

    #[test]
    fn record_key_rotation_and_wire_boundaries() {
        for cipher in [InnerCipher::Chacha20, InnerCipher::Aes256Gcm] {
            let user = [1; KEY_LEN];
            let nonce = [2; NONCE_LEN];
            let salt = [3; NONCE_LEN];
            let ctx = [4; KEY_LEN];
            let secret = s2c_key_hash(
                &user,
                &nonce,
                &salt,
                &ctx,
                cdn_record_binding(cipher),
                CDN_TIMESTAMP,
            );
            let mut sender = RecordSealer::new_s2c_with_cipher(&secret, salt, cipher);
            let mut receiver =
                RecordOpener::new_deferred_s2c_with_hash(user, nonce, ctx, CDN_TIMESTAMP, cipher);
            sender.key.as_mut().unwrap().limit = 2;
            for i in 0..6 {
                let plain = [i; 5];
                let (record, prefix) = sender.seal_with_salt(&plain).unwrap();
                assert_eq!(prefix, (i == 0).then_some(salt));
                assert_eq!(receiver.open_with_salt(&record, prefix).unwrap(), plain);
                if i == 0 {
                    let Some(OpenerKey::Ready(key)) = &mut receiver.key else {
                        unreachable!()
                    };
                    key.limit = 2;
                }
                if i == 2 {
                    let next = record_expand(&secret, UPD_INFO_PREFIX, 0);
                    let key = record_expand(&next, KEY_INFO_PREFIX, 1);
                    let alg = if cipher == InnerCipher::Aes256Gcm {
                        &AES_256_GCM
                    } else {
                        &CHACHA20_POLY1305
                    };
                    let ring_key = LessSafeKey::new(UnboundKey::new(alg, key.as_ref()).unwrap());
                    let mut aad = b"CCBL-v1-rec\0\x01".to_vec();
                    aad.extend_from_slice(&1u64.to_be_bytes());
                    aad.extend_from_slice(&0u64.to_be_bytes());
                    assert_eq!(aad.len(), 29);
                    let mut expected = plain.to_vec();
                    ring_key
                        .seal_in_place_append_tag(
                            Nonce::assume_unique_for_key([0; 12]),
                            Aad::from(&aad),
                            &mut expected,
                        )
                        .unwrap();
                    assert_eq!(record, expected);
                    let golden = match cipher {
                        InnerCipher::Aes256Gcm => "fb550b1d719ffdaa0f3e5b408db3c7a92fa4a2b4f5",
                        _ => "f63c68893e859cbe08976b018956c0e8427b81b689",
                    };
                    let hex: String = record.iter().map(|byte| format!("{byte:02x}")).collect();
                    assert_eq!(hex, golden);
                    aad[20] = 0;
                    let mut record = record;
                    assert!(
                        ring_key
                            .open_in_place(
                                Nonce::assume_unique_for_key([0; 12]),
                                Aad::from(&aad),
                                &mut record
                            )
                            .is_err()
                    );
                }
            }
        }
    }
}
