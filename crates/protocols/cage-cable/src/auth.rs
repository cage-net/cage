//! Cage Cable v1 per-request authentication, Direct stream binding, and CDN atomic replay-deduplication interface.

use crate::crypto::{self, Key, NONCE_LEN, TAG_LEN};
use cage_proto::auth_header::AuthDecision;
use cage_proto::credentials::{BASE64URL, Engine as _};
use cage_proto::crypto::{KeyMatch, verify_slots, xor_uuid};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::{Arc, Mutex};
#[cfg(test)]
use std::time::Duration;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use subtle::{ConditionallySelectable, ConstantTimeEq};

pub const PROTOCOL_VERSION: u8 = 0x01;
pub const MAX_AUTH_PAD: usize = 64;
/// Minimum plaintext metadata length: `ver(1) + flags(1) + ts(8) + pad_len(1) = 11`.
pub const MIN_META_LEN: usize = 11;
pub const MAX_META_LEN: usize = MIN_META_LEN + MAX_AUTH_PAD;
pub const MIN_TOKEN_LEN: usize = NONCE_LEN + TAG_LEN + MIN_META_LEN + TAG_LEN;
pub const MAX_TOKEN_LEN: usize = NONCE_LEN + TAG_LEN + MAX_META_LEN + TAG_LEN;

/// Default clock-skew budget in CDN mode (seconds).
pub const CDN_CLOCK_SKEW_SECS: u64 = 120;
/// Span of the default acceptance window in seconds. Each claim's retention deadline is derived from its token timestamp.
pub const CDN_REPLAY_RETENTION_SECS: u64 = CDN_CLOCK_SKEW_SECS * 2;

/// Bit definitions for the token `flags` byte.
pub const FLAG_MODE_CDN: u8 = 1 << 0;
pub const FLAG_INNER_AEAD: u8 = 1 << 1;
pub const FLAG_INNER_AES256_GCM: u8 = 1 << 2;
/// Direct requires authenticated response headers. Old Direct formats fail closed.
pub const FLAG_SERVER_PROOF: u8 = 1 << 3;
pub use cage_proto::auth_header::DEFAULT_PROOF_HEADER as PROOF_HEADER;
pub use cage_proto::proof::ServerProof;

pub fn proof_header(proof: &ServerProof) -> http::HeaderValue {
    let mut encoded = [0; 22];
    BASE64URL
        .encode_slice(proof.bytes(), &mut encoded)
        .expect("16-byte proof");
    let mut value = http::HeaderValue::from_bytes(&encoded).expect("base64url");
    value.set_sensitive(true);
    value
}

pub(crate) fn verify_proof<'a>(
    expected: &ServerProof,
    mut fields: impl Iterator<Item = &'a [u8]>,
) -> std::io::Result<()> {
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "invalid Cage Cable ServerProof",
        )
    };
    let field = fields.next().ok_or_else(invalid)?;
    if fields.next().is_some() || field.len() != 22 {
        return Err(invalid());
    }
    let mut raw = [0; cage_proto::proof::PROOF_LEN];
    let n = BASE64URL
        .decode_slice(field, &mut raw)
        .map_err(|_| invalid())?;
    if !expected.verify(&raw[..n]) {
        return Err(invalid());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Direct,
    Cdn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenMeta {
    pub mode: Mode,
    pub aes256_gcm: bool,
    /// Unix timestamp in seconds (CDN), full stream ID for Direct H2/H3 (including 0 on H3), or fixed `1` for Direct WSS.
    pub ts_or_stream_id: u64,
}

impl TokenMeta {
    fn binding(self, ws: bool) -> [u8; 2] {
        if self.mode == Mode::Direct && ws {
            return [PROTOCOL_VERSION, FLAG_SERVER_PROOF];
        }
        crypto::record_binding(self.cipher(), self.mode == Mode::Direct)
    }

    pub fn cipher(&self) -> crypto::InnerCipher {
        if self.aes256_gcm {
            crypto::InnerCipher::Aes256Gcm
        } else {
            crypto::InnerCipher::Chacha20
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAuth {
    pub user_id: [u8; 16],
    pub user_key: Key,
    pub client_nonce: [u8; NONCE_LEN],
    pub ctx_hash: Key,
    pub meta: TokenMeta,
    pub binding: [u8; 2],
    pub server_proof: Option<ServerProof>,
}

#[derive(Debug, Clone)]
pub struct UserKeyEntry {
    pub user_id: [u8; 16],
    pub user_key: Key,
    prk: ring::hkdf::Prk,
}

impl UserKeyEntry {
    pub fn from_psk(user_id: [u8; 16], psk: &[u8; crypto::PSK_LEN]) -> Self {
        let user_key = crypto::user_key(psk, &user_id);
        Self {
            user_id,
            user_key,
            prk: crypto::user_prk(&user_key),
        }
    }
}

pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Constructs deterministic or random zero-prefix auth token bytes: `client_nonce(16B) || match_tag(16B) || masked_meta || tag(16B)`.
pub fn encode_token(
    user_id: &[u8; 16],
    user_key: &Key,
    ctx: &[u8],
    client_nonce: [u8; NONCE_LEN],
    meta: TokenMeta,
    pad: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let direct = if meta.mode == Mode::Direct {
        Some((
            user_id,
            exporter_from_context(ctx).ok_or("missing Direct exporter")?,
        ))
    } else {
        None
    };
    Ok(prepare_token(
        user_key,
        &crypto::ctx_hash(ctx),
        client_nonce,
        meta,
        pad,
        direct,
        crypto::is_direct_ws_context(ctx),
    )?
    .seal(meta.ts_or_stream_id))
}

/// Prepared outside the HTTP library's critical section. Consumed exactly once.
pub(crate) struct PreparedToken {
    key: zeroize::Zeroizing<Key>,
    aad: [u8; crypto::KEY_LEN + TAG_LEN],
    token: Vec<u8>,
}

impl PreparedToken {
    pub(crate) fn seal(mut self, value: u64) -> Vec<u8> {
        let meta = &mut self.token[NONCE_LEN + TAG_LEN..];
        meta[2..10].copy_from_slice(&value.to_be_bytes());
        let tag = crypto::seal_auth_meta_in_place(&self.key, &self.aad, meta);
        self.token.extend_from_slice(tag.as_ref());
        self.token
    }

    pub(crate) fn header_buffer(&self, name: &str) -> bytes::BytesMut {
        cage_proto::auth_header::header_buffer(name, self.token.len() + TAG_LEN)
    }

    pub(crate) fn finish_header(
        self,
        value: u64,
        buf: bytes::BytesMut,
    ) -> (http::HeaderValue, Vec<u8>) {
        let token = self.seal(value);
        let header = cage_proto::auth_header::finish_header_buffer(&token, buf);
        (header, token)
    }
}

pub(crate) fn prepare_token(
    user_key: &Key,
    hash: &Key,
    client_nonce: [u8; NONCE_LEN],
    meta: TokenMeta,
    pad: &[u8],
    direct: Option<(&[u8; 16], &Key)>,
    ws: bool,
) -> Result<PreparedToken, &'static str> {
    if pad.len() > MAX_AUTH_PAD {
        return Err("auth padding exceeds 64-byte limit");
    }
    let lookup = match (meta.mode, direct) {
        (Mode::Direct, Some((id, exporter))) => {
            xor_uuid(id, &crypto::uid_mask(exporter, &client_nonce, hash))
        }
        (Mode::Cdn, None) => crypto::match_tag(&crypto::user_prk(user_key), &client_nonce, hash),
        _ => return Err("invalid token lookup context"),
    };
    let key = crypto::auth_key_hash(user_key, &client_nonce, hash);
    let mut token = Vec::with_capacity(MIN_TOKEN_LEN + pad.len());
    token.extend_from_slice(&client_nonce);
    token.extend_from_slice(&lookup);
    token.extend_from_slice(&meta.binding(ws));
    token.extend_from_slice(&[0; 8]);
    token.push(pad.len() as u8);
    token.extend_from_slice(pad);
    Ok(PreparedToken {
        key: zeroize::Zeroizing::new(key),
        aad: crypto::token_aad(hash, &lookup),
        token,
    })
}

/// Encodes token bytes as a `Bearer <base64url>` header value.
pub fn encode_bearer(token: &[u8]) -> String {
    cage_proto::auth_header::encode_bearer(token)
}

/// Extracts the unique auth header from HTTP request headers and decodes the token; duplicate auth headers are rejected.
pub fn extract_bearer(headers: &http::HeaderMap, header_name: &str) -> Option<Vec<u8>> {
    cage_proto::auth_header::extract_auth_token(headers, header_name, MIN_TOKEN_LEN, MAX_TOKEN_LEN)
}

fn exporter_from_context(ctx: &[u8]) -> Option<&Key> {
    ctx.last_chunk()
}

pub(crate) struct UserKeys {
    cdn: Vec<UserKeyEntry>,
    direct: HashMap<[u8; 16], [Option<Key>; 2]>,
}

impl UserKeys {
    pub(crate) fn new(
        entries: impl IntoIterator<Item = (UserKeyEntry, Option<UserKeyEntry>)>,
    ) -> Self {
        let mut users = HashMap::new();
        for (current, previous) in entries {
            // A second subject with the same UUID invalidates the entire identity.
            users
                .entry(current.user_id)
                .and_modify(|entry| *entry = None)
                .or_insert_with(|| Some((current, previous)));
        }
        let mut cdn = Vec::new();
        let mut direct = HashMap::new();
        for (current, previous) in users.into_values().flatten() {
            let previous = previous
                .filter(|old| old.user_id == current.user_id && old.user_key != current.user_key);
            direct.insert(
                current.user_id,
                [
                    Some(current.user_key),
                    previous.as_ref().map(|old| old.user_key),
                ],
            );
            cdn.push(current);
            cdn.extend(previous);
        }
        Self { cdn, direct }
    }

    pub(crate) fn verify_direct(
        &self,
        raw: &[u8],
        ctx: &[u8],
        exporter: &Key,
    ) -> AuthDecision<VerifiedAuth> {
        self.verify_direct_hash(
            raw,
            crypto::ctx_hash(ctx),
            exporter,
            crypto::is_direct_ws_context(ctx),
        )
    }

    pub(crate) fn verify_direct_hash(
        &self,
        raw: &[u8],
        hash: Key,
        exporter: &Key,
        ws: bool,
    ) -> AuthDecision<VerifiedAuth> {
        let Some(token) = Token::decode(raw) else {
            return AuthDecision::Unrecognized;
        };
        let user_id = xor_uuid(
            &token.lookup,
            &crypto::uid_mask(exporter, &token.nonce, &hash),
        );
        let slots = self.direct.get(&user_id).unwrap_or(&[None, None]);
        let raw_meta = match verify_slots(slots.each_ref().map(Option::as_ref), |key| {
            token.open_raw(key, &hash)
        }) {
            KeyMatch::Invalid => return AuthDecision::Unrecognized,
            KeyMatch::Ambiguous => return AuthDecision::RecognizedInvalid,
            KeyMatch::Unique(index, raw_meta) => (index, raw_meta),
        };
        let (index, raw_meta) = raw_meta;
        let Some(user_key) = slots[index] else {
            return AuthDecision::Unrecognized;
        };
        let Some((meta, binding)) = raw_meta.validate(Mode::Direct, ws) else {
            return AuthDecision::RecognizedInvalid;
        };
        let status = if ws {
            http::StatusCode::SWITCHING_PROTOCOLS
        } else {
            http::StatusCode::OK
        };
        AuthDecision::Accepted(VerifiedAuth {
            server_proof: Some(crypto::server_proof(&user_key, &hash, raw, status)),
            user_id,
            user_key,
            client_nonce: token.nonce,
            ctx_hash: hash,
            meta,
            binding,
        })
    }

    pub(crate) fn verify_cdn(&self, raw: &[u8], ctx: &[u8]) -> AuthDecision<VerifiedAuth> {
        self.verify_cdn_hash(raw, crypto::ctx_hash(ctx))
    }

    pub(crate) fn verify_cdn_hash(&self, raw: &[u8], hash: Key) -> AuthDecision<VerifiedAuth> {
        verify_cdn(raw, &self.cdn, hash)
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static TOKEN_OPEN_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct RawDecryptedMeta {
    binding: [u8; 2],
    ts_or_stream_id: u64,
    pad_len: usize,
    plain_len: usize,
}

impl RawDecryptedMeta {
    fn validate(self, expected_mode: Mode, ws: bool) -> Option<(TokenMeta, [u8; 2])> {
        let [version, flags] = self.binding;
        if version != PROTOCOL_VERSION
            || !matches!(flags, 0x03 | 0x07 | 0x08 | 0x0a | 0x0e)
            || self.pad_len > MAX_AUTH_PAD
            || MIN_META_LEN + self.pad_len != self.plain_len
        {
            return None;
        }
        let mode = if flags & FLAG_MODE_CDN != 0 {
            Mode::Cdn
        } else {
            Mode::Direct
        };
        let meta = TokenMeta {
            mode,
            aes256_gcm: flags & FLAG_INNER_AES256_GCM != 0,
            ts_or_stream_id: self.ts_or_stream_id,
        };
        if meta.mode != expected_mode || self.binding != meta.binding(ws) {
            return None;
        }
        Some((meta, self.binding))
    }
}

struct Token<'a> {
    nonce: [u8; NONCE_LEN],
    lookup: [u8; TAG_LEN],
    ciphertext: &'a [u8],
}

impl<'a> Token<'a> {
    fn decode(raw: &'a [u8]) -> Option<Self> {
        if !(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&raw.len()) {
            return None;
        }
        Some(Self {
            nonce: raw[..NONCE_LEN].try_into().ok()?,
            lookup: raw[NONCE_LEN..NONCE_LEN + TAG_LEN].try_into().ok()?,
            ciphertext: &raw[NONCE_LEN + TAG_LEN..],
        })
    }

    /// Decrypts token metadata using AEAD-Open without validating post-tag semantic fields.
    /// Returns `Some` iff the AEAD authentication tag verified under `user_key`.
    fn open_raw(&self, user_key: &Key, hash: &Key) -> Option<RawDecryptedMeta> {
        #[cfg(test)]
        TOKEN_OPEN_ATTEMPTS.with(|count| count.set(count.get() + 1));
        let mut buf = [0; MAX_META_LEN + TAG_LEN];
        let ciphertext = &mut buf[..self.ciphertext.len()];
        ciphertext.copy_from_slice(self.ciphertext);
        let key = crypto::auth_key_hash(user_key, &self.nonce, hash);
        let plain = crypto::open_auth_meta_in_place(
            &key,
            &crypto::token_aad(hash, &self.lookup),
            ciphertext,
        )?;
        let ts_or_stream_id = u64::from_be_bytes(plain[2..10].try_into().ok()?);
        Some(RawDecryptedMeta {
            binding: [plain[0], plain[1]],
            ts_or_stream_id,
            pad_len: usize::from(plain[10]),
            plain_len: plain.len(),
        })
    }
}

fn verify_cdn(raw: &[u8], users: &[UserKeyEntry], hash: Key) -> AuthDecision<VerifiedAuth> {
    let Some(token) = Token::decode(raw) else {
        return AuthDecision::Unrecognized;
    };
    let mut matches = 0usize;
    let mut user_id = [0; 16];
    let mut user_key = [0; crypto::KEY_LEN];
    for user in users {
        let expected = crypto::match_tag(&user.prk, &token.nonce, &hash);
        let hit = expected.ct_eq(&token.lookup);
        matches += usize::from(hit.unwrap_u8());
        for (out, value) in user_id.iter_mut().zip(user.user_id) {
            out.conditional_assign(&value, hit);
        }
        for (out, value) in user_key.iter_mut().zip(user.user_key) {
            out.conditional_assign(&value, hit);
        }
    }
    // Always execute AEAD-Open (on a dummy key when matches == 0) for constant-time behavior.
    let raw_meta = std::hint::black_box(token.open_raw(&user_key, &hash));
    if matches == 0 {
        return AuthDecision::Unrecognized;
    }
    if matches > 1 {
        return AuthDecision::RecognizedInvalid;
    }
    let Some(raw_meta) = raw_meta else {
        return AuthDecision::Unrecognized;
    };
    let Some((meta, binding)) = raw_meta.validate(Mode::Cdn, false) else {
        return AuthDecision::RecognizedInvalid;
    };
    AuthDecision::Accepted(VerifiedAuth {
        server_proof: None,
        user_id,
        user_key,
        client_nonce: token.nonce,
        ctx_hash: hash,
        meta,
        binding,
    })
}

pub fn verify_token_contexts(
    token: &[u8],
    users: &[UserKeyEntry],
    contexts: &[(Mode, &[u8])],
) -> Option<(VerifiedAuth, usize)> {
    let mut user_keys = None;
    for (index, (mode, ctx)) in contexts.iter().enumerate() {
        let keys = user_keys
            .get_or_insert_with(|| UserKeys::new(users.iter().cloned().map(|user| (user, None))));
        let decision = match mode {
            Mode::Direct => match exporter_from_context(ctx) {
                Some(exporter) => keys.verify_direct(token, ctx, exporter),
                None => AuthDecision::Unrecognized,
            },
            Mode::Cdn => keys.verify_cdn(token, ctx),
        };
        if let AuthDecision::Accepted(verified) = decision {
            return Some((verified, index));
        }
    }
    None
}

pub fn verify_token_for_user(
    token: &[u8],
    user: &UserKeyEntry,
    ctx: &[u8],
    mode: Mode,
) -> Option<VerifiedAuth> {
    verify_token_any_user(token, std::slice::from_ref(user), ctx, mode)
}

pub fn verify_token_any_user(
    token: &[u8],
    users: &[UserKeyEntry],
    ctx: &[u8],
    mode: Mode,
) -> Option<VerifiedAuth> {
    verify_token_contexts(token, users, &[(mode, ctx)]).map(|(v, _)| v)
}

/// Outcome of an atomic CDN first-claim replay arbitration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimOutcome {
    /// First claim succeeded.
    Admitted,
    /// Already claimed (replay) or timestamp outside allowed skew.
    Rejected,
    /// Replay arbiter unavailable (must fail closed and reject stream creation).
    Unavailable,
}

/// Atomic CDN replay-arbitration interface, deduplicating by `(service_id, user_id, client_nonce)`.
/// Implementations must validate `ts_or_stream_id` against their authoritative clock in the same atomic operation that claims `nonce`.
/// Provide a shared or persistent implementation when cross-instance or cross-restart deduplication is required.
pub trait CdnReplayArbiter: Send + Sync {
    fn claim(
        &self,
        service_id: &str,
        user_id: [u8; 16],
        nonce: [u8; NONCE_LEN],
        timestamp_s: u64,
    ) -> ClaimOutcome;
}

const REPLAY_SHARDS: usize = 16;

type ReplayKey = (Arc<str>, [u8; 16], [u8; NONCE_LEN]);
type ReplayUserKey = (Arc<str>, [u8; 16]);

#[derive(Default)]
struct ReplayShard {
    entries: HashMap<ReplayKey, u64>,
    buckets: BTreeMap<u64, Vec<ReplayKey>>,
    user_counts: HashMap<ReplayUserKey, usize>,
}

impl ReplayShard {
    fn evict_expired(&mut self, now: u64, clock: &mut ReplayClock) {
        while let Some((&exp, _)) = self.buckets.first_key_value() {
            if exp >= now {
                break;
            }
            let (_, keys) = self.buckets.pop_first().unwrap();
            for key in keys {
                if self.entries.remove(&key).is_some() {
                    clock.total -= 1;
                    clock.evicted_through = Some(clock.evicted_through.unwrap_or(0).max(exp));
                    let user_key = (key.0, key.1);
                    if let Some(count) = self.user_counts.get_mut(&user_key) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            self.user_counts.remove(&user_key);
                        }
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct ReplayClock {
    total: usize,
    evicted_through: Option<u64>,
}

#[derive(Default)]
struct ReplayTable {
    clock: ReplayClock,
    services: HashSet<Arc<str>>,
    shards: [ReplayShard; REPLAY_SHARDS],
}

/// One critical section per arbiter orders wall-clock samples, sweeps and claims.
/// Buckets partition routine expiry work by user. Only capacity pressure scans all.
pub struct MemoryReplayArbiter {
    table: Mutex<ReplayTable>,
    hash_builder: std::collections::hash_map::RandomState,
    max_skew_s: u64,
    max_entries: usize,
    per_user_cap: usize,
}

impl Default for MemoryReplayArbiter {
    fn default() -> Self {
        Self::new(CDN_CLOCK_SKEW_SECS, 100_000)
    }
}

impl MemoryReplayArbiter {
    /// A new table immediately accepts valid credentials. All entry points in the same instance must share deduplication state and preserve the table across hot reloads.
    pub fn new(max_skew_s: u64, max_entries: usize) -> Self {
        let per_user_cap = if max_entries < 4 {
            max_entries
        } else {
            (max_entries / 4).min(16_384)
        };
        Self {
            table: Mutex::default(),
            hash_builder: std::collections::hash_map::RandomState::new(),
            max_skew_s,
            max_entries,
            per_user_cap,
        }
    }

    pub fn per_user_cap(&self) -> usize {
        self.per_user_cap
    }

    fn shard_index(&self, service_id: &str, user_id: &[u8; 16]) -> usize {
        let mut hasher = self.hash_builder.build_hasher();
        service_id.hash(&mut hasher);
        user_id.hash(&mut hasher);
        (hasher.finish() as usize) % REPLAY_SHARDS
    }

    /// Clock-injected entry point for deterministic unit tests; production paths call [`CdnReplayArbiter::claim`].
    pub fn claim_at(
        &self,
        service_id: &str,
        user_id: [u8; 16],
        nonce: [u8; NONCE_LEN],
        timestamp_s: u64,
        now_s: u64,
    ) -> ClaimOutcome {
        self.claim_sampled(service_id, user_id, nonce, timestamp_s, || now_s)
    }

    /// Wall-clock + monotonic-clock injected entry point for deterministic unit tests.
    pub fn claim_at_with_instant(
        &self,
        service_id: &str,
        user_id: [u8; 16],
        nonce: [u8; NONCE_LEN],
        timestamp_s: u64,
        now_s: u64,
        _now_mono: Instant,
    ) -> ClaimOutcome {
        // Elapsed time can never establish that a wall-clock token has expired.
        self.claim_at(service_id, user_id, nonce, timestamp_s, now_s)
    }

    fn claim_sampled(
        &self,
        service_id: &str,
        user_id: [u8; 16],
        nonce: [u8; NONCE_LEN],
        timestamp_s: u64,
        mut sample: impl FnMut() -> u64,
    ) -> ClaimOutcome {
        let index = self.shard_index(service_id, &user_id);
        let Ok(mut table) = self.table.lock() else {
            return ClaimOutcome::Unavailable;
        };
        let ReplayTable { clock, services, shards } = &mut *table;
        for swept in [false, true] {
            let now = sample();
            if clock.evicted_through.is_some_and(|expiry| now <= expiry) {
                return ClaimOutcome::Unavailable;
            }
            if timestamp_s.abs_diff(now) > self.max_skew_s {
                return ClaimOutcome::Rejected;
            }
            let shard = &mut shards[index];
            shard.evict_expired(now, clock);
            let service = services.get(service_id).cloned().unwrap_or_else(|| Arc::from(service_id));
            let key = (service.clone(), user_id, nonce);
            if shard.entries.contains_key(&key) {
                return ClaimOutcome::Rejected;
            }
            let user = (service.clone(), user_id);
            if shard.user_counts.get(&user).copied().unwrap_or(0) >= self.per_user_cap {
                return ClaimOutcome::Unavailable;
            }
            if clock.total < self.max_entries {
                let expiry = timestamp_s.saturating_add(self.max_skew_s);
                services.insert(service);
                shard.entries.insert(key.clone(), expiry);
                shard.buckets.entry(expiry).or_default().push(key);
                *shard.user_counts.entry(user).or_default() += 1;
                clock.total += 1;
                return ClaimOutcome::Admitted;
            }
            if !swept {
                for shard in shards.iter_mut() {
                    shard.evict_expired(now, clock);
                }
            }
        }
        ClaimOutcome::Unavailable
    }
}

impl CdnReplayArbiter for MemoryReplayArbiter {
    fn claim(
        &self,
        service_id: &str,
        user_id: [u8; 16],
        nonce: [u8; NONCE_LEN],
        timestamp_s: u64,
    ) -> ClaimOutcome {
        self.claim_sampled(service_id, user_id, nonce, timestamp_s, unix_now_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_rotation_accepts_first_quic_stream_and_rejects_ambiguous_identity() {
        let id = [1; 16];
        let current = UserKeyEntry::from_psk(id, &[2; 32]);
        let previous = UserKeyEntry::from_psk(id, &[3; 32]);
        let users = UserKeys::new([(current.clone(), Some(previous.clone()))]);
        let ambiguous = UserKeys::new([(current.clone(), None), (previous.clone(), None)]);
        let exporter = [4; 32];
        let ctx = crypto::direct_ctx("service.test", &exporter).unwrap();
        let meta = TokenMeta {
            mode: Mode::Direct,
            aes256_gcm: false,
            ts_or_stream_id: 0,
        };
        for (index, entry) in [current, previous].iter().enumerate() {
            let token =
                encode_token(&id, &entry.user_key, &ctx, [index as u8; 16], meta, &[]).unwrap();
            let AuthDecision::Accepted(verified) = users.verify_direct(&token, &ctx, &exporter)
            else {
                panic!("expected Accepted");
            };
            assert_eq!(verified.user_key, entry.user_key);
            let proof = verified.server_proof.unwrap();
            let hash = crypto::ctx_hash(&ctx);
            assert_eq!(
                proof,
                crypto::server_proof(&entry.user_key, &hash, &token, http::StatusCode::OK)
            );
            assert_ne!(
                proof,
                crypto::server_proof(
                    &entry.user_key,
                    &hash,
                    &token,
                    http::StatusCode::SWITCHING_PROTOCOLS
                )
            );
            let other = encode_token(
                &id,
                &entry.user_key,
                &ctx,
                [index as u8; 16],
                TokenMeta {
                    ts_or_stream_id: 4,
                    ..meta
                },
                &[],
            )
            .unwrap();
            assert_ne!(
                proof,
                crypto::server_proof(&entry.user_key, &hash, &other, http::StatusCode::OK)
            );
            assert_eq!(verified.meta.ts_or_stream_id, 0);
            assert_eq!(
                ambiguous.verify_direct(&token, &ctx, &exporter),
                AuthDecision::Unrecognized
            );
        }
    }

    #[test]
    fn direct_attempts_two_slots_before_selecting_a_real_match() {
        let id = [1; 16];
        let entry = UserKeyEntry::from_psk(id, &[2; 32]);
        let other = UserKeyEntry::from_psk([3; 16], &[4; 32]);
        let users = UserKeys::new([(entry.clone(), None)]);
        let exporter = [5; 32];
        let ctx = crypto::direct_ctx("service.test", &exporter).unwrap();
        let meta = TokenMeta {
            mode: Mode::Direct,
            aes256_gcm: false,
            ts_or_stream_id: 1,
        };
        for (user, corrupt, ok) in [
            (&entry, false, true),
            (&entry, true, false),
            (&other, false, false),
        ] {
            let mut token =
                encode_token(&user.user_id, &user.user_key, &ctx, [6; 16], meta, &[]).unwrap();
            if corrupt {
                *token.last_mut().unwrap() ^= 1;
            }
            TOKEN_OPEN_ATTEMPTS.with(|count| count.set(0));
            assert_eq!(
                matches!(
                    users.verify_direct(&token, &ctx, &exporter),
                    AuthDecision::Accepted(_)
                ),
                ok
            );
            TOKEN_OPEN_ATTEMPTS.with(|count| assert_eq!(count.get(), 2));
        }
    }

    #[test]
    fn independent_replay_tables_enforce_the_same_inclusive_time_window() {
        let claim =
            |store: &MemoryReplayArbiter, now| store.claim_at("svc", [1; 16], [2; 16], 1120, now);
        let first = MemoryReplayArbiter::default();
        assert_eq!(claim(&first, 999), ClaimOutcome::Rejected);
        assert_eq!(claim(&first, 1000), ClaimOutcome::Admitted);
        assert_eq!(claim(&first, 1240), ClaimOutcome::Rejected);

        let fresh = MemoryReplayArbiter::default();
        assert_eq!(claim(&fresh, 1240), ClaimOutcome::Admitted);
        assert_eq!(claim(&fresh, 1240), ClaimOutcome::Rejected);
        assert_eq!(
            claim(&MemoryReplayArbiter::default(), 1241),
            ClaimOutcome::Rejected
        );
    }

    #[test]
    fn replay_store_samples_only_inside_the_claim_and_resamples_after_sweep() {
        use ClaimOutcome::*;
        let store = MemoryReplayArbiter::new(1, 1);
        let other = (2..=255).map(|i| [i; 16]).find(|id| {
            store.shard_index("svc", id) != store.shard_index("svc", &[1; 16])
        }).unwrap();
        assert_eq!(store.claim_at("svc", other, [0; 16], 10, 10), Admitted);
        let (started, waiting) = std::sync::mpsc::channel();
        let (release, gate) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            // The earlier caller is delayed across a second boundary. Its
            // clock must not be sampled before the intervening sweep commits.
            let arbiter = &store;
            let delayed = scope.spawn(move || {
                started.send(()).unwrap();
                gate.recv_timeout(Duration::from_secs(3)).unwrap();
                arbiter.claim_sampled("svc", [1; 16], [2; 16], 12, || {
                    assert!(arbiter.table.try_lock().is_err());
                    13
                })
            });
            waiting.recv().unwrap();
            let mut retry = false;
            assert_eq!(store.claim_sampled("svc", [1; 16], [2; 16], 12, || {
                assert!(store.table.try_lock().is_err());
                if retry {
                    release.send(()).unwrap();
                    13
                } else {
                    retry = true;
                    12
                }
            }), Admitted);
            assert_eq!(delayed.join().unwrap(), Rejected);
        });
        let table = store.table.lock().unwrap();
        assert_eq!(table.clock.total, 1);
        assert_eq!(table.clock.evicted_through, Some(11));
    }

    #[test]
    fn replay_store_serializes_sweep_retry_and_concurrent_claims() {
        use ClaimOutcome::*;
        let store = MemoryReplayArbiter::new(1, 1);
        let other = (2..=255).map(|i| [i; 16]).find(|id| {
            store.shard_index("svc", id) != store.shard_index("svc", &[1; 16])
        }).unwrap();
        assert_eq!(store.claim_at("svc", other, [0; 16], 10, 10), Admitted);
        let mut samples = [12, 14].into_iter();
        assert_eq!(store.claim_sampled("svc", [1; 16], [1; 16], 12, || samples.next().unwrap()), Rejected);
        assert_eq!(store.claim_at("svc", other, [0; 16], 10, 11), Unavailable);
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..8).map(|_| scope.spawn(|| {
                barrier.wait();
                store.claim_at("svc", other, [2; 16], 13, 13)
            })).collect();
            assert_eq!(jobs.into_iter().map(|job| job.join().unwrap()).filter(|v| *v == Admitted).count(), 1);
        });
        assert_eq!(store.claim_at("svc", other, [1; 16], 500, 1000), Rejected);
        assert_eq!(store.claim_at_with_instant("svc", other, [2; 16], 13, 12,
            Instant::now() + Duration::from_secs(500)), Rejected);
    }

    #[test]
    fn replay_store_stops_admission_until_clock_catches_up() {
        let store = MemoryReplayArbiter::new(120, 2);
        let claim = |nonce, ts, now| store.claim_at("svc", [1; 16], [nonce; 16], ts, now);
        assert_eq!(claim(1, 1000, 1000), ClaimOutcome::Admitted);
        assert_eq!(claim(2, 1121, 1121), ClaimOutcome::Admitted);
        // The first entry has expired and been removed. A rollback must not
        // make it (or any other nonce) eligible below the eviction time.
        assert_eq!(claim(1, 1000, 1000), ClaimOutcome::Unavailable);
        assert_eq!(claim(3, 1120, 1120), ClaimOutcome::Unavailable);
        assert_eq!(claim(1, 1000, 1121), ClaimOutcome::Rejected);
        assert_eq!(claim(2, 1121, 1121), ClaimOutcome::Rejected);
        assert_eq!(claim(3, 1121, 1121), ClaimOutcome::Admitted);
    }

    #[test]
    fn replay_store_keeps_boundary_and_fails_closed_at_capacity() {
        let store = MemoryReplayArbiter::new(120, 1);
        let id = [0; 16];
        let nonce = [1; 16];
        assert_eq!(
            store.claim_at("service", id, nonce, 1000, 880),
            ClaimOutcome::Admitted
        );
        assert_eq!(
            store.claim_at("service", id, nonce, 1000, 1120),
            ClaimOutcome::Rejected
        );
        assert_eq!(
            store.claim_at("service", id, [2; 16], 1120, 1120),
            ClaimOutcome::Unavailable
        );
        assert_eq!(
            store.claim_at("service", id, [2; 16], 1121, 1121),
            ClaimOutcome::Admitted
        );
        assert_eq!(
            store.claim_at("service", id, nonce, 1000, 1121),
            ClaimOutcome::Rejected
        );
    }

    #[test]
    fn replay_store_enforces_per_user_cap_and_recovers_from_transient_forward_jump() {
        let store = MemoryReplayArbiter::new(120, 64);
        assert_eq!(store.per_user_cap(), 16);
        let user_a = [0xaa; 16];
        let user_b = [0xbb; 16];
        let t0 = Instant::now();

        for i in 0..16u8 {
            assert_eq!(
                store.claim_at_with_instant("svc", user_a, [i; 16], 1000, 1000, t0),
                ClaimOutcome::Admitted
            );
        }
        // 17th active claim for user_a hits per-user cap, but user_b remains unaffected.
        assert_eq!(
            store.claim_at_with_instant("svc", user_a, [99; 16], 1000, 1000, t0),
            ClaimOutcome::Unavailable
        );
        assert_eq!(
            store.claim_at_with_instant("svc", user_b, [1; 16], 1000, 1000, t0),
            ClaimOutcome::Admitted
        );

        // Transient forward wall-clock jump to 10_000, followed by NTP step back to real time.
        assert_eq!(
            store.claim_at_with_instant("svc", user_b, [2; 16], 10_000, 10_000, t0),
            ClaimOutcome::Admitted
        );
        // The jump actually removed an entry expiring at 1120.
        assert_eq!(
            store.claim_at_with_instant(
                "svc",
                user_b,
                [3; 16],
                1050,
                1050,
                t0 + Duration::from_secs(500)
            ),
            ClaimOutcome::Unavailable
        );
        assert_eq!(
            store.claim_at_with_instant(
                "svc",
                user_b,
                [3; 16],
                1120,
                1120,
                t0 + Duration::from_secs(501)
            ),
            ClaimOutcome::Unavailable
        );
        // Beyond the last evicted expiry, new claims are safe.
        assert_eq!(
            store.claim_at_with_instant(
                "svc",
                user_b,
                [3; 16],
                1240,
                1240,
                t0 + Duration::from_secs(502)
            ),
            ClaimOutcome::Admitted
        );
        assert_eq!(
            store.claim_at_with_instant(
                "svc",
                user_b,
                [3; 16],
                1240,
                1240,
                t0 + Duration::from_secs(503)
            ),
            ClaimOutcome::Rejected
        );
    }

    #[test]
    fn three_stage_auth_distinguishes_unrecognized_from_recognized_invalid() {
        let id = [0x11; 16];
        let real = UserKeyEntry::from_psk(id, &[0x22; 32]);
        let unknown = UserKeyEntry::from_psk([0x33; 16], &[0x44; 32]);
        let users = UserKeys::new([(real.clone(), None)]);
        let exporter = [0x55; 32];
        let d_ctx = crypto::direct_ctx("svc.test", &exporter).unwrap();
        let c_ctx = crypto::cdn_ctx("svc.test", "/cable").unwrap();

        // Unknown user -> Stage 1 (Unrecognized) on both Direct and CDN.
        let unk_d = encode_token(
            &unknown.user_id,
            &unknown.user_key,
            &d_ctx,
            [1; 16],
            TokenMeta {
                mode: Mode::Direct,
                aes256_gcm: false,
                ts_or_stream_id: 1,
            },
            &[],
        )
        .unwrap();
        assert_eq!(
            users.verify_direct(&unk_d, &d_ctx, &exporter),
            AuthDecision::Unrecognized
        );
        let unk_c = encode_token(
            &unknown.user_id,
            &unknown.user_key,
            &c_ctx,
            [1; 16],
            TokenMeta {
                mode: Mode::Cdn,
                aes256_gcm: false,
                ts_or_stream_id: 1000,
            },
            &[],
        )
        .unwrap();
        assert_eq!(users.verify_cdn(&unk_c, &c_ctx), AuthDecision::Unrecognized);

        // Real user with invalid post-tag metadata (version = 2 or flags = 0x01) -> Stage 2 (RecognizedInvalid).
        let mut base = encode_token(
            &real.user_id,
            &real.user_key,
            &d_ctx,
            [2; 16],
            TokenMeta {
                mode: Mode::Direct,
                aes256_gcm: false,
                ts_or_stream_id: 1,
            },
            &[],
        )
        .unwrap();
        base.truncate(32);
        let d_hash = crypto::ctx_hash(&d_ctx);
        let mut aad = d_hash.to_vec();
        aad.extend_from_slice(&base[16..32]);
        for (ver, flags) in [(2u8, 0x0au8), (1u8, 0x01u8), (1u8, 0x08u8)] {
            let mut plain = [0u8; 11];
            plain[0] = ver;
            plain[1] = flags;
            plain[2..10].copy_from_slice(&1u64.to_be_bytes());
            let mut tok = base.clone();
            tok.extend_from_slice(&crypto::seal_auth_meta(
                &crypto::auth_key(&real.user_key, &[2; 16], &d_ctx),
                &aad,
                &plain,
            ));
            assert_eq!(
                users.verify_direct(&tok, &d_ctx, &exporter),
                AuthDecision::RecognizedInvalid
            );
        }
    }
}
