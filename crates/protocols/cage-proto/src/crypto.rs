//! Common key operations. Profile-specific labels and transcripts are mandatory.
pub use crate::credentials::put_lp;
use ring::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    digest, hkdf,
};
use std::sync::LazyLock;
use subtle::ConstantTimeEq;

pub const KEY_LEN: usize = 32;
pub type Key = [u8; KEY_LEN];
pub type UserId = [u8; 16];

pub fn sha256(data: &[u8]) -> Key {
    digest::digest(&digest::SHA256, data)
        .as_ref()
        .try_into()
        .expect("32B SHA-256 digest")
}

struct Length<const N: usize>;
impl<const N: usize> hkdf::KeyType for Length<N> {
    fn len(&self) -> usize {
        N
    }
}

pub fn expand_into<const N: usize>(prk: &hkdf::Prk, info: &[&[u8]], out: &mut [u8; N]) {
    prk.expand(info, Length::<N>)
        .and_then(|okm| okm.fill(out))
        .expect("fixed HKDF length");
}

pub fn expand<const N: usize>(prk: &hkdf::Prk, info: &[&[u8]]) -> [u8; N] {
    let mut out = [0; N];
    expand_into(prk, info, &mut out);
    out
}

pub fn derive<const N: usize>(ikm: &Key, salt: &[u8], info: &[&[u8]]) -> [u8; N] {
    expand(&hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(ikm), info)
}

pub fn xor_uuid(id: &UserId, mask: &UserId) -> UserId {
    std::array::from_fn(|index| id[index] ^ mask[index])
}

pub fn token_aad(hash: &Key, lookup: &[u8; 16]) -> [u8; KEY_LEN + 16] {
    let mut aad = [0; KEY_LEN + 16];
    aad[..KEY_LEN].copy_from_slice(hash);
    aad[KEY_LEN..].copy_from_slice(lookup);
    aad
}

/// Dedicated metadata key, derived afresh for each request or carrier.
/// It is used for exactly one seal with the fixed all-zero nonce.
pub fn seal_auth_meta_in_place(key: &Key, aad: &[u8], plaintext: &mut [u8]) -> ring::aead::Tag {
    let aead = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("32B key"));
    aead.seal_in_place_separate_tag(
        Nonce::assume_unique_for_key([0u8; 12]),
        Aad::from(aad),
        plaintext,
    )
    .expect("AEAD seal")
}

/// Decrypt token metadata without heap allocations, using a bounded caller buffer.
pub fn open_auth_meta_in_place<'a>(
    key: &Key,
    aad: &[u8],
    ciphertext_and_tag: &'a mut [u8],
) -> Option<&'a [u8]> {
    let aead = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("32B key"));
    aead.open_in_place(
        Nonce::assume_unique_for_key([0u8; 12]),
        Aad::from(aad),
        ciphertext_and_tag,
    )
    .ok()
    .map(|p| &*p)
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeyMatch<T> {
    Invalid,
    Unique(usize, T),
    Ambiguous,
}

/// Always authenticate twice, including unknown users. A repeated rotation
/// key counts once. Only real keys can authorize a request.
pub fn verify_slots<T>(
    mut keys: [Option<&Key>; 2],
    mut verify: impl FnMut(&Key) -> Option<T>,
) -> KeyMatch<T> {
    static DUMMY: LazyLock<[Key; 2]> = LazyLock::new(|| {
        let mut keys = [[0; KEY_LEN]; 2];
        for key in &mut keys {
            getrandom::fill(key).expect("dummy authentication key");
        }
        keys
    });
    if let [Some(a), Some(b)] = keys
        && bool::from(a.ct_eq(b))
    {
        keys[1] = None;
    }
    let [current, previous] = std::array::from_fn::<_, 2, _>(|index| {
        let result = std::hint::black_box(verify(keys[index].unwrap_or(&DUMMY[index])));
        keys[index].and(result)
    });
    match (current, previous) {
        (Some(value), None) => KeyMatch::Unique(0, value),
        (None, Some(value)) => KeyMatch::Unique(1, value),
        (None, None) => KeyMatch::Invalid,
        (Some(_), Some(_)) => KeyMatch::Ambiguous,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn always_checks_both_slots_and_discards_dummy_successes() {
        let a = [1; 32];
        let b = [2; 32];
        for (keys, expected) in [
            ([None, None], KeyMatch::Invalid),
            ([Some(&a), None], KeyMatch::Unique(0, ())),
            ([Some(&a), Some(&a)], KeyMatch::Unique(0, ())),
            ([Some(&a), Some(&b)], KeyMatch::Ambiguous),
        ] {
            let mut attempts = 0;
            assert_eq!(
                verify_slots(keys, |_| {
                    attempts += 1;
                    Some(())
                }),
                expected
            );
            assert_eq!(attempts, 2);
        }
        assert_eq!(
            verify_slots([Some(&a), Some(&b)], |k| (*k == b).then_some(())),
            KeyMatch::Unique(1, ())
        );
    }
}
