//! Configuration accepts multiple PSK spellings. Only canonical unpadded
//! Base64URL is used for Cage HTTP authentication, proofs and exported PSKs.
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};
pub use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL};

pub const PSK_LEN: usize = 32;
pub type Psk = [u8; PSK_LEN];

pub fn validate_service_id(service_id: &str) -> Result<(), &'static str> {
    if !(1..=u16::MAX as usize).contains(&service_id.len()) {
        return Err("Cage serviceId must be 1 to 65535 UTF-8 bytes");
    }
    Ok(())
}

pub fn parse_psk(input: &str) -> Result<Psk, String> {
    let value = input.trim();
    let mut out = [0; PSK_LEN];
    if value.len() == 2 * PSK_LEN && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .expect("two ASCII hex digits");
        }
        return Ok(out);
    }
    let engines = if value.ends_with('=') {
        [URL_SAFE, STANDARD]
    } else {
        [BASE64URL, STANDARD_NO_PAD]
    };
    for engine in engines {
        if engine.decode_slice(value, &mut out) == Ok(PSK_LEN) {
            return Ok(out);
        }
    }
    Err("PSK must be a 32-byte Base64, Base64URL, or 64-character hex string".into())
}

pub fn encode_psk(psk: &Psk) -> String {
    BASE64URL.encode(psk)
}

/// 16-bit big-endian length-prefixed encoding: `u16_be(len(x)) || x`.
pub fn put_lp(out: &mut Vec<u8>, data: &[u8]) -> Result<(), &'static str> {
    let len = u16::try_from(data.len()).map_err(|_| "length-prefixed segment exceeds u16::MAX")?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psk_aliases_normalize_without_relaxing_wire_decoding() {
        let key = [0xfb; PSK_LEN];
        let canonical = encode_psk(&key);
        assert_eq!(canonical.len(), 43);
        assert!(canonical.contains('-') && canonical.contains('_'));
        for value in [
            STANDARD.encode(key),
            STANDARD_NO_PAD.encode(key),
            URL_SAFE.encode(key),
            canonical.clone(),
            "fB".repeat(32),
        ] {
            assert_eq!(parse_psk(&value).unwrap(), key);
            if value.len() != 64 && value != canonical {
                assert!(BASE64URL.decode(&value).is_err());
            }
        }
        for value in [
            canonical.replace('-', "+"),
            format!("{canonical}=="),
            BASE64URL.encode([0; 31]),
            BASE64URL.encode([0; 33]),
            "00".repeat(31),
            format!("{}B", "A".repeat(42)),
        ] {
            assert!(parse_psk(&value).is_err(), "{value}");
        }
    }
}
