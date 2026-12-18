//! The version 1 envelope used by desktop Gist sync.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::{
    aead, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::num::NonZeroU32;

pub const MAX_CONFIG_SIZE: usize = 8 * 1024 * 1024;
pub const MAX_ENVELOPE_SIZE: usize = 16 * 1024 * 1024;
const FORMAT: &str = "cage-sync";
const KDF: &str = "PBKDF2-SHA256";
const ITERATIONS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
const INVALID: &str = "Remote content is not a valid Cage configuration";
const CIPHER_ERROR: &str = "Incorrect sync password or corrupted configuration";

pub mod profiles;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope<'a> {
    format: &'a str,
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    updated_at: Option<&'a str>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encryption: Option<Encryption>,
    config: Value,
}

#[derive(Serialize, Deserialize)]
struct Encryption {
    kdf: String,
    iterations: NonZeroU32,
    salt: String,
    iv: String,
}

fn key(password: &str, salt: &[u8], iterations: NonZeroU32) -> aead::LessSafeKey {
    let mut key = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        password.as_bytes(),
        &mut key,
    );
    aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &key).unwrap())
}

pub fn pack(source: &str, password: &str, updated_at: &str) -> Result<String, String> {
    let mut config: Value = serde_json::from_str(source).map_err(|_| "Invalid local configuration")?;
    crate::share::validate_document(&config)?;
    let encryption = if password.is_empty() {
        None
    } else {
        let error = "Failed to encrypt configuration";
        let rng = SystemRandom::new();
        let mut salt = [0; 16];
        let mut iv = [0; 12];
        rng.fill(&mut salt)
            .and_then(|_| rng.fill(&mut iv))
            .map_err(|_| error)?;
        let mut bytes = serde_json::to_vec(&config).map_err(|_| error)?;
        key(password, &salt, ITERATIONS)
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(iv),
                aead::Aad::empty(),
                &mut bytes,
            )
            .map_err(|_| error)?;
        config = Value::String(STANDARD.encode(bytes));
        Some(Encryption {
            kdf: KDF.into(),
            iterations: ITERATIONS,
            salt: STANDARD.encode(salt),
            iv: STANDARD.encode(iv),
        })
    };
    serde_json::to_string(&Envelope {
        format: FORMAT,
        version: 1,
        updated_at: Some(updated_at),
        config,
        encryption,
    })
    .map_err(|_| "Failed to pack configuration".into())
}

pub fn unpack(source: &str, password: &str) -> Result<String, String> {
    let envelope: Envelope<'_> = serde_json::from_str(source).map_err(|_| INVALID)?;
    if envelope.format != FORMAT {
        return Err(INVALID.into());
    }
    if envelope.version != 1 {
        return Err("Remote configuration uses a newer version; update Cage first".into());
    }
    let config = if let Some(encryption) = envelope.encryption {
        if password.is_empty() {
            return Err("Remote configuration is encrypted; provide a sync password".into());
        }
        // Bound the cost of deriving a key from remotely supplied metadata.
        if encryption.kdf != KDF || encryption.iterations.get() > 1_200_000 {
            return Err(INVALID.into());
        }
        let salt = STANDARD.decode(encryption.salt).map_err(|_| INVALID)?;
        let iv = STANDARD.decode(encryption.iv).map_err(|_| INVALID)?;
        if salt.len() != 16 || iv.len() != 12 {
            return Err(INVALID.into());
        }
        let mut bytes = STANDARD
            .decode(envelope.config.as_str().ok_or(INVALID)?)
            .map_err(|_| INVALID)?;
        let plaintext = key(password, &salt, encryption.iterations)
            .open_in_place(
                aead::Nonce::try_assume_unique_for_key(&iv).map_err(|_| INVALID)?,
                aead::Aad::empty(),
                &mut bytes,
            )
            .map_err(|_| CIPHER_ERROR)?;
        serde_json::from_slice(plaintext).map_err(|_| INVALID)?
    } else {
        envelope.config
    };
    crate::share::validate_document(&config)?;
    let text = config.to_string();
    if text.len() > MAX_CONFIG_SIZE {
        return Err("Configuration file cannot exceed 8 MB".into());
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_encrypted_webcrypto_v1_backup_and_preserves_platforms() {
        // Generated with WebCrypto and a UTF-8 password using the frozen v1 document.
        let backup = r#"{
          "format":"cage-sync","version":1,"updatedAt":"2026-11-20T19:14:00.167Z",
          "encryption":{"kdf":"PBKDF2-SHA256","iterations":600000,
                        "salt":"wru89l0qa6wvIbWilLACMg==","iv":"PaGvEkcntpblso8f"},
          "config":"tX4Y5CHvlgqsKGyWDBiAaNHIAsuAupfwmauv2kOLca6auexv2N5ZWnFvbIgq8TD/13t2LH9/wLrwyLQPLkLj2gQJNm1anszr4xVA3pG65I+9OZ8CU+aYjtWtpM3AEbBBHh712nZAfS8CVsfvlJvlKk3z0cHX5cT2OUmWy7spYAGnQXUkGGNvUcdjBxkQN6lIf9hq25tMl4mQ+b7/nR4c5jA4J9PtxY0WeeHntRPTctJbtqXpJxGECw7JF7/l6tmlLPVRH8btVMpbaQKa8qHPlXG1VFKR6uvq0h+3kYd4amYP"
        }"#;
        let downloaded: Value =
            serde_json::from_str(&unpack(backup, "移动端密码🔒").unwrap()).unwrap();
        assert_eq!(
            downloaded,
            json!({
                "rules": ["MATCH,DIRECT"],
                "ruleSets": [{"name": "本地", "rules": ["DOMAIN,example.com"]}],
                "platforms": {
                    "android": {"rules": ["MATCH,REJECT"]}, "ios": {"dns": {"upstreams":[]}},
                    "windows": {"capture":{"netfilter":{}}}
                }
            })
        );
        assert_eq!(unpack(backup, "incorrect").unwrap_err(), CIPHER_ERROR);
    }

    #[test]
    fn packs_the_saved_document_in_both_modes() {
        let config = json!({
            "rules": ["MATCH,DIRECT"],
            "platforms": {"ios": {"rules": ["MATCH,REJECT"]}, "android": {"capture":{"bypass":{"ports":[]}}}}
        });
        for password in ["", "example-password"] {
            let backup = pack(&config.to_string(), password, "2026-11-21T00:00:00Z").unwrap();
            let envelope: Value = serde_json::from_str(&backup).unwrap();
            assert_eq!(envelope["updatedAt"], "2026-11-21T00:00:00Z");
            assert_eq!(envelope.get("encryption").is_some(), !password.is_empty());
            assert_eq!(
                serde_json::from_str::<Value>(&unpack(&backup, password).unwrap()).unwrap(),
                config
            );
        }
    }
}
