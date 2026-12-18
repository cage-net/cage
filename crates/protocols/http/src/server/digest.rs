//! RFC 7616 Digest SHA-256 proxy authentication.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue, Method, header::PROXY_AUTHORIZATION};
use ring::{digest, hmac};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet, VecDeque},
    io,
    sync::Mutex,
    time::Instant,
};
use subtle::ConstantTimeEq;

const REALM: &str = "HTTPS Proxy";
const NONCE_LIFETIME: u64 = 300;
const REPLAY_CAPACITY: usize = 65_536;
type Hash = [u8; 32];

pub type Verifiers = HashMap<[u8; 16], Hash>;

/// Precompute the RFC 7616 SHA-256 `A1` digest for a `(uuid, password)` pair.
pub fn verifier(uuid: [u8; 16], password: &str) -> Hash {
    let username = outbound::uri::format_uuid(uuid);
    hash(&[&username, REALM, password])
}

pub struct Digest {
    key: hmac::Key,
    started: Instant,
    replay: Mutex<Replay>,
}

#[derive(Default)]
struct Replay {
    seen: HashSet<Hash>,
    expiry: VecDeque<(u64, Hash)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Stale,
    Overloaded,
}

impl Digest {
    pub fn new() -> io::Result<Self> {
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|error| io::Error::other(error.to_string()))?;
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &key),
            started: Instant::now(),
            replay: Mutex::new(Replay::default()),
        })
    }

    pub fn challenge(&self, failure: Failure) -> io::Result<HeaderValue> {
        let mut bytes = [0; 56];
        bytes[..8].copy_from_slice(&self.started.elapsed().as_secs().to_be_bytes());
        getrandom::fill(&mut bytes[8..24]).map_err(|error| io::Error::other(error.to_string()))?;
        let tag = hmac::sign(&self.key, &bytes[..24]);
        bytes[24..].copy_from_slice(tag.as_ref());
        let nonce = URL_SAFE_NO_PAD.encode(bytes);
        let stale = if matches!(failure, Failure::Stale) {
            ", stale=true"
        } else {
            ""
        };
        Ok(HeaderValue::from_str(&format!(
            "Digest realm=\"{REALM}\", nonce=\"{nonce}\", algorithm=SHA-256, qop=\"auth\"{stale}"
        ))
        .expect("challenge is ASCII"))
    }

    pub fn authenticate(
        &self,
        headers: &HeaderMap,
        method: &Method,
        request_targets: &[&str],
        users: &Verifiers,
    ) -> Result<[u8; 16], Failure> {
        let mut values = headers.get_all(PROXY_AUTHORIZATION).iter();
        let header = values
            .next()
            .and_then(|h| h.to_str().ok())
            .ok_or(Failure::Invalid)?;
        if values.next().is_some() || header.len() > 8192 {
            return Err(Failure::Invalid);
        }
        let params = parse(header).ok_or(Failure::Invalid)?;
        let get = |name| params.get(name).map(AsRef::as_ref).ok_or(Failure::Invalid);

        let nonce = get("nonce")?;
        if nonce.len() != 75 {
            return Err(Failure::Invalid);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(nonce)
            .map_err(|_| Failure::Invalid)?;
        if decoded.len() != 56 || hmac::verify(&self.key, &decoded[..24], &decoded[24..]).is_err() {
            return Err(Failure::Invalid);
        }

        let username = get("username")?;
        let uuid = outbound::parse_uuid(username).map_err(|_| Failure::Invalid)?;
        let a1 = users.get(&uuid).ok_or(Failure::Invalid)?;
        if outbound::uri::format_uuid(uuid) != username
            || get("realm")? != REALM
            || !get("algorithm")?.eq_ignore_ascii_case("SHA-256")
            || get("qop")? != "auth"
        {
            return Err(Failure::Invalid);
        }

        let uri = get("uri")?;
        let nc = get("nc")?;
        let cnonce = get("cnonce")?;
        let response = get("response")?;
        if !request_targets.contains(&uri)
            || nc.len() != 8
            || !nc.bytes().all(|b| b.is_ascii_hexdigit())
            || u32::from_str_radix(nc, 16)
                .ok()
                .filter(|nc| *nc != 0)
                .is_none()
            || cnonce.is_empty()
            || cnonce.len() > 128
            || response.len() != 64
            || !response.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Failure::Invalid);
        }
        let mut supplied = [0; 32];
        for (index, byte) in supplied.iter_mut().enumerate() {
            let pair = response
                .as_bytes()
                .get(index * 2..index * 2 + 2)
                .ok_or(Failure::Invalid)?;
            let pair = std::str::from_utf8(pair).map_err(|_| Failure::Invalid)?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| Failure::Invalid)?;
        }

        let a1 = hex(a1);
        let a2 = hex(&hash(&[method.as_str(), uri]));
        let expected = hash(&[&a1, nonce, nc, cnonce, "auth", &a2]);
        if !bool::from(supplied.ct_eq(&expected)) {
            return Err(Failure::Invalid);
        }
        let now = self.started.elapsed().as_secs();
        let issued = u64::from_be_bytes(decoded[..8].try_into().unwrap());
        if now < issued || now - issued >= NONCE_LIFETIME {
            return Err(Failure::Stale);
        }
        // nc can arrive out of order on multiplexed connections. Track each accepted
        // nonce/count/client-nonce tuple without requiring an arrival order.
        let key = hash(&[username, nonce, &nc.to_ascii_lowercase(), cnonce]);
        let mut replay = self.replay.lock().unwrap();
        while replay
            .expiry
            .front()
            .is_some_and(|(expiry, _)| *expiry <= now)
        {
            let (_, key) = replay.expiry.pop_front().unwrap();
            replay.seen.remove(&key);
        }
        if replay.seen.contains(&key) {
            return Err(Failure::Invalid);
        }
        if replay.seen.len() >= REPLAY_CAPACITY {
            return Err(Failure::Overloaded);
        }
        replay.seen.insert(key);
        // Acceptance time keeps the queue ordered even when nonces arrive out of order.
        replay.expiry.push_back((now + NONCE_LIFETIME, key));
        Ok(uuid)
    }
}

pub(crate) fn hash(fields: &[&str]) -> Hash {
    let mut context = digest::Context::new(&digest::SHA256);
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            context.update(b":");
        }
        context.update(field.as_bytes());
    }
    context.finish().as_ref().try_into().unwrap()
}

pub(crate) fn hex(hash: &Hash) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for byte in hash {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 15) as usize] as char);
    }
    output
}

pub(crate) fn parse(header: &str) -> Option<HashMap<String, Cow<'_, str>>> {
    let (scheme, mut rest) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Digest") {
        return None;
    }
    let mut params = HashMap::new();
    loop {
        let (name, value) = rest.trim_start().split_once('=')?;
        let name = name.trim_end();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return None;
        }
        let value = value.trim_start();
        let (param, tail) = if let Some(quoted) = value.strip_prefix('"') {
            let mut escaped = false;
            let mut end = None;
            for (index, ch) in quoted.char_indices() {
                match (escaped, ch) {
                    (true, _) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '"') => {
                        end = Some(index);
                        break;
                    }
                    _ => {}
                }
            }
            let end = end?;
            let param = &quoted[..end];
            let param = if param.contains('\\') {
                let mut out = String::new();
                let mut chars = param.chars();
                while let Some(ch) = chars.next() {
                    out.push(if ch == '\\' { chars.next()? } else { ch });
                }
                Cow::Owned(out)
            } else {
                Cow::Borrowed(param)
            };
            (param, &quoted[end + 1..])
        } else {
            let end = value.find(',').unwrap_or(value.len());
            (Cow::Borrowed(value[..end].trim_end()), &value[end..])
        };
        if params.insert(name.to_ascii_lowercase(), param).is_some() {
            return None;
        }
        let tail = tail.trim_start();
        if tail.is_empty() {
            return Some(params);
        }
        rest = tail.strip_prefix(',')?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_auth(challenge: &str, uuid: [u8; 16], password: &str, nc: &str) -> HeaderMap {
        let nonce = challenge
            .split_once("nonce=\"")
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0;
        let username = outbound::uri::format_uuid(uuid);
        let a1 = hex(&verifier(uuid, password));
        let a2 = hex(&hash(&["CONNECT", "example.com:443"]));
        let response = hex(&hash(&[&a1, nonce, nc, "cn", "auth", &a2]));
        let mut headers = HeaderMap::new();
        headers.insert(
            PROXY_AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Digest username=\"{username}\", realm=\"{REALM}\", nonce=\"{nonce}\", uri=\"example.com:443\", algorithm=SHA-256, qop=auth, nc={nc}, cnonce=\"cn\", response=\"{response}\""
            ))
            .unwrap(),
        );
        headers
    }

    #[test]
    fn replay_capacity_returns_overloaded_instead_of_invalid() {
        let digest = Digest::new().unwrap();
        let uuid = [0x11; 16];
        let mut users = Verifiers::new();
        users.insert(uuid, verifier(uuid, "pw"));
        let challenge = digest.challenge(Failure::Invalid).unwrap();
        let challenge = challenge.to_str().unwrap();
        {
            let mut replay = digest.replay.lock().unwrap();
            let future = digest.started.elapsed().as_secs() + NONCE_LIFETIME;
            for i in 0..REPLAY_CAPACITY {
                let mut key = [0u8; 32];
                key[..8].copy_from_slice(&(i as u64).to_be_bytes());
                replay.seen.insert(key);
                replay.expiry.push_back((future, key));
            }
        }
        let headers = build_auth(challenge, uuid, "pw", "00000001");
        assert_eq!(
            digest.authenticate(&headers, &Method::CONNECT, &["example.com:443"], &users),
            Err(Failure::Overloaded)
        );
    }
}
