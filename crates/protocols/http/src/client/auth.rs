use super::{Credentials, MAX_EXITS, protocol};
use crate::server::digest::{hash, hex, parse};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use http::{HeaderMap, HeaderValue, StatusCode, header::PROXY_AUTHENTICATE};
use outbound::{Error, Exit};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
};

enum Challenge {
    Digest {
        realm: String,
        nonce: String,
        opaque: Option<String>,
        cnonce: String,
        count: u32,
    },
    Basic,
}

impl Challenge {
    fn digest(header: &str) -> Option<Self> {
        let fields = parse(header)?;
        if !fields.get("algorithm")?.eq_ignore_ascii_case("SHA-256")
            || !fields
                .get("qop")?
                .split(',')
                .any(|item| item.trim().eq_ignore_ascii_case("auth"))
            || fields
                .get("userhash")
                .is_some_and(|field| field.eq_ignore_ascii_case("true"))
        {
            return None;
        }
        let nonce = fields.get("nonce")?;
        if nonce.is_empty() {
            return None;
        }
        Some(Self::Digest {
            realm: fields.get("realm")?.to_string(),
            nonce: nonce.to_string(),
            opaque: fields.get("opaque").map(ToString::to_string),
            cnonce: String::new(),
            count: 0,
        })
    }

    fn authorization(
        &mut self,
        credentials: &Credentials,
        uri: &str,
    ) -> Result<HeaderValue, Error> {
        let Credentials { username, password } = credentials;
        let value = match self {
            Self::Digest {
                realm,
                nonce,
                opaque,
                cnonce,
                count,
            } => {
                if cnonce.is_empty() || *count == u32::MAX {
                    let mut random = [0; 18];
                    getrandom::fill(&mut random)
                        .map_err(|error| Error::Connect(io::Error::other(error.to_string())))?;
                    *cnonce = URL_SAFE_NO_PAD.encode(random);
                    *count = 0;
                }
                *count += 1;
                let nc = format!("{count:08x}");
                let a1 = hex(&hash(&[username, realm, password]));
                let a2 = hex(&hash(&["CONNECT", uri]));
                let response = hex(&hash(&[&a1, nonce, &nc, cnonce, "auth", &a2]));
                let mut value = format!(
                    "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", algorithm=SHA-256, response=\"{response}\", qop=auth, nc={nc}, cnonce=\"{cnonce}\"",
                    quote(username),
                    quote(realm),
                    quote(nonce),
                    quote(uri),
                );
                if let Some(opaque) = opaque {
                    value.push_str(&format!(", opaque=\"{}\"", quote(opaque)));
                }
                value
            }
            Self::Basic => format!(
                "Basic {}",
                STANDARD.encode(format!("{username}:{password}"))
            ),
        };
        let mut value = HeaderValue::from_str(&value).map_err(protocol)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

fn quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Separate challenges while leaving quoted parameter values, including qop lists, intact.
fn challenges(header: &str) -> Vec<&str> {
    let mut output = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, ch) in header.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted && ch == ',' {
            let tail = header[index + 1..].trim_start();
            let token_end = tail
                .find(|ch: char| ch.is_ascii_whitespace() || ch == '=' || ch == ',')
                .unwrap_or(tail.len());
            if token_end != 0 && !tail[token_end..].trim_start().starts_with('=') {
                output.push(header[start..index].trim());
                start = index + 1;
            }
        }
    }
    output.push(header[start..].trim());
    output
}

#[derive(Clone)]
pub(super) struct Authentication(Option<Arc<Configured>>);

struct Configured {
    credentials: Credentials,
    allow_basic: bool,
    challenges: Mutex<HashMap<Exit, Challenge>>,
}

impl Authentication {
    pub(super) fn new(credentials: Option<Credentials>, tls_enabled: bool) -> Self {
        Self(credentials.map(|credentials| {
            Arc::new(Configured {
                allow_basic: tls_enabled && !credentials.username.contains(':'),
                credentials,
                challenges: Mutex::new(HashMap::new()),
            })
        }))
    }

    pub(super) fn header(&self, exit: Exit, uri: &str) -> Result<Option<HeaderValue>, Error> {
        let Some(config) = &self.0 else {
            return Ok(None);
        };
        config
            .challenges
            .lock()
            .unwrap()
            .get_mut(&exit)
            .map(|challenge| challenge.authorization(&config.credentials, uri))
            .transpose()
    }

    pub(super) fn retry(
        &self,
        exit: Exit,
        uri: &str,
        headers: &HeaderMap,
    ) -> Result<HeaderValue, Error> {
        let config = self
            .0
            .as_ref()
            .ok_or_else(|| Error::Protocol("HTTP proxy requires authentication".into()))?;
        let offers: Vec<_> = headers
            .get_all(PROXY_AUTHENTICATE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(challenges)
            .collect();
        let mut challenge = offers.iter().find_map(|value| Challenge::digest(value));
        if challenge.is_none()
            && config.allow_basic
            && offers.iter().any(|value| {
                value
                    .split_ascii_whitespace()
                    .next()
                    .is_some_and(|scheme| scheme.eq_ignore_ascii_case("Basic"))
            })
        {
            challenge = Some(Challenge::Basic);
        }
        let mut challenge =
            challenge.ok_or_else(|| Error::Protocol("HTTP proxy offered no supported authentication scheme".into()))?;
        let value = challenge.authorization(&config.credentials, uri)?;
        let mut cached = config.challenges.lock().unwrap();
        if !cached.contains_key(&exit)
            && cached.len() >= MAX_EXITS
            && let Some(old) = cached.keys().next().copied()
        {
            cached.remove(&old);
        }
        cached.insert(exit, challenge);
        Ok(value)
    }

    pub(super) fn rejected(&self, exit: Exit, status: StatusCode) {
        if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED
            && let Some(config) = &self.0
        {
            config.challenges.lock().unwrap().remove(&exit);
        }
    }
}
