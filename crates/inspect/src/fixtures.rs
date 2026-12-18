//! Test helpers for constructing TLS messages.

use crate::tls::{EXTENSION_SERVER_NAME, HANDSHAKE_CLIENT_HELLO, NAME_TYPE_HOST};

pub(crate) fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = kind.to_be_bytes().to_vec();
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}

pub(crate) fn sni_extension(name: &str) -> Vec<u8> {
    let mut entry = vec![NAME_TYPE_HOST as u8];
    entry.extend((name.len() as u16).to_be_bytes());
    entry.extend(name.as_bytes());
    let mut body = (entry.len() as u16).to_be_bytes().to_vec();
    body.extend(entry);
    extension(EXTENSION_SERVER_NAME as u16, &body)
}

pub(crate) fn client_hello(extensions: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([7; 32]);
    body.push(0); // session_id
    body.extend([0, 2, 0x13, 0x01]); // cipher_suites
    body.extend([1, 0]); // compression_methods
    let extensions = extensions.concat();
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    let mut message = vec![HANDSHAKE_CLIENT_HELLO];
    message.extend(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend(body);
    message
}

/// Wrap payload in a single TLS handshake record.
pub(crate) fn record(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x16, 3, 1];
    out.extend((payload.len() as u16).to_be_bytes());
    out.extend(payload);
    out
}
