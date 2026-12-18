//! SSH: clients send an identification string upon connecting, e.g. `SSH-2.0-OpenSSH_9.6` (RFC 4253 §4.2).

use crate::{AppProtocol, Outcome};

const PREFIX: &[u8] = b"SSH-";

pub(crate) fn probe(data: &[u8]) -> Outcome {
    let length = PREFIX.len().min(data.len());
    if data[..length] != PREFIX[..length] {
        Outcome::Unknown
    } else if length < PREFIX.len() {
        Outcome::Incomplete
    } else {
        Outcome::done(AppProtocol::Ssh, None)
    }
}
