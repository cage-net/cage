//! Initial SOCKS client messages: SOCKS5 method negotiation and SOCKS4/4a requests.
//! The proxy request target is not the server of this connection, so no hostname is returned.

use crate::{AppProtocol, Outcome, valid_host_name};

pub(crate) fn probe(data: &[u8]) -> Outcome {
    match data.first() {
        None => Outcome::Incomplete,
        Some(5) => socks5(data),
        Some(4) => socks4(data),
        _ => Outcome::Unknown,
    }
}

fn socks5(data: &[u8]) -> Outcome {
    let Some(&count) = data.get(1) else {
        return Outcome::Incomplete;
    };
    if count == 0 {
        return Outcome::Unknown;
    }
    let end = 2 + usize::from(count);
    // 0xFF is reserved for server rejection and is not a valid client-offered method.
    if data[2..data.len().min(end)].contains(&0xff) {
        return Outcome::Unknown;
    }
    if data.len() < end {
        return Outcome::Incomplete;
    }
    Outcome::done(AppProtocol::Socks5, None)
}

fn socks4(data: &[u8]) -> Outcome {
    if data.get(1).is_some_and(|command| !matches!(command, 1 | 2)) {
        return Outcome::Unknown;
    }
    if data.len() < 9 {
        return Outcome::Incomplete;
    }
    let Some(user_end) = data[8..].iter().position(|&byte| byte == 0) else {
        return Outcome::Incomplete;
    };
    if data[4..7] == [0, 0, 0] && data[7] != 0 {
        let domain = &data[9 + user_end..];
        let Some(end) = domain.iter().position(|&byte| byte == 0) else {
            return Outcome::Incomplete;
        };
        if valid_host_name(&domain[..end]).is_none() {
            return Outcome::Unknown;
        }
    }
    Outcome::done(AppProtocol::Socks4, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_for_complete_client_messages() {
        for (message, protocol) in [
            (&b"\x05\x01\x00"[..], AppProtocol::Socks5),
            (&b"\x05\x02\x00\x02"[..], AppProtocol::Socks5),
            (&b"\x05\x01\x80"[..], AppProtocol::Socks5),
            (
                &b"\x04\x01\x01\xbb\x7f\x00\x00\x01user\x00"[..],
                AppProtocol::Socks4,
            ),
            (
                &b"\x04\x02\x00\x00\x7f\x00\x00\x01\x00"[..],
                AppProtocol::Socks4,
            ),
            (
                &b"\x04\x01\x01\xbb\x00\x00\x00\x01\x00example.com\x00"[..],
                AppProtocol::Socks4,
            ),
        ] {
            for length in 0..message.len() {
                assert_eq!(crate::stream(&message[..length]), Outcome::Incomplete);
            }
            assert_eq!(crate::stream(message), Outcome::done(protocol, None));
            let mut coalesced = message.to_vec();
            coalesced.extend_from_slice(b"payload");
            assert_eq!(crate::stream(&coalesced), Outcome::done(protocol, None));
        }
    }

    #[test]
    fn rejects_invalid_messages_and_other_binary_protocols() {
        for message in [
            &b"\x05\x00"[..],
            &b"\x05\x01\xff"[..],
            &b"\x04\x03"[..],
            &b"\x00\x5a\x00\x00\x00\x00\x00\x00"[..],
            &b"\x04\x01\x01\xbb\x00\x00\x00\x01\x00\x00"[..],
            &b"\x04\x01\x01\xbb\x00\x00\x00\x01\x00bad host\x00"[..],
        ] {
            assert_eq!(crate::stream(message), Outcome::Unknown, "{message:?}");
        }
        // A 2-byte server method-selection reply is not enough to confirm client negotiation.
        assert_eq!(crate::stream(b"\x05\x02"), Outcome::Incomplete);
    }
}
