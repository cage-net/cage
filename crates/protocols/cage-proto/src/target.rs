//! Wire and Cable target addresses. Only local input may be normalized.
use bytes::BufMut;
use std::{
    borrow::Cow,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

const MAX_DOMAIN_LEN: usize = 253;
pub const MIN_TARGET_BLOCK_LEN: usize = 5;
pub const MAX_TARGET_BLOCK_LEN: usize = 1 + 1 + MAX_DOMAIN_LEN + 2;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn validate_domain(name: &str) -> io::Result<()> {
    if !(1..=MAX_DOMAIN_LEN).contains(&name.len()) {
        return Err(invalid("invalid domain length"));
    }
    for label in name.split('.') {
        if !(1..=63).contains(&label.len())
            || !label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        {
            return Err(invalid("invalid domain label"));
        }
    }
    let last = name.rsplit('.').next().unwrap();
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(invalid("numeric final domain label"));
    }
    Ok(())
}

fn normalize_domain(host: &str) -> io::Result<Cow<'_, str>> {
    const DOTS: [char; 4] = ['.', '。', '．', '｡'];
    let name = host.strip_suffix(DOTS).unwrap_or(host);
    if name.is_ascii() {
        if name.len() > MAX_DOMAIN_LEN {
            return Err(invalid("invalid domain length"));
        }
        return Ok(if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        });
    }
    if name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid("invalid domain character"));
    }
    // ASCII labels, including literal xn-- labels, never go through IDNA.
    let mut out = String::with_capacity(name.len().min(MAX_DOMAIN_LEN));
    for label in name.split(DOTS) {
        let ascii = if label.is_ascii() {
            Cow::Borrowed(label)
        } else {
            idna::domain_to_ascii_cow(label.as_bytes(), idna::AsciiDenyList::EMPTY)
                .map_err(|_| invalid("invalid internationalized domain label"))?
        };
        if ascii.is_empty() || ascii.len() > 63 || ascii.contains('.') {
            return Err(invalid("invalid domain label"));
        }
        if !out.is_empty() {
            out.push('.');
        }
        if out.len() + ascii.len() > MAX_DOMAIN_LEN {
            return Err(invalid("invalid domain length"));
        }
        out.push_str(&ascii);
    }
    out.make_ascii_lowercase();
    Ok(Cow::Owned(out))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Address<'a> {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Domain(Cow<'a, str>),
}

impl<'a> Address<'a> {
    pub fn from_input(host: &'a str) -> io::Result<Self> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(match ip.to_canonical() {
                IpAddr::V4(ip) => Self::Ipv4(ip),
                IpAddr::V6(ip) => Self::Ipv6(ip),
            });
        }
        let domain = normalize_domain(host)?;
        validate_domain(&domain)?;
        Ok(Self::Domain(domain))
    }

    pub fn decode_ipv4(bytes: &[u8]) -> io::Result<Self> {
        let octets: [u8; 4] = bytes
            .try_into()
            .map_err(|_| invalid("invalid IPv4 length"))?;
        Ok(Self::Ipv4(octets.into()))
    }

    pub fn decode_ipv6(bytes: &[u8]) -> io::Result<Self> {
        let octets: [u8; 16] = bytes
            .try_into()
            .map_err(|_| invalid("invalid IPv6 length"))?;
        let ip = Ipv6Addr::from(octets);
        if ip.to_ipv4_mapped().is_some() {
            return Err(invalid("IPv4-mapped address in IPv6 field"));
        }
        Ok(Self::Ipv6(ip))
    }

    pub fn decode_domain(bytes: &'a [u8]) -> io::Result<Self> {
        let domain = std::str::from_utf8(bytes).map_err(|_| invalid("invalid domain encoding"))?;
        validate_domain(domain)?;
        Ok(Self::Domain(Cow::Borrowed(domain)))
    }

    pub fn into_host(self) -> String {
        match self {
            Self::Ipv4(ip) => ip.to_string(),
            Self::Ipv6(ip) => ip.to_string(),
            Self::Domain(name) => name.into_owned(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct TargetBlock<'a> {
    address: Address<'a>,
    port: u16,
}

impl<'a> TargetBlock<'a> {
    pub fn from_input(host: &'a str, port: u16) -> io::Result<Self> {
        Self::new(Address::from_input(host)?, port)
    }

    fn new(address: Address<'a>, port: u16) -> io::Result<Self> {
        if port == 0 {
            return Err(invalid("invalid target port"));
        }
        Ok(Self { address, port })
    }

    /// Reply sources must identify the actual remote endpoint.
    pub fn require_ip(self) -> io::Result<Self> {
        if matches!(self.address, Address::Domain(_)) {
            return Err(invalid("UDP source must be an IP address"));
        }
        Ok(self)
    }

    pub fn into_parts(self) -> (String, u16) {
        (self.address.into_host(), self.port)
    }

    pub fn encoded_len(&self) -> usize {
        match &self.address {
            Address::Ipv4(_) => 7,
            Address::Ipv6(_) => 19,
            Address::Domain(name) => 4 + name.len(),
        }
    }

    pub fn encode(&self, out: &mut impl BufMut) {
        match &self.address {
            Address::Ipv4(ip) => {
                out.put_u8(1);
                out.put_slice(&ip.octets());
            }
            Address::Domain(name) => {
                out.put_u8(2);
                out.put_u8(name.len() as u8);
                out.put_slice(name.as_bytes());
            }
            Address::Ipv6(ip) => {
                out.put_u8(3);
                out.put_slice(&ip.octets());
            }
        }
        out.put_u16(self.port);
    }

    /// A length-delimited field must contain exactly one target.
    pub fn decode(bytes: &'a [u8]) -> io::Result<Self> {
        let (target, rest) = Self::decode_prefix(bytes)?;
        if !rest.is_empty() {
            return Err(invalid("trailing bytes in target block"));
        }
        Ok(target)
    }

    /// In a datagram the payload starts immediately after the target port.
    pub fn decode_prefix(bytes: &'a [u8]) -> io::Result<(Self, &'a [u8])> {
        let (address, rest) = match bytes {
            [1, ip @ ..] if ip.len() >= 4 => (Address::decode_ipv4(&ip[..4])?, &ip[4..]),
            [3, ip @ ..] if ip.len() >= 16 => (Address::decode_ipv6(&ip[..16])?, &ip[16..]),
            [2, len, data @ ..] => {
                let (name, rest) = data
                    .split_at_checked(usize::from(*len))
                    .ok_or_else(|| invalid("truncated target domain"))?;
                (Address::decode_domain(name)?, rest)
            }
            _ => return Err(invalid("invalid target address")),
        };
        let [hi, lo, payload @ ..] = rest else {
            return Err(invalid("truncated target port"));
        };
        Ok((Self::new(address, u16::from_be_bytes([*hi, *lo]))?, payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_each_input_label_but_never_normalizes_received_bytes() {
        for (input, expected) in [
            ("BÜCHER.Example.", "xn--bcher-kva.example"),
            ("Faß。DB_01．XN--｡", "xn--fa-hia.db_01.xn--"),
            ("NAS.", "nas"),
            ("例子.测试", "xn--fsqu00a.xn--0zwm56d"),
        ] {
            assert_eq!(Address::from_input(input).unwrap().into_host(), expected);
            assert!(Address::decode_domain(input.as_bytes()).is_err());
            assert!(Address::decode_domain(expected.as_bytes()).is_ok());
        }
        for name in [
            "a",
            "nas",
            "db_01",
            "163.com",
            "0.pool.ntp.org",
            "xn--",
            "0xg",
        ] {
            assert_eq!(
                Address::from_input(name).unwrap(),
                Address::decode_domain(name.as_bytes()).unwrap()
            );
        }
        for bad in [
            "",
            ".",
            "a..",
            "a..b",
            ".a",
            "a。．b",
            " nas",
            "nas\u{a0}",
            "a\0b",
            "a\u{200d}b",
            "a.\u{ad}.b",
            "foo/bar",
            "one:two",
            "a@b",
            "[::1]",
        ] {
            assert!(Address::from_input(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn numeric_suffixes_cannot_change_address_type() {
        for bad in [
            "127.1",
            "2130706433",
            "0177.0.0.1",
            "0x7f000001",
            "127.0.0.0x1",
            "1.1.1.01",
            "db.42",
            "0x",
            "db.0XfF",
            "1.1.1.1.",
            "１。１。１。１",
            "::ffff:1.1.1.01",
        ] {
            assert!(Address::from_input(bad).is_err(), "{bad}");
            assert!(Address::decode_domain(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(Address::decode_domain(b"1.1.1.1").is_err());
        let mapped = "::ffff:1.1.1.1".parse::<Ipv6Addr>().unwrap();
        assert!(Address::decode_ipv6(&mapped.octets()).is_err());
        assert_eq!(
            Address::from_input("::ffff:101:101").unwrap(),
            Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1))
        );
    }

    #[test]
    fn enforces_lengths_on_the_ascii_result() {
        let max = [63, 63, 63, 61].map(|n| "a".repeat(n)).join(".");
        assert_eq!(
            TargetBlock::from_input(&format!("{max}."), 1)
                .unwrap()
                .encoded_len(),
            257
        );
        for bad in [format!("{max}a"), "a".repeat(64), "é".repeat(58)] {
            assert!(Address::from_input(&bad).is_err());
            assert!(Address::decode_domain(bad.as_bytes()).is_err());
        }
        assert!(Address::from_input(&"é".repeat(57)).is_ok());
    }

    #[test]
    fn exact_fields_and_datagram_prefixes_have_distinct_boundaries() {
        for host in ["a", "nas", "1.1.1.1", "2001:db8::1"] {
            let target = TargetBlock::from_input(host, 53).unwrap();
            let mut bytes = Vec::new();
            target.encode(&mut bytes);
            assert_eq!(TargetBlock::decode(&bytes).unwrap(), target);
            for end in 0..bytes.len() {
                assert!(
                    TargetBlock::decode_prefix(&bytes[..end]).is_err(),
                    "{host} at {end}"
                );
            }
            bytes.extend_from_slice(b"\0\xff");
            assert!(TargetBlock::decode(&bytes).is_err());
            let (block, rest) = TargetBlock::decode_prefix(&bytes).unwrap();
            assert_eq!(block, target);
            assert_eq!(rest, b"\0\xff");
        }
        assert!(TargetBlock::from_input("nas", 0).is_err());
        for bad in [
            &[2, 1, b'a', 0, 0][..],
            &[2, 0, 0, 53],
            &[2, 1, 0xff, 0, 53],
            &[4, 1, 1, 1, 1, 0, 53],
        ] {
            assert!(TargetBlock::decode(bad).is_err());
        }
    }
}
