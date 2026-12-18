use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// EUI-48 address, serialized as a colon-separated lowercase string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    pub fn from_source(bytes: [u8; 6]) -> Option<Self> {
        (bytes[0] & 1 == 0 && bytes != [0; 6]).then_some(Self(bytes))
    }
}

impl FromStr for MacAddress {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        const INVALID: &str = "MAC address must consist of six two-digit hex octets, e.g. 02:11:22:33:44:55";
        let mut bytes = [0; 6];
        let mut groups = value.split(':');
        for byte in &mut bytes {
            let group = groups.next().ok_or(INVALID)?;
            if group.len() != 2 || !group.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(INVALID);
            }
            *byte = u8::from_str_radix(group, 16).map_err(|_| INVALID)?;
        }
        if groups.next().is_some() {
            return Err(INVALID);
        }
        Self::from_source(bytes).ok_or("source MAC address must be a valid unicast address")
    }
}

impl TryFrom<String> for MacAddress {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<MacAddress> for String {
    fn from(value: MacAddress) -> Self {
        value.to_string()
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, f] = self.0;
        write!(formatter, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
    }
}
