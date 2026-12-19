const ECH_VERSION: u16 = 0xfe0d;
const X25519_HKDF_SHA256: u16 = 0x0020;

fn take<'a>(input: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = input.split_at_checked(len)?;
    *input = tail;
    Some(head)
}

pub(super) fn vector<'a>(input: &mut &'a [u8], len_size: usize) -> Option<&'a [u8]> {
    let len = match take(input, len_size)? {
        [len] => usize::from(*len),
        [high, low] => usize::from(u16::from_be_bytes([*high, *low])),
        _ => return None,
    };
    take(input, len)
}

pub(super) fn read_config<'a>(input: &mut &'a [u8]) -> Option<(u16, &'a [u8])> {
    let version = u16::from_be_bytes(take(input, 2)?.try_into().ok()?);
    Some((version, vector(input, 2)?))
}

pub(super) fn supported_config(version: u16, mut body: &[u8]) -> Option<(u8, &str)> {
    if version != ECH_VERSION {
        return None;
    }
    let id = take(&mut body, 1)?[0];
    if take(&mut body, 2)? != X25519_HKDF_SHA256.to_be_bytes() || vector(&mut body, 2)?.len() != 32
    {
        return None;
    }
    let suites = vector(&mut body, 2)?;
    if !suites.len().is_multiple_of(4)
        || !suites
            .chunks_exact(4)
            .any(|suite| matches!(suite, [0, 1, 0, 1..=3]))
    {
        return None;
    }
    take(&mut body, 1)?; // maximum_name_length
    let name = std::str::from_utf8(vector(&mut body, 1)?).ok()?;
    if !dns_name(name) || name.ends_with('.') {
        return None;
    }
    let mut extensions = vector(&mut body, 2)?;
    while !extensions.is_empty() {
        let (kind, _) = read_config(&mut extensions)?;
        if kind & 0x8000 != 0 {
            return None;
        }
    }
    body.is_empty().then_some((id, name))
}

pub(super) fn dns_name(name: &str) -> bool {
    // Match the LDH and last-label rules BoringSSL applies before selecting an ECH config.
    let name = name.trim_end_matches('.');
    let last = name.rsplit('.').next().unwrap_or_default();
    name.len() <= 253
        && !last.is_empty()
        && !last.bytes().all(|byte| byte.is_ascii_digit())
        && !last.get(..2).is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case("0x")
                && last.as_bytes()[2..].iter().all(u8::is_ascii_hexdigit)
        })
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

pub struct ServerKey<'a> {
    /// A serialized ECHConfig, without the ECHConfigList length prefix.
    pub config: &'a [u8],
    /// Raw X25519 private key.
    pub private_key: &'a [u8],
    pub retry: bool,
}

pub(super) fn validate_keys(keys: &[ServerKey<'_>]) -> Result<String, String> {
    let mut names = None::<String>;
    let mut ids = std::collections::HashSet::new();
    for entry in keys {
        if entry.private_key.len() != 32 {
            return Err("invalid ECH X25519 private key length".into());
        }
        let mut rest = entry.config;
        let (id, name) = read_config(&mut rest)
            .filter(|_| rest.is_empty())
            .and_then(|(version, body)| supported_config(version, body))
            .ok_or("invalid server ECH configuration")?;
        if !ids.insert(id) {
            return Err("duplicate server ECH configuration ID".into());
        }
        if !names
            .get_or_insert_with(|| name.to_owned())
            .eq_ignore_ascii_case(name)
        {
            return Err("all ECH keys must share the same public name".into());
        }
    }
    if !keys.iter().any(|entry| entry.retry) {
        return Err("at least one ECH retry key must be specified".into());
    }
    names.ok_or_else(|| "missing ECH keys".into())
}
