//! SRS binary decoding; wire format follows SagerNet/sing-box common/srs and sing common/domain.
use super::{
    MAX_BYTES, MAX_DEPTH, MAX_INPUT_BYTES, MAX_ITEMS,
    conditions::convert,
    error,
    model::{Document, Headless, List, check_version},
};
use crate::ParseError;
use std::{
    io::Read,
    net::{Ipv4Addr, Ipv6Addr},
};

/// SRS versions 1–5; unsupported items return an error rather than being skipped to publish an incomplete rule set.
pub fn parse_srs_rules(body: &[u8]) -> Result<Vec<String>, ParseError> {
    if body.len() > MAX_INPUT_BYTES || body.len() < 4 || &body[..3] != b"SRS" {
        return Err(error("Invalid SRS header or content too large"));
    }
    let version = body[3];
    check_version(version)?;
    let mut decoder = flate2::bufread::ZlibDecoder::new(&body[4..]);
    let mut bytes = Vec::new();
    decoder
        .by_ref()
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| error(format!("SRS decompression failed: {e}")))?;
    if bytes.len() > MAX_BYTES {
        return Err(error("Decompressed SRS content is too large"));
    }
    if !decoder.get_ref().is_empty() {
        return Err(error("Trailing data after SRS compressed stream"));
    }
    let mut reader = Reader {
        bytes: &bytes,
        items: 0,
    };
    let count = reader.length(MAX_ITEMS)?;
    let mut rules = Vec::new();
    for _ in 0..count {
        rules.push(reader.rule(0)?);
    }
    if !reader.bytes.is_empty() {
        return Err(error("Trailing data after SRS rules"));
    }
    convert(Document { version, rules })
}

struct Reader<'a> {
    bytes: &'a [u8],
    items: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], ParseError> {
        let value = self
            .bytes
            .get(..length)
            .ok_or_else(|| error("Truncated SRS data"))?;
        self.bytes = &self.bytes[length..];
        Ok(value)
    }
    fn byte(&mut self) -> Result<u8, ParseError> {
        Ok(self.take(1)?[0])
    }
    fn boolean(&mut self) -> Result<bool, ParseError> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(error("Invalid SRS boolean")),
        }
    }
    fn varint(&mut self) -> Result<u64, ParseError> {
        let mut result = 0;
        for shift in (0..70).step_by(7) {
            let value = self.byte()?;
            if shift == 63 && value > 1 {
                return Err(error("SRS varint overflow"));
            }
            result |= u64::from(value & 127) << shift;
            if value < 128 {
                return Ok(result);
            }
        }
        Err(error("SRS varint overflow"))
    }
    fn length(&mut self, limit: usize) -> Result<usize, ParseError> {
        let value = self.varint()?;
        if value > limit as u64 {
            return Err(error("SRS entry count exceeds limit"));
        }
        Ok(value as usize)
    }
    fn account(&mut self, count: usize) -> Result<(), ParseError> {
        self.items += count;
        if self.items > MAX_ITEMS {
            return Err(error("SRS entry count exceeds limit"));
        }
        Ok(())
    }
    fn strings(&mut self) -> Result<List<String>, ParseError> {
        let count = self.length(MAX_ITEMS)?;
        self.account(count)?;
        let mut result = Vec::new();
        for _ in 0..count {
            let length = self.length(MAX_BYTES)?;
            result.push(
                std::str::from_utf8(self.take(length)?)
                    .map_err(|_| error("Invalid SRS UTF-8 string"))?
                    .to_owned(),
            );
        }
        Ok(List::Many(result))
    }
    fn ports(&mut self) -> Result<List<u16>, ParseError> {
        let count = self.length(MAX_ITEMS)?;
        self.account(count)?;
        let mut result = Vec::new();
        for _ in 0..count {
            result.push(u16::from_be_bytes(self.take(2)?.try_into().unwrap()));
        }
        Ok(List::Many(result))
    }
    fn rule(&mut self, depth: usize) -> Result<Headless, ParseError> {
        if depth > MAX_DEPTH {
            return Err(error("SRS logical nesting exceeds maximum depth"));
        }
        self.account(1)?;
        let mut rule = Headless::default();
        match self.byte()? {
            0 => {
                let mut seen = [false; 256];
                loop {
                    let item = self.byte()?;
                    if seen[item as usize] {
                        return Err(error("Duplicate SRS condition item"));
                    }
                    seen[item as usize] = true;
                    match item {
                        1 => rule.network = self.strings()?,
                        2 => {
                            let (domain, suffix) = self.domains()?;
                            rule.domain = domain;
                            rule.domain_suffix = suffix;
                        }
                        3 => rule.domain_keyword = self.strings()?,
                        5 => rule.source_ip_cidr = self.ip_set()?,
                        6 => rule.ip_cidr = self.ip_set()?,
                        7 => rule.source_port = self.ports()?,
                        9 => rule.port = self.ports()?,
                        11 => rule.process_name = self.strings()?,
                        255 => {
                            rule.invert = self.boolean()?;
                            break;
                        }
                        _ => return Err(error(format!("Unsupported SRS match item type {item}"))),
                    }
                }
            }
            1 => {
                rule.kind = "logical".into();
                rule.mode = Some(
                    match self.byte()? {
                        0 => "and",
                        1 => "or",
                        _ => return Err(error("Invalid SRS logical mode")),
                    }
                    .into(),
                );
                let count = self.length(MAX_ITEMS)?;
                let mut children = Vec::new();
                for _ in 0..count {
                    children.push(self.rule(depth + 1)?);
                }
                rule.rules = Some(children);
                rule.invert = self.boolean()?;
            }
            _ => return Err(error("Invalid SRS rule type")),
        }
        Ok(rule)
    }
    fn words(&mut self) -> Result<Vec<u64>, ParseError> {
        let count = self.length(MAX_BYTES / 8)?;
        let mut result = Vec::new();
        for _ in 0..count {
            result.push(u64::from_be_bytes(self.take(8)?.try_into().unwrap()));
        }
        Ok(result)
    }
    fn domains(&mut self) -> Result<(List<String>, List<String>), ParseError> {
        if self.byte()? != 0 {
            return Err(error("Invalid SRS domain set version"));
        }
        let leaves = self.words()?;
        let bitmap = self.words()?;
        let length = self.length(8_000_000)?;
        let labels = self.take(length)?;
        let bit = |words: &[u64], index: usize| {
            words
                .get(index / 64)
                .is_some_and(|word| word & (1 << (index % 64)) != 0)
        };
        let last = bitmap
            .iter()
            .rposition(|word| *word != 0)
            .ok_or_else(|| error("Empty SRS domain trie"))?;
        let bits = last * 64 + (64 - bitmap[last].leading_zeros() as usize);
        let ones = bitmap
            .iter()
            .map(|word| word.count_ones() as usize)
            .sum::<usize>();
        if ones != length + 1 || bits != length + ones || bit(&leaves, 0) {
            return Err(error("Invalid SRS domain trie structure"));
        }
        // LOUDS is stored level-by-level: 0 marks a child edge and 1 terminates the current node. Parent links reconstruct leaf keys.
        let mut parents = Vec::<u32>::with_capacity(length + 1);
        parents.push(0);
        let mut node = 0usize;
        for index in 0..bits {
            if bit(&bitmap, index) {
                node += 1;
            } else {
                if node >= parents.len() {
                    return Err(error("SRS domain trie contains unreachable node"));
                }
                parents.push(node as u32);
            }
        }
        let mut domains = Vec::new();
        let mut suffixes = Vec::new();
        let mut total_bytes = 0;
        for leaf in 1..parents.len() {
            if !bit(&leaves, leaf) {
                continue;
            }
            self.account(1)?;
            let mut key = Vec::new();
            let mut current = leaf;
            while current != 0 {
                key.push(labels[current - 1]);
                current = parents[current] as usize;
                if key.len() > 1024 {
                    return Err(error("SRS domain exceeds maximum length"));
                }
            }
            key.reverse();
            let key: String = std::str::from_utf8(&key)
                .map_err(|_| error("Invalid SRS domain encoding"))?
                .chars()
                .rev()
                .collect();
            total_bytes += key.len();
            if total_bytes > MAX_BYTES {
                return Err(error("Expanded SRS domains are too large"));
            }
            if let Some(suffix) = key.strip_prefix(['\r', '\n']) {
                suffixes.push(suffix.to_owned());
            } else {
                domains.push(key);
            }
        }
        if leaves.iter().enumerate().any(|(i, word)| {
            let start = i * 64;
            if start >= parents.len() {
                *word != 0
            } else if parents.len() - start < 64 {
                *word >> (parents.len() - start) != 0
            } else {
                false
            }
        }) {
            return Err(error("SRS domain trie contains invalid leaf node"));
        }
        // Older versions encode a full suffix as "exact root domain + subdomain-only"; restore it to the equivalent suffix condition.
        let mut exact: std::collections::BTreeSet<_> = domains.into_iter().collect();
        for suffix in &mut suffixes {
            if let Some(root) = suffix.strip_prefix('.')
                && exact.remove(root)
            {
                *suffix = root.to_owned();
            }
        }
        suffixes.sort();
        suffixes.dedup();
        Ok((
            List::Many(exact.into_iter().collect()),
            List::Many(suffixes),
        ))
    }
    fn address(&mut self) -> Result<(u128, usize), ParseError> {
        let length = self.length(16)?;
        if !matches!(length, 4 | 16) {
            return Err(error("Invalid SRS IP address length"));
        }
        let bytes = self.take(length)?;
        let mut address = [0; 16];
        address[16 - length..].copy_from_slice(bytes);
        Ok((u128::from_be_bytes(address), length * 8))
    }
    fn ip_set(&mut self) -> Result<List<String>, ParseError> {
        if self.byte()? != 1 {
            return Err(error("Invalid SRS IP set version"));
        }
        let count = u64::from_be_bytes(self.take(8)?.try_into().unwrap());
        if count > MAX_ITEMS as u64 {
            return Err(error("SRS IP range count exceeds limit"));
        }
        let mut prefixes = Vec::new();
        for _ in 0..count {
            let (mut from, bits) = self.address()?;
            let (to, to_bits) = self.address()?;
            if bits != to_bits || from > to {
                return Err(error("Invalid SRS IP range"));
            }
            loop {
                let mut host = from.trailing_zeros().min(bits as u32);
                let mask = |host| {
                    if host == 128 {
                        u128::MAX
                    } else {
                        (1u128 << host) - 1
                    }
                };
                while from | mask(host) > to {
                    host -= 1;
                }
                let address = if bits == 32 {
                    Ipv4Addr::from(from as u32).to_string()
                } else {
                    Ipv6Addr::from(from).to_string()
                };
                self.account(1)?;
                prefixes.push(format!("{address}/{}", bits - host as usize));
                let last = from | mask(host);
                if last == to {
                    break;
                }
                from = last
                    .checked_add(1)
                    .ok_or_else(|| error("SRS IP range overflow"))?;
            }
        }
        Ok(List::Many(prefixes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn compressed(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(bytes).unwrap();
        let mut body = b"SRS\x05".to_vec();
        body.extend(encoder.finish().unwrap());
        body
    }

    #[test]
    fn rejects_unsupported_conditions_overflows_and_trailing_data() {
        for stream in [
            vec![1, 0, 4],
            vec![1, 0, 255, 2],
            vec![255; 10],
            vec![0],
            vec![1, 0, 255, 0, 1],
        ] {
            assert!(parse_srs_rules(&compressed(&stream)).is_err());
        }
        let mut body = include_bytes!("../../tests/fixtures/srs/v2.srs").to_vec();
        body.extend([0]);
        assert!(parse_srs_rules(&body).is_err());
        body[3] = 6;
        assert!(parse_srs_rules(&body).is_err());
        let mut nested = vec![1];
        for _ in 0..34 {
            nested.extend([1, 0, 1]);
        }
        nested.extend([0, 255, 0]);
        nested.extend([0; 34]);
        assert!(parse_srs_rules(&compressed(&nested)).is_err());
    }

    #[test]
    fn rejects_excessive_decompressed_size() {
        let body = compressed(&vec![0; MAX_BYTES + 1]);
        assert!(
            parse_srs_rules(&body)
                .unwrap_err()
                .to_string()
                .contains("Decompressed SRS content is too large")
        );
    }

    #[test]
    fn arbitrary_ip_ranges_expand_without_gaps_or_extra_addresses() {
        let mut bytes = vec![1];
        bytes.extend(1u64.to_be_bytes());
        bytes.extend([4, 192, 0, 2, 1, 4, 192, 0, 2, 6]);
        let mut reader = Reader {
            bytes: &bytes,
            items: 0,
        };
        assert_eq!(
            reader.ip_set().unwrap().values(),
            [
                "192.0.2.1/32",
                "192.0.2.2/31",
                "192.0.2.4/31",
                "192.0.2.6/32"
            ]
        );
    }
}
