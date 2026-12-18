//! IP-to-domain hints built from DNS responses to enrich connections when the OS does not provide a domain name.
//! A single IP may back multiple domains (e.g. CDNs), so only a candidate set is returned for callers to evaluate.
use hickory_proto::op::{MessageType, OpCode, ResponseCode};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

const CAPACITY: usize = 8192;
const MIN_TTL: u32 = 60;
const MAX_TTL: u32 = 600;

#[derive(Default)]
pub struct Hints {
    entries: Mutex<HashMap<IpAddr, HashMap<String, Instant>>>,
}

impl Hints {
    /// Process-wide shared hints; preserved across configuration reloads.
    pub fn global() -> &'static Self {
        static HINTS: OnceLock<Hints> = OnceLock::new();
        HINTS.get_or_init(Self::default)
    }

    /// Ingests A and AAAA answer addresses from successful responses, associating them with the queried domain. Unparseable messages are ignored.
    pub fn ingest(&self, response: &[u8]) {
        self.ingest_at(response, Instant::now());
    }

    /// Unexpired candidate domains, sorted by name.
    pub fn candidates(&self, address: IpAddr) -> Vec<String> {
        self.candidates_at(address, Instant::now())
    }

    fn ingest_at(&self, response: &[u8], now: Instant) {
        let Ok(message) = crate::wire::parse(response) else {
            return;
        };
        if message.message_type != MessageType::Response
            || message.op_code != OpCode::Query
            || message.response_code != ResponseCode::NoError
            || message.queries.len() != 1
        {
            return;
        }
        let name = normalized(&message.queries[0].name.to_ascii());
        if name.is_empty() {
            return;
        }
        let records: Vec<_> = message
            .answers
            .iter()
            .filter_map(|record| Some((record.data.ip_addr()?.to_canonical(), record.ttl)))
            // Fake IPs have their own dedicated mapping and are not stored as hints.
            .filter(|(address, _)| !crate::FakeIp::global().contains(*address))
            .collect();
        if records.is_empty() {
            return;
        }
        let mut entries = self.entries.lock().unwrap();
        if entries.len() >= CAPACITY {
            entries.retain(|_, domains| {
                domains.retain(|_, expiry| *expiry > now);
                !domains.is_empty()
            });
            if entries.len() >= CAPACITY {
                entries.clear();
            }
        }
        for (address, ttl) in records {
            let ttl = Duration::from_secs(ttl.clamp(MIN_TTL, MAX_TTL).into());
            entries
                .entry(address)
                .or_default()
                .insert(name.clone(), now + ttl);
        }
    }

    fn candidates_at(&self, address: IpAddr, now: Instant) -> Vec<String> {
        let entries = self.entries.lock().unwrap();
        let mut names: Vec<_> = entries
            .get(&address.to_canonical())
            .into_iter()
            .flatten()
            .filter(|(_, expiry)| **expiry > now)
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        names
    }
}

fn normalized(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata};

    fn response(name: &str, code: ResponseCode, answers: &[(RData, u32)]) -> Vec<u8> {
        let name = Name::from_ascii(name).unwrap();
        let mut message = Message::response(7, OpCode::Query);
        message.metadata.response_code = code;
        message.add_query(Query::query(name.clone(), RecordType::A));
        for (data, ttl) in answers {
            // Records at the end of a CNAME chain are owned by the alias, but hints still map to the queried domain.
            let owner = match data {
                RData::A(_) => Name::from_ascii("edge.cdn.example.net.").unwrap(),
                _ => name.clone(),
            };
            message.add_answer(Record::from_rdata(owner, *ttl, data.clone()));
        }
        message.to_vec().unwrap()
    }

    fn a(address: [u8; 4]) -> RData {
        RData::A(rdata::A::from(std::net::Ipv4Addr::from(address)))
    }

    #[test]
    fn records_addresses_under_question_name_until_ttl_expires() {
        let hints = Hints::default();
        let now = Instant::now();
        let address = IpAddr::from([192, 0, 2, 1]);
        let ipv6 = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
        hints.ingest_at(
            &response(
                "WWW.Example.com.",
                ResponseCode::NoError,
                &[(a([192, 0, 2, 1]), 1), (RData::AAAA(ipv6.into()), 3600)],
            ),
            now,
        );
        assert_eq!(hints.candidates_at(address, now), ["www.example.com"]);
        // One IP can correspond to multiple domains.
        hints.ingest_at(
            &response(
                "api.example.com",
                ResponseCode::NoError,
                &[(a([192, 0, 2, 1]), 300)],
            ),
            now,
        );
        assert_eq!(
            hints.candidates_at(address, now),
            ["api.example.com", "www.example.com"]
        );
        // IPv4-mapped IPv6 addresses are normalized to the same target as IPv4.
        let mapped = IpAddr::V6(std::net::Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
        assert_eq!(
            hints.candidates_at(mapped, now),
            hints.candidates_at(address, now)
        );
        // Short TTLs are clamped up to the minimum and long TTLs down to the maximum.
        let later = now + Duration::from_secs(u64::from(MIN_TTL) - 1);
        assert_eq!(hints.candidates_at(address, later).len(), 2);
        let expired = now + Duration::from_secs(MIN_TTL.into());
        assert_eq!(hints.candidates_at(address, expired), ["api.example.com"]);
        assert!(
            hints
                .candidates_at(ipv6.into(), now + Duration::from_secs(MAX_TTL.into()))
                .is_empty()
        );
    }

    #[test]
    fn ignores_failures_and_unparsable_messages() {
        let hints = Hints::default();
        let now = Instant::now();
        hints.ingest_at(
            &response(
                "a.example",
                ResponseCode::NXDomain,
                &[(a([192, 0, 2, 2]), 300)],
            ),
            now,
        );
        hints.ingest_at(b"not dns", now);
        assert!(
            hints
                .candidates_at(IpAddr::from([192, 0, 2, 2]), now)
                .is_empty()
        );
    }
}
