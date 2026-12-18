//! Per-question cache for upstream DNS responses. Expiration uses record TTLs (or the SOA negative TTL for negative responses), isolated per exit with bounded persistent snapshots.
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant, SystemTime},
};

pub(crate) const CAPACITY: usize = 4096;
pub(crate) const TRAFFIC_ROUTE: usize = usize::MAX;
const MAX_TTL: u32 = 86400;
const MAX_NEGATIVE_TTL: u32 = 3600;

/// Request attributes that affect the response: case-insensitive name, plus RD, AD, CD, EDNS, and DO.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    name: String,
    kind: RecordType,
    class: DNSClass,
    flags: u8,
    exit: outbound::Exit,
    route: Vec<usize>,
}

impl Key {
    fn new(query: &Message, exit: outbound::Exit, route: &[usize]) -> Option<Self> {
        let question = query.queries.first()?;
        // Extensions such as ECS or Cookie can alter responses or bind to a client; do not reuse across queries.
        if !query.additionals.is_empty()
            || query
                .edns
                .as_ref()
                .is_some_and(|edns| edns.version() != 0 || !edns.options().as_ref().is_empty())
        {
            return None;
        }
        let flags = [
            query.metadata.recursion_desired,
            query.metadata.authentic_data,
            query.metadata.checking_disabled,
            query.edns.is_some(),
            query
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
        ]
        .iter()
        .enumerate()
        .fold(0, |flags, (bit, set)| flags | (u8::from(*set) << bit));
        Some(Self {
            name: question.name().to_ascii().to_ascii_lowercase(),
            kind: question.query_type(),
            class: question.query_class(),
            flags,
            exit: outbound::Exit {
                tcp_not_sent_lowat: None,
                ..exit
            },
            route: route.to_vec(),
        })
    }
}

#[derive(Clone)]
struct Entry {
    backend: Option<usize>,
    restored: bool,
    #[cfg(feature = "persistent-cache")]
    query: Message,
    #[cfg(feature = "persistent-cache")]
    wall: SystemTime,
    #[cfg(feature = "persistent-cache")]
    bytes: usize,
    message: Message,
    stored: Instant,
    expires: Instant,
    negative: bool,
}

#[cfg_attr(not(feature = "quality-statistics"), allow(dead_code))]
pub(crate) struct Hit {
    pub message: Message,
    pub backend: Option<usize>,
    pub restored: bool,
}

pub(crate) struct Cache {
    state: Mutex<State>,
    capacity: usize,
}

struct State {
    entries: HashMap<Key, Entry>,
    generation: u64,
    revision: u64,
    #[cfg(feature = "persistent-cache")]
    network: Option<Vec<u8>>,
    #[cfg(feature = "quality-statistics")]
    network_identity: Option<String>,
    clock: (Instant, SystemTime),
}

impl State {
    fn check_clock(&mut self, now: Instant, wall: SystemTime) {
        let elapsed = now.saturating_duration_since(self.clock.0);
        let valid = wall
            .duration_since(self.clock.1)
            .is_ok_and(|real| real.abs_diff(elapsed) < Duration::from_secs(2));
        if !valid {
            self.entries.clear();
            self.generation = self.generation.wrapping_add(1);
            self.revision = self.revision.wrapping_add(1);
        }
        self.clock = (now, wall);
    }
}

impl Default for Cache {
    fn default() -> Self {
        Self::new(CAPACITY)
    }
}

impl Cache {
    pub(crate) fn estimated_bytes(&self) -> usize {
        let state = self.state.lock().unwrap();
        let entries = &state.entries;
        // Sample only a small subset under the lock; never clone, encode, or refresh entries.
        let message_bytes = |message: &Message| {
            message.queries.capacity() * size_of::<hickory_proto::op::Query>()
                + (message.answers.capacity()
                    + message.authorities.capacity()
                    + message.additionals.capacity())
                    * size_of::<Record>()
        };
        let mut sample_bytes = 0;
        let mut sampled = 0;
        for (key, entry) in entries.iter().take(32) {
            sample_bytes += key.name.capacity()
                + key.route.capacity() * size_of::<usize>()
                + message_bytes(&entry.message);
            #[cfg(feature = "persistent-cache")]
            {
                sample_bytes += message_bytes(&entry.query);
            }
            sampled += 1;
        }
        entries.capacity() * (size_of::<(Key, Entry)>() + 1)
            + (sample_bytes * entries.len())
                .checked_div(sampled)
                .unwrap_or(0)
    }

    /// Disables caching when capacity is 0.
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(State {
                entries: HashMap::new(),
                generation: 0,
                revision: 0,
                #[cfg(feature = "persistent-cache")]
                network: None,
                #[cfg(feature = "quality-statistics")]
                network_identity: None,
                clock: (Instant::now(), SystemTime::now()),
            }),
            capacity,
        }
    }

    #[cfg(feature = "quality-statistics")]
    pub(crate) fn network_identity(&self) -> Option<String> {
        self.state.lock().unwrap().network_identity.clone()
    }
    pub(crate) fn generation(&self) -> u64 {
        let mut state = self.state.lock().unwrap();
        state.check_clock(Instant::now(), SystemTime::now());
        state.generation
    }

    #[cfg(all(test, feature = "persistent-cache"))]
    pub(crate) fn get_in(&self, query: &Message, exit: outbound::Exit) -> Option<Message> {
        self.get_routed(query, exit, &[]).map(|hit| hit.message)
    }

    pub(crate) fn get_routed(
        &self,
        query: &Message,
        exit: outbound::Exit,
        route: &[usize],
    ) -> Option<Hit> {
        self.get_in_at(query, exit, route, Instant::now())
    }

    #[cfg(all(test, feature = "persistent-cache"))]
    pub(crate) fn insert_in(
        &self,
        query: &Message,
        response: &Message,
        exit: outbound::Exit,
        generation: u64,
    ) {
        self.insert_routed(query, response, exit, generation, &[], None);
    }

    pub(crate) fn insert_routed(
        &self,
        query: &Message,
        response: &Message,
        exit: outbound::Exit,
        generation: u64,
        route: &[usize],
        backend: Option<usize>,
    ) {
        self.insert_in_at(
            query,
            response,
            exit,
            (generation, Instant::now()),
            route,
            backend,
        );
    }

    #[cfg(test)]
    fn get_at(&self, query: &Message, now: Instant) -> Option<Message> {
        self.get_in_at(query, outbound::Exit::default(), &[], now)
            .map(|hit| hit.message)
    }

    fn get_in_at(
        &self,
        query: &Message,
        exit: outbound::Exit,
        route: &[usize],
        now: Instant,
    ) -> Option<Hit> {
        let key = Key::new(query, exit, route)?;
        let mut state = self.state.lock().unwrap();
        state.check_clock(Instant::now(), SystemTime::now());
        let entries = &mut state.entries;
        let entry = entries.get(&key)?;
        if entry.expires <= now {
            entries.remove(&key);
            return None;
        }
        let elapsed = u32::try_from(now.saturating_duration_since(entry.stored).as_secs())
            .unwrap_or(u32::MAX);
        let remaining = u32::try_from((entry.expires - now).as_secs())
            .unwrap_or(u32::MAX)
            .max(1);
        let mut message = entry.message.clone();
        let negative = entry.negative;
        let backend = entry.backend;
        let restored = entry.restored;
        drop(state);
        for record in records_mut(&mut message) {
            record.ttl = record.ttl.saturating_sub(elapsed);
            // Clients compute negative TTL as min(SOA TTL, SOA MINIMUM); clamp TTL so it is not extended.
            if negative && matches!(record.data, RData::SOA(_)) {
                record.ttl = record.ttl.min(remaining);
            }
        }
        Some(Hit {
            message,
            backend,
            restored,
        })
    }

    #[cfg(test)]
    fn insert_at(&self, query: &Message, response: &Message, now: Instant) {
        self.insert_in_at(
            query,
            response,
            outbound::Exit::default(),
            (self.generation(), now),
            &[],
            None,
        );
    }

    fn insert_in_at(
        &self,
        query: &Message,
        response: &Message,
        exit: outbound::Exit,
        (generation, now): (u64, Instant),
        route: &[usize],
        backend: Option<usize>,
    ) {
        let (Some(key), Some((ttl, negative))) = (Key::new(query, exit, route), lifetime(response))
        else {
            return;
        };
        if self.capacity == 0 {
            return;
        }
        #[cfg(feature = "persistent-cache")]
        let wall = SystemTime::now()
            .checked_sub(Instant::now().saturating_duration_since(now))
            .unwrap_or(std::time::UNIX_EPOCH);
        #[cfg(feature = "persistent-cache")]
        let bytes = match (crate::wire::encode(query), crate::wire::encode(response)) {
            (Ok(query), Ok(response)) => query.len() + response.len(),
            _ => return,
        };
        let mut state = self.state.lock().unwrap();
        state.check_clock(Instant::now(), SystemTime::now());
        if state.generation != generation {
            return;
        }
        state.revision = state.revision.wrapping_add(1);
        let entries = &mut state.entries;
        if entries.len() >= self.capacity && !entries.contains_key(&key) {
            entries.retain(|_, entry| entry.expires > now);
            if entries.len() >= self.capacity {
                // Evict the earliest-expiring eighth to avoid scanning every entry on each write.
                let mut expiries: Vec<_> = entries.values().map(|entry| entry.expires).collect();
                let threshold = *expiries.select_nth_unstable(self.capacity / 8).1;
                entries.retain(|_, entry| entry.expires > threshold);
            }
        }
        entries.insert(
            key,
            Entry {
                backend,
                restored: false,
                #[cfg(feature = "persistent-cache")]
                query: query.clone(),
                #[cfg(feature = "persistent-cache")]
                wall,
                #[cfg(feature = "persistent-cache")]
                bytes,
                message: response.clone(),
                stored: now,
                expires: now + Duration::from_secs(ttl.into()),
                negative,
            },
        );
    }
}

/// Returns `(ttl_seconds, is_negative)` if the response is cacheable.
fn lifetime(response: &Message) -> Option<(u32, bool)> {
    if response.metadata.truncation {
        return None;
    }
    let answers = response.answers.iter().map(|record| record.ttl).min();
    let (ttl, negative) = match response.metadata.response_code {
        ResponseCode::NoError if !response.answers.is_empty() => {
            let authorities = response.authorities.iter().map(|record| record.ttl).min();
            (
                answers.into_iter().chain(authorities).min()?.min(MAX_TTL),
                false,
            )
        }
        ResponseCode::NoError | ResponseCode::NXDomain => {
            // RFC 2308: negative TTL is min(SOA TTL, SOA MINIMUM); do not cache without an SOA record.
            let soa = response
                .authorities
                .iter()
                .filter_map(|record| match &record.data {
                    RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
                    _ => None,
                })
                .min()?;
            (
                soa.min(answers.unwrap_or(u32::MAX)).min(MAX_NEGATIVE_TTL),
                true,
            )
        }
        _ => return None,
    };
    (ttl > 0).then_some((ttl, negative))
}

fn records_mut(message: &mut Message) -> impl Iterator<Item = &mut Record> {
    message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, rdata};

    fn query(name: &str) -> Message {
        let mut query = Message::new(1, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        query
    }

    fn response(query: &Message, code: ResponseCode) -> Message {
        let mut response = Message::response(query.metadata.id, OpCode::Query);
        response.metadata.response_code = code;
        response.queries = query.queries.clone();
        response
    }

    fn soa(ttl: u32, minimum: u32) -> Record {
        let name = Name::from_ascii("example.").unwrap();
        let data = rdata::SOA::new(name.clone(), name.clone(), 1, 7200, 3600, 86400, minimum);
        Record::from_rdata(name, ttl, RData::SOA(data))
    }

    fn a(name: &str, ttl: u32) -> Record {
        let address = std::net::Ipv4Addr::new(192, 0, 2, 1);
        Record::from_rdata(
            Name::from_ascii(name).unwrap(),
            ttl,
            RData::A(address.into()),
        )
    }

    #[test]
    fn negative_answers_expire_with_soa_minimum_and_failures_are_not_cached() {
        let cache = Cache::default();
        let now = Instant::now();
        let missing = query("missing.example.");
        let mut nxdomain = response(&missing, ResponseCode::NXDomain);
        nxdomain.add_authority(soa(3600, 30));
        cache.insert_at(&missing, &nxdomain, now);
        let hit = cache
            .get_at(&missing, now + Duration::from_secs(20))
            .unwrap();
        assert_eq!(hit.metadata.response_code, ResponseCode::NXDomain);
        // SOA TTL is rewritten to the remaining negative TTL.
        assert_eq!(hit.authorities[0].ttl, 10);
        assert!(
            cache
                .get_at(&missing, now + Duration::from_secs(30))
                .is_none()
        );

        let truncated = query("truncated.example.");
        let mut reply = response(&truncated, ResponseCode::NoError);
        reply.add_answer(a("truncated.example.", 300));
        reply.metadata.truncation = true;
        cache.insert_at(&truncated, &reply, now);
        let failed = query("failed.example.");
        cache.insert_at(&failed, &response(&failed, ResponseCode::ServFail), now);
        // An empty response without an SOA has no determinable negative TTL.
        let empty = query("empty.example.");
        cache.insert_at(&empty, &response(&empty, ResponseCode::NoError), now);
        for query in [truncated, failed, empty] {
            assert!(cache.get_at(&query, now).is_none());
        }
    }

    #[test]
    fn capacity_bounds_entries_and_zero_disables_caching() {
        let now = Instant::now();
        let answer = |name: &str| {
            let query = query(name);
            let mut reply = response(&query, ResponseCode::NoError);
            reply.add_answer(a(name, 300));
            (query, reply)
        };
        let disabled = Cache::new(0);
        let (query, reply) = answer("one.example.");
        disabled.insert_at(&query, &reply, now);
        assert!(disabled.get_at(&query, now).is_none());

        let small = Cache::new(4);
        for index in 0..10 {
            let (query, reply) = answer(&format!("host{index}.example."));
            small.insert_at(&query, &reply, now + Duration::from_secs(index));
        }
        assert!(small.state.lock().unwrap().entries.len() <= 4);
        let (latest, _) = answer("host9.example.");
        assert!(
            small
                .get_at(&latest, now + Duration::from_secs(9))
                .is_some()
        );
    }

    #[test]
    fn positive_answers_age_records_and_separate_dnssec_requests() {
        let cache = Cache::default();
        let now = Instant::now();
        let plain = query("www.example.");
        let mut reply = response(&plain, ResponseCode::NoError);
        reply.add_answer(a("www.example.", 300));
        reply.add_answer(a("www.example.", 60));
        cache.insert_at(&plain, &reply, now);
        let hit = cache
            .get_at(&query("WWW.Example."), now + Duration::from_secs(15))
            .unwrap();
        assert_eq!(
            hit.answers.iter().map(|r| r.ttl).collect::<Vec<_>>(),
            [285, 45]
        );
        // Expiration uses the minimum record TTL.
        assert!(
            cache
                .get_at(&plain, now + Duration::from_secs(60))
                .is_none()
        );

        cache.insert_at(&plain, &reply, now);
        let mut dnssec = query("www.example.");
        dnssec
            .edns
            .get_or_insert_with(Default::default)
            .flags_mut()
            .dnssec_ok = true;
        assert!(cache.get_at(&dnssec, now).is_none());
    }
    #[test]
    fn client_specific_edns_options_are_not_reused_or_persisted() {
        let cache = Cache::default();
        let now = Instant::now();
        let plain = query("scoped.example.");
        let mut reply = response(&plain, ResponseCode::NoError);
        reply.add_answer(a("scoped.example.", 300));
        cache.insert_at(&plain, &reply, now);
        let mut scoped = plain.clone();
        scoped
            .edns
            .get_or_insert_with(Default::default)
            .options_mut()
            .insert(hickory_proto::rr::rdata::opt::EdnsOption::Unknown(
                10,
                vec![1; 8],
            ));
        assert!(cache.get_at(&scoped, now).is_none());
        cache.insert_at(&scoped, &reply, now);
        assert_eq!(cache.state.lock().unwrap().entries.len(), 1);
    }

    #[test]
    fn clock_jumps_discard_entries_and_invalidate_pending_queries() {
        for adjustment in [-10_i64, 10] {
            let cache = Cache::default();
            let now = Instant::now();
            let query = query("clock.example.");
            let mut reply = response(&query, ResponseCode::NoError);
            reply.add_answer(a("clock.example.", 300));
            cache.insert_at(&query, &reply, now);
            let generation = cache.generation();
            let mut state = cache.state.lock().unwrap();
            let (instant, wall) = state.clock;
            let adjusted = if adjustment < 0 {
                wall - Duration::from_secs(adjustment.unsigned_abs())
            } else {
                wall + Duration::from_secs(adjustment as u64)
            };
            state.check_clock(instant, adjusted);
            assert!(state.entries.is_empty());
            assert_ne!(state.generation, generation);
        }
    }
}

#[cfg(feature = "persistent-cache")]
impl Cache {
    pub(super) fn capacity(&self) -> usize {
        self.capacity
    }

    pub(super) fn revision(&self) -> u64 {
        let mut state = self.state.lock().unwrap();
        state.check_clock(Instant::now(), SystemTime::now());
        state.revision
    }

    #[cfg_attr(all(feature = "quality-statistics", not(test)), allow(dead_code))]
    pub(super) fn set_network(&self, network: Option<Vec<u8>>) -> u64 {
        let mut state = self.state.lock().unwrap();
        state.check_clock(Instant::now(), SystemTime::now());
        if state.network != network {
            state.entries.clear();
            state.generation = state.generation.wrapping_add(1);
            state.revision = state.revision.wrapping_add(1);
            state.network = network;
        }
        state.generation
    }

    #[cfg(feature = "quality-statistics")]
    pub(super) fn set_network_context(
        &self,
        network: Option<Vec<u8>>,
        identity: Option<String>,
    ) -> u64 {
        let mut state = self.state.lock().unwrap();
        state.check_clock(Instant::now(), SystemTime::now());
        if state.network != network {
            state.entries.clear();
            state.generation = state.generation.wrapping_add(1);
            state.revision = state.revision.wrapping_add(1);
            state.network = network;
        }
        state.network_identity = identity;
        state.generation
    }

    pub(super) fn snapshot(&self, network: &[u8]) -> Option<Vec<crate::persistence::Row>> {
        use crate::persistence::{Row, millis};
        let entries: Vec<_> = {
            let mut state = self.state.lock().unwrap();
            state.check_clock(Instant::now(), SystemTime::now());
            if state.network.as_deref() != Some(network) {
                return None;
            }
            let mut bytes = 0;
            state
                .entries
                .iter()
                // Node indices depend on engine configuration; per-query outbound entries are only reused within the current engine.
                .filter(|(key, entry)| {
                    key.route.first() != Some(&TRAFFIC_ROUTE) && entry.expires > Instant::now()
                })
                .take(4096)
                .take_while(|(key, entry)| {
                    bytes += entry.bytes + key.route.len() * std::mem::size_of::<usize>();
                    bytes <= 4 * 1024 * 1024
                })
                .map(|(key, entry)| (key.clone(), entry.clone()))
                .collect()
        };
        let mut rows = Vec::new();
        let mut bytes = 0;
        for (key, entry) in entries {
            let mut query = entry.query;
            query.metadata.id = 0;
            query.answers.clear();
            query.authorities.clear();
            query.additionals.clear();
            if let Some(edns) = query.edns.as_mut() {
                let dnssec_ok = edns.flags().dnssec_ok;
                *edns = Default::default();
                edns.flags_mut().dnssec_ok = dnssec_ok;
            }
            // Normalize question name case; transaction ID is not part of the persistent key.
            if let Some(question) = query.queries.first_mut() {
                question.set_name(hickory_proto::rr::Name::from_ascii(&key.name).ok()?);
            }
            let query = crate::wire::encode(&query).ok()?;
            let response = crate::wire::encode(&entry.message).ok()?;
            bytes += query.len() + response.len();
            if bytes > 4 * 1024 * 1024 {
                break;
            }
            let stored = millis(entry.wall)?;
            let ttl = i64::try_from(entry.expires.duration_since(entry.stored).as_millis()).ok()?;
            rows.push(Row {
                query,
                response,
                interface: key.exit.interface_index,
                dscp: key.exit.dscp,
                #[cfg(target_os = "linux")]
                mark: key.exit.mark,
                #[cfg(not(target_os = "linux"))]
                mark: None,
                source_ipv4: key.exit.source_ipv4.map(|address| address.to_string()),
                source_ipv6: key.exit.source_ipv6.map(|address| address.to_string()),
                target_family: key
                    .exit
                    .target_family
                    .and_then(|family| serde_json::to_string(&family).ok()),
                stored,
                route: key.route,
                backend: entry.backend.map(|index| index as u32),
                expires: stored.checked_add(ttl)?,
            });
        }
        Some(rows)
    }

    pub(super) fn restore(
        &self,
        network: &[u8],
        generation: u64,
        rows: Vec<crate::persistence::Row>,
    ) {
        let start = Instant::now();
        for row in rows.into_iter().take(self.capacity.min(4096)) {
            if start.elapsed() > Duration::from_millis(100) {
                break;
            }
            let Some(wall) = crate::persistence::millis(SystemTime::now()) else {
                break;
            };
            let bytes = row.query.len() + row.response.len();
            let (Ok(query), Ok(message)) = (
                crate::wire::query(&row.query),
                crate::wire::parse(&row.response),
            ) else {
                continue;
            };
            if !crate::wire::supported(&query)
                || message.queries != query.queries
                || message.message_type != hickory_proto::op::MessageType::Response
            {
                continue;
            }
            let Some((ttl, negative)) = lifetime(&message) else {
                continue;
            };
            let Some(age) = wall.checked_sub(row.stored).filter(|age| *age >= 0) else {
                continue;
            };
            let Some(remaining) = row.expires.checked_sub(wall).filter(|left| *left > 0) else {
                continue;
            };
            if row.expires.checked_sub(row.stored) != Some(i64::from(ttl) * 1000) {
                continue;
            }
            let exit = outbound::Exit {
                interface_index: row.interface,
                dscp: row.dscp,
                tcp_not_sent_lowat: None,
                #[cfg(target_os = "linux")]
                mark: row.mark,
                source_ipv4: row
                    .source_ipv4
                    .as_deref()
                    .and_then(|address| address.parse().ok()),
                source_ipv6: row
                    .source_ipv6
                    .as_deref()
                    .and_then(|address| address.parse().ok()),
                target_family: row
                    .target_family
                    .as_deref()
                    .and_then(|family| serde_json::from_str(family).ok()),
            };
            let Some(key) = Key::new(&query, exit, &row.route) else {
                continue;
            };
            let now = Instant::now();
            let Some(stored) = now.checked_sub(Duration::from_millis(age as u64)) else {
                continue;
            };
            let Some(stored_wall) =
                std::time::UNIX_EPOCH.checked_add(Duration::from_millis(row.stored as u64))
            else {
                continue;
            };
            let mut state = self.state.lock().unwrap();
            state.check_clock(now, SystemTime::now());
            if state.network.as_deref() != Some(network) || state.generation != generation {
                break;
            }
            if state.entries.len() >= self.capacity {
                break;
            }
            // Restored entries must not overwrite fresher responses obtained after startup.
            state.entries.entry(key).or_insert(Entry {
                backend: row.backend.map(|index| index as usize),
                restored: true,
                query,
                message,
                stored,
                wall: stored_wall,
                bytes,
                expires: now + Duration::from_millis(remaining as u64),
                negative,
            });
        }
    }
}
