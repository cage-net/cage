//! Manages TCP connections via 4-tuple lookup, round-robin ready queue, and removable timer indexes.
//! Idle connections are processed only upon timer expiry; updating timers leaves no unbounded stale heap entries.

use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    hash::{BuildHasherDefault, Hasher},
    net::SocketAddr,
    ops::Deref,
    time::Duration,
};

use crate::{
    packet::{Control, PacketError, TcpPacket, TcpPacketData, reset_reply_from},
    packet_pool::PacketPool,
    tcp::{self, Config, Connection, Outgoing, State},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(u64);

/// Connection IDs are allocated sequentially by the table and are not attacker-controlled, so per-packet lookup needs no SipHash DoS resistance.
#[derive(Default)]
pub(crate) struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(u64::from(byte));
        }
    }
    fn write_u64(&mut self, value: u64) {
        self.0 = (self.0 ^ value).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

pub(crate) type IdMap<V> = HashMap<ConnectionId, V, BuildHasherDefault<IdHasher>>;

/// Low 32 bits hold the slab slot index and high 32 bits hold the slot generation, enabling direct O(1) indexed lookup.
/// Freed slots increment their generation before reuse so stale IDs never alias new connections; slots with exhausted generations are retired.
#[derive(Default)]
struct Slab {
    slots: Vec<(u32, Option<Entry>)>,
    free: Vec<u32>,
    len: usize,
}

impl Slab {
    fn len(&self) -> usize {
        self.len
    }

    fn slot(id: ConnectionId) -> (usize, u32) {
        ((id.0 & u64::from(u32::MAX)) as usize, (id.0 >> 32) as u32)
    }

    fn get(&self, id: &ConnectionId) -> Option<&Entry> {
        let (index, generation) = Self::slot(*id);
        match self.slots.get(index) {
            Some((current, entry)) if *current == generation => entry.as_ref(),
            _ => None,
        }
    }

    fn get_mut(&mut self, id: &ConnectionId) -> Option<&mut Entry> {
        let (index, generation) = Self::slot(*id);
        match self.slots.get_mut(index) {
            Some((current, entry)) if *current == generation => entry.as_mut(),
            _ => None,
        }
    }

    fn insert(&mut self, entry: Entry) -> Option<ConnectionId> {
        let index = match self.free.pop() {
            Some(index) => index,
            None => {
                let index = u32::try_from(self.slots.len()).ok()?;
                self.slots.push((0, None));
                index
            }
        };
        let slot = &mut self.slots[index as usize];
        slot.1 = Some(entry);
        self.len += 1;
        Some(ConnectionId(u64::from(slot.0) << 32 | u64::from(index)))
    }

    fn remove(&mut self, id: &ConnectionId) -> Option<Entry> {
        let (index, generation) = Self::slot(*id);
        let slot = self
            .slots
            .get_mut(index)
            .filter(|slot| slot.0 == generation)?;
        let entry = slot.1.take()?;
        self.len -= 1;
        if let Some(next) = slot.0.checked_add(1) {
            slot.0 = next;
            self.free.push(index as u32);
        }
        Some(entry)
    }

    fn values(&self) -> impl Iterator<Item = &Entry> {
        self.slots.iter().filter_map(|(_, entry)| entry.as_ref())
    }
}

impl std::ops::Index<&ConnectionId> for Slab {
    type Output = Entry;
    fn index(&self, id: &ConnectionId) -> &Entry {
        self.get(id).expect("invalid connection id")
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub connections: usize,
    pub half_open: usize,
    pub accept_queue: usize,
    pub reset_queue: usize,
    /// Total unacknowledged send bytes plus unread receive bytes across all connections.
    pub buffer_bytes: usize,
    /// Global logical record budget across Flight, RACK ranges, and SACK scoreboards; not equivalent to RSS.
    pub transmission_records: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 65536,
            half_open: 1024,
            accept_queue: 256,
            reset_queue: 256,
            buffer_bytes: 64 << 20,
            transmission_records: 128 << 10,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidConnection,
    AddressInUse,
    ConnectionLimit,
    BufferLimit,
    ClockWentBackwards,
    Tcp(tcp::Error),
}

impl From<tcp::Error> for Error {
    fn from(error: tcp::Error) -> Self {
        Self::Tcp(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Flow {
    local: SocketAddr,
    remote: SocketAddr,
}

struct Entry {
    connection: Connection,
    flow: Flow,
    owned: bool,
    passive: bool,
    half_open: bool,
    accepted: bool,
    ready: bool,
    /// Pending change flags to notify; see `Changes`.
    changed: u8,
    /// Connection state changed and its timer index has not yet been updated to the new deadline.
    stale: bool,
    deadline: Option<Duration>,
    buffered: usize,
    lifetime: Option<Duration>,
    transmission_records: usize,
    metadata_waiter: Option<u64>,
}

/// Connection changes of interest to waiters. Read waiters wake only on readable data, FIN, state, or error changes;
/// write waiters wake only on freed send-buffer space, state, or error changes, avoiding wasteful per-packet cross-thread scheduling and lock contention.
pub(crate) struct Changes;

impl Changes {
    pub(crate) const READ: u8 = 1;
    pub(crate) const WRITE: u8 = 2;
    /// State, fatal error, or soft error change; wakes read/write waiters and error notifications alike.
    pub(crate) const STATUS: u8 = 4;
    const ALL: u8 = Self::READ | Self::WRITE | Self::STATUS;
}

/// Snapshot of observable state before/after an operation used to classify waiter wakeups.
#[derive(Clone, Copy)]
struct Watch {
    state: State,
    error: bool,
    readable: usize,
    finished: bool,
    buffered_send: usize,
}

impl Watch {
    fn of(connection: &Connection) -> Self {
        Self {
            state: connection.state(),
            error: connection.error().is_some(),
            readable: connection.readable_len(),
            finished: connection.receive_finished(),
            buffered_send: connection.buffered_send(),
        }
    }

    fn changes(self, after: Self) -> u8 {
        if self.state != after.state || self.error != after.error {
            return Changes::ALL;
        }
        let mut changes = 0;
        if after.readable > self.readable || after.finished != self.finished {
            changes |= Changes::READ;
        }
        if after.buffered_send < self.buffered_send {
            changes |= Changes::WRITE;
        }
        changes
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Diagnostics {
    pub connections: usize,
    pub half_open: usize,
    pub ready: usize,
    pub timers: usize,
    pub socket_polls: u64,
    pub buffered_bytes: usize,
    pub transmission_records: usize,
    pub metadata_waiters: usize,
}

pub struct TcpTable {
    config: Config,
    limits: Limits,
    entries: Slab,
    flows: HashMap<Flow, ConnectionId>,
    listeners: HashSet<SocketAddr>,
    transparent: bool,
    ready: VecDeque<ConnectionId>,
    changed: VecDeque<ConnectionId>,
    accepts: VecDeque<ConnectionId>,
    resets: VecDeque<TcpPacket>,
    /// Most recently matched ingress 4-tuple; skips SipHash lookup when consecutive packets belong to the same flow.
    last_flow: Option<(Flow, ConnectionId)>,
    stale: Vec<ConnectionId>,
    timers: BTreeSet<(Duration, ConnectionId)>,
    lifetimes: BTreeSet<(Duration, ConnectionId)>,
    half_open: usize,
    now: Duration,
    polls: u64,
    buffered: usize,
    retired_statistics: crate::tcp::Statistics,
    transmission_records: usize,
    metadata_waiters: BTreeSet<(u64, ConnectionId)>,
    next_metadata_waiter: u64,
}

/// The timer index only needs to fire no later than the true deadline. When postponed, the earlier entry stays indexed and the connection re-registers
/// at its actual deadline once fired, avoiding remove/insert churn on every packet as RTO and idle deadlines advance during active transfer.
fn reindex(
    index: &mut BTreeSet<(Duration, ConnectionId)>,
    indexed: &mut Option<Duration>,
    actual: Option<Duration>,
    id: ConnectionId,
) {
    if indexed.is_some_and(|old| actual.is_some_and(|new| old <= new)) {
        return;
    }
    if let Some(old) = indexed.take() {
        index.remove(&(old, id));
    }
    *indexed = actual;
    if let Some(new) = actual {
        index.insert((new, id));
    }
}

impl TcpTable {
    pub fn new(config: Config, limits: Limits) -> Self {
        Self {
            config,
            limits,
            entries: Slab::default(),
            flows: HashMap::new(),
            listeners: HashSet::new(),
            transparent: false,
            ready: VecDeque::new(),
            changed: VecDeque::new(),
            accepts: VecDeque::new(),
            resets: VecDeque::new(),
            last_flow: None,
            stale: Vec::new(),
            timers: BTreeSet::new(),
            lifetimes: BTreeSet::new(),
            half_open: 0,
            now: Duration::ZERO,
            polls: 0,
            buffered: 0,
            retired_statistics: crate::tcp::Statistics::default(),
            transmission_records: 0,
            metadata_waiters: BTreeSet::new(),
            next_metadata_waiter: 0,
        }
    }

    pub fn listen(&mut self, local: SocketAddr) -> bool {
        self.listeners.insert(local)
    }
    pub fn unlisten(&mut self, local: SocketAddr) -> bool {
        self.listeners.remove(&local)
    }

    /// Transparent TUN session proxies accept any destination address; endpoints should register explicit listeners instead.
    pub fn set_transparent(&mut self, enabled: bool) {
        self.transparent = enabled;
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered
    }

    pub fn diagnostics(&mut self) -> Diagnostics {
        self.reindex_stale(true);
        Diagnostics {
            connections: self.entries.len(),
            half_open: self.half_open,
            ready: self.ready.len(),
            timers: self.timers.len(),
            socket_polls: self.polls,
            buffered_bytes: self.buffered,
            transmission_records: self.transmission_records,
            metadata_waiters: self.metadata_waiters.len(),
        }
    }

    /// Aggregated on explicit diagnostics queries only; never called on the packet path. Counts from closed connections are retained.
    pub fn recovery_statistics(&self) -> crate::tcp::Statistics {
        let mut statistics = self.retired_statistics;
        for entry in self.entries.values() {
            statistics += entry.connection.statistics();
        }
        statistics
    }

    /// Scans active connections only for explicit diagnostics; never called on normal send/receive or timer paths.
    pub fn send_states(&self) -> Vec<crate::tcp::SendState> {
        self.entries
            .values()
            .map(|entry| entry.connection.send_state())
            .collect()
    }

    fn clock(&mut self, now: Duration) -> Result<(), Error> {
        if now < self.now {
            return Err(Error::ClockWentBackwards);
        }
        self.now = now;
        Ok(())
    }

    fn insert(&mut self, connection: Connection, passive: bool) -> Result<ConnectionId, Error> {
        if self.entries.len() >= self.limits.connections || self.half_open >= self.limits.half_open
        {
            return Err(Error::ConnectionLimit);
        }
        let flow = Flow {
            local: connection.local_addr(),
            remote: connection.peer_addr(),
        };
        if self.flows.contains_key(&flow) {
            return Err(Error::AddressInUse);
        }
        let id = self
            .entries
            .insert(Entry {
                connection,
                flow,
                passive,
                owned: !passive,
                half_open: true,
                accepted: false,
                ready: false,
                changed: 0,
                stale: false,
                deadline: None,
                buffered: 0,
                lifetime: None,
                transmission_records: 0,
                metadata_waiter: None,
            })
            .ok_or(Error::ConnectionLimit)?;
        self.flows.insert(flow, id);
        self.half_open += 1;
        self.refresh(id);
        self.mark_ready(id);
        Ok(id)
    }

    pub fn connect(
        &mut self,
        now: Duration,
        local: SocketAddr,
        remote: SocketAddr,
        isn: u32,
    ) -> Result<ConnectionId, Error> {
        self.clock(now)?;
        let connection = Connection::connect(local, remote, self.config.clone(), now, isn)?;
        self.insert(connection, false)
    }

    pub fn get(&self, id: ConnectionId) -> Result<&Connection, Error> {
        self.entries
            .get(&id)
            .map(|e| &e.connection)
            .ok_or(Error::InvalidConnection)
    }

    pub fn take_soft_error(
        &mut self,
        id: ConnectionId,
    ) -> Result<Option<crate::icmp::Feedback>, Error> {
        Ok(self
            .entries
            .get_mut(&id)
            .ok_or(Error::InvalidConnection)?
            .connection
            .take_soft_error())
    }

    pub fn receive_feedback(
        &mut self,
        now: Duration,
        feedback: &crate::icmp::Feedback,
    ) -> Result<Option<ConnectionId>, Error> {
        self.clock(now)?;
        let flow = Flow {
            local: feedback.local,
            remote: feedback.remote,
        };
        let Some(&id) = self.flows.get(&flow) else {
            return Ok(None);
        };
        if !self
            .entries
            .get_mut(&id)
            .unwrap()
            .connection
            .receive_feedback(now, feedback)?
        {
            return Ok(None);
        }
        self.refresh(id);
        self.mark_ready(id);
        self.mark_changed(id, Changes::ALL);
        Ok(Some(id))
    }

    fn mark_ready(&mut self, id: ConnectionId) {
        if let Some(entry) = self.entries.get_mut(&id)
            && !entry.ready
        {
            entry.ready = true;
            self.ready.push_back(id);
        }
    }

    fn mark_changed(&mut self, id: ConnectionId, changes: u8) {
        if changes != 0
            && let Some(entry) = self.entries.get_mut(&id)
        {
            if entry.changed == 0 {
                self.changed.push_back(id);
            }
            entry.changed |= changes;
        }
    }

    fn refresh(&mut self, id: ConnectionId) {
        let Some(entry) = self.entries.get_mut(&id) else {
            return;
        };
        self.buffered -= entry.buffered;
        entry.buffered = entry.connection.buffered_send() + entry.connection.buffered_receive();
        self.buffered += entry.buffered;
        let old_records = entry.transmission_records;
        self.transmission_records -= old_records;
        entry.transmission_records = entry.connection.transmission_records();
        self.transmission_records += entry.transmission_records;
        let freed_records = old_records.saturating_sub(entry.transmission_records);
        // Per-packet state updates only set the stale flag; timer re-indexing is deferred until polling expiries or computing sleep deadlines.
        // Lifetime deadlines are cheap to compute and must still fire when egress is blocked, so they stay eagerly indexed.
        if !entry.stale {
            entry.stale = true;
            self.stale.push(id);
        }
        let is_half_open = matches!(
            entry.connection.state(),
            State::SynSent | State::SynReceived
        );
        if entry.half_open && !is_half_open {
            entry.half_open = false;
            self.half_open -= 1;
        }
        if entry.passive
            && !entry.accepted
            && matches!(
                entry.connection.state(),
                State::Established | State::CloseWait
            )
        {
            entry.accepted = true;
            if self.accepts.len() >= self.limits.accept_queue {
                entry.connection.abort();
                if let Some(deadline) = entry.deadline.take() {
                    self.timers.remove(&(deadline, id));
                }
            } else {
                self.accepts.push_back(id);
            }
        }
        reindex(
            &mut self.lifetimes,
            &mut entry.lifetime,
            entry.connection.lifetime_deadline(),
            id,
        );
        if entry.connection.state() == State::Closed
            && let Some(ticket) = entry.metadata_waiter.take()
        {
            self.metadata_waiters.remove(&(ticket, id));
        }
        debug_assert!(self.transmission_records <= self.limits.transmission_records);
        self.wake_metadata(freed_records);
    }

    /// Ready connections are about to be polled (which handles expired timers itself), so skip re-indexing them unless forced by diagnostics;
    /// once no longer ready, the next pass indexes their actual deadline.
    fn reindex_stale(&mut self, all: bool) {
        let mut index = 0;
        while index < self.stale.len() {
            let id = self.stale[index];
            let Some(entry) = self.entries.get_mut(&id) else {
                self.stale.swap_remove(index);
                continue;
            };
            if entry.ready && !all {
                index += 1;
                continue;
            }
            self.stale.swap_remove(index);
            entry.stale = false;
            reindex(
                &mut self.timers,
                &mut entry.deadline,
                entry.connection.deadline(),
                id,
            );
        }
    }

    fn wake_metadata(&mut self, slots: usize) {
        for _ in 0..slots {
            let Some((ticket, id)) = self.metadata_waiters.pop_first() else {
                break;
            };
            if let Some(entry) = self.entries.get_mut(&id) {
                debug_assert_eq!(entry.metadata_waiter, Some(ticket));
                entry.metadata_waiter = None;
                self.mark_ready(id);
            }
        }
    }

    fn prepare_metadata(&mut self, id: ConnectionId) {
        let available = self
            .limits
            .transmission_records
            .saturating_sub(self.transmission_records);
        let entry = self.entries.get_mut(&id).unwrap();
        entry
            .connection
            .set_metadata_limit(entry.transmission_records + available);
    }

    pub fn receive(
        &mut self,
        now: Duration,
        packet: &TcpPacket,
        new_isn: u32,
    ) -> Result<Option<ConnectionId>, Error> {
        Ok(self
            .receive_ack_due(now, packet, new_isn)?
            .map(|(id, _)| id))
    }

    /// Like `receive`, also returning whether the connection has an immediate ACK due within the current ingress batch.
    pub(crate) fn receive_ack_due<P: Deref<Target = [u8]> + Clone + Default>(
        &mut self,
        now: Duration,
        packet: &TcpPacketData<P>,
        new_isn: u32,
    ) -> Result<Option<(ConnectionId, bool)>, Error> {
        self.clock(now)?;
        let flow = Flow {
            local: packet.destination,
            remote: packet.source,
        };
        // Reject new payload beyond the global budget while still processing ACKs, window updates, and handshakes so pressure cannot block freeing existing data.
        // Conservatively checks full packet payload; overlapping retransmissions may be trimmed too, but unbuffered bytes are never prematurely ACKed.
        let feedback;
        let packet = if packet.segment.payload.len()
            > self.limits.buffer_bytes.saturating_sub(self.buffered)
        {
            let mut trimmed = packet.clone();
            trimmed.segment.payload = Default::default();
            if trimmed.segment.control == Control::Fin {
                trimmed.segment.control = Control::None;
            }
            feedback = Some(trimmed);
            feedback.as_ref().unwrap()
        } else {
            feedback = None;
            packet
        };
        let id = match self.last_flow {
            Some((last, id)) if last == flow => Some(id),
            _ => self.flows.get(&flow).copied(),
        };
        if let Some(id) = id {
            self.last_flow = Some((flow, id));
            self.prepare_metadata(id);
            let connection = &mut self.entries.get_mut(&id).unwrap().connection;
            let before = Watch::of(connection);
            connection.receive_from(now, packet)?;
            if feedback.is_some() {
                self.entries.get_mut(&id).unwrap().connection.request_ack();
            }
            let connection = &self.entries[&id].connection;
            let ack_due = connection.ack_due(now);
            let changes = before.changes(Watch::of(connection));
            self.refresh(id);
            self.mark_ready(id);
            self.mark_changed(id, changes);
            return Ok(Some((id, ack_due)));
        }
        let mut wildcard = flow.local;
        wildcard.set_ip(if flow.local.is_ipv4() {
            std::net::Ipv4Addr::UNSPECIFIED.into()
        } else {
            std::net::Ipv6Addr::UNSPECIFIED.into()
        });
        let listening = self.transparent
            || self.listeners.contains(&flow.local)
            || self.listeners.contains(&wildcard);
        if listening
            && packet.segment.control == Control::Syn
            && packet.segment.acknowledgement.is_none()
        {
            // Silently drop SYN when limits are reached to avoid reflection traffic without disturbing lookups for established flows.
            if self.entries.len() >= self.limits.connections
                || self.half_open >= self.limits.half_open
            {
                return Ok(None);
            }
            let connection = Connection::accept_from(self.config.clone(), now, new_isn, packet)?;
            return self.insert(connection, true).map(|id| Some((id, false)));
        }
        if self.resets.len() < self.limits.reset_queue
            && let Some(reset) = reset_reply_from(packet)
        {
            self.resets.push_back(reset);
        }
        Ok(None)
    }

    pub(crate) fn poll_ack(&mut self, id: ConnectionId, now: Duration) -> Option<TcpPacket> {
        let packet = self.entries.get_mut(&id)?.connection.poll_ack(now)?;
        self.refresh(id);
        Some(packet)
    }

    pub fn accept(&mut self) -> Option<ConnectionId> {
        while let Some(id) = self.accepts.pop_front() {
            if let Some(entry) = self.entries.get_mut(&id)
                && entry.connection.state() != State::Closed
            {
                entry.owned = true;
                return Some(id);
            }
        }
        None
    }

    pub fn has_accepted(&self) -> bool {
        !self.accepts.is_empty()
    }

    pub fn take_changed(&mut self) -> Option<ConnectionId> {
        self.take_changes().map(|(id, _)| id)
    }

    /// Pops one changed connection and its change bitmask; see `Changes`.
    pub(crate) fn take_changes(&mut self) -> Option<(ConnectionId, u8)> {
        while let Some(id) = self.changed.pop_front() {
            if let Some(entry) = self.entries.get_mut(&id) {
                return Some((id, std::mem::take(&mut entry.changed)));
            }
        }
        None
    }

    /// Whether any connection is ready to poll; used after application reads/writes to decide if the driver needs waking.
    pub(crate) fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    pub fn write(&mut self, id: ConnectionId, data: &[u8]) -> Result<usize, Error> {
        self.entries
            .get_mut(&id)
            .ok_or(Error::InvalidConnection)?
            .connection
            .write(&[])?;
        let available = self.limits.buffer_bytes.saturating_sub(self.buffered);
        if available == 0 && !data.is_empty() {
            return Err(Error::BufferLimit);
        }
        let data = &data[..data.len().min(available)];
        let connection = &mut self
            .entries
            .get_mut(&id)
            .ok_or(Error::InvalidConnection)?
            .connection;
        // If unsent data is already queued, transmission is driven by ACKs, timers, or quota recovery; new writes need not re-poll.
        let idle = connection.unsent_len() == 0;
        let result = connection.write(data)?;
        self.refresh(id);
        if idle {
            self.mark_ready(id);
        }
        Ok(result)
    }

    pub fn read(&mut self, id: ConnectionId, output: &mut [u8]) -> Result<usize, Error> {
        let now = self.now;
        let connection = &mut self
            .entries
            .get_mut(&id)
            .ok_or(Error::InvalidConnection)?
            .connection;
        let result = connection.read(output)?;
        if result > 0 {
            connection.trim_receive(now);
            self.refresh(id);
            // Poll only when a standalone window update is due; otherwise the new window piggybacks on subsequent ACKs or data segments.
            if self.entries[&id].connection.ack_pending() {
                self.mark_ready(id);
            }
        }
        Ok(result)
    }

    pub fn shutdown(&mut self, id: ConnectionId) -> Result<(), Error> {
        self.entries
            .get_mut(&id)
            .ok_or(Error::InvalidConnection)?
            .connection
            .shutdown()?;
        self.mark_ready(id);
        Ok(())
    }

    /// Hands closing over to the table once the app handle drops; sends RST if unread data remains or the handshake is still incomplete.
    pub fn release(&mut self, id: ConnectionId) -> Result<(), Error> {
        let entry = self.entries.get_mut(&id).ok_or(Error::InvalidConnection)?;
        entry.owned = false;
        if matches!(
            entry.connection.state(),
            State::SynSent | State::SynReceived
        ) || entry.connection.readable_len() > 0
        {
            entry.connection.abort();
        } else {
            let _ = entry.connection.shutdown();
        }
        if entry.connection.state() == State::Closed {
            // Payloadless abort resets use only the bounded control queue so released connections never stall waiting on lower-layer capacity.
            let reset = entry.connection.poll_transmit(self.now)?;
            if let Some(reset) = reset
                && self.resets.len() < self.limits.reset_queue
            {
                self.resets.push_back(reset);
            }
            self.remove(id);
            return Ok(());
        }
        self.refresh(id);
        self.mark_ready(id);
        Ok(())
    }

    fn remove(&mut self, id: ConnectionId) {
        let Some(entry) = self.entries.remove(&id) else {
            return;
        };
        if self.last_flow.is_some_and(|(_, last)| last == id) {
            self.last_flow = None;
        }
        self.retired_statistics += entry.connection.statistics();
        self.flows.remove(&entry.flow);
        self.buffered -= entry.buffered;
        self.transmission_records -= entry.transmission_records;
        if let Some(ticket) = entry.metadata_waiter {
            self.metadata_waiters.remove(&(ticket, id));
        }
        if let Some(deadline) = entry.deadline {
            self.timers.remove(&(deadline, id));
        }
        if let Some(deadline) = entry.lifetime {
            self.lifetimes.remove(&(deadline, id));
        }
        if entry.half_open {
            self.half_open -= 1;
        }
        // Scrub queued IDs on removal so rapid cancel-and-recreate churn cannot accumulate stale queue entries.
        self.ready.retain(|queued| *queued != id);
        self.changed.retain(|queued| *queued != id);
        self.accepts.retain(|queued| *queued != id);
        self.wake_metadata(entry.transmission_records);
    }

    pub fn poll_transmit(&mut self, now: Duration) -> Result<Option<TcpPacket>, Error> {
        let mut packet = None;
        self.poll_with(now, 1, |connection, outgoing| {
            packet = Some(match connection {
                Some(connection) => connection.materialize(outgoing),
                None => outgoing.packet,
            })
        })?;
        Ok(packet)
    }

    /// Encodes and appends up to `limit` packets, returning the count. Consecutive new data segments from one connection emit in one poll batch,
    /// sharing header template and scheduling decisions while copying payload once from the send buffer. Encoding failures are pushed as `Err`.
    pub(crate) fn poll_encoded(
        &mut self,
        now: Duration,
        mtu: usize,
        limit: usize,
        pool: Option<&PacketPool>,
        output: &mut VecDeque<Result<Vec<u8>, PacketError>>,
    ) -> Result<usize, Error> {
        self.poll_with(now, limit, |connection, outgoing| match connection {
            Some(connection) => connection.encode(&outgoing, mtu, pool, output),
            None => output.push_back(crate::packet::encode_tcp_pooled(
                &outgoing.packet,
                mtu,
                pool,
            )),
        })
    }

    fn poll_with(
        &mut self,
        now: Duration,
        limit: usize,
        mut output: impl FnMut(Option<&Connection>, Outgoing),
    ) -> Result<usize, Error> {
        self.clock(now)?;
        if limit == 0 {
            return Ok(0);
        }
        // While the ready queue is non-empty its connections will be polled directly; re-index stale timers once drained before checking expiries.
        if self.ready.is_empty() {
            self.reindex_stale(false);
        }
        // Cap timer expiries to 256 per poll so a burst of simultaneous timeouts cannot monopolize the caller.
        for _ in 0..256 {
            let Some(&(deadline, id)) = self.timers.first() else {
                break;
            };
            if deadline > now {
                break;
            }
            self.timers.pop_first();
            if let Some(entry) = self.entries.get_mut(&id) {
                entry.deadline = None;
            }
            self.mark_ready(id);
        }
        for _ in 0..256 {
            let Some(id) = self.ready.pop_front() else {
                break;
            };
            let available_records = self
                .limits
                .transmission_records
                .saturating_sub(self.transmission_records);
            let Some(entry) = self.entries.get_mut(&id) else {
                continue;
            };
            entry
                .connection
                .set_metadata_limit(entry.transmission_records + available_records);
            entry.ready = false;
            if let Some(ticket) = entry.metadata_waiter.take() {
                self.metadata_waiters.remove(&(ticket, id));
            }
            self.polls += 1;
            // Payload spans must be encoded before send-buffer mutation; extended segments coalesce into the same flight record.
            let before = Watch::of(&entry.connection);
            let mut count = 0;
            if let Some(mut outgoing) = entry.connection.poll_outgoing(now)? {
                entry.connection.extend_burst(now, &mut outgoing, limit - 1);
                count = outgoing.segments();
                output(Some(&entry.connection), outgoing);
            }
            let metadata_blocked = entry.connection.metadata_blocked();
            let changes = before.changes(Watch::of(&entry.connection));
            self.refresh(id);
            if metadata_blocked {
                let entry = self.entries.get_mut(&id).unwrap();
                let ticket = self.next_metadata_waiter;
                self.next_metadata_waiter = self.next_metadata_waiter.wrapping_add(1);
                entry.metadata_waiter = Some(ticket);
                self.metadata_waiters.insert((ticket, id));
            }
            self.mark_changed(id, changes);
            let entry = self.entries.get(&id).unwrap();
            let remove = !entry.owned && entry.connection.state() == State::Closed;
            if remove {
                self.remove(id);
            } else if count > 0 {
                self.mark_ready(id);
            }
            if count > 0 {
                return Ok(count);
            }
        }
        Ok(match self.resets.pop_front() {
            Some(reset) => {
                output(None, Outgoing::control(reset));
                1
            }
            None => 0,
        })
    }

    pub fn expire_connections(&mut self, now: Duration) -> Result<(), Error> {
        self.clock(now)?;
        for _ in 0..256 {
            let Some(&(deadline, id)) = self.lifetimes.first() else {
                break;
            };
            if deadline > now {
                break;
            }
            self.lifetimes.pop_first();
            let Some(entry) = self.entries.get_mut(&id) else {
                continue;
            };
            entry.lifetime = None;
            entry.connection.expire_time(now)?;
            self.refresh(id);
            if !self.entries[&id].owned && self.entries[&id].connection.state() == State::Closed {
                self.remove(id);
            } else {
                self.mark_changed(id, Changes::ALL);
            }
        }
        Ok(())
    }

    pub fn lifetime_deadline(&self) -> Option<Duration> {
        self.lifetimes.first().map(|entry| entry.0)
    }

    pub fn deadline(&mut self) -> Option<Duration> {
        self.reindex_stale(false);
        if !self.ready.is_empty() || !self.resets.is_empty() {
            Some(self.now)
        } else {
            self.timers.first().map(|entry| entry.0)
        }
    }
}
