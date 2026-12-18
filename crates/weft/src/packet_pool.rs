//! Bounded cross-thread cache for uniquely owned raw IP packet buffers.
//!
//! The channel continues to transfer a `Vec<u8>`: there is no reference count or
//! separate allocation per leased packet. A consumer may return the vector once
//! it has finished with it, or simply drop it. Producers never wait for capacity.

use std::ops::Deref;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

const SMALL: usize = 128;
const MAX_PACKET: usize = u16::MAX as usize + 40;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Statistics {
    pub hits: u64,
    pub misses: u64,
    pub returned: u64,
    pub discarded: u64,
    pub retained_packets: usize,
    pub retained_bytes: usize,
}

struct Bin {
    size: usize,
    limit: usize,
    buffers: Mutex<Vec<Vec<u8>>>,
}

impl Bin {
    fn new(size: usize, limit: usize) -> Self {
        Self {
            size,
            limit,
            // Never allocate an unbounded freelist from a caller's configuration.
            buffers: Mutex::new(Vec::new()),
        }
    }
}

struct Inner {
    bins: [Bin; 2],
    hits: AtomicU64,
    misses: AtomicU64,
    returned: AtomicU64,
    discarded: AtomicU64,
}

/// Reuse control packets and MTU-sized packets separately. The number of
/// retained allocations is bounded by `capacity`, and no retained allocation
/// is larger than `mtu`. A smaller vector, an unusually large vector, or a
/// vector returned to a full bin is freed normally.
#[derive(Clone)]
pub struct PacketPool(Arc<Inner>);

impl PacketPool {
    pub fn new(mtu: usize, capacity: usize) -> Self {
        let mtu = mtu.clamp(SMALL, MAX_PACKET);
        let small = if mtu == SMALL { capacity } else { capacity / 4 };
        Self(Arc::new(Inner {
            bins: [Bin::new(SMALL, small), Bin::new(mtu, capacity - small)],
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            returned: AtomicU64::new(0),
            discarded: AtomicU64::new(0),
        }))
    }

    /// Return an empty vector with room for at least `length` bytes.
    /// The allocation is ordinary and may be dropped instead of recycled.
    pub fn acquire(&self, length: usize) -> Vec<u8> {
        if let Some(bin) = self
            .0
            .bins
            .iter()
            .find(|bin| length <= bin.size && bin.limit != 0)
        {
            if let Some(buffer) = bin.buffers.lock().unwrap().pop() {
                self.0.hits.fetch_add(1, Ordering::Relaxed);
                debug_assert!(buffer.is_empty() && buffer.capacity() >= length);
                return buffer;
            }
            self.0.misses.fetch_add(1, Ordering::Relaxed);
            Vec::with_capacity(bin.size)
        } else {
            self.0.misses.fetch_add(1, Ordering::Relaxed);
            Vec::with_capacity(length)
        }
    }

    pub fn copy_from_slice(&self, data: &[u8]) -> Vec<u8> {
        let mut packet = self.acquire(data.len());
        packet.extend_from_slice(data);
        packet
    }

    /// Reclaim a buffer from any thread. Only exact class capacities are cached;
    /// this avoids letting a short packet retain a much larger allocation.
    pub fn recycle(&self, mut packet: Vec<u8>) {
        let Some(bin) = self
            .0
            .bins
            .iter()
            .find(|bin| bin.limit != 0 && packet.capacity() == bin.size)
        else {
            self.0.discarded.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let mut buffers = bin.buffers.lock().unwrap();
        if buffers.len() == bin.limit {
            self.0.discarded.fetch_add(1, Ordering::Relaxed);
            return;
        }
        packet.clear();
        buffers.push(packet);
        self.0.returned.fetch_add(1, Ordering::Relaxed);
    }

    pub fn statistics(&self) -> Statistics {
        let mut retained_packets = 0;
        let mut retained_bytes = 0;
        for bin in &self.0.bins {
            let count = bin.buffers.lock().unwrap().len();
            retained_packets += count;
            retained_bytes += count * bin.size;
        }
        Statistics {
            hits: self.0.hits.load(Ordering::Relaxed),
            misses: self.0.misses.load(Ordering::Relaxed),
            returned: self.0.returned.load(Ordering::Relaxed),
            discarded: self.0.discarded.load(Ordering::Relaxed),
            retained_packets,
            retained_bytes,
        }
    }
}

/// Return an incoming buffer even on an early exit. UDP can consume the
/// vector instead if the datagram needs to retain its allocation.
pub(crate) struct Lease<'a> {
    packet: Option<Vec<u8>>,
    pool: Option<&'a PacketPool>,
}

impl<'a> Lease<'a> {
    pub(crate) fn new(packet: Vec<u8>, pool: Option<&'a PacketPool>) -> Self {
        Self {
            packet: Some(packet),
            pool,
        }
    }

    pub(crate) fn into_vec(mut self) -> Vec<u8> {
        self.packet.take().unwrap()
    }
}

impl Deref for Lease<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.packet.as_ref().unwrap()
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let (Some(packet), Some(pool)) = (self.packet.take(), self.pool) {
            pool.recycle(packet);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_thread_reuse_and_bounds() {
        let pool = PacketPool::new(1500, 8);
        let mut packet = pool.acquire(1400);
        assert!(packet.is_empty());
        packet.resize(1400, 0xca);
        let allocation = packet.as_ptr() as usize;
        let other = pool.clone();
        std::thread::spawn(move || other.recycle(packet))
            .join()
            .unwrap();
        let packet = pool.acquire(1490);
        assert_eq!(allocation, packet.as_ptr() as usize);
        assert!(packet.is_empty());
        pool.recycle(packet);
        for _ in 0..20 {
            pool.recycle(Vec::with_capacity(1500));
            pool.recycle(Vec::with_capacity(128));
        }
        pool.recycle(Vec::with_capacity(65575));
        let statistics = pool.statistics();
        assert_eq!(statistics.hits, 1);
        assert_eq!(statistics.retained_packets, 8);
        assert_eq!(statistics.retained_bytes, 6 * 1500 + 2 * 128);
        assert!(statistics.discarded > 0);
    }

    #[test]
    fn zero_bound_and_oversized_allocations_are_not_cached() {
        let pool = PacketPool::new(1500, 0);
        let packet = pool.acquire(4096);
        assert!(packet.capacity() >= 4096);
        pool.recycle(packet);
        assert_eq!(pool.statistics().retained_packets, 0);
    }
}
