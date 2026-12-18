//! Shared UDP send-queue rules for both ends of a reliable stream.

use crate::proto::{Event, MAX_EVENTS_PER_BATCH, datagram_event};
use bytes::Bytes;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub(crate) const UDP_MAX_SOJOURN: Duration = Duration::from_millis(250);
const MAX_BATCH_PLAIN: usize = 64 * 1024;

pub(crate) async fn next_command<C>(
    pending: &mut Option<C>,
    rx: &mut mpsc::Receiver<C>,
) -> Option<C> {
    match pending.take() {
        Some(cmd) => Some(cmd),
        None => rx.recv().await,
    }
}

/// Allocate an event list only when a second packet can be coalesced.
pub(crate) enum DatagramBatch {
    Single(Event),
    Burst(Vec<Event>),
}

impl std::ops::Deref for DatagramBatch {
    type Target = [Event];

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Single(event) => std::slice::from_ref(event),
            Self::Burst(events) => events,
        }
    }
}

/// Drain only already-queued contiguous datagrams. Control commands and any packet exceeding the budget stay intact for the next send round.
pub(crate) fn collect<C>(
    first: Bytes,
    multi: bool,
    allow_batch: bool,
    rx: &mut mpsc::Receiver<C>,
    pending: &mut Option<C>,
    packet: fn(&mut C) -> Option<(&mut Bytes, Instant)>,
    record: impl Fn(Duration, bool),
) -> (DatagramBatch, usize) {
    debug_assert!(pending.is_none());
    let mut bytes = first.len();
    let mut batch = DatagramBatch::Single(datagram_event(multi, first));
    while allow_batch && batch.len() < MAX_EVENTS_PER_BATCH {
        let Ok(mut cmd) = rx.try_recv() else { break };
        let Some((next, enqueued_at)) = packet(&mut cmd) else {
            *pending = Some(cmd);
            break;
        };
        let sojourn = enqueued_at.elapsed();
        if sojourn > UDP_MAX_SOJOURN {
            record(sojourn, true);
            continue;
        }
        // 1-byte type tag plus 2-byte length per packet. Multi-target address blocks are already accounted for in `bytes`.
        if 1 + 2 * (batch.len() + 1) + bytes + next.len() > MAX_BATCH_PLAIN {
            *pending = Some(cmd);
            break;
        }
        record(sojourn, false);
        bytes += next.len();
        let event = datagram_event(multi, std::mem::take(next));
        match batch {
            DatagramBatch::Single(first) => batch = DatagramBatch::Burst(vec![first, event]),
            DatagramBatch::Burst(ref mut events) => events.push(event),
        }
    }
    (batch, bytes)
}
