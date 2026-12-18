//! Logic for controlling the rate at which data is sent

use crate::Instant;
use crate::connection::RttEstimator;
use std::any::Any;
use std::sync::Arc;

mod bbr;
mod bbr2_gcongestion;
mod bbr_quiche;
mod cubic;
mod new_reno;
#[cfg(test)]
mod simulation;

pub use bbr::{Bbr, BbrConfig};
pub use bbr2_gcongestion::{QuicheBbr2, QuicheBbr2Config};
pub use bbr_quiche::{QuicheBbr, QuicheBbrConfig};
pub use cubic::{Cubic, CubicConfig};
pub use new_reno::{NewReno, NewRenoConfig};

/// Transport context for sampling ACK aggregation independently of delivery rate.
#[derive(Clone, Copy, Debug)]
pub struct AckAggregation {
    /// Acknowledged bytes in packets carrying nonempty STREAM frames or DATAGRAMs.
    pub data_bytes: u64,
    /// No bytes remain in flight and no application data was available to send.
    pub drained: bool,
}

/// Common interface for different congestion controllers
pub trait Controller: Send + Sync {
    /// One or more packets were just sent
    #[allow(unused_variables)]
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {}

    /// Packet deliveries were confirmed
    ///
    /// `app_limited` indicates whether the connection was blocked on outgoing
    /// application data prior to receiving these acknowledgements.
    #[allow(unused_variables)]
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
    }

    /// Packets are acked in batches, all with the same `now` argument. This indicates one of those batches has completed.
    #[allow(unused_variables)]
    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
    }

    /// Packets were deemed lost or marked congested
    ///
    /// `in_persistent_congestion` indicates whether all packets sent within the persistent
    /// congestion threshold period ending when the most recent packet in this batch was sent were
    /// lost.
    /// `lost_bytes` indicates how many bytes were lost. This value will be 0 for ECN triggers.
    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    );

    /// The known MTU for the current network path has been updated
    fn on_mtu_update(&mut self, new_mtu: u16);

    /// Number of ack-eliciting bytes that may be in flight
    fn window(&self) -> u64;

    /// Pacing rate in bytes per second; `None` paces one window per smoothed RTT
    fn pacing_rate(&self) -> Option<u64> {
        None
    }

    /// An ack-eliciting packet in the data space was sent; `prior_in_flight` excludes it
    #[allow(unused_variables)]
    fn on_packet_sent(&mut self, now: Instant, packet_number: u64, bytes: u64, prior_in_flight: u64) {
    }

    /// An ack-eliciting packet in the data space, sent at `sent`, was acknowledged
    #[allow(unused_variables)]
    fn on_packet_acked(&mut self, now: Instant, packet_number: u64, bytes: u64, sent: Instant) {}

    /// An ack-eliciting packet in the data space was declared lost
    #[allow(unused_variables)]
    fn on_packet_lost(&mut self, now: Instant, packet_number: u64, bytes: u64) {}

    /// Acknowledgement and loss processing for one event has finished; `least_unacked` is the
    /// smallest data-space packet number still awaiting acknowledgement
    #[allow(unused_variables)]
    fn on_ack_event_end(&mut self, now: Instant, in_flight: u64, least_unacked: u64) {}

    /// An ACK event finished with transport context for aggregation sampling.
    fn on_ack_event_end_with_data(
        &mut self,
        now: Instant,
        in_flight: u64,
        least_unacked: u64,
        _aggregation: AckAggregation,
    ) {
        self.on_ack_event_end(now, in_flight, least_unacked);
    }

    /// The connection ran out of application data before filling the window
    #[allow(unused_variables)]
    fn on_app_limited(&mut self, in_flight: u64) {}

    /// Retrieve implementation-specific metrics used to populate `qlog` traces when they are enabled
    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: None,
        }
    }

    /// Duplicate the controller's state
    fn clone_box(&self) -> Box<dyn Controller>;

    /// Initial congestion window
    fn initial_window(&self) -> u64;

    /// Returns Self for use in down-casting to extract implementation details
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

/// Common congestion controller metrics
#[derive(Default)]
#[non_exhaustive]
pub struct ControllerMetrics {
    /// Congestion window (bytes)
    pub congestion_window: u64,
    /// Slow start threshold (bytes)
    pub ssthresh: Option<u64>,
    /// Pacing rate (bits/s)
    pub pacing_rate: Option<u64>,
}

/// Constructs controllers on demand
pub trait ControllerFactory {
    /// Construct a fresh `Controller`
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller>;
}

const BASE_DATAGRAM_SIZE: u64 = 1200;
