//! Deterministic bulk-flow simulator with one shared FIFO bottleneck.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use quinn_proto::{RttEstimator, congestion::Controller};
use rand::{RngExt, SeedableRng};
use rand_pcg::Pcg32;

const MTU: u64 = 1200;
const STEP: Duration = Duration::from_micros(100);

/// Independent loss plus an optional finite outage, expressed as (start, duration).
/// The outage is shared by all flows, regardless of how many packets they send.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WireLoss {
    pub(crate) probability: f64,
    pub(crate) blackout: Option<(Duration, Duration)>,
}

impl WireLoss {
    fn drops(self, elapsed: Duration, rng: &mut Pcg32) -> bool {
        self.blackout
            .is_some_and(|(start, length)| (start..start + length).contains(&elapsed))
            || rng.random_bool(self.probability)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Wan {
    /// At the forward FIFO exit: discarded data still consumes transmission time.
    pub(crate) data: WireLoss,
    /// At the receiver: one decision per ACK datagram, including delayed ACKs.
    pub(crate) ack: WireLoss,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Path {
    /// Bottleneck rate in bytes per second, shared by all flows.
    pub(crate) rate: u64,
    pub(crate) one_way: Duration,
    pub(crate) queue: u64,
    pub(crate) loss: f64,
    /// Shared token bucket: bytes per second and bucket size in bytes.
    pub(crate) policer: Option<(u64, u64)>,
    /// Uniform extra ACK delay; ACK order is preserved within each flow.
    pub(crate) jitter: Duration,
    pub(crate) seed: u64,
    pub(crate) rate_change: Option<(Duration, u64)>,
    pub(crate) delay_change: Option<(Duration, Duration)>,
    /// Optional end of an independent-loss episode (also supports a finite blackout).
    pub(crate) loss_end: Option<Duration>,
    /// Simulation time step.
    pub(crate) step: Duration,
    /// Flow `i` starts sending at `i * stagger`.
    pub(crate) stagger: Duration,
    /// Uniform extra delay before the bottleneck; arrival order is preserved within each flow.
    pub(crate) arrival_jitter: Duration,
    /// Like quinn's pacer: once out of tokens, wait for a full burst before sending again.
    pub(crate) burst_pacing: bool,
    /// Flow `i` has `i * rtt_skew` of extra round-trip propagation.
    pub(crate) rtt_skew: Duration,
    /// Like quinn's receiver: ACK every second packet, at most 25 ms late, at once on a gap.
    pub(crate) delayed_ack: bool,
    /// Simulates app-limited callbacks at chunked write boundaries; 0 means continuous supply without altering the existing model.
    pub(crate) app_limited_every: u64,
    /// Periodic supply pauses `(period, pause_duration)` to cover real flow-control/retransmission stall boundaries.
    pub(crate) supply_pause: Option<(Duration, Duration)>,
    /// Model post-service data loss and cumulative ACKs. None retains the legacy model.
    pub(crate) wan: Option<Wan>,
}

pub(crate) const DEFAULT_PATH: Path = Path {
    rate: 12_500_000,
    one_way: Duration::from_millis(95),
    queue: 1_250_000,
    loss: 0.0,
    policer: None,
    jitter: Duration::ZERO,
    seed: 7,
    rate_change: None,
    delay_change: None,
    loss_end: None,
    step: STEP,
    stagger: Duration::ZERO,
    arrival_jitter: Duration::ZERO,
    burst_pacing: false,
    rtt_skew: Duration::ZERO,
    delayed_ack: false,
    app_limited_every: 0,
    supply_pause: None,
    wan: None,
};

impl Default for Path {
    fn default() -> Self {
        DEFAULT_PATH
    }
}

/// Discarded data bytes grouped by send time, with exactly one cause per packet.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Drops {
    pub(crate) queue: u64,
    pub(crate) policer: u64,
    pub(crate) random: u64,
}

impl Drops {
    pub(crate) fn congestion(self) -> u64 {
        self.queue + self.policer
    }
    pub(crate) fn total(self) -> u64 {
        self.congestion() + self.random
    }
    fn add(&mut self, other: Self) {
        self.queue += other.queue;
        self.policer += other.policer;
        self.random += other.random;
    }
}

/// One-second buckets. Delivery/RTT are grouped by ACK time; send/drop by send time.
#[derive(Debug, Clone, Default)]
pub(crate) struct Interval {
    pub(crate) sent: u64,
    pub(crate) delivered: u64,
    /// WAN model only: bytes reaching the receiver and ACK datagrams sent/lost,
    /// each grouped by receiver time. A dropped ACK does not undo receipt.
    pub(crate) received: u64,
    pub(crate) ack_sent: u64,
    pub(crate) ack_lost: u64,
    /// WAN only: loss detection timers that notified the controller without a new ACK.
    pub(crate) loss_only_events: u64,
    pub(crate) drops: Drops,
    pub(crate) capacity: f64,
    pub(crate) probes: u64,
    acked: u64,
    rtt_nanos: u128,
    queue_nanos: u128,
}

impl Interval {
    pub(crate) fn utilization(&self) -> f64 {
        self.delivered as f64 / self.capacity.max(1.0)
    }
    pub(crate) fn loss(&self) -> f64 {
        self.drops.total() as f64 / self.sent.max(1) as f64
    }
    pub(crate) fn mean_rtt(&self) -> Duration {
        Duration::from_nanos((self.rtt_nanos / self.acked.max(1) as u128) as u64)
    }
    pub(crate) fn mean_queue(&self) -> Duration {
        Duration::from_nanos((self.queue_nanos / self.acked.max(1) as u128) as u64)
    }
    fn add(&mut self, other: &Self) {
        self.sent += other.sent;
        self.delivered += other.delivered;
        self.received += other.received;
        self.ack_sent += other.ack_sent;
        self.ack_lost += other.ack_lost;
        self.loss_only_events += other.loss_only_events;
        self.drops.add(other.drops);
        self.capacity += other.capacity;
        self.probes += other.probes;
        self.acked += other.acked;
        self.rtt_nanos += other.rtt_nanos;
        self.queue_nanos += other.queue_nanos;
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Outcome {
    pub(crate) finished_at: Instant,
    /// Delivery relative to the shared physical capacity, over the second half.
    pub(crate) utilization: f64,
    pub(crate) loss: f64,
    /// Queue overflow and policing in the first three seconds; excludes random loss.
    pub(crate) startup_dropped: u64,
    pub(crate) startup_drops: Drops,
    pub(crate) mean_rtt: Duration,
    pub(crate) mean_queue: Duration,
    pub(crate) per_second: Vec<Interval>,
}

#[derive(Debug)]
pub(crate) struct SharedOutcome {
    pub(crate) flows: Vec<Outcome>,
    pub(crate) utilization: f64,
    pub(crate) fairness: f64,
}

impl SharedOutcome {
    /// First of three complete consecutive seconds after the change with >=90% utilization,
    /// <2% drops and <50ms queue delay. Report elapsed time since the change, not wall time.
    pub(crate) fn recovery_time(&self, change: Duration) -> Option<Duration> {
        let start = change.as_secs_f64().ceil() as usize;
        let length = self.flows.first()?.per_second.len();
        for second in start..length.saturating_sub(2) {
            if (second..second + 3).all(|at| {
                let mut aggregate = Interval::default();
                for flow in &self.flows {
                    aggregate.add(&flow.per_second[at]);
                }
                // Capacity is common, rather than additive across competing flows.
                aggregate.capacity /= self.flows.len() as f64;
                aggregate.utilization() >= 0.9
                    && aggregate.loss() < 0.02
                    && aggregate.mean_queue() < Duration::from_millis(50)
            }) {
                return Some(Duration::from_secs(second as u64).saturating_sub(change));
            }
        }
        None
    }
}

struct Ack {
    at: Instant,
    number: u64,
    queue_delay: Duration,
    /// Only the largest newly acknowledged packet in a WAN ACK supplies an RTT sample.
    rtt_sample: Option<Duration>,
}
struct Queued {
    flow: usize,
    number: u64,
    sent: Instant,
    sent_second: usize,
    remaining: f64,
    queue_delay: Duration,
    propagation: Duration,
    jitter: Duration,
}
struct Flow {
    outstanding: BTreeMap<u64, Instant>,
    in_flight: u64,
    acks: VecDeque<Ack>,
    last_ack: Instant,
    next_packet: u64,
    tokens: f64,
    rtt: RttEstimator,
    rng: Pcg32,
    data_rng: Pcg32,
    ack_rng: Pcg32,
    intervals: Vec<Interval>,
    pto_at: Option<Instant>,
    pto_backoff: u32,
    probe_budget: u64,
    last_arrival: Instant,
    refilling: bool,
    /// Received packet numbers not yet covered by a successfully sent ACK in this
    /// ordered return path. Actual gaps in receipt never enter a cumulative ACK.
    pending: Vec<(u64, Duration)>,
    since_ack: usize,
    last_receive_time: Instant,
    pending_deadline: Option<Instant>,
    pending_back: Duration,
    last_received: Option<u64>,
    largest_acked: Option<u64>,
    loss_time: Option<Instant>,
}

const MAX_ACK_DELAY: Duration = Duration::from_millis(25);

impl Flow {
    fn flush_acks(&mut self, at: Instant, start: Instant, wan: Option<Wan>) {
        self.pending_deadline = None;
        self.since_ack = 0;
        if let Some(wan) = wan {
            let elapsed = at - start;
            let dropped = wan.ack.drops(elapsed, &mut self.ack_rng);
            if let Some(interval) = self.intervals.get_mut(elapsed.as_secs() as usize) {
                interval.ack_sent += 1;
                interval.ack_lost += u64::from(dropped);
            }
            if dropped {
                return;
            }
        }
        self.last_ack = self.last_ack.max(at + self.pending_back);
        let largest = self.pending.last().map(|&(number, _)| number);
        for (number, queue_delay) in self.pending.drain(..) {
            self.acks.push_back(Ack {
                at: self.last_ack,
                number,
                queue_delay,
                rtt_sample: if wan.is_none() {
                    Some(Duration::ZERO)
                } else {
                    (Some(number) == largest).then(|| at - self.last_receive_time)
                },
            });
        }
    }
}

/// A sent packet on its way to the bottleneck.
struct Arrival {
    at: Instant,
    order: u64,
    flow: usize,
    number: u64,
    second: usize,
}

impl Path {
    pub(crate) fn run(&self, controller: &mut dyn Controller, duration: Duration) -> Outcome {
        self.run_shared(&mut [controller], duration).flows.remove(0)
    }

    /// Independent packet numbers, loss detection, RTT estimators and pacers; shared service
    /// capacity, FIFO queue and policer. Rotate admission priority and send one packet per turn.
    pub(crate) fn run_shared(
        &self,
        controllers: &mut [&mut dyn Controller],
        duration: Duration,
    ) -> SharedOutcome {
        assert!(!controllers.is_empty());
        assert!(duration.as_secs() > 0 && duration.subsec_nanos() == 0);
        let start = Instant::now();
        let seconds = duration.as_secs() as usize;
        let mut flows = (0..controllers.len())
            .map(|index| Flow {
                outstanding: BTreeMap::new(),
                in_flight: 0,
                acks: VecDeque::new(),
                last_ack: start,
                next_packet: 0,
                tokens: (10 * MTU) as f64,
                rtt: RttEstimator::new(self.one_way * 2 + self.rtt_skew * index as u32),
                rng: Pcg32::seed_from_u64(self.seed.wrapping_add(index as u64)),
                data_rng: Pcg32::seed_from_u64(self.seed.wrapping_add(index as u64) ^ 0x64617461),
                ack_rng: Pcg32::seed_from_u64(self.seed.wrapping_add(index as u64) ^ 0x61636b),
                intervals: vec![Interval::default(); seconds],
                pto_at: None,
                pto_backoff: 0,
                probe_budget: 0,
                last_arrival: start,
                refilling: false,
                pending: Vec::new(),
                since_ack: 0,
                last_receive_time: start,
                pending_deadline: None,
                pending_back: Duration::ZERO,
                last_received: None,
                largest_acked: None,
                loss_time: None,
            })
            .collect::<Vec<_>>();
        let mut queue: VecDeque<Queued> = VecDeque::new();
        let mut queued_bytes = 0.0;
        let mut policer_tokens = self.policer.map_or(0.0, |(_, bucket)| bucket as f64);
        let mut now = start;
        let mut scheduler = Pcg32::seed_from_u64(self.seed ^ 0x7368_6172_6564);
        let mut tick = 0usize;
        let step = self.step;
        let mut arrivals: Vec<Arrival> = Vec::new();
        let mut order = 0u64;
        let mut arrival_rng = Pcg32::seed_from_u64(self.seed ^ 0x6172_7269_7661);
        while now < start + duration {
            let elapsed = now - start;
            let second = elapsed.as_secs() as usize;
            let rate = self
                .rate_change
                .filter(|&(at, _)| elapsed >= at)
                .map_or(self.rate, |(_, rate)| rate);
            let propagation = self
                .delay_change
                .filter(|&(at, _)| elapsed >= at)
                .map_or(self.one_way, |(_, delay)| delay)
                * 2;
            // Complete service from the preceding step. Existing queued bytes immediately use
            // the changed link rate; propagation changes only apply to newly admitted packets.
            if tick > 0 {
                let mut budget = rate as f64 * step.as_secs_f64();
                let mut used = 0.0;
                while let Some(packet) = queue.front_mut() {
                    if budget <= 0.0 {
                        break;
                    }
                    if packet.remaining == MTU as f64 {
                        let service_at = now - step + Duration::from_secs_f64(used / rate as f64);
                        packet.queue_delay = service_at.saturating_duration_since(packet.sent);
                    }
                    let bytes = packet.remaining.min(budget);
                    packet.remaining -= bytes;
                    budget -= bytes;
                    used += bytes;
                    queued_bytes = (queued_bytes - bytes).max(0.0);
                    if packet.remaining > 0.0 {
                        break;
                    }
                    let packet = queue.pop_front().unwrap();
                    let finish = now - step + Duration::from_secs_f64(used / rate as f64);
                    let flow = &mut flows[packet.flow];
                    if self.wan.is_none() && !self.delayed_ack {
                        flow.last_ack = flow
                            .last_ack
                            .max(finish + packet.propagation + packet.jitter);
                        flow.acks.push_back(Ack {
                            at: flow.last_ack,
                            number: packet.number,
                            queue_delay: packet.queue_delay,
                            rtt_sample: Some(Duration::ZERO),
                        });
                        continue;
                    }
                    let receive = finish + packet.propagation / 2;
                    if let Some(wan) = self.wan {
                        if wan.data.drops(finish - start, &mut flow.data_rng) {
                            flow.intervals[packet.sent_second].drops.random += MTU;
                            continue;
                        }
                        if let Some(interval) =
                            flow.intervals.get_mut((receive - start).as_secs() as usize)
                        {
                            interval.received += MTU;
                        }
                    }
                    if let Some(deadline) = flow.pending_deadline.filter(|&d| d <= receive) {
                        flow.flush_acks(deadline, start, self.wan);
                    }
                    let gap = flow
                        .last_received
                        .is_some_and(|last| packet.number != last + 1);
                    flow.last_received = Some(packet.number);
                    flow.pending.push((packet.number, packet.queue_delay));
                    flow.since_ack += 1;
                    flow.last_receive_time = receive;
                    flow.pending_back = packet.propagation / 2 + packet.jitter;
                    flow.pending_deadline.get_or_insert(receive + MAX_ACK_DELAY);
                    if !self.delayed_ack || flow.since_ack >= 2 || gap {
                        flow.flush_acks(receive, start, self.wan);
                    }
                }
                if self.delayed_ack {
                    // No later packet can reach the receiver before an expired deadline.
                    for flow in &mut flows {
                        if let Some(deadline) = flow
                            .pending_deadline
                            .filter(|&d| d <= now + propagation / 2)
                        {
                            flow.flush_acks(deadline, start, self.wan);
                        }
                    }
                }
            }
            for (flow, controller) in flows.iter_mut().zip(controllers.iter_mut()) {
                let mut largest_acked = None;
                while flow.acks.front().is_some_and(|ack| ack.at <= now) {
                    let ack = flow.acks.pop_front().unwrap();
                    let sent = flow.outstanding.remove(&ack.number).unwrap();
                    flow.in_flight -= MTU;
                    largest_acked = Some(ack.number);
                    if let Some(ack_delay) = ack.rtt_sample {
                        flow.rtt.update(ack_delay, now - sent);
                    }
                    controller.on_packet_acked(now, ack.number, MTU, sent);
                    controller.on_ack(now, sent, MTU, false, &flow.rtt);
                    let interval = &mut flow.intervals[second];
                    interval.delivered += MTU;
                    interval.acked += 1;
                    interval.rtt_nanos += (now - sent).as_nanos();
                    interval.queue_nanos += ack.queue_delay.as_nanos();
                }
                let timer_due = flow.loss_time.is_some_and(|at| at <= now);
                if let Some(largest) = largest_acked.or(flow.largest_acked.filter(|_| timer_due)) {
                    let mut loss_delay = flow.rtt.conservative().mul_f64(1.125);
                    if self.wan.is_some() {
                        loss_delay = loss_delay.max(Duration::from_millis(1));
                        flow.largest_acked = Some(largest);
                        if largest_acked.is_some() {
                            controller.on_end_acks(now, flow.in_flight, false, Some(largest));
                        }
                    }
                    let lost = flow
                        .outstanding
                        .range(..largest)
                        .filter(|&(&number, &sent)| {
                            number + 3 <= largest || now - sent >= loss_delay
                        })
                        .map(|(&number, &sent)| (number, sent))
                        .collect::<Vec<_>>();
                    for &(number, _) in &lost {
                        flow.outstanding.remove(&number);
                        flow.in_flight -= MTU;
                        controller.on_packet_lost(now, number, MTU);
                    }
                    if let Some(&(_, sent)) = lost.last() {
                        if largest_acked.is_none() {
                            flow.intervals[second].loss_only_events += 1;
                        }
                        controller.on_congestion_event(now, sent, false, lost.len() as u64 * MTU);
                    }
                    if self.wan.is_some() {
                        // In-order sends make the oldest lower-numbered packet the first
                        // eligible time-threshold loss, even if no further ACK arrives.
                        flow.loss_time = flow
                            .outstanding
                            .range(..largest)
                            .next()
                            .map(|(_, sent)| *sent + loss_delay);
                    }
                    let least = flow
                        .outstanding
                        .keys()
                        .next()
                        .copied()
                        .unwrap_or(flow.next_packet);
                    controller.on_ack_event_end(now, flow.in_flight, least);
                    if self.wan.is_none() {
                        controller.on_end_acks(now, flow.in_flight, false, Some(largest));
                    }
                    if largest_acked.is_some() {
                        flow.pto_backoff = 0;
                        flow.probe_budget = 0;
                        flow.pto_at = (!flow.outstanding.is_empty())
                            .then(|| now + flow.rtt.pto_base() + Duration::from_millis(25));
                    }
                }
                if flow.pto_at.is_some_and(|at| now >= at) {
                    // QUIC may send two probe packets beyond cwnd. Never fabricate an ACK or
                    // drop outstanding state just to rescue a stalled small-window flow.
                    flow.probe_budget = 2 * MTU;
                    flow.pto_backoff = (flow.pto_backoff + 1).min(16);
                    flow.pto_at = Some(
                        now + (flow.rtt.pto_base() + Duration::from_millis(25))
                            * (1 << flow.pto_backoff),
                    );
                }
                let pacing = controller.pacing_rate().unwrap_or_else(|| {
                    (1.25 * controller.window() as f64 / flow.rtt.get().as_secs_f64()) as u64
                });
                let burst = (pacing as f64 / 500.0).max((10 * MTU) as f64);
                let limit = if self.burst_pacing {
                    2.0 * burst
                } else {
                    burst
                };
                flow.tokens = (flow.tokens + pacing as f64 * step.as_secs_f64()).min(limit);
                if flow.refilling && flow.tokens >= burst {
                    flow.refilling = false;
                }
                flow.intervals[second].capacity += rate as f64 * step.as_secs_f64();
            }
            if let Some((rate, bucket)) = self.policer {
                policer_tokens =
                    (policer_tokens + rate as f64 * step.as_secs_f64()).min(bucket as f64);
            }
            // Randomize only simultaneous admission ties, independently of packet loss/jitter.
            // Alternating tick parity aliases with token refills at e.g. half the link rate.
            let first_flow = if flows.len() == 1 {
                0
            } else {
                scheduler.random_range(0..flows.len())
            };
            loop {
                let mut sent_any = false;
                for turn in 0..flows.len() {
                    let index = (first_flow + turn) % flows.len();
                    if elapsed < self.stagger * index as u32 {
                        continue;
                    }
                    let flow = &mut flows[index];
                    let controller = &mut controllers[index];
                    if self.supply_pause.is_some_and(|(period, pause)| {
                        elapsed.as_nanos() % period.as_nanos()
                            >= period.saturating_sub(pause).as_nanos()
                    }) {
                        controller.on_app_limited(flow.in_flight);
                        continue;
                    }
                    if flow.tokens < MTU as f64 || flow.refilling {
                        flow.refilling = self.burst_pacing;
                        continue;
                    }
                    if flow.in_flight + MTU > controller.window() && flow.probe_budget == 0 {
                        continue;
                    }
                    sent_any = true;
                    flow.tokens -= MTU as f64;
                    let number = flow.next_packet;
                    flow.next_packet += 1;
                    if self.app_limited_every > 0 && number % self.app_limited_every == 0 {
                        // Simulate the app briefly yielding while data is in flight, without faking loss or ACKs.
                        controller.on_app_limited(flow.in_flight);
                    }
                    if flow.probe_budget > 0 {
                        flow.probe_budget -= MTU;
                        flow.intervals[second].probes += 1;
                    }
                    if flow.pto_at.is_none() {
                        flow.pto_at = Some(now + flow.rtt.pto_base() + Duration::from_millis(25));
                    }
                    controller.on_sent(now, MTU, number);
                    controller.on_packet_sent(now, number, MTU, flow.in_flight);
                    flow.outstanding.insert(number, now);
                    flow.in_flight += MTU;
                    flow.intervals[second].sent += MTU;
                    let at = if self.arrival_jitter.is_zero() {
                        now
                    } else {
                        let at = now + self.arrival_jitter.mul_f64(arrival_rng.random::<f64>());
                        flow.last_arrival = flow.last_arrival.max(at);
                        flow.last_arrival
                    };
                    arrivals.push(Arrival {
                        at,
                        order,
                        flow: index,
                        number,
                        second,
                    });
                    order += 1;
                }
                if !sent_any {
                    break;
                }
            }
            // Tail-drop admission in arrival order; ties keep the send order.
            arrivals.sort_by_key(|arrival| (arrival.at, arrival.order));
            let ready = arrivals.partition_point(|arrival| arrival.at <= now);
            for arrival in arrivals.drain(..ready) {
                let Arrival {
                    at,
                    flow: index,
                    number,
                    second,
                    ..
                } = arrival;
                let flow = &mut flows[index];
                let interval = &mut flow.intervals[second];
                if self.policer.is_some() {
                    if policer_tokens < MTU as f64 {
                        interval.drops.policer += MTU;
                        continue;
                    }
                    policer_tokens -= MTU as f64;
                }
                if queued_bytes + MTU as f64 > self.queue as f64 {
                    interval.drops.queue += MTU;
                    continue;
                }
                let loss = if self.loss_end.is_some_and(|end| elapsed >= end) {
                    0.0
                } else {
                    self.loss
                };
                if flow.rng.random_bool(loss) {
                    interval.drops.random += MTU;
                    continue;
                }
                let jitter = self.jitter.mul_f64(flow.rng.random::<f64>());
                queue.push_back(Queued {
                    flow: index,
                    number,
                    sent: at,
                    sent_second: second,
                    remaining: MTU as f64,
                    queue_delay: Duration::ZERO,
                    propagation: propagation + self.rtt_skew * index as u32,
                    jitter,
                });
                queued_bytes += MTU as f64;
            }
            now += step;
            tick += 1;
        }
        let outcomes = flows
            .into_iter()
            .map(|flow| {
                let mut measured = Interval::default();
                for interval in &flow.intervals[seconds / 2..] {
                    measured.add(interval);
                }
                let mut startup_drops = Drops::default();
                for interval in flow.intervals.iter().take(3) {
                    startup_drops.add(interval.drops);
                }
                Outcome {
                    finished_at: start + duration,
                    utilization: measured.utilization(),
                    loss: measured.loss(),
                    startup_dropped: startup_drops.congestion(),
                    startup_drops,
                    mean_rtt: measured.mean_rtt(),
                    mean_queue: measured.mean_queue(),
                    per_second: flow.intervals,
                }
            })
            .collect::<Vec<_>>();
        let utilization = outcomes.iter().map(|o| o.utilization).sum::<f64>();
        let squares = outcomes.iter().map(|o| o.utilization.powi(2)).sum::<f64>();
        let fairness = if squares > 0.0 {
            utilization.powi(2) / (outcomes.len() as f64 * squares)
        } else {
            0.0
        };
        SharedOutcome {
            flows: outcomes,
            utilization,
            fairness,
        }
    }
}

mod wan;

#[cfg(test)]
mod tests {
    use super::*;
    use std::any::Any;

    #[derive(Debug, Clone)]
    struct Fixed {
        rate: u64,
        window: u64,
        lost_packets: u64,
        acked_packets: u64,
        last_acked: Option<u64>,
        ack_gaps: u64,
    }
    impl Controller for Fixed {
        fn on_packet_lost(&mut self, _: Instant, _: u64, _: u64) {
            self.lost_packets += 1;
        }
        fn on_packet_acked(&mut self, _: Instant, number: u64, _: u64, _: Instant) {
            if number != self.last_acked.map_or(0, |last| last + 1) {
                self.ack_gaps += 1;
            }
            self.last_acked = Some(number);
            self.acked_packets += 1;
        }
        fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}
        fn on_mtu_update(&mut self, _: u16) {}
        fn window(&self) -> u64 {
            self.window
        }
        fn pacing_rate(&self) -> Option<u64> {
            Some(self.rate)
        }
        fn clone_box(&self) -> Box<dyn Controller> {
            Box::new(self.clone())
        }
        fn initial_window(&self) -> u64 {
            self.window
        }
        fn into_any(self: Box<Self>) -> Box<dyn Any> {
            self
        }
    }
    fn fixed() -> Fixed {
        Fixed {
            rate: 12_500_000,
            window: 4_000_000,
            lost_packets: 0,
            acked_packets: 0,
            last_acked: None,
            ack_gaps: 0,
        }
    }

    #[test]
    fn lost_acks_report_received_numbers_on_the_next_ack_even_after_pto() {
        for delayed_ack in [false, true] {
            let mut sender = Fixed {
                window: 2 * MTU,
                ..fixed()
            };
            let out = Path {
                delayed_ack,
                wan: Some(Wan {
                    ack: WireLoss {
                        probability: 0.12,
                        blackout: Some((Duration::ZERO, Duration::from_secs(1))),
                    },
                    ..Wan::default()
                }),
                ..Path::default()
            }
            .run(&mut sender, Duration::from_secs(12));
            let first = &out.per_second[0];
            assert!(first.received >= 2 * MTU);
            assert!(first.ack_sent > 0);
            assert_eq!(first.ack_lost, first.ack_sent);
            assert_eq!(first.delivered, 0);
            let mut all = Interval::default();
            for interval in &out.per_second {
                all.add(interval);
            }
            assert!(all.probes > 0 && all.delivered > 20 * MTU);
            assert!(all.delivered <= all.received && all.received <= all.sent);
            assert_eq!(all.drops.total(), 0);
            assert_eq!(sender.lost_packets, 0);
            assert_eq!(sender.ack_gaps, 0);
            assert_eq!(sender.acked_packets * MTU, all.delivered);
        }
    }

    #[test]
    fn forward_outage_consumes_service_and_leaves_real_gaps_in_ack_ranges() {
        let mut sender = Fixed {
            rate: 2_400_000,
            ..fixed()
        };
        let out = Path {
            rate: sender.rate / 2,
            queue: 5 * MTU,
            one_way: Duration::ZERO,
            delayed_ack: true,
            wan: Some(Wan {
                data: WireLoss {
                    probability: 0.5,
                    blackout: Some((Duration::from_secs(2), Duration::from_secs(1))),
                },
                ..Wan::default()
            }),
            ..Path::default()
        }
        .run(&mut sender, Duration::from_secs(8));
        assert_eq!(out.per_second[2].received, 0);
        assert!(out.per_second[2].drops.random > 950 * MTU);
        assert_eq!(out.per_second[3].ack_lost, 0);
        for interval in &out.per_second[4..] {
            assert!((0.43..0.57).contains(&(interval.received as f64 / interval.capacity)));
            assert!(interval.drops.queue > 900 * MTU);
            assert_eq!(interval.drops.policer, 0);
        }
        let lost = out
            .per_second
            .iter()
            .map(|i| i.drops.total() / MTU)
            .sum::<u64>();
        assert!(sender.ack_gaps > 0);
        // Tail packets can still be in flight without a sufficiently large later ACK.
        assert!(lost >= sender.lost_packets && lost - sender.lost_packets < 20);
    }

    #[test]
    fn sparse_ack_clock_allows_time_threshold_loss_without_a_new_ack() {
        let mut sender = Fixed {
            window: 2 * MTU,
            ..fixed()
        };
        let out = Path {
            one_way: Duration::from_millis(95),
            wan: Some(Wan {
                data: WireLoss {
                    probability: 0.12,
                    ..WireLoss::default()
                },
                ..Wan::default()
            }),
            ..Path::default()
        }
        .run(&mut sender, Duration::from_secs(20));
        assert!(out.per_second.iter().any(|i| i.loss_only_events > 0));
        assert!(sender.lost_packets > 0);
    }

    #[test]
    fn competing_flows_share_capacity_and_the_same_token_bucket() {
        for policer in [None, Some((6_250_000, 65_536))] {
            let (mut a, mut b) = (fixed(), fixed());
            let out = Path {
                policer,
                ..Path::default()
            }
            .run_shared(&mut [&mut a, &mut b], Duration::from_secs(8));
            let expected = if policer.is_some() { 0.5 } else { 1.0 };
            assert!((out.utilization - expected).abs() < 0.01, "{out:?}");
            assert!(out.fairness > 0.99, "{out:?}");
            for flow in out.flows {
                assert!(
                    (flow.utilization - expected / 2.0).abs() < 0.01,
                    "expected {}: {flow:?}",
                    expected / 2.0
                );
            }
        }
    }

    #[test]
    fn startup_drop_causes_are_exclusive_and_random_loss_is_not_overshoot() {
        for (loss, policer, queue) in [
            (0.5, None, 1_250_000),
            (0.0, Some((6_250_000, 65_536)), 1_250_000),
            (0.0, None, 1200),
        ] {
            let mut sender = fixed();
            if loss > 0.0 {
                sender.rate = 1_250_000;
            }
            let out = Path {
                loss,
                policer,
                queue,
                ..Path::default()
            }
            .run(&mut sender, Duration::from_secs(6));
            let drops = out.startup_drops;
            if loss > 0.0 {
                assert!(drops.random > 0);
                assert_eq!(out.startup_dropped, 0);
                assert_eq!(drops.policer, 0);
                assert_eq!(drops.queue, 0);
            } else if policer.is_some() {
                assert!(drops.policer > 0);
                assert_eq!(drops.random + drops.queue, 0);
            } else {
                assert!(drops.queue > 0);
                assert_eq!(drops.random + drops.policer, 0);
            }
            assert_eq!(drops.total(), drops.queue + drops.policer + drops.random);
        }
    }

    #[test]
    fn pto_probes_rescue_a_two_packet_window_without_fabricated_delivery() {
        let mut sender = Fixed {
            window: 2 * MTU,
            ..fixed()
        };
        let out = Path {
            loss: 1.0,
            loss_end: Some(Duration::from_millis(200)),
            ..Path::default()
        }
        .run(&mut sender, Duration::from_secs(8));
        assert!(
            out.per_second
                .iter()
                .map(|interval| interval.probes)
                .sum::<u64>()
                > 0
        );
        assert!(
            out.per_second
                .iter()
                .skip(4)
                .map(|interval| interval.delivered)
                .sum::<u64>()
                > 2 * MTU,
            "{out:?}"
        );
        let sent = out
            .per_second
            .iter()
            .map(|interval| interval.sent)
            .sum::<u64>();
        let lost = out
            .per_second
            .iter()
            .map(|interval| interval.drops.total())
            .sum::<u64>();
        let delivered = out
            .per_second
            .iter()
            .map(|interval| interval.delivered)
            .sum::<u64>();
        assert!(delivered <= sent - lost);
    }
}
