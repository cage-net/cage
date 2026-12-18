//! Native ICMP Path MTU Discovery (Don't Fragment + variable packet size + bounded search).
//! Reuses platform ICMP sockets and reply validation without spawning external commands.
use crate::{IcmpSocket, Options, ProbeKey, Received, ReplyKind};
use std::{future::Future, io, net::IpAddr, time::Duration};
use tokio::time::Instant;

pub const IPV4_MIN_MTU: u16 = 68;
pub const IPV6_MIN_MTU: u16 = 1280;
pub const DEFAULT_MAX_MTU: u16 = 1500;
pub const MAX_MTU_LIMIT: u16 = 9000;

const IPV4_OVERHEAD: u16 = 28;
const IPV6_OVERHEAD: u16 = 48;
/// Baseline Echo sent once after an IPv6 minimum-MTU (1280) probe fails, distinguishing an unresponsive target from a path below the minimum MTU.
const IPV6_BASELINE_SIZE: u16 = IPV6_OVERHEAD + 8;
const MAX_SEARCH_STEPS: usize = 32;

#[derive(Clone, Debug)]
pub struct PathMtuOptions {
    /// Lower search bound (IP packet size in bytes); defaults to 68 for IPv4 and 1280 for IPv6.
    pub min_mtu: Option<u16>,
    /// Upper search bound (IP packet size in bytes); defaults to 1500, capped at 9000.
    pub max_mtu: u16,
    /// Per-probe timeout; defaults to 1500 ms, clamped to 200-10000 ms.
    pub timeout: Duration,
    /// Retries on timeout (excluding the initial attempt); defaults to 1, range 0-2.
    pub retries: u8,
    /// Delay between consecutive probes sent on the wire; defaults to 100 ms, capped at 5 s.
    pub interval: Duration,
    /// Total discovery budget; defaults to 60 s, capped at 180 s.
    pub budget: Duration,
}

impl Default for PathMtuOptions {
    fn default() -> Self {
        Self {
            min_mtu: None,
            max_mtu: DEFAULT_MAX_MTU,
            timeout: Duration::from_millis(1500),
            retries: 1,
            interval: Duration::from_millis(100),
            budget: Duration::from_secs(60),
        }
    }
}

impl PathMtuOptions {
    pub fn validate(&self, destination: IpAddr) -> io::Result<(u16, u16)> {
        Options::default().validate(destination)?;
        let (family_floor, overhead) = if destination.is_ipv4() {
            (IPV4_MIN_MTU, IPV4_OVERHEAD)
        } else {
            (IPV6_MIN_MTU, IPV6_OVERHEAD)
        };
        let min_mtu = self.min_mtu.unwrap_or(family_floor);
        if min_mtu < family_floor
            || min_mtu > self.max_mtu
            || self.max_mtu > MAX_MTU_LIMIT
            || !(Duration::from_millis(200)..=Duration::from_secs(10)).contains(&self.timeout)
            || self.retries > 2
            || self.interval > Duration::from_secs(5)
            || self.budget.is_zero()
            || self.budget > Duration::from_secs(180)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid path MTU limits",
            ));
        }
        Ok((min_mtu, overhead))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathMtuProbeStatus {
    Succeeded,
    PacketTooBig { reported_mtu: Option<u16> },
    LocalTooBig,
    Timeout,
    Deadline,
    Reply(ReplyKind),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathMtuProbe {
    pub sequence: u16,
    pub mtu: u16,
    pub payload_bytes: u16,
    pub attempts: u8,
    pub address: Option<IpAddr>,
    pub rtt: Option<Duration>,
    pub status: PathMtuProbeStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathMtuLimit {
    /// Reached the configured upper probe limit.
    ReachedMax,
    /// Explicitly reported by a router via ICMP Fragmentation Needed / Packet Too Big.
    RouterTooBig,
    /// Local egress interface rejected larger unfragmented packets (`EMSGSIZE` / local `IP_PACKET_TOO_BIG`).
    LocalInterface,
    /// Unfragmented packets larger than this size timed out silently without a router ICMP Packet Too Big notice.
    Blackhole,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathMtuStopReason {
    Found { limit: PathMtuLimit },
    BelowMinimum,
    NoResponse,
    Deadline,
    ProbeLimit,
    Unreachable { code: u8 },
    TimeExceeded,
    ParameterProblem { code: u8 },
    NetworkError { status: u32 },
}

#[derive(Clone, Debug)]
pub struct PathMtuSummary {
    pub destination: IpAddr,
    pub min_mtu: u16,
    pub max_mtu: u16,
    pub header_bytes: u16,
    pub mtu: Option<u16>,
    pub payload_bytes: Option<u16>,
    pub reported_mtu: Option<u16>,
    pub limiting_router: Option<IpAddr>,
    pub probes: Vec<PathMtuProbe>,
    pub reason: PathMtuStopReason,
}

#[derive(Clone, Debug)]
pub enum PathMtuEvent {
    Probing { mtu: u16, attempt: u8 },
    Result(PathMtuProbe),
}

pub async fn path_mtu(
    destination: IpAddr,
    options: PathMtuOptions,
    on_event: impl FnMut(PathMtuEvent),
) -> io::Result<PathMtuSummary> {
    let (min_mtu, overhead) = options.validate(destination)?;
    #[cfg(unix)]
    let socket = IcmpSocket::open(destination, |_| Ok(()))?;
    #[cfg(windows)]
    let socket = IcmpSocket::open();
    #[cfg(any(unix, windows))]
    {
        path_mtu_inner(destination, options, min_mtu, overhead, socket, on_event).await
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (min_mtu, overhead, on_event);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native ICMP path MTU discovery unavailable",
        ))
    }
}

#[cfg(unix)]
pub async fn path_mtu_with_socket_setup(
    destination: IpAddr,
    options: PathMtuOptions,
    configure: impl FnOnce(&socket2::Socket) -> io::Result<()>,
    on_event: impl FnMut(PathMtuEvent),
) -> io::Result<PathMtuSummary> {
    let (min_mtu, overhead) = options.validate(destination)?;
    let socket = IcmpSocket::open(destination, configure)?;
    path_mtu_inner(destination, options, min_mtu, overhead, socket, on_event).await
}

#[cfg(any(unix, windows))]
async fn path_mtu_inner(
    destination: IpAddr,
    options: PathMtuOptions,
    min_mtu: u16,
    overhead: u16,
    socket: IcmpSocket,
    on_event: impl FnMut(PathMtuEvent),
) -> io::Result<PathMtuSummary> {
    let mut random = [0; 12];
    getrandom::fill(&mut random)
        .map_err(|error| io::Error::other(format!("path MTU random identifier: {error}")))?;
    #[cfg(unix)]
    let identifier = u16::from_be_bytes([random[0], random[1]]);
    let mut wire_sequence = u16::from_be_bytes([random[2], random[3]]);
    let nonce: [u8; 8] = random[4..].try_into().expect("fixed nonce");
    socket.set_hop_limit(destination, 64)?;
    socket.set_dont_fragment(destination)?;
    search_with_prober(
        destination,
        options,
        min_mtu,
        overhead,
        on_event,
        |mtu, probe_deadline| {
            let key = ProbeKey {
                destination,
                #[cfg(unix)]
                identifier,
                sequence: wire_sequence,
                nonce,
                payload_len: usize::from(mtu.saturating_sub(overhead)),
            };
            wire_sequence = wire_sequence.wrapping_add(1);
            let socket = &socket;
            async move {
                match tokio::time::timeout_at(probe_deadline, socket.probe(&key, probe_deadline))
                    .await
                {
                    Ok(result) => result,
                    Err(_) => Ok(None),
                }
            }
        },
    )
    .await
}

async fn probe_size<E, F, Fut>(
    size: u16,
    sequence: u16,
    overhead: u16,
    options: &PathMtuOptions,
    deadline: Instant,
    last_sent_wire: &mut bool,
    on_event: &mut E,
    probe_once: &mut F,
) -> io::Result<PathMtuProbe>
where
    E: FnMut(PathMtuEvent),
    F: FnMut(u16, Instant) -> Fut,
    Fut: Future<Output = io::Result<Option<Received>>>,
{
    let payload_bytes = size.saturating_sub(overhead);
    let max_attempts = options.retries.saturating_add(1);
    for attempt in 1..=max_attempts {
        if *last_sent_wire && !options.interval.is_zero() {
            tokio::time::sleep_until((Instant::now() + options.interval).min(deadline)).await;
        }
        if Instant::now() >= deadline {
            return Ok(PathMtuProbe {
                sequence,
                mtu: size,
                payload_bytes,
                attempts: attempt,
                address: None,
                rtt: None,
                status: PathMtuProbeStatus::Deadline,
            });
        }
        on_event(PathMtuEvent::Probing { mtu: size, attempt });
        let probe_deadline = (Instant::now() + options.timeout).min(deadline);
        match probe_once(size, probe_deadline).await? {
            Some(reply) => {
                *last_sent_wire = !reply.local;
                let status = if reply.local {
                    PathMtuProbeStatus::LocalTooBig
                } else {
                    match reply.kind {
                        ReplyKind::EchoReply => PathMtuProbeStatus::Succeeded,
                        ReplyKind::PacketTooBig { mtu } => PathMtuProbeStatus::PacketTooBig {
                            reported_mtu: (mtu > 0 && mtu <= u32::from(u16::MAX))
                                .then_some(mtu as u16),
                        },
                        other => PathMtuProbeStatus::Reply(other),
                    }
                };
                return Ok(PathMtuProbe {
                    sequence,
                    mtu: size,
                    payload_bytes,
                    attempts: attempt,
                    address: reply.address,
                    rtt: (!reply.local).then_some(reply.rtt),
                    status,
                });
            }
            None => {
                *last_sent_wire = true;
                if Instant::now() >= deadline {
                    return Ok(PathMtuProbe {
                        sequence,
                        mtu: size,
                        payload_bytes,
                        attempts: attempt,
                        address: None,
                        rtt: None,
                        status: PathMtuProbeStatus::Deadline,
                    });
                }
                if attempt == max_attempts {
                    return Ok(PathMtuProbe {
                        sequence,
                        mtu: size,
                        payload_bytes,
                        attempts: attempt,
                        address: None,
                        rtt: None,
                        status: PathMtuProbeStatus::Timeout,
                    });
                }
            }
        }
    }
    unreachable!("max_attempts is at least 1")
}

async fn search_with_prober<F, Fut>(
    destination: IpAddr,
    options: PathMtuOptions,
    floor: u16,
    overhead: u16,
    mut on_event: impl FnMut(PathMtuEvent),
    mut probe_once: F,
) -> io::Result<PathMtuSummary>
where
    F: FnMut(u16, Instant) -> Fut,
    Fut: Future<Output = io::Result<Option<Received>>>,
{
    let ceiling = options.max_mtu;
    let deadline = Instant::now() + options.budget;
    let mut low: Option<u16> = None;
    let mut high: u16 = ceiling;
    let mut next_hint: Option<u16> = None;
    let mut probed_floor = false;
    let mut floor_rejected_as_too_big = false;
    let mut tight_limit: Option<PathMtuLimit> = None;
    let mut reported_mtu: Option<u16> = None;
    let mut limiting_router: Option<IpAddr> = None;
    let mut probes: Vec<PathMtuProbe> = Vec::new();
    let mut last_sent_wire = false;
    let baseline = if destination.is_ipv4() {
        IPV4_MIN_MTU
    } else {
        IPV6_BASELINE_SIZE
    };

    let finish = |reason: PathMtuStopReason,
                  low: Option<u16>,
                  reported_mtu: Option<u16>,
                  limiting_router: Option<IpAddr>,
                  probes: Vec<PathMtuProbe>| {
        PathMtuSummary {
            destination,
            min_mtu: floor,
            max_mtu: ceiling,
            header_bytes: overhead,
            mtu: low,
            payload_bytes: low.map(|m| m.saturating_sub(overhead)),
            reported_mtu,
            limiting_router,
            probes,
            reason,
        }
    };

    loop {
        if let Some(confirmed) = low
            && confirmed >= high
        {
            let limit = if confirmed == ceiling {
                PathMtuLimit::ReachedMax
            } else {
                tight_limit.unwrap_or(PathMtuLimit::Blackhole)
            };
            return Ok(finish(
                PathMtuStopReason::Found { limit },
                low,
                reported_mtu,
                limiting_router,
                probes,
            ));
        }
        if probes.len() >= MAX_SEARCH_STEPS {
            return Ok(finish(
                PathMtuStopReason::ProbeLimit,
                low,
                reported_mtu,
                limiting_router,
                probes,
            ));
        }
        if Instant::now() >= deadline {
            return Ok(finish(
                PathMtuStopReason::Deadline,
                low,
                reported_mtu,
                limiting_router,
                probes,
            ));
        }

        let size = if probes.is_empty() {
            ceiling
        } else if let Some(hint) = next_hint.take()
            && hint >= floor
            && hint <= high
            && low.is_none_or(|l| hint > l)
        {
            hint
        } else if let Some(confirmed) = low {
            confirmed + (high - confirmed).div_ceil(2)
        } else if !probed_floor {
            floor
        } else {
            if floor_rejected_as_too_big {
                return Ok(finish(
                    PathMtuStopReason::BelowMinimum,
                    None,
                    reported_mtu,
                    limiting_router,
                    probes,
                ));
            }
            if floor > baseline && probes.len() < MAX_SEARCH_STEPS {
                let probe = probe_size(
                    baseline,
                    probes.len() as u16 + 1,
                    overhead,
                    &options,
                    deadline,
                    &mut last_sent_wire,
                    &mut on_event,
                    &mut probe_once,
                )
                .await?;
                let status = probe.status;
                probes.push(probe.clone());
                on_event(PathMtuEvent::Result(probe));
                let reason = match status {
                    PathMtuProbeStatus::Succeeded
                    | PathMtuProbeStatus::PacketTooBig { .. }
                    | PathMtuProbeStatus::LocalTooBig => PathMtuStopReason::BelowMinimum,
                    PathMtuProbeStatus::Timeout => PathMtuStopReason::NoResponse,
                    PathMtuProbeStatus::Deadline => PathMtuStopReason::Deadline,
                    PathMtuProbeStatus::Reply(kind) => terminal_reason(kind),
                };
                return Ok(finish(
                    reason,
                    None,
                    reported_mtu,
                    limiting_router,
                    probes,
                ));
            }
            return Ok(finish(
                PathMtuStopReason::NoResponse,
                None,
                reported_mtu,
                limiting_router,
                probes,
            ));
        };

        if size == floor {
            probed_floor = true;
        }
        let probe = probe_size(
            size,
            probes.len() as u16 + 1,
            overhead,
            &options,
            deadline,
            &mut last_sent_wire,
            &mut on_event,
            &mut probe_once,
        )
        .await?;
        let status = probe.status;
        let source = probe.address;
        probes.push(probe.clone());
        on_event(PathMtuEvent::Result(probe));

        match status {
            PathMtuProbeStatus::Succeeded => {
                low = Some(low.map_or(size, |previous| previous.max(size)));
            }
            PathMtuProbeStatus::LocalTooBig => {
                if size == floor {
                    floor_rejected_as_too_big = true;
                }
                let candidate = size.saturating_sub(1);
                if candidate < high {
                    high = candidate;
                    tight_limit = Some(PathMtuLimit::LocalInterface);
                }
            }
            PathMtuProbeStatus::PacketTooBig {
                reported_mtu: hint,
            } => {
                if size == floor {
                    floor_rejected_as_too_big = true;
                }
                let mut candidate = size.saturating_sub(1);
                if let Some(h) = hint
                    && h < size
                {
                    if reported_mtu.is_none_or(|previous| h < previous) {
                        reported_mtu = Some(h);
                        if source.is_some() {
                            limiting_router = source;
                        }
                    }
                    if h >= floor && low.is_none_or(|l| h >= l) {
                        candidate = candidate.min(h);
                        if low.is_none_or(|l| h > l) {
                            next_hint = Some(h);
                        }
                    }
                }
                if candidate < high {
                    high = candidate;
                    tight_limit = Some(PathMtuLimit::RouterTooBig);
                    if source.is_some() {
                        limiting_router = source;
                    }
                }
            }
            PathMtuProbeStatus::Timeout => {
                let candidate = size.saturating_sub(1);
                if candidate < high {
                    high = candidate;
                    tight_limit = Some(PathMtuLimit::Blackhole);
                }
            }
            PathMtuProbeStatus::Deadline => {
                return Ok(finish(
                    PathMtuStopReason::Deadline,
                    low,
                    reported_mtu,
                    limiting_router,
                    probes,
                ));
            }
            PathMtuProbeStatus::Reply(kind) => {
                return Ok(finish(
                    terminal_reason(kind),
                    low,
                    reported_mtu,
                    limiting_router,
                    probes,
                ));
            }
        }
    }
}

fn terminal_reason(kind: ReplyKind) -> PathMtuStopReason {
    match kind {
        ReplyKind::Unreachable { code } => PathMtuStopReason::Unreachable { code },
        ReplyKind::TimeExceeded => PathMtuStopReason::TimeExceeded,
        ReplyKind::ParameterProblem { code } => PathMtuStopReason::ParameterProblem { code },
        ReplyKind::NetworkError { status } => PathMtuStopReason::NetworkError { status },
        ReplyKind::EchoReply | ReplyKind::PacketTooBig { .. } => {
            unreachable!("handled before terminal_reason")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn fast_options() -> PathMtuOptions {
        PathMtuOptions {
            interval: Duration::ZERO,
            ..Default::default()
        }
    }

    async fn run_mock<F>(
        destination: &str,
        options: PathMtuOptions,
        mut responder: F,
    ) -> io::Result<PathMtuSummary>
    where
        F: FnMut(u16, usize) -> io::Result<Option<Received>>,
    {
        let target: IpAddr = destination.parse().unwrap();
        let (floor, overhead) = options.validate(target)?;
        let mut counts = std::collections::HashMap::<u16, usize>::new();
        let mut events = Vec::new();
        let summary = search_with_prober(
            target,
            options,
            floor,
            overhead,
            |event| events.push(event),
            |mtu, _| {
                let n = counts.entry(mtu).or_insert(0);
                *n += 1;
                let res = responder(mtu, *n);
                async move { res }
            },
        )
        .await?;
        let unique_sizes: HashSet<u16> = summary.probes.iter().map(|p| p.mtu).collect();
        assert_eq!(
            unique_sizes.len(),
            summary.probes.len(),
            "each packet size should be recorded as a probe step at most once: {:?}",
            summary.probes
        );
        assert!(summary.probes.len() <= MAX_SEARCH_STEPS);
        Ok(summary)
    }

    fn ok_reply(ip: &str) -> Option<Received> {
        Some(Received {
            address: Some(ip.parse().unwrap()),
            kind: ReplyKind::EchoReply,
            rtt: Duration::from_millis(12),
            local: false,
        })
    }

    fn ptb_reply(router: &str, mtu: u32) -> Option<Received> {
        Some(Received {
            address: Some(router.parse().unwrap()),
            kind: ReplyKind::PacketTooBig { mtu },
            rtt: Duration::from_millis(5),
            local: false,
        })
    }

    fn local_too_big() -> Option<Received> {
        Some(Received {
            address: None,
            kind: ReplyKind::PacketTooBig { mtu: 0 },
            rtt: Duration::ZERO,
            local: true,
        })
    }

    #[tokio::test]
    async fn rejects_invalid_path_mtu_options_before_probing() {
        for (target, options) in [
            ("0.0.0.0", PathMtuOptions::default()),
            ("fe80::1", PathMtuOptions::default()),
            (
                "1.1.1.1",
                PathMtuOptions {
                    min_mtu: Some(67),
                    ..Default::default()
                },
            ),
            (
                "2001:db8::1",
                PathMtuOptions {
                    max_mtu: 1279,
                    ..Default::default()
                },
            ),
            (
                "1.1.1.1",
                PathMtuOptions {
                    max_mtu: 9001,
                    ..Default::default()
                },
            ),
            (
                "1.1.1.1",
                PathMtuOptions {
                    retries: 3,
                    ..Default::default()
                },
            ),
            (
                "1.1.1.1",
                PathMtuOptions {
                    timeout: Duration::from_millis(100),
                    ..Default::default()
                },
            ),
            (
                "1.1.1.1",
                PathMtuOptions {
                    budget: Duration::ZERO,
                    ..Default::default()
                },
            ),
        ] {
            let error = path_mtu(target.parse().unwrap(), options, |_| {
                panic!("invalid input must not probe")
            })
            .await
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{target}");
        }
    }

    #[tokio::test]
    async fn standard_1500_path_finishes_in_single_probe() {
        let summary = run_mock("1.1.1.1", fast_options(), |mtu, _| {
            assert_eq!(mtu, 1500);
            Ok(ok_reply("1.1.1.1"))
        })
        .await
        .unwrap();
        assert_eq!(summary.mtu, Some(1500));
        assert_eq!(summary.payload_bytes, Some(1472));
        assert_eq!(summary.header_bytes, 28);
        assert_eq!(
            summary.reason,
            PathMtuStopReason::Found {
                limit: PathMtuLimit::ReachedMax
            }
        );
        assert_eq!(summary.probes.len(), 1);
    }

    #[tokio::test]
    async fn router_packet_too_big_hints_converge_across_cascaded_hops() {
        let summary = run_mock("1.1.1.1", fast_options(), |mtu, _| {
            if mtu > 1480 {
                Ok(ptb_reply("192.0.2.1", 1480))
            } else if mtu > 1420 {
                Ok(ptb_reply("192.0.2.2", 1420))
            } else {
                Ok(ok_reply("1.1.1.1"))
            }
        })
        .await
        .unwrap();
        assert_eq!(summary.mtu, Some(1420));
        assert_eq!(summary.payload_bytes, Some(1392));
        assert_eq!(summary.reported_mtu, Some(1420));
        assert_eq!(summary.limiting_router, Some("192.0.2.2".parse().unwrap()));
        assert_eq!(
            summary.reason,
            PathMtuStopReason::Found {
                limit: PathMtuLimit::RouterTooBig
            }
        );
        let sizes: Vec<u16> = summary.probes.iter().map(|p| p.mtu).collect();
        assert_eq!(sizes, [1500, 1480, 1420]);
    }

    #[tokio::test]
    async fn zero_mtu_ptb_and_local_emsgsize_binary_search_to_exact_mtu() {
        let summary = run_mock("1.1.1.1", fast_options(), |mtu, _| {
            if mtu > 1373 {
                Ok(ptb_reply("192.0.2.9", 0))
            } else {
                Ok(ok_reply("1.1.1.1"))
            }
        })
        .await
        .unwrap();
        assert_eq!(summary.mtu, Some(1373));
        assert_eq!(summary.reported_mtu, None);
        assert_eq!(summary.limiting_router, Some("192.0.2.9".parse().unwrap()));
        assert_eq!(
            summary.reason,
            PathMtuStopReason::Found {
                limit: PathMtuLimit::RouterTooBig
            }
        );

        let jumbo = PathMtuOptions {
            max_mtu: 9000,
            ..fast_options()
        };
        let local = run_mock("1.1.1.1", jumbo, |mtu, _| {
            if mtu > 1500 {
                Ok(local_too_big())
            } else {
                Ok(ok_reply("1.1.1.1"))
            }
        })
        .await
        .unwrap();
        assert_eq!(local.mtu, Some(1500));
        assert_eq!(local.limiting_router, None);
        assert_eq!(
            local.reason,
            PathMtuStopReason::Found {
                limit: PathMtuLimit::LocalInterface
            }
        );
    }

    #[tokio::test]
    async fn blackhole_and_transient_loss_are_handled_accurately() {
        // A single lost packet that succeeds on retry must not be misclassified as 1499.
        let transient = run_mock("1.1.1.1", fast_options(), |mtu, attempt| {
            assert_eq!(mtu, 1500);
            if attempt == 1 {
                Ok(None)
            } else {
                Ok(ok_reply("1.1.1.1"))
            }
        })
        .await
        .unwrap();
        assert_eq!(transient.mtu, Some(1500));
        assert_eq!(transient.probes[0].attempts, 2);
        assert_eq!(
            transient.reason,
            PathMtuStopReason::Found {
                limit: PathMtuLimit::ReachedMax
            }
        );

        // Router advertises 1450 first, but a silent blackhole exists downstream at 1400.
        let blackhole = run_mock("2001:db8::1", fast_options(), |mtu, _| {
            if mtu > 1450 {
                Ok(ptb_reply("2001:db8::2", 1450))
            } else if mtu > 1400 {
                Ok(None)
            } else {
                Ok(ok_reply("2001:db8::1"))
            }
        })
        .await
        .unwrap();
        assert_eq!(blackhole.mtu, Some(1400));
        assert_eq!(blackhole.payload_bytes, Some(1352));
        assert_eq!(blackhole.reported_mtu, Some(1450));
        assert_eq!(
            blackhole.reason,
            PathMtuStopReason::Found {
                limit: PathMtuLimit::Blackhole
            }
        );
    }

    #[tokio::test]
    async fn distinguishes_unreachable_target_from_ipv6_below_minimum() {
        let silent_v4 = run_mock("1.1.1.1", fast_options(), |_, _| Ok(None))
            .await
            .unwrap();
        assert_eq!(silent_v4.mtu, None);
        assert_eq!(silent_v4.reason, PathMtuStopReason::NoResponse);
        assert_eq!(silent_v4.probes.len(), 2);

        let silent_v6 = run_mock("2001:db8::1", fast_options(), |_, _| Ok(None))
            .await
            .unwrap();
        assert_eq!(silent_v6.mtu, None);
        assert_eq!(silent_v6.reason, PathMtuStopReason::NoResponse);
        assert_eq!(
            silent_v6.probes.iter().map(|p| p.mtu).collect::<Vec<_>>(),
            [1500, 1280, 56]
        );

        let broken_v6 = run_mock("2001:db8::1", fast_options(), |mtu, _| {
            if mtu <= 1200 {
                Ok(ok_reply("2001:db8::1"))
            } else {
                Ok(None)
            }
        })
        .await
        .unwrap();
        assert_eq!(broken_v6.mtu, None);
        assert_eq!(broken_v6.reason, PathMtuStopReason::BelowMinimum);
        assert_eq!(
            broken_v6.probes.iter().map(|p| p.mtu).collect::<Vec<_>>(),
            [1500, 1280, 56]
        );
    }

    #[tokio::test]
    async fn ignores_malformed_or_inconsistent_router_hints_without_looping() {
        // Even if a router returns bogus hints (>= current size or below minimum), the search still converges monotonically.
        let bogus_high = run_mock("1.1.1.1", fast_options(), |mtu, _| {
            if mtu > 1400 {
                Ok(ptb_reply("192.0.2.1", 1600))
            } else {
                Ok(ok_reply("1.1.1.1"))
            }
        })
        .await
        .unwrap();
        assert_eq!(bogus_high.mtu, Some(1400));

        let bogus_low = run_mock("2001:db8::1", fast_options(), |mtu, _| {
            if mtu > 1350 {
                Ok(ptb_reply("2001:db8::2", 1000))
            } else {
                Ok(ok_reply("2001:db8::1"))
            }
        })
        .await
        .unwrap();
        assert_eq!(bogus_low.mtu, Some(1350));
    }

    #[tokio::test]
    async fn stops_on_terminal_icmp_errors_and_propagates_io_errors() {
        let unreachable = run_mock("1.1.1.1", fast_options(), |_, _| {
            Ok(Some(Received {
                address: Some("192.0.2.1".parse().unwrap()),
                kind: ReplyKind::Unreachable { code: 1 },
                rtt: Duration::from_millis(8),
                local: false,
            }))
        })
        .await
        .unwrap();
        assert_eq!(
            unreachable.reason,
            PathMtuStopReason::Unreachable { code: 1 }
        );
        assert_eq!(unreachable.probes.len(), 1);

        let err = run_mock("1.1.1.1", fast_options(), |_, _| {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn ipv6_equal_bounds_and_inconsistent_hint_below_confirmed_low() {
        let exact = PathMtuOptions {
            max_mtu: IPV6_MIN_MTU,
            ..fast_options()
        };
        let ok = run_mock("2001:db8::1", exact.clone(), |mtu, _| {
            assert_eq!(mtu, IPV6_MIN_MTU);
            Ok(ok_reply("2001:db8::1"))
        })
        .await
        .unwrap();
        assert_eq!(ok.mtu, Some(IPV6_MIN_MTU));
        assert_eq!(
            ok.reason,
            PathMtuStopReason::Found {
                limit: PathMtuLimit::ReachedMax
            }
        );

        let fail = run_mock("2001:db8::1", exact, |mtu, _| {
            if mtu == IPV6_BASELINE_SIZE {
                Ok(ok_reply("2001:db8::1"))
            } else {
                Ok(None)
            }
        })
        .await
        .unwrap();
        assert_eq!(fail.mtu, None);
        assert_eq!(fail.reason, PathMtuStopReason::BelowMinimum);

        // After confirming 1410 succeeds, a bogus router hint of 1300 must not violate the `low <= high` invariant.
        let inconsistent = run_mock("1.1.1.1", fast_options(), |mtu, _| {
            if mtu == 1500 {
                Ok(local_too_big())
            } else if mtu > 1420 {
                Ok(ptb_reply("192.0.2.5", 1300))
            } else {
                Ok(ok_reply("1.1.1.1"))
            }
        })
        .await
        .unwrap();
        assert_eq!(inconsistent.mtu, Some(1420));
    }

    #[tokio::test]
    async fn deadline_preserves_confirmed_mtu_and_probes() {
        let target: IpAddr = "1.1.1.1".parse().unwrap();
        let options = PathMtuOptions {
            interval: Duration::ZERO,
            budget: Duration::from_millis(35),
            ..Default::default()
        };
        let (floor, overhead) = options.validate(target).unwrap();
        let summary = search_with_prober(target, options, floor, overhead, |_| {}, |mtu, _| async move {
            tokio::time::sleep(Duration::from_millis(12)).await;
            if mtu > 1400 {
                Ok(local_too_big())
            } else {
                Ok(ok_reply("1.1.1.1"))
            }
        })
        .await
        .unwrap();
        assert_eq!(summary.reason, PathMtuStopReason::Deadline);
        assert!(summary.probes.len() >= 2);
        assert!(summary.mtu.is_some());
    }

    #[tokio::test]
    #[ignore = "requires local ICMP privileges"]
    async fn loopback_ipv4_and_ipv6_path_mtu() {
        for ip in ["127.0.0.1", "::1"] {
            let summary = path_mtu(ip.parse().unwrap(), PathMtuOptions::default(), |_| {})
                .await
                .unwrap();
            assert_eq!(summary.mtu, Some(DEFAULT_MAX_MTU));
            assert_eq!(
                summary.reason,
                PathMtuStopReason::Found {
                    limit: PathMtuLimit::ReachedMax
                }
            );
        }
    }
}
