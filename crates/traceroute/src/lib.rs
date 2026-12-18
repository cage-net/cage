//! Native ICMP traceroute without shelling out to system tools or parsing terminal output.
//!
//! macOS uses ICMP datagram sockets; other Unix platforms use raw ICMP sockets requiring elevated privileges.
//! Unix callers can apply egress interface binding and bypass marks before socket registration. Dropping the future stops scheduling.
//! On Windows, in-flight synchronous ICMP calls finish within a bounded timeout and release resources without sending further probes.
mod ping;
mod pmtu;
pub use ping::{PingEvent, PingOptions, ping};
#[cfg(unix)]
pub use ping::ping_with_socket_setup;
pub use pmtu::{
    DEFAULT_MAX_MTU, IPV4_MIN_MTU, IPV6_MIN_MTU, MAX_MTU_LIMIT, PathMtuEvent, PathMtuLimit,
    PathMtuOptions, PathMtuProbe, PathMtuProbeStatus, PathMtuStopReason, PathMtuSummary, path_mtu,
};
#[cfg(unix)]
pub use pmtu::path_mtu_with_socket_setup;
#[cfg(unix)]
mod packet;
#[cfg(windows)]
mod windows;
#[cfg(unix)]
use unix::IcmpSocket;
#[cfg(windows)]
use windows::IcmpSocket;
#[cfg(unix)]
mod unix;

#[cfg(unix)]
use socket2::Socket;
use std::{io, net::IpAddr, time::Duration};
use tokio::time::Instant;

/// All targets are single resolved IP addresses; this crate does not perform DNS resolution, proxying, or geolocation.
#[derive(Clone, Debug)]
pub struct Options {
    pub first_hop: u8,
    pub max_hops: u8,
    pub probes_per_hop: u8,
    pub timeout: Duration,
    pub interval: Duration,
    pub budget: Duration,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            first_hop: 1,
            max_hops: 30,
            probes_per_hop: 3,
            timeout: Duration::from_secs(1),
            interval: Duration::from_millis(100),
            budget: Duration::from_secs(180),
        }
    }
}
impl Options {
    fn validate(&self, target: IpAddr) -> io::Result<()> {
        if self.first_hop == 0
            || self.first_hop > self.max_hops
            || self.max_hops > 64
            || !(1..=3).contains(&self.probes_per_hop)
            || !(Duration::from_millis(200)..=Duration::from_secs(10)).contains(&self.timeout)
            || self.interval > Duration::from_secs(5)
            || self.budget.is_zero()
            || self.budget > Duration::from_secs(180)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid traceroute limits",
            ));
        }
        let valid = match target {
            IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
            IpAddr::V6(ip) => {
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_unicast_link_local()
                    && ip.to_ipv4_mapped().is_none()
            }
        };
        if !valid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported traceroute destination",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyKind {
    TimeExceeded,
    EchoReply,
    Unreachable { code: u8 },
    PacketTooBig { mtu: u32 },
    NetworkError { status: u32 },
    ParameterProblem { code: u8 },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeStatus {
    Reply(ReplyKind),
    Timeout,
    Deadline,
}
#[derive(Clone, Debug)]
pub struct Probe {
    pub sequence: u16,
    pub address: Option<IpAddr>,
    pub rtt: Option<Duration>,
    pub status: ProbeStatus,
}
#[derive(Clone, Debug)]
pub struct Hop {
    pub ttl: u8,
    pub probes: Vec<Probe>,
    pub reached: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    Reached,
    HopLimit,
    Deadline,
    Unreachable { code: u8 },
    PacketTooBig { mtu: u32 },
    NetworkError { status: u32 },
    ParameterProblem { code: u8 },
}
#[derive(Clone, Debug)]
pub struct Summary {
    pub destination: IpAddr,
    pub hops: Vec<Hop>,
    pub reason: StopReason,
}

/// Publishes an accumulated snapshot for the hop after each probe completes; callbacks for the same TTL replace earlier snapshots.
/// Uses the system ICMP API on Windows and native sockets on Unix without spawning subprocesses.
pub async fn trace(
    destination: IpAddr,
    options: Options,
    on_hop: impl FnMut(&Hop),
) -> io::Result<Summary> {
    options.validate(destination)?;
    #[cfg(unix)]
    let socket = IcmpSocket::open(destination, |_| Ok(()))?;
    #[cfg(windows)]
    let socket = IcmpSocket::open();
    #[cfg(any(unix, windows))]
    {
        trace_inner(destination, options, socket, on_hop).await
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = on_hop;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native ICMP traceroute is not available on this platform",
        ))
    }
}

/// Allows Unix callers to configure the egress interface and anti-loop mark before sending; setup errors are returned directly without silently falling back to system routing.
#[cfg(unix)]
pub async fn trace_with_socket_setup(
    destination: IpAddr,
    options: Options,
    configure_socket: impl FnOnce(&Socket) -> io::Result<()>,
    on_hop: impl FnMut(&Hop),
) -> io::Result<Summary> {
    options.validate(destination)?;
    let socket = IcmpSocket::open(destination, configure_socket)?;
    trace_inner(destination, options, socket, on_hop).await
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ProbeKey {
    pub destination: IpAddr,
    #[cfg(unix)]
    pub identifier: u16,
    pub sequence: u16,
    pub nonce: [u8; 8],
    pub payload_len: usize,
}
pub(crate) struct Received {
    pub address: Option<IpAddr>,
    pub kind: ReplyKind,
    pub rtt: Duration,
    pub local: bool,
}

#[cfg(any(unix, windows))]
async fn trace_inner(
    destination: IpAddr,
    options: Options,
    socket: IcmpSocket,
    mut on_hop: impl FnMut(&Hop),
) -> io::Result<Summary> {
    let mut random = [0; 12];
    getrandom::fill(&mut random)
        .map_err(|e| io::Error::other(format!("traceroute random identifier: {e}")))?;
    #[cfg(unix)]
    let identifier = u16::from_be_bytes([random[0], random[1]]);
    let mut sequence = u16::from_be_bytes([random[2], random[3]]);
    let nonce: [u8; 8] = random[4..].try_into().expect("fixed nonce");
    let deadline = Instant::now() + options.budget;
    let mut hops = Vec::with_capacity(options.max_hops as usize);
    let mut first = true;
    for ttl in options.first_hop..=options.max_hops {
        let mut hop = Hop {
            ttl,
            probes: Vec::with_capacity(options.probes_per_hop as usize),
            reached: false,
        };
        let mut terminal = None;
        socket.set_hop_limit(destination, ttl)?;
        for _ in 0..options.probes_per_hop {
            if !first {
                tokio::time::sleep_until((Instant::now() + options.interval).min(deadline)).await;
            }
            first = false;
            if Instant::now() >= deadline {
                if !hop.probes.is_empty() {
                    hops.push(hop);
                }
                return Ok(Summary {
                    destination,
                    hops,
                    reason: StopReason::Deadline,
                });
            }
            let key = ProbeKey {
                destination,
                #[cfg(unix)]
                identifier,
                sequence,
                nonce,
                payload_len: 8,
            };
            sequence = sequence.wrapping_add(1);
            let probe_deadline = (Instant::now() + options.timeout).min(deadline);
            let result =
                tokio::time::timeout_at(probe_deadline, socket.probe(&key, probe_deadline)).await;
            let probe = match result {
                Ok(Ok(Some(reply))) => {
                    match reply.kind {
                        ReplyKind::EchoReply => hop.reached = true,
                        ReplyKind::Unreachable { code } => {
                            terminal = Some(StopReason::Unreachable { code })
                        }
                        ReplyKind::PacketTooBig { mtu } => {
                            terminal = Some(StopReason::PacketTooBig { mtu })
                        }
                        ReplyKind::ParameterProblem { code } => {
                            terminal = Some(StopReason::ParameterProblem { code })
                        }
                        ReplyKind::NetworkError { status } => {
                            terminal = Some(StopReason::NetworkError { status })
                        }
                        ReplyKind::TimeExceeded => {}
                    }
                    Probe {
                        sequence: key.sequence,
                        address: reply.address,
                        rtt: Some(reply.rtt),
                        status: ProbeStatus::Reply(reply.kind),
                    }
                }
                Ok(Err(error)) => return Err(error),
                Ok(Ok(None)) | Err(_) => Probe {
                    sequence: key.sequence,
                    address: None,
                    rtt: None,
                    status: if Instant::now() >= deadline {
                        ProbeStatus::Deadline
                    } else {
                        ProbeStatus::Timeout
                    },
                },
            };
            let expired = probe.status == ProbeStatus::Deadline;
            hop.probes.push(probe);
            on_hop(&hop);
            if expired {
                hops.push(hop);
                return Ok(Summary {
                    destination,
                    hops,
                    reason: StopReason::Deadline,
                });
            }
        }
        let reached = hop.reached;
        hops.push(hop);
        if reached {
            return Ok(Summary {
                destination,
                hops,
                reason: StopReason::Reached,
            });
        }
        if let Some(reason) = terminal {
            return Ok(Summary {
                destination,
                hops,
                reason,
            });
        }
    }
    Ok(Summary {
        destination,
        hops,
        reason: StopReason::HopLimit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn invalid_inputs_fail_before_socket_creation_or_probe_callbacks() {
        for target in [
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "ff02::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            let error = trace(target.parse().unwrap(), Options::default(), |_| {
                panic!("invalid input must not probe")
            })
            .await
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        let destination = "1.1.1.1".parse().unwrap();
        for options in [
            Options {
                first_hop: 0,
                ..Default::default()
            },
            Options {
                first_hop: 20,
                max_hops: 10,
                ..Default::default()
            },
            Options {
                max_hops: 65,
                ..Default::default()
            },
            Options {
                probes_per_hop: 4,
                ..Default::default()
            },
            Options {
                timeout: Duration::ZERO,
                ..Default::default()
            },
            Options {
                budget: Duration::ZERO,
                ..Default::default()
            },
        ] {
            let error = trace(destination, options, |_| {
                panic!("invalid input must not probe")
            })
            .await
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }
    #[tokio::test]
    #[ignore = "public ICMP trace to 1.1.1.1; requires internet connectivity and platform ICMP privileges"]
    async fn trace_public_target_1_1_1_1() {
        let options = Options {
            max_hops: 32,
            budget: Duration::from_secs(120),
            ..Default::default()
        };
        let summary = trace("1.1.1.1".parse().unwrap(), options, |hop| {
            eprintln!("hop {}: {:?}", hop.ttl, hop.probes);
        })
        .await
        .expect("failed to start or execute native ICMP probe; check system privileges and network connectivity");
        assert_eq!(
            summary.reason,
            StopReason::Reached,
            "did not reach 1.1.1.1; check public ICMP policy; summary: {summary:?}"
        );
        assert!(summary.hops.last().is_some_and(|hop| hop.reached));
    }
}
