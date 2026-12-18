//! Bounded UDP STUN Binding and RFC 5780 mapping/filtering discovery.
//!
//! The caller supplies unconnected sockets to preserve its interface and bypass policy.
//! Dropping the future cancels discovery and closes its sockets; no tasks are detached.
mod wire;

use serde::{Deserialize, Serialize};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

pub const DEFAULT_SERVER: &str = "stun.miwifi.com";
pub const DEFAULT_PORT: u16 = 3478;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Binding,
    Nat,
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub mode: Mode,
    /// Total timeout per transaction, including up to three transmissions.
    pub timeout: Duration,
    /// Number of independent Binding measurements; NAT discovery runs once.
    pub attempts: usize,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            mode: Mode::Binding,
            timeout: Duration::from_secs(3),
            attempts: 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Behavior {
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NatType {
    NoNat,
    FullCone,
    RestrictedCone,
    PortRestrictedCone,
    Symmetric,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Support {
    NotTested,
    Supported,
    Unsupported,
    Inconclusive,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Issue {
    InvalidOptions,
    Socket,
    BindingFailed,
    MissingOtherAddress,
    InvalidOtherAddress,
    ChangeIgnored,
    MappingFailed,
    ChangeUnverified,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Step {
    Binding,
    ChangeIpAndPort,
    ChangePort,
    BindingControl,
    MappingAlternateIp,
    MappingAlternatePort,
    MappingPrimaryAlternatePort,
    VerifyChangeIpAndPort,
    VerifyChangePort,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Outcome {
    Success,
    Timeout,
    IoError,
    InvalidResponse,
    ServerError,
    UnexpectedSource,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Probe {
    pub step: Step,
    pub destination: SocketAddr,
    pub source: Option<SocketAddr>,
    pub mapped_address: Option<SocketAddr>,
    pub response_origin: Option<SocketAddr>,
    pub other_address: Option<SocketAddr>,
    pub elapsed_ms: f64,
    pub transmissions: usize,
    pub outcome: Outcome,
    pub error_code: Option<u16>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub server: SocketAddr,
    pub local_address: Option<SocketAddr>,
    pub mapped_address: Option<SocketAddr>,
    pub other_address: Option<SocketAddr>,
    pub mapping: Option<Behavior>,
    pub filtering: Option<Behavior>,
    pub nat_type: Option<NatType>,
    pub support: Support,
    pub issue: Option<Issue>,
    pub probes: Vec<Probe>,
}
impl Report {
    fn new(server: SocketAddr) -> Self {
        Self {
            server,
            local_address: None,
            mapped_address: None,
            other_address: None,
            mapping: None,
            filtering: None,
            nat_type: None,
            support: Support::NotTested,
            issue: None,
            probes: Vec::new(),
        }
    }
}

trait Datagram: Sync {
    fn send_to(
        &self,
        packet: &[u8],
        target: SocketAddr,
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send;
    fn recv_from(
        &self,
        buffer: &mut [u8],
    ) -> impl std::future::Future<Output = io::Result<(usize, SocketAddr)>> + Send;
}
impl Datagram for UdpSocket {
    fn send_to(
        &self,
        packet: &[u8],
        target: SocketAddr,
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send {
        UdpSocket::send_to(self, packet, target)
    }
    fn recv_from(
        &self,
        buffer: &mut [u8],
    ) -> impl std::future::Future<Output = io::Result<(usize, SocketAddr)>> + Send {
        UdpSocket::recv_from(self, buffer)
    }
}

async fn exchange(
    socket: &impl Datagram,
    server: SocketAddr,
    expected: SocketAddr,
    step: Step,
    change: Option<u32>,
    timeout: Duration,
) -> Probe {
    let started = Instant::now();
    let mut probe = Probe {
        step,
        destination: server,
        source: None,
        mapped_address: None,
        response_origin: None,
        other_address: None,
        elapsed_ms: 0.,
        transmissions: 0,
        outcome: Outcome::Timeout,
        error_code: None,
    };
    let mut id = [0; 12];
    if getrandom::fill(&mut id).is_err() {
        probe.outcome = Outcome::IoError;
        return probe;
    }
    let request = wire::request(id, change);
    let mut buffer = [0; 2048];
    // Reuse the transaction ID for retransmissions, as required by STUN.
    'transaction: for fraction in [1, 3, 7] {
        let deadline = started + timeout.mul_f64(fraction as f64 / 7.);
        probe.transmissions += 1;
        if !matches!(
            timeout_at(deadline, socket.send_to(&request, server)).await,
            Ok(Ok(_))
        ) {
            probe.outcome = Outcome::IoError;
            break;
        }
        loop {
            let (length, source) = match timeout_at(deadline, socket.recv_from(&mut buffer)).await {
                Ok(Ok(value)) => value,
                Ok(Err(_)) => {
                    probe.outcome = Outcome::IoError;
                    break 'transaction;
                }
                Err(_) => break,
            };
            // Only the original or explicitly requested alternate may answer.
            if source != server && source != expected {
                continue;
            }
            let response = match wire::response(&buffer[..length], id) {
                Ok(Some(response)) => response,
                Ok(None) => continue,
                Err(()) => {
                    probe.outcome = Outcome::InvalidResponse;
                    break 'transaction;
                }
            };
            probe.source = Some(source);
            probe.mapped_address = response.mapped;
            probe.response_origin = response.origin;
            probe.other_address = response.other;
            probe.error_code = response.error_code;
            probe.outcome = if response.origin.is_some_and(|origin| origin != source) {
                Outcome::InvalidResponse
            } else if response.error_code.is_some() {
                Outcome::ServerError
            } else if source != expected {
                Outcome::UnexpectedSource
            } else {
                Outcome::Success
            };
            break 'transaction;
        }
    }
    probe.elapsed_ms = started.elapsed().as_secs_f64() * 1000.;
    probe
}

fn usable_other(server: SocketAddr, other: SocketAddr) -> bool {
    if !other.is_ipv4() || server.ip() == other.ip() || server.port() == other.port() {
        return false;
    }
    let private = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.octets()[0] == 0
                || (ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64)
        }
        IpAddr::V6(_) => true,
    };
    // Do not let a public service redirect probes into the caller's local network.
    !private(other.ip()) || private(server.ip())
}

fn classify(mapping: Behavior, filtering: Behavior, translated: bool) -> NatType {
    if !translated {
        return NatType::NoNat;
    }
    match (mapping, filtering) {
        (Behavior::EndpointIndependent, Behavior::EndpointIndependent) => NatType::FullCone,
        (Behavior::EndpointIndependent, Behavior::AddressDependent) => NatType::RestrictedCone,
        (Behavior::EndpointIndependent, Behavior::AddressAndPortDependent) => {
            NatType::PortRestrictedCone
        }
        _ => NatType::Symmetric,
    }
}

/// Discover one fixed server. No DNS resolution, server fallback, business counters or proxying.
/// `bind` must return fresh, unconnected sockets of the server's family on each call.
/// Progress snapshots remain valid when the future is cancelled.
pub async fn run(
    server: SocketAddr,
    options: Options,
    bind: impl Fn() -> io::Result<UdpSocket>,
    mut progress: impl FnMut(&Report),
) -> Report {
    let mut report = Report::new(server);
    if !(1..=10).contains(&options.attempts)
        || options.timeout < Duration::from_millis(200)
        || options.timeout > Duration::from_secs(15)
        || server.port() == 0
        || server.ip().is_unspecified()
        || server.ip().is_multicast()
        || matches!(server.ip(), IpAddr::V4(ip) if ip.is_broadcast())
        || (options.mode == Mode::Nat && !server.is_ipv4())
    {
        report.issue = Some(Issue::InvalidOptions);
        progress(&report);
        return report;
    }
    let socket = match bind() {
        Ok(socket) => socket,
        Err(_) => {
            report.issue = Some(Issue::Socket);
            progress(&report);
            return report;
        }
    };
    report.local_address = socket.local_addr().ok();
    // UDP connect sends no STUN packet. A separate socket reveals the selected source
    // address without connecting the discovery socket (which must accept other sources).
    if let Ok(route) = bind()
        && route.connect(server).await.is_ok()
        && let (Ok(local), Some(bound)) = (route.local_addr(), report.local_address)
    {
        report.local_address = Some(SocketAddr::new(local.ip(), bound.port()));
    }
    discover(socket, options, report, progress).await
}

async fn discover(
    socket: impl Datagram,
    options: Options,
    mut report: Report,
    mut progress: impl FnMut(&Report),
) -> Report {
    let server = report.server;
    let count = if options.mode == Mode::Nat {
        1
    } else {
        options.attempts
    };
    for _ in 0..count {
        let probe = exchange(
            &socket,
            server,
            server,
            Step::Binding,
            None,
            options.timeout,
        )
        .await;
        if probe.outcome == Outcome::Success {
            report.mapped_address = probe.mapped_address;
            report.other_address = probe.other_address;
        }
        report.probes.push(probe);
        progress(&report);
    }
    if report.mapped_address.is_none() {
        report.issue = Some(Issue::BindingFailed);
        progress(&report);
        return report;
    }
    if options.mode == Mode::Binding {
        return report;
    }
    let Some(other) = report.other_address else {
        report.support = Support::Unsupported;
        report.issue = Some(Issue::MissingOtherAddress);
        progress(&report);
        return report;
    };
    if !usable_other(server, other) {
        report.support = Support::Unsupported;
        report.issue = Some(Issue::InvalidOtherAddress);
        progress(&report);
        return report;
    }
    report.support = Support::Inconclusive;
    // Filtering MUST precede any outgoing packet to an alternate IP/port.
    let changed_port = SocketAddr::new(server.ip(), other.port());
    for (step, expected, flags) in [
        (Step::ChangeIpAndPort, other, 6),
        (Step::ChangePort, changed_port, 2),
    ] {
        let probe = exchange(
            &socket,
            server,
            expected,
            step,
            Some(flags),
            options.timeout,
        )
        .await;
        report.probes.push(probe);
        progress(&report);
    }
    let both = report.probes[1].outcome;
    let port = report.probes[2].outcome;
    if [both, port].contains(&Outcome::UnexpectedSource)
        || report.probes[1..].iter().any(|p| p.error_code == Some(420))
    {
        report.support = Support::Unsupported;
        report.issue = Some(Issue::ChangeIgnored);
        progress(&report);
        return report;
    }
    let control = exchange(
        &socket,
        server,
        server,
        Step::BindingControl,
        None,
        options.timeout,
    )
    .await;
    let control_ok =
        control.outcome == Outcome::Success && control.mapped_address == report.mapped_address;
    report.probes.push(control);
    progress(&report);
    if !control_ok {
        report.issue = Some(Issue::BindingFailed);
        progress(&report);
        return report;
    }
    // Same socket and same local port: only the destination changes.
    let alternate_ip = SocketAddr::new(other.ip(), server.port());
    for (step, destination) in [
        (Step::MappingAlternateIp, alternate_ip),
        (Step::MappingAlternatePort, other),
        (Step::MappingPrimaryAlternatePort, changed_port),
    ] {
        let probe = exchange(
            &socket,
            destination,
            destination,
            step,
            None,
            options.timeout,
        )
        .await;
        report.probes.push(probe);
        progress(&report);
    }
    let a = &report.probes[4];
    let b = &report.probes[5];
    report.mapping = if a.outcome == Outcome::Success && a.mapped_address == report.mapped_address {
        Some(Behavior::EndpointIndependent)
    } else if a.outcome == Outcome::Success && b.outcome == Outcome::Success {
        Some(if a.mapped_address == b.mapped_address {
            Behavior::AddressDependent
        } else {
            Behavior::AddressAndPortDependent
        })
    } else {
        None
    };
    // If fresh-state filtering dropped a changed-source response, repeat after contacting
    // all endpoints. This validates server support separately from observed filtering.
    let mut verified_both = both == Outcome::Success;
    let mut verified_port = port == Outcome::Success;
    for (needed, step, expected, flags) in [
        (!verified_both, Step::VerifyChangeIpAndPort, other, 6),
        (!verified_port, Step::VerifyChangePort, changed_port, 2),
    ] {
        if needed {
            let probe = exchange(
                &socket,
                server,
                expected,
                step,
                Some(flags),
                options.timeout,
            )
            .await;
            let success = probe.outcome == Outcome::Success;
            if flags == 6 {
                verified_both = success;
            } else {
                verified_port = success;
            }
            report.probes.push(probe);
            progress(&report);
        }
    }
    report.filtering = if both == Outcome::Success {
        Some(Behavior::EndpointIndependent)
    } else if both == Outcome::Timeout && verified_both && port == Outcome::Success {
        Some(Behavior::AddressDependent)
    } else if both == Outcome::Timeout && port == Outcome::Timeout && verified_both && verified_port
    {
        Some(Behavior::AddressAndPortDependent)
    } else {
        None
    };
    if report.mapping.is_some() && report.filtering.is_some() && verified_both && verified_port {
        report.support = Support::Supported;
        let local = report.local_address.filter(|a| !a.ip().is_unspecified());
        if let (Some(mapping), Some(filtering), Some(local)) =
            (report.mapping, report.filtering, local)
        {
            report.nat_type = Some(classify(
                mapping,
                filtering,
                Some(local) != report.mapped_address,
            ));
        }
    } else {
        report.issue = Some(if report.mapping.is_none() {
            Issue::MappingFailed
        } else {
            Issue::ChangeUnverified
        });
    }
    progress(&report);
    report
}

#[cfg(test)]
mod tests;
