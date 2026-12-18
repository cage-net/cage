//! Wire native ICMP traceroute, ping, and path MTU discovery into daemon diagnostics without executing external commands.
use crate::{
    ProxyConfig,
    diagnostics::{
        Hop, HopProbe, Params, PathMtuProbeRecord, PathMtuReport, PingSummary, Report, Sample, Tool,
    },
};
#[cfg(unix)]
use std::net::IpAddr;
use std::{io, time::Duration};
use traceroute::{
    PathMtuEvent, PathMtuLimit, PathMtuOptions, PathMtuProbeStatus, PathMtuStopReason, ProbeStatus,
    ReplyKind, StopReason,
};

fn fail(report: &mut Report, error: &io::Error) {
    tracing::warn!(error = %error, system_error = ?error.raw_os_error(), "Native ICMP probe failed");
    let mut sample = Sample::new(report.samples.len() + 1);
    let (kind, message) = match error.kind() {
        io::ErrorKind::PermissionDenied => (
            "permission",
            "System denied ICMP probe; check background network permissions",
        ),
        io::ErrorKind::Unsupported => ("unsupported", "ICMP probing is not supported on this system"),
        io::ErrorKind::AddrNotAvailable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::NetworkDown => (
            "networkUnavailable",
            "Egress network is unavailable for probing",
        ),
        _ => (
            "icmp",
            "ICMP probe did not complete; partial results retained",
        ),
    };
    sample.error_kind = Some(kind.into());
    sample.error = Some(message.into());
    sample.system_error = error.raw_os_error();
    report.samples.push(sample);
    report.trace_outcome = Some("executionFailed".into());
}
fn describe_packet_too_big(mtu: u32) -> String {
    if mtu > 0 {
        format!("Packet too big (MTU {mtu})")
    } else {
        "Packet too big".into()
    }
}
fn describe_reply_kind(kind: ReplyKind) -> String {
    match kind {
        ReplyKind::TimeExceeded => "Time exceeded".into(),
        ReplyKind::Unreachable { code } => format!("Destination unreachable (code {code})"),
        ReplyKind::PacketTooBig { mtu } => describe_packet_too_big(mtu),
        ReplyKind::ParameterProblem { code } => format!("Parameter problem (code {code})"),
        ReplyKind::NetworkError { status } => format!("Network error (OS status {status})"),
        ReplyKind::EchoReply => unreachable!(),
    }
}
#[cfg(unix)]
fn configure_socket(
    socket: &socket2::Socket,
    destination: IpAddr,
    exit: outbound::Exit,
) -> io::Result<()> {
    outbound::apply_exit(socket2_ref(socket), exit)?;
    if let Some(index) = exit.interface_index.and_then(std::num::NonZeroU32::new) {
        outbound::bind_to_interface(socket2_ref(socket), destination.is_ipv4(), index)?;
    }
    Ok(())
}
fn convert(hop: &traceroute::Hop) -> Hop {
    Hop {
        ttl: hop.ttl,
        reached: hop.reached,
        probes: hop
            .probes
            .iter()
            .map(|probe| {
                let note = match probe.status {
                    ProbeStatus::Reply(ReplyKind::Unreachable { code }) => {
                        Some(format!("Destination unreachable (ICMP code {code})"))
                    }
                    ProbeStatus::Reply(ReplyKind::PacketTooBig { mtu }) => {
                        Some(describe_packet_too_big(mtu))
                    }
                    ProbeStatus::Reply(ReplyKind::ParameterProblem { code }) => {
                        Some(format!("Parameter problem (ICMP code {code})"))
                    }
                    ProbeStatus::Reply(ReplyKind::NetworkError { status }) => {
                        Some(format!("Network error (OS status {status})"))
                    }
                    ProbeStatus::Deadline => Some("Task deadline reached".into()),
                    _ => None,
                };
                HopProbe {
                    ip: probe.address,
                    rtt_ms: probe.rtt.map(|rtt| rtt.as_secs_f64() * 1000.),
                    upper_bound: false,
                    note,
                }
            })
            .collect(),
    }
}
pub(crate) async fn run(
    config: Option<&ProxyConfig>,
    params: &Params,
    report: &mut Report,
    progress: &impl Fn(&Report),
) {
    let Some(destination) = report.selected_ip else {
        return;
    };
    if params.tool == Tool::Ping {
        report.ping = Some(PingSummary::default());
    }
    report.trace_method = Some("icmp".into());
    report.stage = match params.tool {
        Tool::Ping => "pinging",
        Tool::PathMtu => "probingMtu",
        _ => "tracing",
    }
    .into();
    progress(report);
    let options = traceroute::Options {
        max_hops: params.max_hops,
        timeout: Duration::from_millis(params.timeout_ms),
        ..Default::default()
    };
    #[cfg(unix)]
    let exit = match config
        .map(|config| {
            config.effective().and_then(|config| {
                let mut exit = config.dns_exit()?;
                exit.dscp = (config.bypass_dscp != 0).then_some(config.bypass_dscp);
                Ok(exit)
            })
        })
        .transpose()
    {
        Ok(exit) => exit.unwrap_or_default(),
        Err(error) => {
            fail(report, &io::Error::other(error));
            return;
        }
    };
    #[cfg(not(unix))]
    let _ = config;
    if params.tool == Tool::PathMtu {
        let (min_mtu, header_bytes) = if destination.is_ipv4() {
            (traceroute::IPV4_MIN_MTU, 28)
        } else {
            (traceroute::IPV6_MIN_MTU, 48)
        };
        report.path_mtu = Some(PathMtuReport {
            min_mtu,
            max_mtu: params.max_mtu,
            header_bytes,
            ..Default::default()
        });
        if params.max_mtu < min_mtu {
            let mut sample = Sample::new(report.samples.len() + 1);
            sample.error_kind = Some("invalidInput".into());
            sample.error = Some(format!(
                "{} path MTU upper bound cannot be lower than {min_mtu} bytes",
                if destination.is_ipv4() { "IPv4" } else { "IPv6" }
            ));
            report.samples.push(sample);
            report.trace_outcome = Some("executionFailed".into());
            report.path_mtu.as_mut().unwrap().outcome = Some("executionFailed".into());
            progress(report);
            return;
        }
        progress(report);
        let options = PathMtuOptions {
            max_mtu: params.max_mtu,
            timeout: Duration::from_millis(params.timeout_ms),
            ..Default::default()
        };
        let on_event = |event| {
            let pmtu = report.path_mtu.as_mut().unwrap();
            match event {
                PathMtuEvent::Probing { mtu, .. } => {
                    pmtu.current_mtu = Some(mtu);
                    report.stage = "probingMtu".into();
                }
                PathMtuEvent::Result(probe) => {
                    let (outcome, reported_mtu, error) = match probe.status {
                        PathMtuProbeStatus::Succeeded => {
                            let confirmed = pmtu.mtu.map_or(probe.mtu, |prev| prev.max(probe.mtu));
                            pmtu.mtu = Some(confirmed);
                            pmtu.payload_bytes = Some(confirmed.saturating_sub(header_bytes));
                            ("succeeded", None, None)
                        }
                        PathMtuProbeStatus::PacketTooBig { reported_mtu } => {
                            if let Some(h) = reported_mtu
                                && h < probe.mtu
                                && pmtu.reported_mtu.is_none_or(|prev| h < prev)
                            {
                                pmtu.reported_mtu = Some(h);
                                if probe.address.is_some() {
                                    pmtu.limiting_router = probe.address;
                                }
                            } else if pmtu.limiting_router.is_none() && probe.address.is_some() {
                                pmtu.limiting_router = probe.address;
                            }
                            ("packetTooBig", reported_mtu, None)
                        }
                        PathMtuProbeStatus::LocalTooBig => ("localTooBig", None, None),
                        PathMtuProbeStatus::Timeout => ("timeout", None, None),
                        PathMtuProbeStatus::Deadline => ("deadline", None, None),
                        PathMtuProbeStatus::Reply(kind) => {
                            ("icmpReply", None, Some(describe_reply_kind(kind)))
                        }
                    };
                    pmtu.probes.push(PathMtuProbeRecord {
                        sequence: usize::from(probe.sequence),
                        mtu: probe.mtu,
                        payload_bytes: probe.payload_bytes,
                        attempts: probe.attempts,
                        address: probe.address,
                        rtt_ms: probe.rtt.map(|rtt| rtt.as_secs_f64() * 1000.),
                        outcome: outcome.into(),
                        reported_mtu,
                        error,
                    });
                }
            }
            progress(report);
        };
        #[cfg(unix)]
        let result = traceroute::path_mtu_with_socket_setup(
            destination,
            options,
            |socket| configure_socket(socket, destination, exit),
            on_event,
        )
        .await;
        #[cfg(not(unix))]
        let result = traceroute::path_mtu(destination, options, on_event).await;
        match result {
            Ok(summary) => {
                let pmtu = report.path_mtu.as_mut().unwrap();
                pmtu.current_mtu = None;
                pmtu.mtu = summary.mtu;
                pmtu.payload_bytes = summary.payload_bytes;
                pmtu.reported_mtu = summary.reported_mtu;
                pmtu.limiting_router = summary.limiting_router;
                let (outcome, limit) = match summary.reason {
                    PathMtuStopReason::Found { limit } => (
                        "found",
                        Some(match limit {
                            PathMtuLimit::ReachedMax => "reachedMax",
                            PathMtuLimit::RouterTooBig => "routerTooBig",
                            PathMtuLimit::LocalInterface => "localInterface",
                            PathMtuLimit::Blackhole => "blackhole",
                        }),
                    ),
                    PathMtuStopReason::BelowMinimum => ("belowMinimum", None),
                    PathMtuStopReason::NoResponse => ("noResponse", None),
                    PathMtuStopReason::Deadline => ("deadline", None),
                    PathMtuStopReason::ProbeLimit => ("probeLimit", None),
                    PathMtuStopReason::Unreachable { .. } => ("unreachable", None),
                    PathMtuStopReason::TimeExceeded => ("timeExceeded", None),
                    PathMtuStopReason::ParameterProblem { .. } => ("parameterProblem", None),
                    PathMtuStopReason::NetworkError { .. } => ("networkError", None),
                };
                pmtu.limit = limit.map(str::to_owned);
                pmtu.outcome = Some(outcome.into());
                report.trace_outcome = Some(outcome.into());
            }
            Err(error) => {
                if let Some(pmtu) = report.path_mtu.as_mut() {
                    pmtu.current_mtu = None;
                    pmtu.outcome = Some("executionFailed".into());
                }
                fail(report, &error);
            }
        }
        return;
    }
    if params.tool == Tool::Ping {
        let options = traceroute::PingOptions {
            attempts: params.attempts as u8,
            timeout: Duration::from_millis(params.timeout_ms),
        };
        let mut started = tokio::time::Instant::now();
        let on_event = |event| {
            match event {
                traceroute::PingEvent::Sending => {
                    started = tokio::time::Instant::now();
                    let ping = report.ping.as_mut().unwrap();
                    ping.sent += 1;
                    ping.pending += 1;
                    report.stage = "pinging".into();
                }
                traceroute::PingEvent::Result(probe) => {
                    let mut sample = Sample::new(probe.sequence as usize);
                    sample.elapsed_ms = probe.rtt.map_or_else(
                        || started.elapsed().as_secs_f64() * 1000.,
                        |rtt| rtt.as_secs_f64() * 1000.,
                    );
                    let error = match probe.status {
                        ProbeStatus::Reply(ReplyKind::EchoReply) => None,
                        ProbeStatus::Timeout | ProbeStatus::Deadline => {
                            Some(("timeout", "No response".to_owned()))
                        }
                        ProbeStatus::Reply(kind) => Some(("icmpReply", describe_reply_kind(kind))),
                    };
                    if let Some((kind, message)) = error {
                        sample.error_kind = Some(kind.into());
                        sample.error = Some(message);
                    }
                    report.samples.push(sample);
                    report.ping.as_mut().unwrap().update(&report.samples);
                    report.stage = "waiting".into();
                }
            }
            progress(report);
        };
        #[cfg(unix)]
        let result = traceroute::ping_with_socket_setup(
            destination,
            options,
            |socket| configure_socket(socket, destination, exit),
            on_event,
        )
        .await;
        #[cfg(not(unix))]
        let result = traceroute::ping(destination, options, on_event).await;
        if let Err(error) = result {
            fail(report, &error);
        }
        return;
    }
    let on_hop = |hop: &traceroute::Hop| {
        let incoming = convert(hop);
        if let Some(previous) = report
            .hops
            .iter_mut()
            .find(|previous| previous.ttl == incoming.ttl)
        {
            *previous = incoming;
        } else {
            report.hops.push(incoming);
        }
        progress(report);
    };
    #[cfg(unix)]
    let result = traceroute::trace_with_socket_setup(
        destination,
        options,
        |socket| configure_socket(socket, destination, exit),
        on_hop,
    )
    .await;
    #[cfg(not(unix))]
    let result = traceroute::trace(destination, options, on_hop).await;
    match result {
        Ok(summary) => {
            report.trace_outcome = Some(
                match summary.reason {
                    StopReason::Reached => "reached",
                    StopReason::HopLimit => "notReached",
                    StopReason::Deadline => "deadline",
                    StopReason::Unreachable { .. } => "unreachable",
                    StopReason::PacketTooBig { .. } => "packetTooBig",
                    StopReason::ParameterProblem { .. } => "parameterProblem",
                    StopReason::NetworkError { .. } => "networkError",
                }
                .into(),
            )
        }
        Err(error) => fail(report, &error),
    }
}

#[cfg(unix)]
fn socket2_ref(socket: &socket2::Socket) -> socket2::SockRef<'_> {
    socket2::SockRef::from(socket)
}
