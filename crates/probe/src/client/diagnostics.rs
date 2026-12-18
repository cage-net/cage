use super::{Client, Session, error};
use crate::{
    Diagnostics, Options, PathDirection, PathMtuReport, Report, RouteReport, RouteSelection,
    UdpDirection, UdpMeasurement, routes, udp,
    wire::{Command, Direction, UdpCipher},
};
use outbound::{Datagrams, Target};
use std::{io, net::IpAddr, time::Duration};
use tokio::time::{Instant, timeout};

const UDP_GRACE: Duration = Duration::from_secs(1);
const PMTU_SIZES: &[u16] = &[256, 512, 1200, 1232, 1350, 1400, 1452, 1472];

pub(super) async fn collect_diagnostics(
    client: &Client,
    udp_port: u16,
    report: &Report,
    options: Options,
) -> Diagnostics {
    let selection = options.route_selection();
    let rounds = options.mtr_rounds.unwrap_or(1);
    let mut result = Diagnostics {
        vantage: options.vantage,
        period: options.period,
        steady_tcp: options.steady_tcp,
        ..Diagnostics::default()
    };
    let sizes = if options.path_mtu && options.udp_sizes.is_empty() {
        PMTU_SIZES
    } else {
        &options.udp_sizes
    };
    if !options.udp_rates_mbps.is_empty() || !sizes.is_empty() {
        let target = Target {
            host: client.config.endpoint.host.clone(),
            port: udp_port,
        };
        let datagrams = bind_measurement(client, &target).await;
        for (train, is_size) in options
            .udp_rates_mbps
            .into_iter()
            .map(|rate| (udp::Train::rate(rate), false))
            .chain(sizes.iter().map(|&size| (udp::Train::size(size), true)))
        {
            let measured = match &datagrams {
                Ok(datagrams) => measure(client, &**datagrams, &target, train).await,
                Err(error) => failed_measurement(train, error),
            };
            if is_size {
                result.udp_sizes.push(measured);
            } else {
                result.udp_rates.push(measured);
            }
        }
    }

    let destination = client
        .config
        .endpoint
        .host
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical());
    let observed = report.observed_peer.as_ref().and_then(|ip| ip.parse().ok());
    let forward = async {
        if matches!(selection, RouteSelection::Forward | RouteSelection::Both) {
            Some(forward_route(client, destination, rounds).await)
        } else {
            None
        }
    };
    let reverse = async {
        if matches!(selection, RouteSelection::Reverse | RouteSelection::Both) {
            Some(reverse_route(client, observed, rounds).await)
        } else {
            None
        }
    };
    let (forward, reverse) = tokio::join!(forward, reverse);
    result.routes.extend(forward);
    result.routes.extend(reverse);

    if options.path_mtu && client.config.path == "direct" {
        let forward = async {
            match destination {
                Some(ip) => routes::path_mtu(ip, PathDirection::Forward).await,
                None => routes::mtu_unavailable(
                    PathDirection::Forward,
                    None,
                    "native ICMP PMTU requires an IP target",
                ),
            }
        };
        let (forward, reverse) = tokio::join!(forward, reverse_mtu(client, observed));
        result.path_mtu.extend([forward, reverse]);
    }
    result
}

async fn forward_route(client: &Client, target: Option<IpAddr>, rounds: u8) -> RouteReport {
    if client.config.path != "direct" {
        return routes::route_unavailable(
            PathDirection::Forward,
            target,
            rounds,
            "hop-by-hop ICMP probing is not supported over a proxy outbound",
        );
    }
    match target {
        Some(ip) => routes::trace(ip, PathDirection::Forward, rounds).await,
        None => routes::route_unavailable(
            PathDirection::Forward,
            None,
            rounds,
            "native ICMP traceroute requires an IP target",
        ),
    }
}

async fn reverse_route(client: &Client, target: Option<IpAddr>, rounds: u8) -> RouteReport {
    let result = async {
        let mut control = client.connect().await?;
        client
            .exchange(&mut control, Command::ReverseRoute { rounds })
            .await?
            .route
            .ok_or_else(|| error("server did not return reverse route"))
    }
    .await;
    result.unwrap_or_else(|cause| {
        routes::route_unavailable(PathDirection::Reverse, target, rounds, cause)
    })
}

async fn reverse_mtu(client: &Client, target: Option<IpAddr>) -> PathMtuReport {
    let result = async {
        let mut control = client.connect().await?;
        client
            .exchange(&mut control, Command::ReverseMtu)
            .await?
            .path_mtu
            .ok_or_else(|| error("server did not return reverse PMTU"))
    }
    .await;
    result.unwrap_or_else(|cause| routes::mtu_unavailable(PathDirection::Reverse, target, cause))
}

async fn bind_measurement(client: &Client, target: &Target) -> io::Result<Box<dyn Datagrams>> {
    let session = client
        .session
        .as_ref()
        .ok_or_else(|| error("missing probe session"))?;
    timeout(Duration::from_secs(5), async {
        let datagrams = client
            .config
            .outbound
            .udp_session(client.config.exit)
            .await
            .map_err(error)?;
        let challenge = handshake(
            session,
            &*datagrams,
            target,
            udp::REGISTER,
            0,
            udp::CHALLENGE,
        )
        .await?;
        handshake(
            session,
            &*datagrams,
            target,
            udp::CONFIRM,
            challenge,
            udp::CONFIRMED,
        )
        .await?;
        Ok(datagrams)
    })
    .await
    .map_err(|_| error("UDP measurement session setup timeout"))?
}

async fn handshake(
    session: &Session,
    datagrams: &dyn Datagrams,
    target: &Target,
    kind: u8,
    sequence: u32,
    expected: u8,
) -> io::Result<u32> {
    for _ in 0..3 {
        let bytes = session.udp_cipher.seal_sized(
            &session.udp_mask_key,
            &session.sid,
            Direction::ClientToServer,
            kind,
            sequence,
            udp::MIN_PACKET_BYTES,
        )?;
        datagrams.send_to(target, &bytes).await?;
        let received = timeout(Duration::from_millis(600), async {
            loop {
                if let Some((reply, seq)) =
                    receive(session, datagrams, target, udp::MIN_PACKET_BYTES).await?
                    && reply == expected
                    && (expected != udp::CONFIRMED || seq == sequence)
                {
                    return Ok::<_, io::Error>(seq);
                }
            }
        })
        .await;
        if let Ok(result) = received {
            return result;
        }
    }
    Err(error("server did not confirm UDP measurement address"))
}

async fn receive(
    session: &Session,
    datagrams: &dyn Datagrams,
    target: &Target,
    packet_bytes: usize,
) -> io::Result<Option<(u8, u32)>> {
    let (source, bytes) = datagrams.recv_from().await?;
    if source.port == target.port
        && bytes.len() == packet_bytes
        && UdpCipher::peek_sid(&session.udp_mask_key, &bytes) == Some(session.sid)
    {
        return Ok(session.udp_cipher.open(Direction::ServerToClient, &bytes));
    }
    Ok(None)
}

fn failed_measurement(train: udp::Train, cause: impl ToString) -> UdpMeasurement {
    let failed = UdpDirection {
        error: Some(cause.to_string()),
        ..UdpDirection::default()
    };
    UdpMeasurement {
        packet_bytes: train.packet_bytes,
        requested_mbps: train.requested_mbps(),
        upload: failed.clone(),
        download: failed,
    }
}

async fn measure(
    client: &Client,
    datagrams: &dyn Datagrams,
    target: &Target,
    train: udp::Train,
) -> UdpMeasurement {
    let Some(session) = &client.session else {
        return failed_measurement(train, "missing probe session");
    };
    let prepared = async {
        let mut control = client.connect().await?;
        let reply = client
            .exchange(&mut control, Command::UdpPrepare { train })
            .await?;
        let stage = reply
            .udp_stage
            .ok_or_else(|| error("server did not return UDP measurement stage ID"))?;
        Ok::<_, io::Error>((control, stage))
    }
    .await;
    let (mut control, stage) = match prepared {
        Ok(value) => value,
        Err(error) => return failed_measurement(train, error),
    };
    let packet_bytes = usize::from(train.packet_bytes);
    let mut sent = udp::send(train, |index| {
        let packet = session.udp_cipher.seal_sized(
            &session.udp_mask_key,
            &session.sid,
            Direction::ClientToServer,
            udp::MEASURE_UP,
            udp::sequence(stage, index),
            packet_bytes,
        );
        async move { datagrams.send_to(target, &packet?).await }
    })
    .await;
    tokio::time::sleep(UDP_GRACE).await;
    let stats = client
        .exchange(&mut control, Command::UdpMeasureStats { stage })
        .await
        .and_then(|reply| {
            reply
                .udp_received
                .ok_or_else(|| error("server did not return UDP uplink samples"))
        });
    let upload = match stats {
        Ok(samples) => udp::summarize(train.packet_bytes, sent, Some(&samples)),
        Err(error) => {
            sent.error = Some(match sent.error {
                Some(previous) => format!("{previous}; {error}"),
                None => error.to_string(),
            });
            udp::summarize(train.packet_bytes, sent, None)
        }
    };
    // A separate control connection lets downlink measurement still run if uplink stats fail.
    let (finished, mut done) = tokio::sync::oneshot::channel();
    let download = async {
        let result = async {
            let mut control = client.connect().await?;
            client
                .exchange(&mut control, Command::UdpMeasureDown { stage })
                .await?
                .udp_sent
                .ok_or_else(|| error("server did not return UDP downlink statistics"))
        }
        .await;
        let _ = finished.send(());
        result
    };
    let mut receiver = udp::Receiver::default();
    let receive = async {
        let mut collect = async || -> io::Result<()> {
            loop {
                if let Some((udp::MEASURE_DOWN, sequence)) =
                    receive(session, datagrams, target, packet_bytes).await?
                {
                    let (id, index) = udp::split_sequence(sequence);
                    if id == stage {
                        receiver.record(index, train.count);
                    }
                }
            }
        };
        let stopped_at = tokio::select! {
            _ = &mut done => Instant::now(),
            outcome = collect() => return outcome,
        };
        match tokio::time::timeout_at(stopped_at + UDP_GRACE, collect()).await {
            Ok(result) => result,
            Err(_) => Ok(()),
        }
    };
    let (sent, received) = tokio::join!(download, receive);
    let download = match sent {
        Ok(mut sent) => {
            if let Err(error) = received {
                sent.error.get_or_insert_with(|| error.to_string());
            }
            udp::summarize(train.packet_bytes, sent, Some(&receiver.capture))
        }
        Err(error) => UdpDirection {
            error: Some(error.to_string()),
            ..UdpDirection::default()
        },
    };
    UdpMeasurement {
        packet_bytes: train.packet_bytes,
        requested_mbps: train.requested_mbps(),
        upload,
        download,
    }
}
