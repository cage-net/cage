//! The UDP flow's route and egress qdisc, in the listener's network namespace.
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use futures_util::TryStreamExt;
use rtnetlink::packet_route::{
    AddressFamily,
    route::{RouteAttribute, RouteMessage},
    tc::{TcAttribute, TcHandle, TcMessage},
};

pub(super) async fn probe(local: Option<IpAddr>, port: u16, peer: SocketAddr) -> bool {
    static CHECKS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let Some(local) = local else { return false };
    let Ok(_permit) = CHECKS.try_acquire() else {
        return false;
    };
    tokio::time::timeout(Duration::from_secs(1), route_uses_fq(local, port, peer))
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

async fn route_uses_fq(local: IpAddr, port: u16, peer: SocketAddr) -> Option<bool> {
    let (connection, handle, _) = rtnetlink::new_connection().ok()?;
    tokio::spawn(connection);
    let source = local.to_canonical();
    let destination = peer.ip().to_canonical();
    let (family, bits) = match (source, destination) {
        (IpAddr::V4(_), IpAddr::V4(_)) => (AddressFamily::Inet, 32),
        (IpAddr::V6(_), IpAddr::V6(_)) => (AddressFamily::Inet6, 128),
        _ => return None,
    };
    let mut flow = RouteMessage::default();
    flow.header.address_family = family;
    flow.header.source_prefix_length = bits;
    flow.header.destination_prefix_length = bits;
    flow.attributes.extend([
        RouteAttribute::Source(source.into()),
        RouteAttribute::Destination(destination.into()),
        RouteAttribute::IpProto(17), // UDP
        RouteAttribute::Sport(port),
        RouteAttribute::Dport(peer.port()),
    ]);
    if let SocketAddr::V6(address) = peer {
        if address.scope_id() != 0 {
            flow.attributes
                .push(RouteAttribute::Oif(address.scope_id()));
        }
    }
    let route = handle.route().get(flow).execute().try_next().await.ok()??;
    let device = route.attributes.iter().find_map(|attr| match attr {
        RouteAttribute::Oif(index) => i32::try_from(*index).ok(),
        _ => None,
    })?;
    let mut qdiscs = handle.qdisc().get().index(device).execute();
    while let Some(qdisc) = qdiscs.try_next().await.ok()? {
        if qdisc.header.index == device && qdisc.header.parent == TcHandle::ROOT {
            return Some(is_fq(&qdisc));
        }
    }
    None
}

fn is_fq(qdisc: &TcMessage) -> bool {
    qdisc
        .attributes
        .iter()
        .any(|attr| matches!(attr, TcAttribute::Kind(kind) if kind == "fq"))
}
