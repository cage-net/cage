use super::*;
use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex},
};

fn bind() -> io::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}
fn address_attr(kind: u16, address: SocketAddr, id: wire::Transaction) -> Vec<u8> {
    let mut value = vec![0, if address.is_ipv4() { 1 } else { 2 }];
    let xor = kind == 0x0020;
    let port = address.port() ^ if xor { (wire::COOKIE >> 16) as u16 } else { 0 };
    value.extend_from_slice(&port.to_be_bytes());
    let bytes = match address.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    for (byte, mask) in bytes
        .into_iter()
        .zip(wire::COOKIE.to_be_bytes().into_iter().chain(id))
    {
        value.push(byte ^ if xor { mask } else { 0 });
    }
    let mut attr = Vec::from(kind.to_be_bytes());
    attr.extend_from_slice(&(value.len() as u16).to_be_bytes());
    attr.extend(value);
    attr
}
fn reply(
    id: wire::Transaction,
    mapped: SocketAddr,
    origin: SocketAddr,
    other: Option<SocketAddr>,
) -> Vec<u8> {
    let mut body = address_attr(0x0020, mapped, id);
    body.extend(address_attr(0x802b, origin, id));
    if let Some(other) = other {
        body.extend(address_attr(0x802c, other, id));
    }
    let mut packet = wire::request(id, None);
    packet[0..2].copy_from_slice(&0x0101_u16.to_be_bytes());
    packet[2..4].copy_from_slice(&(body.len() as u16).to_be_bytes());
    packet.extend(body);
    packet
}

#[test]
fn parses_rfc5769_ipv4_and_ipv6_vectors() {
    // RFC 5769 sections 2.2 and 2.3. Integrity/fingerprint verification is not
    // required for this unauthenticated usage; address decoding is independent.
    let decode = |hex: &str| {
        hex.split_whitespace()
            .map(|h| u8::from_str_radix(h, 16).unwrap())
            .collect::<Vec<_>>()
    };
    let header = "01 01 00 3c 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae";
    let body = "80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
        00 20 00 08 00 01 a1 47 e1 12 a6 43
        00 08 00 14 2b 91 f5 99 fd 9e 90 c3 8c 74 89 f9 2a f9 ba 53 f0 6b e7 d7
        80 28 00 04 c0 7d 4c 96";
    let packet = decode(&format!("{header} {body}"));
    let id = packet[8..20].try_into().unwrap();
    assert_eq!(
        wire::response(&packet, id).unwrap().unwrap().mapped,
        Some("192.0.2.1:32853".parse().unwrap())
    );
    let packet = decode(
        "01 01 00 48 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
        80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
        00 20 00 14 00 02 a1 47 01 13 a9 fa a5 d3 f1 79 bc 25 f4 b5 be d2 b9 d9
        00 08 00 14 a3 82 95 4e 4b e6 7b f1 17 84 c9 7c 82 92 c2 75 bf e3 ed 41
        80 28 00 04 c8 fb 0b 4c",
    );
    assert_eq!(
        wire::response(&packet, id).unwrap().unwrap().mapped,
        Some(
            "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
                .parse()
                .unwrap()
        )
    );
}

#[test]
fn rejects_truncation_duplicate_addresses_bad_families_and_wrong_transactions() {
    let id = [3; 12];
    let addr = "192.0.2.1:3478".parse().unwrap();
    let packet = reply(id, addr, addr, None);
    assert!(wire::response(&packet, [4; 12]).unwrap().is_none());
    for length in 20..packet.len() {
        assert!(wire::response(&packet[..length], id).is_err());
    }
    let mut duplicate = packet.clone();
    duplicate.extend(address_attr(0x0020, addr, id));
    let length = (duplicate.len() - 20) as u16;
    duplicate[2..4].copy_from_slice(&length.to_be_bytes());
    assert!(wire::response(&duplicate, id).is_err());
    let mut bad_family = packet.clone();
    bad_family[25] = 2;
    assert!(wire::response(&bad_family, id).is_err());
    let mut bad_origin = packet;
    bad_origin[0] = 0;
    assert!(wire::response(&bad_origin, id).is_err());
}

#[derive(Clone, Copy)]
struct Simulation {
    mapping: Option<Behavior>,
    filtering: Behavior,
    omit_other: bool,
    invalid_other: bool,
    ignore_change: bool,
    broken_change: bool,
}
impl Default for Simulation {
    fn default() -> Self {
        Self {
            mapping: Some(Behavior::EndpointIndependent),
            filtering: Behavior::EndpointIndependent,
            omit_other: false,
            invalid_other: false,
            ignore_change: false,
            broken_change: false,
        }
    }
}
type Visits = Arc<Mutex<Vec<(SocketAddr, usize, u32)>>>;
struct Server {
    address: SocketAddr,
    simulation: Simulation,
    visits: Visits,
}
struct SimulatedSocket {
    simulation: Simulation,
    visits: Visits,
    contacts: Mutex<HashSet<usize>>,
    incoming: Mutex<VecDeque<(Vec<u8>, SocketAddr)>>,
}
const CLIENT: &str = "127.0.0.1:50000";
fn endpoint(index: usize) -> SocketAddr {
    SocketAddr::from((
        [127, 0, 0, 1 + (index / 2) as u8],
        3478 + (index % 2) as u16,
    ))
}
impl Datagram for SimulatedSocket {
    async fn send_to(&self, packet: &[u8], target: SocketAddr) -> io::Result<usize> {
        let index = (0..4).find(|i| endpoint(*i) == target).unwrap();
        let client = CLIENT.parse().unwrap();
        let id: wire::Transaction = packet[8..20].try_into().unwrap();
        let flags = if packet.len() == 28 {
            u32::from_be_bytes(packet[24..28].try_into().unwrap())
        } else {
            0
        };
        self.visits.lock().unwrap().push((client, index, flags));
        let simulation = self.simulation;
        let response_index = if simulation.ignore_change {
            index
        } else {
            index ^ (if flags & 4 != 0 { 2 } else { 0 }) ^ (if flags & 2 != 0 { 1 } else { 0 })
        };
        let permitted = {
            let mut visited = self.contacts.lock().unwrap();
            visited.insert(index);
            match simulation.filtering {
                Behavior::EndpointIndependent => true,
                Behavior::AddressDependent => visited.iter().any(|i| i / 2 == response_index / 2),
                Behavior::AddressAndPortDependent => visited.contains(&response_index),
            }
        };
        if !permitted || (simulation.broken_change && flags != 0) {
            return Ok(packet.len());
        }
        let mapped = simulation.mapping.map_or(client, |behavior| {
            let offset = match behavior {
                Behavior::EndpointIndependent => 0,
                Behavior::AddressDependent => index / 2,
                Behavior::AddressAndPortDependent => index,
            };
            SocketAddr::from(([203, 0, 113, 1], 40000 + offset as u16))
        });
        let origin = endpoint(response_index);
        let other = (!simulation.omit_other)
            .then(|| endpoint(index ^ if simulation.invalid_other { 1 } else { 3 }));
        let mut incoming = self.incoming.lock().unwrap();
        incoming.push_back((reply([0; 12], mapped, origin, other), origin));
        incoming.push_back((reply(id, mapped, origin, other), origin));
        Ok(packet.len())
    }
    async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let received = self.incoming.lock().unwrap().pop_front();
        if let Some((packet, source)) = received {
            buffer[..packet.len()].copy_from_slice(&packet);
            Ok((packet.len(), source))
        } else {
            std::future::pending().await
        }
    }
}
impl Server {
    async fn new(simulation: Simulation) -> Self {
        Self {
            address: endpoint(0),
            simulation,
            visits: Arc::default(),
        }
    }
    async fn run(&self, mode: Mode) -> Report {
        let mut report = Report::new(self.address);
        report.local_address = Some(CLIENT.parse().unwrap());
        discover(
            self.socket(),
            Options {
                mode,
                timeout: Duration::from_millis(200),
                attempts: 2,
            },
            report,
            |_| {},
        )
        .await
    }
    fn socket(&self) -> SimulatedSocket {
        SimulatedSocket {
            simulation: self.simulation,
            visits: self.visits.clone(),
            contacts: Mutex::default(),
            incoming: Mutex::default(),
        }
    }
}

#[tokio::test]
async fn discovers_all_mapping_and_filtering_combinations_without_contaminating_filtering() {
    for mapping in [
        Behavior::EndpointIndependent,
        Behavior::AddressDependent,
        Behavior::AddressAndPortDependent,
    ] {
        for filtering in [
            Behavior::EndpointIndependent,
            Behavior::AddressDependent,
            Behavior::AddressAndPortDependent,
        ] {
            let server = Server::new(Simulation {
                mapping: Some(mapping),
                filtering,
                ..Default::default()
            })
            .await;
            let report = server.run(Mode::Nat).await;
            assert_eq!(report.support, Support::Supported, "{report:?}");
            assert_eq!(report.mapping, Some(mapping));
            assert_eq!(report.filtering, Some(filtering));
            assert_eq!(report.nat_type, Some(classify(mapping, filtering, true)));
            let visits = server.visits.lock().unwrap();
            let client = visits[0].0;
            assert!(
                visits.iter().all(|v| v.0 == client),
                "discovery must preserve source port"
            );
            let first_alternate = visits.iter().position(|v| v.1 != 0).unwrap();
            assert!(visits[..first_alternate].iter().any(|v| v.2 == 6));
            assert!(visits[..first_alternate].iter().any(|v| v.2 == 2));
        }
    }
}

#[tokio::test]
async fn binding_works_without_discovery_extensions_and_no_nat_is_not_full_cone() {
    let server = Server::new(Simulation {
        omit_other: true,
        ..Default::default()
    })
    .await;
    let basic = server.run(Mode::Binding).await;
    assert_eq!(basic.probes.len(), 2);
    assert!(basic.probes.iter().all(|p| p.outcome == Outcome::Success));
    assert_eq!(basic.support, Support::NotTested);
    let nat = server.run(Mode::Nat).await;
    assert_eq!(nat.support, Support::Unsupported);
    assert_eq!(nat.issue, Some(Issue::MissingOtherAddress));
    assert!(nat.mapped_address.is_some());
    assert!(nat.nat_type.is_none());
    let server = Server::new(Simulation {
        mapping: None,
        ..Default::default()
    })
    .await;
    assert_eq!(server.run(Mode::Nat).await.nat_type, Some(NatType::NoNat));
}

#[tokio::test]
async fn bad_alternates_ignored_changes_and_timeouts_never_become_nat_types() {
    for simulation in [
        Simulation {
            invalid_other: true,
            ..Default::default()
        },
        Simulation {
            ignore_change: true,
            ..Default::default()
        },
        Simulation {
            broken_change: true,
            ..Default::default()
        },
    ] {
        let server = Server::new(simulation).await;
        let report = server.run(Mode::Nat).await;
        assert!(report.nat_type.is_none(), "{report:?}");
        if simulation.broken_change {
            assert_eq!(report.support, Support::Inconclusive);
            assert_eq!(report.mapping, Some(Behavior::EndpointIndependent));
            assert_eq!(report.filtering, None);
        } else {
            assert_eq!(report.support, Support::Unsupported);
        }
    }
    assert!(!usable_other(
        "8.8.8.8:3478".parse().unwrap(),
        "10.1.1.1:3479".parse().unwrap()
    ));
}

#[tokio::test]
async fn timeout_retransmits_within_budget_and_cancellation_keeps_partial_progress() {
    let silent = bind().unwrap();
    let mut snapshots = Vec::new();
    let options = Options {
        mode: Mode::Nat,
        timeout: Duration::from_millis(200),
        attempts: 1,
    };
    let report = run(silent.local_addr().unwrap(), options, bind, |r| {
        snapshots.push(r.clone())
    })
    .await;
    assert_eq!(report.probes[0].outcome, Outcome::Timeout);
    assert_eq!(report.probes[0].transmissions, 3);
    assert_eq!(report.issue, Some(Issue::BindingFailed));
    let server = Server::new(Simulation {
        broken_change: true,
        ..Default::default()
    })
    .await;
    let mut last = None;
    let result = tokio::time::timeout(
        Duration::from_millis(50),
        discover(server.socket(), options, Report::new(server.address), |r| {
            last = Some(r.clone())
        }),
    )
    .await;
    assert!(result.is_err());
    assert!(last.unwrap().mapped_address.is_some());
}
