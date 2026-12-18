//! Full connections over raw IP packets: independent bidirectional loss, reordering, handshake retries, real windows, and half-close.
//! Never injects window or receive progress into the sender; all feedback travels back over the lossy link.

use std::{collections::BTreeMap, time::Duration};

use weft::{
    packet,
    tcp::{Config, Congestion, Connection, Error, State},
};

struct Link {
    queued: BTreeMap<(u64, u64), (bool, Vec<u8>)>,
    random: u32,
    serial: u64,
    dropped: usize,
    loss: u32,
    latency: u64,
}

impl Link {
    fn send(&mut self, now: u64, to_client: bool, packet: &packet::TcpPacket) {
        self.serial += 1;
        self.random = self.random.wrapping_mul(1664525).wrapping_add(1013904223);
        if self.random % 100 < self.loss {
            self.dropped += 1;
            return;
        }
        let wire = packet::encode_tcp(packet, 1280).unwrap();
        let at = now + self.latency + u64::from((self.random >> 16) % 40);
        self.queued.insert((at, self.serial), (to_client, wire));
    }
}

fn exercise(loss: u32, latency: u64, congestion: Congestion, v6: bool) {
    let (local, remote) = if v6 {
        ("[2001:db8::1]:40000", "[2001:db8::2]:443")
    } else {
        ("192.0.2.1:40000", "192.0.2.2:443")
    };
    let config = Config {
        receive_capacity: 8192,
        send_capacity: 16384,
        congestion,
        connect_timeout: Duration::from_secs(30),
        time_wait: Duration::from_millis(200),
        ..Config::default()
    };
    let mut client = Connection::connect(
        local.parse().unwrap(),
        remote.parse().unwrap(),
        config.clone(),
        Duration::ZERO,
        u32::MAX - 150,
    )
    .unwrap();
    let mut server: Option<Connection> = None;
    let request: Vec<u8> = (0..131072).map(|i| (i * 31 + i / 137) as u8).collect();
    let response: Vec<u8> = request.iter().rev().map(|b| b ^ 0xa5).collect();
    let mut link = Link {
        queued: BTreeMap::new(),
        random: 0x17b8_230a,
        serial: 0,
        dropped: 0,
        loss,
        latency,
    };
    let mut client_written = 0;
    let mut server_written = 0;
    let mut server_read = Vec::new();
    let mut client_read = Vec::new();
    let mut client_sent_fin = false;
    let mut server_sent_fin = false;
    for tick in 0..120000_u64 {
        let now = tick * 5;
        let clock = Duration::from_millis(now);
        while link
            .queued
            .first_key_value()
            .is_some_and(|((at, _), _)| *at <= now)
        {
            let (_, (to_client, bytes)) = link.queued.pop_first().unwrap();
            let incoming = packet::decode_tcp(&bytes).unwrap();
            if to_client {
                client.receive(clock, &incoming).unwrap();
            } else if let Some(server) = &mut server {
                server.receive(clock, &incoming).unwrap();
            } else {
                server = Some(
                    Connection::accept(config.clone(), clock, u32::MAX - 500, &incoming).unwrap(),
                );
            }
        }
        assert_eq!(
            client.error(),
            None,
            "client at {now}, loss={loss}, written={client_written}, read={}, dropped={}",
            client_read.len(),
            link.dropped
        );
        if client.state() == State::Established && !client_sent_fin {
            if client_written < request.len() {
                match client.write(&request[client_written..]) {
                    Ok(n) => client_written += n,
                    Err(Error::WouldBlock) => (),
                    Err(e) => panic!("{e:?}"),
                }
            }
            if client_written == request.len() {
                client.shutdown().unwrap();
                client_sent_fin = true;
            }
        }
        if let Some(server) = &mut server {
            assert_eq!(server.error(), None, "server at {now}");
            if tick % 4 == 0 {
                let mut bytes = [0; 2048];
                if let Ok(n) = server.read(&mut bytes) {
                    server_read.extend_from_slice(&bytes[..n]);
                }
                if let Ok(n) = client.read(&mut bytes) {
                    client_read.extend_from_slice(&bytes[..n]);
                }
            }
            // Passive peer transmits in reverse only after receiving half-close, so simultaneous bidirectional traffic cannot mask state bugs.
            if server.receive_finished() && server.state() == State::CloseWait && !server_sent_fin {
                if server_written < response.len() {
                    match server.write(&response[server_written..]) {
                        Ok(n) => server_written += n,
                        Err(Error::WouldBlock) => (),
                        Err(e) => panic!("{e:?}"),
                    }
                }
                if server_written == response.len() {
                    server.shutdown().unwrap();
                    server_sent_fin = true;
                }
            }
            for _ in 0..32 {
                if let Some(packet) = server.poll_transmit(clock).unwrap() {
                    link.send(now, true, &packet);
                } else {
                    break;
                }
            }
        }
        for _ in 0..32 {
            if let Some(packet) = client.poll_transmit(clock).unwrap() {
                link.send(now, false, &packet);
            } else {
                break;
            }
        }
        if client.state() == State::Closed
            && server.as_ref().is_some_and(|s| s.state() == State::Closed)
            && client_read.len() == response.len()
            && server_read.len() == request.len()
        {
            assert_eq!(client_read, response);
            assert_eq!(server_read, request);
            if loss > 0 {
                assert!(link.dropped > 0);
            }
            assert!(link.serial < 30000, "packet amplification: {}", link.serial);
            return;
        }
    }
    panic!(
        "stalled loss={loss}, client={:?}, server={:?}, written={client_written}/{server_written}, read={}/{}, packets={}",
        client.state(),
        server.as_ref().map(Connection::state),
        client_read.len(),
        server_read.len(),
        link.serial
    );
}

#[test]
fn tcp_reno_reorder_and_real_window_backpressure() {
    exercise(0, 50, Congestion::Reno, false);
}

#[test]
fn tcp_reno_bidirectional_loss_and_high_rtt() {
    exercise(5, 150, Congestion::Reno, true);
}

#[test]
fn tcp_under_congestion_controlled_tunnel_recovers_heavy_loss() {
    exercise(12, 50, Congestion::None, false);
}
