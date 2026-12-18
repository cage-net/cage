use std::{net::SocketAddr, time::Duration};

use weft::{
    packet::{Control, Segment, TcpPacket},
    table::{ConnectionId, Error, Limits, TcpTable},
    tcp::{Config, State},
};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}
fn config() -> Config {
    Config {
        timestamps: false,
        window_scaling: false,
        ..Config::default()
    }
}
fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn connect(table: &mut TcpTable, port: u16) -> ConnectionId {
    connect_with_sack(table, port, false)
}

fn connect_with_sack(table: &mut TcpTable, port: u16, sack: bool) -> ConnectionId {
    let local = SocketAddr::new(addr("192.0.2.1:1").ip(), port);
    let remote = addr("192.0.2.2:443");
    let id = table.connect(ms(0), local, remote, 100).unwrap();
    let syn = loop {
        if let Some(packet) = table.poll_transmit(ms(0)).unwrap() {
            break packet;
        }
    };
    assert_eq!(syn.source, local);
    let synack = TcpPacket {
        source: remote,
        destination: local,
        segment: Segment {
            sequence: 500,
            acknowledgement: Some(101),
            control: Control::Syn,
            window: 65535,
            max_segment_size: Some(1200),
            sack_permitted: sack,
            ..Segment::default()
        },
    };
    assert_eq!(table.receive(ms(0), &synack, 0).unwrap(), Some(id));
    while table.poll_transmit(ms(0)).unwrap().is_some() {}
    assert_eq!(table.get(id).unwrap().state(), State::Established);
    id
}

fn acknowledge(packet: &TcpPacket) -> TcpPacket {
    TcpPacket {
        source: packet.destination,
        destination: packet.source,
        segment: Segment {
            sequence: 501,
            acknowledgement: Some(
                packet
                    .segment
                    .sequence
                    .wrapping_add(packet.segment.payload.len() as u32),
            ),
            window: 65535,
            ..Segment::default()
        },
    }
}

#[test]
fn global_metadata_credits_resume_waiters_in_fifo_order_without_busy_polling() {
    let mut table = TcpTable::new(
        config(),
        Limits {
            transmission_records: 1,
            ..Limits::default()
        },
    );
    let ids = [
        connect(&mut table, 40000),
        connect(&mut table, 40001),
        connect(&mut table, 40002),
    ];
    for id in ids {
        table.write(id, b"data").unwrap();
    }
    let mut packet = table.poll_transmit(ms(1)).unwrap().unwrap();
    assert_eq!(packet.source.port(), 40000);
    assert!(table.poll_transmit(ms(1)).unwrap().is_none());
    assert_eq!(table.diagnostics().transmission_records, 1);
    assert_eq!(table.diagnostics().metadata_waiters, 2);
    let polls = table.diagnostics().socket_polls;
    assert!(table.poll_transmit(ms(1)).unwrap().is_none());
    assert_eq!(table.diagnostics().socket_polls, polls);
    for (index, port) in [40001, 40002].into_iter().enumerate() {
        table
            .receive(ms(2 + index as u64), &acknowledge(&packet), 0)
            .unwrap();
        packet = table.poll_transmit(ms(2 + index as u64)).unwrap().unwrap();
        assert_eq!(packet.source.port(), port);
        assert!(table.diagnostics().transmission_records <= 1);
    }
    table.receive(ms(5), &acknowledge(&packet), 0).unwrap();
    assert_eq!(table.diagnostics().transmission_records, 0);
    assert_eq!(table.diagnostics().metadata_waiters, 0);
}

#[test]
fn sack_split_pressure_keeps_quota_and_retains_data_for_rto() {
    let mut table = TcpTable::new(
        config(),
        Limits {
            transmission_records: 4,
            ..Limits::default()
        },
    );
    let id = connect_with_sack(&mut table, 40000, true);
    table.write(id, &[7; 2400]).unwrap();
    // Distinct transmit timestamps prevent RACK from coalescing the two segments.
    let first = table.poll_transmit(ms(1)).unwrap().unwrap();
    let _second = table.poll_transmit(ms(2)).unwrap().unwrap();
    assert_eq!(table.diagnostics().transmission_records, 4);
    let mut ack = acknowledge(&first);
    ack.segment.acknowledgement = Some(first.segment.sequence);
    ack.segment.sacks = [
        Some((first.segment.sequence + 10, first.segment.sequence + 20)),
        None,
        None,
    ];
    table.receive(ms(2), &ack, 0).unwrap();
    assert_eq!(table.diagnostics().transmission_records, 3);
    assert_eq!(table.get(id).unwrap().buffered_send(), 2400);
    let repair = table.poll_transmit(ms(1001)).unwrap().unwrap();
    assert_eq!(repair.segment.sequence, first.segment.sequence);
    assert_eq!(table.recovery_statistics().rto, 1);
    assert!(table.diagnostics().transmission_records <= 4);
}

#[test]
fn reset_or_timeout_reclaims_owned_connection_metadata_and_waiters() {
    for reset in [false, true] {
        let mut table = TcpTable::new(
            config(),
            Limits {
                transmission_records: 1,
                ..Limits::default()
            },
        );
        let active = connect(&mut table, 40000);
        let blocked = connect(&mut table, 40001);
        table.write(active, b"active").unwrap();
        table.write(blocked, b"blocked").unwrap();
        let packet = table.poll_transmit(ms(1)).unwrap().unwrap();
        assert!(table.poll_transmit(ms(1)).unwrap().is_none());
        assert_eq!(table.diagnostics().metadata_waiters, 1);
        if reset {
            let mut rst = acknowledge(&packet);
            rst.segment.control = Control::Rst;
            rst.segment.acknowledgement = None;
            table.receive(ms(2), &rst, 0).unwrap();
            assert_eq!(table.get(active).unwrap().state(), State::Closed);
            assert_eq!(table.get(active).unwrap().buffered_send(), 0);
            assert_eq!(table.diagnostics().transmission_records, 0);
            assert_eq!(table.diagnostics().metadata_waiters, 0);
            assert_eq!(
                table.poll_transmit(ms(2)).unwrap().unwrap().source.port(),
                40001
            );
        } else {
            table.expire_connections(ms(400_000)).unwrap();
            assert_eq!(table.diagnostics().transmission_records, 0);
            assert_eq!(table.diagnostics().metadata_waiters, 0);
            assert_eq!(table.diagnostics().buffered_bytes, 0);
            assert_eq!(table.get(blocked).unwrap().state(), State::Closed);
        }
    }
}

#[test]
fn retired_connections_keep_recovery_statistics_without_counting_twice() {
    let mut table = TcpTable::new(config(), Limits::default());
    let id = connect(&mut table, 40000);
    table.write(id, b"lost").unwrap();
    let _lost = table.poll_transmit(ms(1)).unwrap().unwrap();
    let repair = table.poll_transmit(ms(1001)).unwrap().unwrap();
    assert_eq!(repair.segment.payload.as_ref(), b"lost");
    let before = table.recovery_statistics();
    assert_eq!(before.rto, 1);
    assert_eq!(before.retransmitted_bytes, 4);
    table.release(id).unwrap();
    table.expire_connections(ms(400_000)).unwrap();
    while table.poll_transmit(ms(400_000)).unwrap().is_some() {}
    assert_eq!(table.diagnostics().connections, 0);
    assert_eq!(table.recovery_statistics(), before);
    assert_eq!(table.recovery_statistics(), before);
}

#[test]
fn ten_thousand_idle_connections_are_not_polled_for_one_active_flow() {
    let limits = Limits {
        connections: 10001,
        half_open: 10001,
        ..Limits::default()
    };
    let mut table = TcpTable::new(config(), limits);
    let mut first = None;
    for port in 10000..20000 {
        let id = connect(&mut table, port);
        first.get_or_insert(id);
    }
    assert_eq!(table.diagnostics().connections, 10000);
    assert_eq!(table.diagnostics().half_open, 0);
    assert_eq!(table.diagnostics().timers, 10000);
    let before = table.diagnostics().socket_polls;
    let first = first.unwrap();
    table.write(first, b"active").unwrap();
    let packet = table.poll_transmit(ms(1)).unwrap().unwrap();
    assert_eq!(packet.segment.payload.as_ref(), b"active");
    assert!(table.poll_transmit(ms(1)).unwrap().is_none());
    assert_eq!(table.diagnostics().socket_polls - before, 2);
    assert_eq!(table.diagnostics().timers, 10000);
}

#[test]
fn readiness_changes_and_timer_indexes_are_bounded() {
    let mut table = TcpTable::new(config(), Limits::default());
    let id = connect(&mut table, 40000);
    while table.take_changed().is_some() {}
    for _ in 0..1000 {
        table.write(id, b"x").unwrap();
    }
    assert_eq!(table.diagnostics().ready, 1);
    assert_eq!(table.diagnostics().timers, 1);
    assert_eq!(table.take_changed(), None);
    let packet = table.poll_transmit(ms(1)).unwrap().unwrap();
    // Emitting data does not change waiter-observable state; ACK freeing send buffer notifies once.
    assert_eq!(table.take_changed(), None);
    table.receive(ms(2), &acknowledge(&packet), 0).unwrap();
    assert_eq!(table.take_changed(), Some(id));
    assert_eq!(table.take_changed(), None);
    assert_eq!(table.diagnostics().timers, 1);
    for _ in 0..1000 {
        table.write(id, b"x").unwrap();
    }
    table.release(id).unwrap();
    // Shutdown is driven by the table; dropping the handle must not immediately discard queued data.
    assert_eq!(table.get(id).unwrap().buffered_send(), 1000);
}

fn syn(source: &str) -> TcpPacket {
    TcpPacket {
        source: addr(source),
        destination: addr("192.0.2.2:443"),
        segment: Segment {
            sequence: 100,
            control: Control::Syn,
            window: 4096,
            ..Segment::default()
        },
    }
}

#[test]
fn passive_accept_is_after_handshake_and_half_open_limit_is_independent() {
    let mut table = TcpTable::new(
        config(),
        Limits {
            connections: 10,
            half_open: 2,
            ..Limits::default()
        },
    );
    table.listen(addr("0.0.0.0:443"));
    let one = syn("192.0.2.1:40000");
    let two = syn("192.0.2.1:40001");
    let third = syn("192.0.2.1:40002");
    let id = table.receive(ms(0), &one, 500).unwrap().unwrap();
    table.receive(ms(0), &two, 600).unwrap();
    assert_eq!(table.accept(), None);
    assert_eq!(table.receive(ms(0), &third, 700), Ok(None));
    assert_eq!(table.diagnostics().half_open, 2);
    while table.poll_transmit(ms(0)).unwrap().is_some() {}
    let mut ack = one;
    ack.segment.control = Control::None;
    ack.segment.sequence = 101;
    ack.segment.acknowledgement = Some(501);
    table.receive(ms(10), &ack, 0).unwrap();
    assert_eq!(table.accept(), Some(id));
    assert_eq!(table.accept(), None);
    assert_eq!(table.diagnostics().half_open, 1);
    assert!(table.receive(ms(10), &third, 700).unwrap().is_some());
}

#[test]
fn cancelled_handshakes_and_stale_ids_leave_no_queued_metadata() {
    let mut table = TcpTable::new(
        config(),
        Limits {
            connections: 1,
            half_open: 1,
            ..Limits::default()
        },
    );
    let mut old_id = None;
    for _ in 0..1000 {
        let id = table
            .connect(ms(0), addr("192.0.2.1:40000"), addr("192.0.2.2:443"), 100)
            .unwrap();
        assert_ne!(Some(id), old_id);
        old_id = Some(id);
        table.release(id).unwrap();
        assert!(matches!(table.get(id), Err(Error::InvalidConnection)));
        while table.poll_transmit(ms(0)).unwrap().is_some() {}
        assert!(matches!(table.get(id), Err(Error::InvalidConnection)));
        let diagnostics = table.diagnostics();
        assert_eq!(
            (
                diagnostics.connections,
                diagnostics.half_open,
                diagnostics.ready,
                diagnostics.timers
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(table.take_changed(), None);
    }
}

#[test]
fn half_open_timers_expire_without_external_packets() {
    let mut table = TcpTable::new(config(), Limits::default());
    table.set_transparent(true);
    table.receive(ms(0), &syn("192.0.2.1:40000"), 500).unwrap();
    table.poll_transmit(ms(0)).unwrap().unwrap();
    assert_eq!(table.deadline(), Some(ms(0))); // One more ready check remains after the first packet.
    assert!(table.poll_transmit(ms(0)).unwrap().is_none());
    assert_eq!(table.deadline(), Some(ms(1000)));
    assert!(table.poll_transmit(ms(15000)).unwrap().is_none());
    assert_eq!(table.diagnostics().connections, 0);
    assert_eq!(table.deadline(), None);
}

#[test]
fn duplicate_tuple_and_clock_errors_preserve_existing_connection() {
    let mut table = TcpTable::new(config(), Limits::default());
    let id = connect(&mut table, 40000);
    assert_eq!(
        table.connect(ms(0), addr("192.0.2.1:40000"), addr("192.0.2.2:443"), 123),
        Err(Error::AddressInUse)
    );
    table.poll_transmit(ms(10)).unwrap();
    assert_eq!(table.poll_transmit(ms(9)), Err(Error::ClockWentBackwards));
    assert_eq!(table.get(id).unwrap().state(), State::Established);
}

#[test]
fn ready_connections_are_serviced_round_robin() {
    let mut table = TcpTable::new(config(), Limits::default());
    let one = connect(&mut table, 40000);
    let two = connect(&mut table, 40001);
    table.write(one, &[1; 4096]).unwrap();
    table.write(two, &[2; 4096]).unwrap();
    let first = table.poll_transmit(ms(10)).unwrap().unwrap();
    let second = table.poll_transmit(ms(10)).unwrap().unwrap();
    let third = table.poll_transmit(ms(10)).unwrap().unwrap();
    assert_eq!(
        (
            first.source.port(),
            second.source.port(),
            third.source.port()
        ),
        (40000, 40001, 40000)
    );
}

#[test]
fn accept_and_reset_queue_limits_are_enforced_without_leaking_children() {
    let mut table = TcpTable::new(
        config(),
        Limits {
            accept_queue: 1,
            reset_queue: 2,
            ..Limits::default()
        },
    );
    table.listen(addr("192.0.2.2:443"));
    let one = syn("192.0.2.1:40000");
    let two = syn("192.0.2.1:40001");
    let id = table.receive(ms(0), &one, 500).unwrap().unwrap();
    let rejected = table.receive(ms(0), &two, 600).unwrap().unwrap();
    while table.poll_transmit(ms(0)).unwrap().is_some() {}
    for (mut packet, ack) in [(one, 501), (two, 601)] {
        packet.segment.control = Control::None;
        packet.segment.sequence += 1;
        packet.segment.acknowledgement = Some(ack);
        table.receive(ms(10), &packet, 0).unwrap();
    }
    let mut resets = 0;
    while let Some(packet) = table.poll_transmit(ms(10)).unwrap() {
        assert_eq!(packet.segment.control, Control::Rst);
        resets += 1;
    }
    assert_eq!(resets, 1);
    assert!(matches!(table.get(rejected), Err(Error::InvalidConnection)));
    assert_eq!(table.accept(), Some(id));
    assert_eq!(table.diagnostics().connections, 1);
    assert_eq!(table.diagnostics().half_open, 0);
    for _ in 0..1000 {
        let mut packet = syn("192.0.2.5:40000");
        packet.destination.set_port(80);
        assert_eq!(table.receive(ms(10), &packet, 0), Ok(None));
    }
    let mut count = 0;
    while table.poll_transmit(ms(10)).unwrap().is_some() {
        count += 1;
    }
    assert_eq!(count, 2);
}

#[test]
fn global_budget_drops_unbuffered_payload_but_processes_ack_and_does_not_consume_fin() {
    let mut table = TcpTable::new(
        config(),
        Limits {
            buffer_bytes: 8,
            ..Limits::default()
        },
    );
    let id = connect(&mut table, 40000);
    assert_eq!(table.write(id, b"123456789"), Ok(8));
    assert_eq!(table.write(id, b"blocked"), Err(Error::BufferLimit));
    assert_eq!(table.diagnostics().buffered_bytes, 8);
    table.poll_transmit(ms(1)).unwrap().unwrap();
    let reply = TcpPacket {
        source: addr("192.0.2.2:443"),
        destination: addr("192.0.2.1:40000"),
        segment: Segment {
            sequence: 501,
            acknowledgement: Some(109),
            control: Control::Fin,
            window: 65535,
            payload: b"response".to_vec().into(),
            ..Segment::default()
        },
    };
    table.receive(ms(2), &reply, 0).unwrap();
    assert_eq!(table.get(id).unwrap().state(), State::Established);
    assert_eq!(table.get(id).unwrap().readable_len(), 0);
    assert_eq!(table.diagnostics().buffered_bytes, 0);
    let ack = table.poll_transmit(ms(2)).unwrap().unwrap();
    assert_eq!(ack.segment.acknowledgement, Some(501));
    table.receive(ms(3), &reply, 0).unwrap();
    assert_eq!(table.get(id).unwrap().state(), State::CloseWait);
    assert_eq!(table.diagnostics().buffered_bytes, 8);
    let mut actual = [0; 8];
    assert_eq!(table.read(id, &mut actual), Ok(8));
    assert_eq!(&actual, b"response");
    assert_eq!(table.diagnostics().buffered_bytes, 0);
}
