//! Runtime selection of `sendmsg_x`/`recvmsg_x` batching. A separate test binary, since the switch
//! is process-wide and applies to sockets created afterwards.
#![cfg(target_vendor = "apple")]

use std::{
    io::{self, IoSliceMut},
    net::{Ipv4Addr, UdpSocket},
    time::{Duration, Instant},
};

use quinn_udp::{BATCH_SIZE, EcnCodepoint, RecvMeta, Transmit, UdpSocketState};

fn pair() -> (UdpSocket, UdpSocketState, UdpSocket, UdpSocketState) {
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let sender_state = UdpSocketState::new((&sender).into()).unwrap();
    let receiver_state = UdpSocketState::new((&receiver).into()).unwrap();
    (sender, sender_state, receiver, receiver_state)
}

/// Sends `contents` split at `segment_size` and returns the datagrams received with their ECN
fn exchange(segment_size: usize, contents: &[u8]) -> (usize, Vec<(Vec<u8>, Option<EcnCodepoint>)>) {
    let (sender, sender_state, receiver, receiver_state) = pair();
    let transmit = Transmit {
        destination: receiver.local_addr().unwrap(),
        ecn: Some(EcnCodepoint::Ect0),
        contents,
        segment_size: Some(segment_size),
        src_ip: None,
    };
    let mut sent = 0;
    while sent < contents.len() {
        let suffix = Transmit {
            contents: &contents[sent..],
            ..transmit.clone()
        };
        sent += sender_state.try_send((&sender).into(), &suffix).unwrap();
    }

    let expected = contents.len().div_ceil(segment_size);
    let mut storage = vec![[0u8; 64]; BATCH_SIZE];
    let mut received = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while received.len() < expected {
        let mut bufs: Vec<IoSliceMut> = storage.iter_mut().map(|b| IoSliceMut::new(b)).collect();
        let mut meta = vec![RecvMeta::default(); BATCH_SIZE];
        match receiver_state.recv((&receiver).into(), &mut bufs, &mut meta) {
            Ok(n) => {
                for (meta, buf) in meta.iter().zip(&bufs).take(n) {
                    assert_eq!(meta.addr, sender.local_addr().unwrap());
                    received.push((buf[..meta.len].to_vec(), meta.ecn));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "datagrams missing");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("{e}"),
        }
    }
    (sender_state.max_gso_segments(), received)
}

#[test]
fn switch_selects_path_for_new_sockets() {
    let batched = cfg!(feature = "fast-apple-datapath");

    quinn_udp::set_apple_batch(false);
    let (segments, received) = exchange(8, b"single");
    assert_eq!(segments, 1);
    assert_eq!(received, [(b"single".to_vec(), Some(EcnCodepoint::Ect0))]);
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let override_state = UdpSocketState::new_with_apple_batch((&socket).into(), Some(true)).unwrap();
    assert_eq!(
        override_state.max_gso_segments(),
        if batched { BATCH_SIZE } else { 1 },
    );
    let (_, default_state, _, _) = pair();
    assert_eq!(default_state.max_gso_segments(), 1);

    quinn_udp::set_apple_batch(true);
    let override_state = UdpSocketState::new_with_apple_batch((&socket).into(), Some(false)).unwrap();
    assert_eq!(override_state.max_gso_segments(), 1);
    if !batched {
        let (segments, _) = exchange(8, b"single");
        assert_eq!(segments, 1);
        return;
    }
    let (segments, received) = exchange(3, b"aaabbbcc");
    assert_eq!(segments, BATCH_SIZE);
    let ect0 = Some(EcnCodepoint::Ect0);
    assert_eq!(
        received,
        [
            (b"aaa".to_vec(), ect0),
            (b"bbb".to_vec(), ect0),
            (b"cc".to_vec(), ect0)
        ]
    );
}
