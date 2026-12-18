mod support;
use outbound::{Exit, Outbound, Target};
use socks5::Client as Socks5;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

#[tokio::test]
async fn socks5_chain_relays_tcp_and_udp_through_each_hop() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_target = Target {
            host: "127.0.0.1".into(),
            port: tcp.local_addr().unwrap().port(),
        };
        tokio::spawn(async move {
            let (mut io, _) = tcp.accept().await.unwrap();
            let (mut r, mut w) = io.split();
            tokio::io::copy(&mut r, &mut w).await.unwrap();
        });
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_target = Target {
            host: "127.0.0.1".into(),
            port: udp.local_addr().unwrap().port(),
        };
        tokio::spawn(async move {
            let mut buf = [0; 100];
            let (len, source) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&buf[..len], source).await.unwrap();
        });
        let (a, a_seen) = support::proxy().await;
        let (b, b_seen) = support::proxy().await;
        let chain = Socks5::with_dialer(b.clone(), Some(Arc::new(Socks5::new(a))));
        let mut tcp = chain
            .connect_tcp(&tcp_target, Exit::default())
            .await
            .unwrap();
        tcp.write_all(b"tcp").await.unwrap();
        let mut reply = [0; 3];
        tcp.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"tcp");
        assert_eq!(a_seen.lock().unwrap()[0], b);
        assert_eq!(b_seen.lock().unwrap()[0], tcp_target);
        let udp = chain.udp_session(Exit::default()).await.unwrap();
        udp.send_to(&udp_target, b"udp").await.unwrap();
        assert_eq!(
            udp.recv_from().await.unwrap(),
            (udp_target.clone(), b"udp".to_vec())
        );
        assert!(a_seen.lock().unwrap().len() >= 3);
        assert!(b_seen.lock().unwrap().contains(&udp_target));
    })
    .await
    .unwrap();
}

struct Unavailable;
impl Outbound for Unavailable {
    fn connect_tcp<'a>(&'a self, _target: &'a Target, _exit: Exit) -> outbound::Connecting<'a> {
        Box::pin(async { Err(outbound::Error::Unsupported) })
    }
}

#[tokio::test]
async fn failed_dialer_does_not_connect_directly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = Socks5::with_dialer(
        Target {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        },
        Some(Arc::new(Unavailable)),
    );
    let destination = Target {
        host: "example.com".into(),
        port: 443,
    };
    assert!(matches!(
        proxy.connect_tcp(&destination, Exit::default()).await,
        Err(outbound::Error::Unsupported)
    ));
    assert!(matches!(
        proxy.udp_session(Exit::default()).await,
        Err(outbound::Error::Unsupported)
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}
