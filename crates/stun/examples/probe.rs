//! cargo run -p stun --example probe -- stun.miwifi.com 3478 nat
use std::{io, net::SocketAddr};
use tokio::net::UdpSocket;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let host = args.next().unwrap_or_else(|| stun::DEFAULT_SERVER.into());
    let port: u16 = args
        .next()
        .map(|p| p.parse())
        .transpose()?
        .unwrap_or(stun::DEFAULT_PORT);
    let mode = if args.next().as_deref() == Some("nat") {
        stun::Mode::Nat
    } else {
        stun::Mode::Binding
    };
    let server = tokio::net::lookup_host((host.as_str(), port))
        .await?
        .find(|a| a.is_ipv4())
        .ok_or("no IPv4 server address")?;
    let bind = || -> io::Result<UdpSocket> {
        let socket = std::net::UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0)))?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket)
    };
    let report = stun::run(
        server,
        stun::Options {
            mode,
            ..Default::default()
        },
        bind,
        |_| {},
    )
    .await;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
