//! Native ICMP Echo reusing platform sockets and reply validation without spawning external tools.
use crate::{IcmpSocket, Options, Probe, ProbeKey, ProbeStatus};
use std::{io, net::IpAddr, time::Duration};
use tokio::time::Instant;

#[derive(Clone, Debug)]
pub struct PingOptions {
    pub attempts: u8,
    pub timeout: Duration,
}
impl Default for PingOptions {
    fn default() -> Self {
        Self {
            attempts: 10,
            timeout: Duration::from_secs(2),
        }
    }
}
impl PingOptions {
    fn validate(&self, destination: IpAddr) -> io::Result<()> {
        Options::default().validate(destination)?;
        if !(1..=10).contains(&self.attempts)
            || !(Duration::from_millis(200)..=Duration::from_secs(10)).contains(&self.timeout)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid ping limits",
            ));
        }
        Ok(())
    }
}
pub enum PingEvent {
    Sending,
    Result(Probe),
}

pub async fn ping(
    destination: IpAddr,
    options: PingOptions,
    on_event: impl FnMut(PingEvent),
) -> io::Result<()> {
    options.validate(destination)?;
    #[cfg(unix)]
    let socket = IcmpSocket::open(destination, |_| Ok(()))?;
    #[cfg(windows)]
    let socket = IcmpSocket::open();
    #[cfg(any(unix, windows))]
    {
        ping_inner(destination, options, socket, on_event).await
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = on_event;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native ICMP ping unavailable",
        ))
    }
}

#[cfg(unix)]
pub async fn ping_with_socket_setup(
    destination: IpAddr,
    options: PingOptions,
    configure: impl FnOnce(&socket2::Socket) -> io::Result<()>,
    on_event: impl FnMut(PingEvent),
) -> io::Result<()> {
    options.validate(destination)?;
    let socket = IcmpSocket::open(destination, configure)?;
    ping_inner(destination, options, socket, on_event).await
}

#[cfg(any(unix, windows))]
async fn ping_inner(
    destination: IpAddr,
    options: PingOptions,
    socket: IcmpSocket,
    mut on_event: impl FnMut(PingEvent),
) -> io::Result<()> {
    let mut random = [0; 12];
    getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
    let nonce = random[4..].try_into().expect("fixed nonce");
    let first_sequence = u16::from_be_bytes([random[2], random[3]]);
    socket.set_hop_limit(destination, 64)?;
    for index in 0..options.attempts {
        if index > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let key = ProbeKey {
            destination,
            #[cfg(unix)]
            identifier: u16::from_be_bytes([random[0], random[1]]),
            sequence: first_sequence.wrapping_add(index as u16),
            nonce,
            payload_len: 8,
        };
        on_event(PingEvent::Sending);
        let deadline = Instant::now() + options.timeout;
        let result = tokio::time::timeout_at(deadline, socket.probe(&key, deadline)).await;
        let probe = match result {
            Ok(Ok(Some(reply))) => Probe {
                sequence: index as u16 + 1,
                address: reply.address,
                rtt: Some(reply.rtt),
                status: ProbeStatus::Reply(reply.kind),
            },
            Ok(Err(error)) => return Err(error),
            Ok(Ok(None)) | Err(_) => Probe {
                sequence: index as u16 + 1,
                address: None,
                rtt: None,
                status: ProbeStatus::Timeout,
            },
        };
        on_event(PingEvent::Result(probe));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn rejects_invalid_ping_without_sending() {
        for options in [
            PingOptions {
                attempts: 0,
                ..Default::default()
            },
            PingOptions {
                attempts: 11,
                ..Default::default()
            },
            PingOptions {
                timeout: Duration::ZERO,
                ..Default::default()
            },
        ] {
            assert_eq!(
                ping("127.0.0.1".parse().unwrap(), options, |_| panic!(
                    "must not send"
                ))
                .await
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
    #[tokio::test]
    #[ignore = "requires local ICMP privileges"]
    async fn loopback_ipv4_and_ipv6() {
        for ip in ["127.0.0.1", "::1"] {
            let mut sent = 0;
            let mut replies = 0;
            ping(
                ip.parse().unwrap(),
                PingOptions {
                    attempts: 2,
                    ..Default::default()
                },
                |event| match event {
                    PingEvent::Sending => sent += 1,
                    PingEvent::Result(probe) => {
                        assert_eq!(
                            probe.status,
                            ProbeStatus::Reply(crate::ReplyKind::EchoReply)
                        );
                        assert_eq!(probe.address, Some(ip.parse().unwrap()));
                        replies += 1;
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!((sent, replies), (2, 2));
        }
    }
}
