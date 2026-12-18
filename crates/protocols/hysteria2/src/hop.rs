//! Port hopping: periodically switches to a new local socket and targets a different server port.
//!
//! The connection always presents a fixed apparent address to Quinn; each hop swaps in a new socket
//! via `Endpoint::rebind_abstract`, prompting Quinn to rotate the connection ID and probe the path.
//! The previous socket stays open until the new one receives its first packet, continuing to deliver
//! in-flight packets. The server observes this as a connection migration.
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(30);
pub const MIN_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hop {
    /// Server ports used for hopping; at least two are required.
    pub ports: Vec<u16>,
    pub interval: Duration,
}

/// Parses official port-set syntax such as `20000-50000` or `443,8443,20000-30000`, returning sorted, deduplicated ports.
pub fn parse_ports(text: &str) -> Result<Vec<u16>, String> {
    let invalid = || format!("Invalid port specification: {text}");
    let port = |part: &str| match part.trim().parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(invalid()),
    };
    let mut ports = Vec::new();
    for part in text.split(',') {
        match part.split_once('-') {
            Some((start, end)) => {
                let (start, end) = (port(start)?, port(end)?);
                if start > end {
                    return Err(invalid());
                }
                ports.extend(start..=end);
            }
            None => ports.push(port(part)?),
        }
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// Picks a random port, avoiding `current` when more than one port is available.
pub(crate) fn pick(ports: &[u16], current: Option<u16>) -> u16 {
    loop {
        let mut bytes = [0; 4];
        getrandom::fill(&mut bytes).expect("system RNG unavailable");
        let port = ports[u32::from_ne_bytes(bytes) as usize % ports.len()];
        if ports.len() == 1 || Some(port) != current {
            return port;
        }
    }
}

/// Exposes `apparent` to Quinn while sending to and receiving from `real`.
#[derive(Debug)]
pub(crate) struct Mapped {
    pub inner: Arc<dyn AsyncUdpSocket>,
    pub apparent: SocketAddr,
    pub real: SocketAddr,
}

impl AsyncUdpSocket for Mapped {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<usize> {
        if transmit.destination != self.apparent {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.inner.try_send(&Transmit {
            destination: self.real,
            ..transmit.clone()
        })
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for meta in &mut meta[..count] {
            if meta.addr == self.real {
                meta.addr = self.apparent;
            }
        }
        Poll::Ready(Ok(count))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::parse_ports;

    #[test]
    fn parses_official_port_lists() {
        assert_eq!(parse_ports("443").unwrap(), [443]);
        assert_eq!(
            parse_ports("8443, 443,20000-20002,20001").unwrap(),
            [443, 8443, 20000, 20001, 20002]
        );
        assert_eq!(parse_ports("1-65535").unwrap().len(), 65535);
        for invalid in [
            "",
            "0",
            "443,",
            "20002-20000",
            "1-2-3",
            "65536",
            "a-b",
            "443;8443",
        ] {
            assert!(parse_ports(invalid).is_err(), "{invalid}");
        }
    }
}
