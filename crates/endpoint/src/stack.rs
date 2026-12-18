//! Configuration adapter between tunnels and the custom userspace stack. Connections, buffering, retransmission, and async driving are handled by weft.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::sync::mpsc;

use weft::packet_pool::PacketPool;
pub use weft::runtime::{TcpStream, UdpSocket};

pub struct StackConfig {
    pub mtu: usize,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub buffers: Buffers,
    pub packet_pool_capacity: usize,
}

/// Logical upper bound on TCP buffers; actual memory is allocated on demand with traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Buffers {
    pub tcp_receive: usize,
    pub tcp_send: usize,
}

impl Default for Buffers {
    fn default() -> Self {
        Self {
            tcp_receive: 1 << 20,
            tcp_send: 256 << 10,
        }
    }
}

pub struct PacketIo {
    pub incoming: mpsc::Sender<Vec<u8>>,
    pub outgoing: mpsc::Receiver<Vec<u8>>,
    pub pool: Option<PacketPool>,
}

/// Tunnel decapsulation borrows the outer buffer; copy into owned storage before handing off to Weft across tasks.
pub(super) fn copy_packet(data: &[u8], pool: Option<&PacketPool>) -> Vec<u8> {
    pool.map_or_else(|| data.to_vec(), |pool| pool.copy_from_slice(data))
}

#[derive(Clone)]
pub struct Stack(weft::runtime::Stack);

impl Stack {
    pub fn new(config: StackConfig) -> io::Result<(Self, PacketIo)> {
        let tcp = weft::tcp::Config {
            mtu: config.mtu,
            receive_capacity: config.buffers.tcp_receive,
            send_capacity: config.buffers.tcp_send,
            congestion: weft::tcp::Congestion::Cubic,
            ..Default::default()
        };
        let config = weft::runtime::Config {
            tcp,
            ipv4: config.ipv4,
            ipv6: config.ipv6,
            packet_pool_capacity: config.packet_pool_capacity,
            ..Default::default()
        };
        let (stack, io) = weft::runtime::Stack::new(config)?;
        let pool = stack.packet_pool();
        Ok((
            Self(stack),
            PacketIo {
                incoming: io.incoming,
                outgoing: io.outgoing,
                pool,
            },
        ))
    }

    pub async fn connect(&self, remote: SocketAddr) -> io::Result<TcpStream> {
        self.0.connect(remote).await
    }
    pub fn bind_udp(&self) -> io::Result<UdpSocket> {
        self.0.udp_socket()
    }
    pub fn mtu(&self) -> usize {
        self.0.mtu()
    }
    pub fn wake(&self) {
        self.0.wake();
    }
}
