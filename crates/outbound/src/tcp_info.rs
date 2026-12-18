//! Cross-platform kernel TCP transport quality sampling (SRTT and uplink retransmit counts).
//! Calls `getsockopt`/`WSAIoctl` only once at connection establishment and close, keeping the data path free of extra syscalls.
use crate::BoxStream;
use observation::quality::{PathReporter, current_reporter};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

#[derive(Debug, Clone, Copy, Default)]
pub struct TcpTransportInfo {
    pub rtt: Option<Duration>,
    pub sent_packets: u64,
    pub retransmitted_packets: u64,
    pub delivery_rate_bytes_per_sec: Option<u64>,
    pub approximate_packets: bool,
    pub delivery_rate_app_limited: Option<bool>,
}

#[cfg(target_vendor = "apple")]
#[repr(C)]
#[derive(Default)]
struct AppleTcpConnectionInfo {
    tcpi_state: u8,
    tcpi_snd_wscale: u8,
    tcpi_rcv_wscale: u8,
    __pad1: u8,
    tcpi_options: u32,
    tcpi_flags: u32,
    tcpi_rto: u32,
    tcpi_maxseg: u32,
    tcpi_snd_ssthresh: u32,
    tcpi_snd_cwnd: u32,
    tcpi_snd_wnd: u32,
    tcpi_snd_sbbytes: u32,
    tcpi_rcv_wnd: u32,
    tcpi_rttcur: u32,
    tcpi_srtt: u32,
    tcpi_rttvar: u32,
    tcpi_tfo_bits: u32,
    tcpi_txpackets: u64,
    tcpi_txbytes: u64,
    tcpi_txretransmitbytes: u64,
    tcpi_rxpackets: u64,
    tcpi_rxbytes: u64,
    tcpi_rxoutoforderbytes: u64,
    tcpi_txretransmitpackets: u64,
}

#[cfg(target_vendor = "apple")]
pub fn tcp_transport_info(stream: &TcpStream) -> Option<TcpTransportInfo> {
    use std::os::fd::AsRawFd;

    const TCP_CONNECTION_INFO: libc::c_int = 0x106;

    let mut info = AppleTcpConnectionInfo::default();
    let mut len = std::mem::size_of::<AppleTcpConnectionInfo>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_CONNECTION_INFO,
            (&raw mut info).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let rtt_ms = if info.tcpi_srtt > 0 {
        info.tcpi_srtt
    } else {
        info.tcpi_rttcur
    };
    Some(TcpTransportInfo {
        rtt: (rtt_ms > 0).then(|| Duration::from_millis(u64::from(rtt_ms))),
        sent_packets: info.tcpi_txpackets,
        retransmitted_packets: info.tcpi_txretransmitpackets,
        ..Default::default()
    })
}

#[cfg(target_os = "linux")]
use libc::tcp_info as KernelTcpInfo;

// Android's libc bindings omit tcp_info. Use the prefix of <linux/tcp.h>
// through the last field needed on Android.
#[cfg(target_os = "android")]
#[repr(C)]
struct KernelTcpInfo {
    before_rtt: [u8; 68],
    tcpi_rtt: u32,
    before_total_retrans: [u32; 7],
    tcpi_total_retrans: u32,
    pacing_and_byte_counters: [u64; 4],
    tcpi_segs_out: u32,
    before_data_segs_out: [u32; 4],
    tcpi_data_segs_out: u32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn tcp_transport_info(stream: &TcpStream) -> Option<TcpTransportInfo> {
    use std::os::fd::AsRawFd;

    // Keep the UAPI byte containing bitfields in an initialized byte array.
    // libc represents that byte as padding rather than a Rust member.
    let mut raw = [0u8; std::mem::size_of::<KernelTcpInfo>()];
    let mut len = raw.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            raw.as_mut_ptr().cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let len = len as usize;
    let data_segs = len >= std::mem::offset_of!(KernelTcpInfo, tcpi_data_segs_out) + 4;
    if len < std::mem::offset_of!(KernelTcpInfo, tcpi_segs_out) + 4 {
        return None;
    }
    let info = unsafe { raw.as_ptr().cast::<KernelTcpInfo>().read_unaligned() };
    let sent = if data_segs {
        u64::from(info.tcpi_data_segs_out)
    } else {
        u64::from(info.tcpi_segs_out)
    };
    #[cfg(target_os = "linux")]
    let delivery = (len >= std::mem::offset_of!(KernelTcpInfo, tcpi_delivery_rate) + 8
        && info.tcpi_delivery_rate > 0)
        .then_some(info.tcpi_delivery_rate);
    #[cfg(not(target_os = "linux"))]
    let delivery = None;

    // The Linux UAPI app-limited bit follows the window-scale byte. Its
    // position is known here only on little-endian Linux.
    #[cfg(all(target_os = "linux", target_endian = "little"))]
    let delivery_rate_app_limited =
        delivery.map(|_| raw[std::mem::offset_of!(KernelTcpInfo, tcpi_rto) - 1] & 1 != 0);
    #[cfg(not(all(target_os = "linux", target_endian = "little")))]
    let delivery_rate_app_limited = None;
    Some(TcpTransportInfo {
        rtt: (info.tcpi_rtt > 0).then(|| Duration::from_micros(u64::from(info.tcpi_rtt))),
        sent_packets: sent,
        retransmitted_packets: u64::from(info.tcpi_total_retrans),
        delivery_rate_bytes_per_sec: delivery,
        approximate_packets: !data_segs,
        delivery_rate_app_limited,
    })
}

#[cfg(target_os = "windows")]
pub fn tcp_transport_info(stream: &TcpStream) -> Option<TcpTransportInfo> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{SIO_TCP_INFO, SOCKET, TCP_INFO_v0, WSAIoctl};

    let mut version: u32 = 0;
    let mut info: TCP_INFO_v0 = unsafe { std::mem::zeroed() };
    let mut returned: u32 = 0;
    let rc = unsafe {
        WSAIoctl(
            stream.as_raw_socket() as SOCKET,
            SIO_TCP_INFO,
            (&raw mut version).cast(),
            std::mem::size_of::<u32>() as u32,
            (&raw mut info).cast(),
            std::mem::size_of::<TCP_INFO_v0>() as u32,
            &raw mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    if rc != 0 {
        return None;
    }
    let mss = u64::from(info.Mss.max(1));
    // TCP_INFO_v0 only exposes byte counters; estimate packet counts from MSS.
    let sent_packets = info.BytesOut.div_ceil(mss);
    let retransmitted_packets = u64::from(info.BytesRetrans).div_ceil(mss);
    Some(TcpTransportInfo {
        rtt: (info.RttUs > 0).then(|| Duration::from_micros(u64::from(info.RttUs))),
        sent_packets,
        retransmitted_packets,
        approximate_packets: true,
        ..Default::default()
    })
}

#[cfg(not(any(
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android",
    target_os = "windows"
)))]
pub fn tcp_transport_info(_stream: &TcpStream) -> Option<TcpTransportInfo> {
    None
}

/// Samples kernel uplink retransmit counters (including handshake SYN retransmits) once when the TCP stream is dropped, with zero extra syscalls on the read/write path.
pub struct ObservedTcpStream {
    inner: TcpStream,
    reporter: PathReporter,
}

impl ObservedTcpStream {
    pub fn new(inner: TcpStream, reporter: PathReporter) -> Self {
        Self { inner, reporter }
    }

    pub fn tcp(&self) -> &TcpStream {
        &self.inner
    }
}

impl Drop for ObservedTcpStream {
    fn drop(&mut self) {
        if let Some(info) = tcp_transport_info(&self.inner)
            && info.sent_packets > 0
        {
            self.reporter
                .record_loss(info.sent_packets, info.retransmitted_packets);
        }
    }
}

impl AsyncRead for ObservedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ObservedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Attaches close-time retransmit sampling if the current task has a quality reporter; otherwise boxes the stream as-is (e.g. for direct connections).
pub fn observe_tcp(stream: TcpStream) -> BoxStream {
    match current_reporter() {
        Some(reporter) => Box::new(ObservedTcpStream::new(stream, reporter)),
        None => Box::new(stream),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Exit, QualityIdentity, Target, dial_tcp};
    use observation::quality::{Collector, scope};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[cfg(target_vendor = "apple")]
    #[test]
    fn apple_tcp_connection_info_layout_matches_sdk() {
        assert_eq!(std::mem::size_of::<AppleTcpConnectionInfo>(), 112);
        assert_eq!(
            std::mem::offset_of!(AppleTcpConnectionInfo, tcpi_rttcur),
            40
        );
        assert_eq!(std::mem::offset_of!(AppleTcpConnectionInfo, tcpi_srtt), 44);
        assert_eq!(
            std::mem::offset_of!(AppleTcpConnectionInfo, tcpi_rttvar),
            48
        );
        assert_eq!(
            std::mem::offset_of!(AppleTcpConnectionInfo, tcpi_txpackets),
            56
        );
        assert_eq!(
            std::mem::offset_of!(AppleTcpConnectionInfo, tcpi_txbytes),
            64
        );
        assert_eq!(
            std::mem::offset_of!(AppleTcpConnectionInfo, tcpi_txretransmitbytes),
            72
        );
        assert_eq!(
            std::mem::offset_of!(AppleTcpConnectionInfo, tcpi_txretransmitpackets),
            104
        );
    }

    #[tokio::test]
    async fn loopback_tcp_transport_info_reads_kernel_counters() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(b"pong").await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[b'x'; 2048]).await.unwrap();
        let mut resp = [0u8; 4];
        client.read_exact(&mut resp).await.unwrap();
        let info = tcp_transport_info(&client).expect("current platform should support reading kernel TCP stats");
        assert!(info.sent_packets > 0);
        assert!(info.retransmitted_packets <= info.sent_packets);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dial_tcp_and_observe_tcp_report_rtt_and_packets_to_quality_collector() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 65_536];
            let mut total = 0;
            while total < 65_536 {
                let n = sock.read(&mut buf[total..]).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
            }
            let _ = sock.write_all(b"done").await;
        });

        let collector = Collector::default();
        let identity = QualityIdentity {
            id: "tcp-probe-test".into(),
            revision: "rev-1".into(),
            name: "test-node".into(),
            protocol: "vless".into(),
            core_version: "0.3.0".into(),
        };
        let tracker = collector.register(identity, "TCP").unwrap();
        let target = Target {
            host: addr.ip().to_string(),
            port: addr.port(),
        };

        scope(tracker.reporter(), async {
            let tcp = dial_tcp(&target, Exit::default()).await.unwrap();
            let mut stream = observe_tcp(tcp);
            stream.write_all(&vec![b'a'; 65_536]).await.unwrap();
            let mut resp = [0u8; 4];
            stream.read_exact(&mut resp).await.unwrap();
            drop(stream);
        })
        .await;

        tracker.close(&collector, "inst", 1, false, false, false);
        let sampled = collector.sample(1.0);
        let stats = &sampled[0].1;
        assert!(stats.node_rtt_hist.count >= 1);
        assert!(stats.node_rtt.mean_ms().is_some());
        assert!(stats.tx_packets > 0);
        assert!(stats.tx_retransmits <= stats.tx_packets);
        server.await.unwrap();
    }
}

/// Sample a TCP byte stream at a protocol boundary, including a buffered receive prefix.
pub fn tcp_stream_info(stream: &dyn crate::Stream) -> Option<TcpTransportInfo> {
    let any = stream as &dyn std::any::Any;
    if let Some(tcp) = any.downcast_ref::<TcpStream>() {
        return tcp_transport_info(tcp);
    }
    if let Some(tcp) = any.downcast_ref::<ObservedTcpStream>() {
        return tcp_transport_info(tcp.tcp());
    }
    if let Some(prefix) = any.downcast_ref::<crate::read_prefix::PrefixedStream>() {
        return tcp_stream_info(&*prefix.stream);
    }
    None
}
