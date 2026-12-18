//! Native TUN / Wintun / utun inbound; reuses the unified Packet Session.
use super::*;
#[cfg(not(target_os = "linux"))]
use futures::{SinkExt, StreamExt};
use packet::{PacketBackend, PacketIo};

#[cfg(target_os = "linux")]
mod vnet;

const MTU: usize = 1500;

#[cfg(target_os = "linux")]
type Device = vnet::Device;
#[cfg(not(target_os = "linux"))]
type Device = tun2::AsyncDevice;

pub struct Listener {
    device: Device,
    name: String,
    interface: String,
    exit: Exit,
    proto: InboundProtocol,
    source_mac: Option<packet_relay::SourceMacLookup>,
    #[cfg(target_os = "linux")]
    packet_pool_capacity: usize,
}

impl Listener {
    pub fn bind(inbound: &InboundConfig) -> Result<Self, String> {
        let interface = inbound
            .interface_name
            .as_deref()
            .ok_or("interfaceName is required")?;
        #[cfg(target_os = "linux")]
        let exit = {
            let mark = inbound
                .bypass_mark
                .filter(|mark| *mark != 0)
                .ok_or("Linux TUN inbound requires a non-zero bypassMark")?;
            Exit {
                mark: Some(mark),
                ..Exit::default()
            }
        };
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        let exit = {
            let name = inbound
                .bypass_interface
                .as_deref()
                .ok_or("TUN inbound requires bypassInterface")?;
            let index = outbound::interface_index(name).ok_or("Egress interface does not exist")?;
            Exit::bound(Some(index))
        };
        Self::create(&inbound.name, interface, exit, InboundProtocol::Tun)
    }

    /// Creates the interface; `name` is the interface name and `inbound_name` is used for connection records.
    pub fn create(
        inbound_name: &str,
        name: &str,
        exit: Exit,
        proto: InboundProtocol,
    ) -> Result<Self, String> {
        #[cfg(target_os = "macos")]
        if !name.strip_prefix("utun").is_some_and(|suffix| {
            suffix
                .parse::<u32>()
                .is_ok_and(|index| index < u32::MAX && suffix == index.to_string())
        }) {
            return Err("macOS TUN interface name must be 'utun' followed by a non-negative integer".into());
        }
        if outbound::interface_index(name).is_some() {
            return Err(format!("Interface '{name}' already exists"));
        }
        let mut settings = tun2::Configuration::default();
        settings
            .tun_name(name)
            .layer(tun2::Layer::L3)
            .mtu(MTU as u16)
            .up();
        #[cfg(target_os = "windows")]
        {
            // tun2 defaults to 10.1.0.2/24; set /32 explicitly to avoid capturing that subnet.
            settings
                .address((198, 19, 0, 1))
                .netmask((255, 255, 255, 255));
            let dll = std::env::current_exe()
                .map_err(|e| format!("Failed to locate executable: {e}"))?
                .with_file_name("wintun.dll");
            settings.platform_config(|config| config.wintun_file(dll.into_os_string()));
        }
        #[cfg(target_os = "macos")]
        settings
            .address((198, 19, 0, 1))
            .destination((198, 19, 0, 1))
            .netmask((255, 255, 255, 255));
        #[cfg(target_os = "linux")]
        let device = {
            settings.platform_config(|config| {
                config.vnet_hdr(true);
            });
            let device = tun2::create(&settings).map_err(|e| format!("Failed to create TUN interface: {e}"))?;
            let device = vnet::Device::new(device).map_err(|e| format!("Failed to create TUN interface: {e}"))?;
            tracing::debug!(interface = name, offload = device.offload(), "TUN segmentation offload");
            device
        };
        #[cfg(not(target_os = "linux"))]
        let device = tun2::create_as_async(&settings).map_err(|e| format!("Failed to create TUN interface: {e}"))?;
        Ok(Self {
            device,
            name: inbound_name.into(),
            interface: name.into(),
            exit,
            proto,
            source_mac: None,
            #[cfg(target_os = "linux")]
            packet_pool_capacity: 0,
        })
    }

    /// Linux segmentation and batched writes can reuse Weft's raw IP buffer pool. Zero keeps default allocation.
    #[cfg(target_os = "linux")]
    pub fn with_packet_pool_capacity(mut self, capacity: usize) -> Self {
        self.packet_pool_capacity = capacity;
        self
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn with_source_mac_capture(mut self, capture: Option<Arc<linux_capture::SourceMacCapture>>) -> Self {
        if let Some(capture) = capture {
            self.source_mac = Some(Arc::new(move |source, destination, transport| {
                capture.lookup(source, destination, transport)
            }));
        }
        self
    }

    #[cfg(target_os = "linux")]
    pub fn with_source_mac_interfaces(self, interfaces: &[String]) -> Result<Self, String> {
        if interfaces.is_empty() {
            return Ok(self);
        }
        #[cfg(feature = "ebpf")]
        {
            let capture = linux_capture::SourceMacCapture::attach(interfaces)?;
            Ok(self.with_source_mac_capture(Some(Arc::new(capture))))
        }
        #[cfg(not(feature = "ebpf"))]
        Err("Linux source MAC capture requires building with --features ebpf".into())
    }

    pub async fn serve(self, engine: Arc<Engine>) -> io::Result<()> {
        self.serve_live(LiveEngine::new(engine, 0)).await
    }

    pub async fn serve_live(self, engine: LiveEngine) -> io::Result<()> {
        let Self {
            device,
            name,
            interface,
            exit,
            proto,
            source_mac,
            #[cfg(target_os = "linux")]
            packet_pool_capacity,
        } = self;
        #[cfg(target_os = "linux")]
        let (packets, backend) =
            PacketBackend::with_packet_pool_capacity(MTU, packet_pool_capacity)?;
        #[cfg(not(target_os = "linux"))]
        let (packets, backend) = PacketBackend::new(MTU)?;
        let mut workers = tokio::task::JoinSet::<io::Result<()>>::new();
        #[cfg(target_os = "linux")]
        forward(device, packets, backend.packet_pool(), &mut workers);
        // tun2's framed device takes ownership of each Vec; macOS and Windows continue using this device interface.
        #[cfg(not(target_os = "linux"))]
        forward(device, packets, &mut workers);
        tracing::info!(%interface, inbound = %name, ?exit, "TUN interface ready");
        tokio::select! {
            stopped = workers.join_next() => Err(io::Error::other(format!("Packet forwarding terminated: {stopped:?}"))),
            result = packet_relay::serve(backend, engine, name, exit, proto, session::Backend::Tun, packet_relay::PacketMetadata {
                source_mac,
                ..Default::default()
            }) => result,
        }
    }
}

/// Forwards packets bidirectionally between the device and stack in dedicated tasks so stack errors, sessions, and shutdown signals can be monitored concurrently.
#[cfg(not(target_os = "linux"))]
fn forward(device: Device, packets: PacketIo, workers: &mut tokio::task::JoinSet<io::Result<()>>) {
    let (mut tun_tx, mut tun_rx) = device.into_framed().split();
    let packet_tx = packets.input;
    workers.spawn(async move {
        while let Some(packet) = tun_rx.next().await {
            packet_tx
                .send(packet?)
                .await
                .map_err(|_| io::Error::other("Packet stack closed"))?;
        }
        Err(io::Error::other("TUN interface closed"))
    });
    let mut output = packets.output;
    workers.spawn(async move {
        while let Some(packet) = output.recv().await {
            tun_tx.send(packet?).await?;
        }
        Err(io::Error::other("Packet stack closed"))
    });
}

/// Splits oversized GSO frames from the kernel on reads; batches stack output and coalesces consecutive same-connection TCP segments on writes.
#[cfg(target_os = "linux")]
fn forward(
    device: Device,
    packets: PacketIo,
    pool: Option<packet::PacketPool>,
    workers: &mut tokio::task::JoinSet<io::Result<()>>,
) {
    let device = Arc::new(device);
    let reader = device.clone();
    let input_pool = pool.clone();
    let packet_tx = packets.input;
    workers.spawn(async move {
        let mut frame = vec![0; vnet::READ_BUFFER];
        let mut segments = Vec::new();
        loop {
            let len = reader.recv(&mut frame).await?;
            if len == 0 {
                return Err(io::Error::other("TUN interface closed"));
            }
            if let Err(error) = vnet::split(&frame[..len], &mut segments, input_pool.as_ref()) {
                tracing::debug!(error, "Dropped unsplittable TUN packet");
            }
            for segment in segments.drain(..) {
                packet_tx
                    .send(segment)
                    .await
                    .map_err(|_| io::Error::other("Packet stack closed"))?;
            }
        }
    });
    let mut output = packets.output;
    workers.spawn(async move {
        let mut batch = Vec::with_capacity(vnet::BATCH);
        while let Some(packet) = output.recv().await {
            batch.push(packet?);
            while batch.len() < vnet::BATCH {
                let Ok(packet) = output.try_recv() else { break };
                batch.push(packet?);
            }
            device.send(&mut batch).await?;
            if let Some(pool) = &pool {
                for packet in batch.drain(..) {
                    pool.recycle(packet);
                }
            } else {
                batch.clear();
            }
        }
        Err(io::Error::other("Packet stack closed"))
    });
}
