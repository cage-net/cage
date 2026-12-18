//! VLESS UDP relay: command `0x02`, followed bidirectionally by 2-byte length-prefixed datagram frames.
//!
//! Each VLESS connection maps to a single destination and return frames carry no address, so a session maintains one connection per destination.

use crate::Shared;
use crate::codec;
use outbound::{Datagrams, Error, Exit, Io, Target};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc};
use tokio::task::AbortHandle;

/// Maximum concurrent destination connections per session; datagrams for additional destinations are dropped.
const MAX_DESTINATIONS: usize = 16;
const OUTBOUND_QUEUE: usize = 64;
const INBOUND_QUEUE: usize = 256;

type Inbound = io::Result<(Target, Vec<u8>)>;

/// Write one length-prefixed datagram into an empty or reused frame buffer.
pub(super) fn encode_frame(frame: &mut Vec<u8>, length: u16, payload: &[u8]) {
    frame.reserve(2 + payload.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(payload);
}

/// Per-destination connection; dropping aborts its reader and writer tasks and closes the stream.
struct Flow {
    packets: mpsc::Sender<Vec<u8>>,
    tasks: [AbortHandle; 2],
}

impl Drop for Flow {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub(crate) struct VlessUdp {
    vless: Arc<Shared>,
    exit: Exit,
    flows: Arc<StdMutex<HashMap<Target, Flow>>>,
    /// Serializes connection setup to avoid opening duplicate connections to the same destination.
    connecting: Mutex<()>,
    inbound: Mutex<mpsc::Receiver<Inbound>>,
    inbound_sender: mpsc::Sender<Inbound>,
}

impl Drop for VlessUdp {
    fn drop(&mut self) {
        // The reader task also holds the flow map, so clear it explicitly instead of waiting for the last Arc drop.
        self.flows.lock().unwrap().clear();
    }
}

impl VlessUdp {
    pub(crate) fn new(vless: Arc<Shared>, exit: Exit) -> Self {
        let (inbound_sender, inbound) = mpsc::channel(INBOUND_QUEUE);
        Self {
            vless,
            exit,
            flows: Arc::default(),
            connecting: Mutex::new(()),
            inbound: Mutex::new(inbound),
            inbound_sender,
        }
    }

    fn sender(&self, target: &Target) -> Option<mpsc::Sender<Vec<u8>>> {
        self.flows
            .lock()
            .unwrap()
            .get(target)
            .map(|flow| flow.packets.clone())
    }

    async fn open(&self, target: &Target) -> Result<mpsc::Sender<Vec<u8>>, Error> {
        let _guard = self.connecting.lock().await;
        if let Some(sender) = self.sender(target) {
            return Ok(sender);
        }
        let request = codec::udp_request(self.vless.uuid, &target.host, target.port)
            .map_err(|_| Error::InvalidTarget)?;
        let transport = self.vless.transport.connect(self.exit).await?;
        let stream = Box::new(crate::VlessStream::new(transport, request));
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (packets, mut queue) = mpsc::channel::<Vec<u8>>(OUTBOUND_QUEUE);

        let write_task = tokio::spawn(async move {
            while let Some(frame) = queue.recv().await {
                if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                    return;
                }
            }
        });

        let (inbound, flows, source) = (
            self.inbound_sender.clone(),
            self.flows.clone(),
            target.clone(),
        );
        let read_task = tokio::spawn(async move {
            let mut received = false;
            let outcome: io::Result<()> = async {
                loop {
                    let length = usize::from(reader.read_u16().await?);
                    let mut payload = vec![0u8; length];
                    reader.read_exact(&mut payload).await?;
                    received = true;
                    if inbound.send(Ok((source.clone(), payload))).await.is_err() {
                        return Ok(());
                    }
                }
            }
            .await;
            // Connection is dead: remove it so future sends to this destination reconnect.
            flows.lock().unwrap().remove(&source);
            // Disconnecting before receiving any data usually indicates server rejection (e.g. invalid UUID); surface the error instead of hanging.
            if !received && let Err(error) = outcome {
                let _ = inbound.send(Err(error)).await;
            }
        });

        self.flows.lock().unwrap().insert(
            target.clone(),
            Flow {
                packets: packets.clone(),
                tasks: [write_task.abort_handle(), read_task.abort_handle()],
            },
        );
        Ok(packets)
    }
}

impl Datagrams for VlessUdp {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            let Ok(length) = u16::try_from(payload.len()) else {
                return Ok(());
            };
            if target.host.is_empty() || target.port == 0 {
                return Ok(());
            }
            let sender = match self.sender(target) {
                Some(sender) => sender,
                None => {
                    if self.flows.lock().unwrap().len() >= MAX_DESTINATIONS {
                        return Ok(());
                    }
                    self.open(target).await.map_err(into_io)?
                }
            };
            // Drop if the queue is full; a broken connection will be recreated once removed.
            if let Ok(slot) = sender.try_reserve() {
                let mut frame = Vec::new();
                encode_frame(&mut frame, length, payload);
                slot.send(frame);
            }
            Ok(())
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            self.inbound
                .lock()
                .await
                .recv()
                .await
                .unwrap_or_else(|| Err(io::ErrorKind::ConnectionReset.into()))
        })
    }
}

fn into_io(error: Error) -> io::Error {
    match error {
        Error::Connect(error) => error,
        Error::InvalidTarget => io::ErrorKind::InvalidInput.into(),
        other => io::Error::other(format!("{other:?}")),
    }
}
