use super::{
    CONTROL_TIMEOUT, FIN, FRAME_PAYLOAD, HEART_REQUEST, HEART_RESPONSE, PSH, SYN, SYN_ACK, Session,
    frame, packet, refusal,
};
use crate::{AnyTls, Stream};
use bytes::Bytes;
use outbound::{BoxStream, Connected, ConnectionInfo, Error, Exit};
use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{OnceCell, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time,
};
use tokio_util::sync::CancellationToken;

type ConnectedStream = Result<Connected<BoxStream>, Error>;
type Terminal = Arc<Mutex<Option<io::Error>>>;
type Routes = Arc<Mutex<HashMap<u32, Route>>>;
type Ready = oneshot::Sender<Result<(), String>>;

pub(crate) struct Pool {
    limit: usize,
    slots: Mutex<Vec<Arc<Slot>>>,
    idle: Arc<Semaphore>,
}

// Reserve capacity before dialing so a cold burst shares the in-flight handshake.
// No global pool lock is held over network I/O. Each exit has its own sessions.
struct Slot {
    exit: Exit,
    capacity: Arc<Semaphore>,
    sender: OnceCell<mpsc::Sender<Command>>,
}

impl Pool {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            limit,
            slots: Mutex::new(Vec::new()),
            idle: Arc::new(Semaphore::new(32)),
        }
    }

    fn reserve(&self, exit: Exit) -> (Arc<Slot>, OwnedSemaphorePermit) {
        let mut slots = self.slots.lock().unwrap();
        slots.retain(|s| match s.sender.get() {
            Some(tx) => !tx.is_closed(),
            None => s.capacity.available_permits() < self.limit,
        });
        for slot in slots.iter().rev().filter(|s| s.exit == exit) {
            if let Ok(permit) = slot.capacity.clone().try_acquire_owned() {
                return (slot.clone(), permit);
            }
        }
        let slot = Arc::new(Slot {
            exit,
            capacity: Arc::new(Semaphore::new(self.limit)),
            sender: OnceCell::new(),
        });
        let permit = slot.capacity.clone().try_acquire_owned().unwrap();
        slots.push(slot.clone());
        (slot, permit)
    }

    pub(crate) async fn open(
        &self,
        client: &AnyTls,
        address: &[u8],
        exit: Exit,
    ) -> ConnectedStream {
        let (slot, permit) = self.reserve(exit);
        let mut reused = true;
        let tx = slot
            .sender
            .get_or_try_init(|| async {
                reused = false;
                let wire = client.transport.connect(exit).await?;
                let session = Session::new(wire, client.password, client.padding.clone(), 0)
                    .await
                    .map_err(Error::Connect)?;
                Ok::<_, Error>(start(session, self.limit, self.idle.clone()))
            })
            .await?;
        // Never retry a submitted OPEN: the target may already have been dialed.
        time::timeout(CONTROL_TIMEOUT, open_stream(tx, address, permit, reused))
            .await
            .map_err(|_| Error::Connect(io::ErrorKind::TimedOut.into()))?
    }
}

enum Command {
    Open {
        address: Vec<u8>,
        pipe: DuplexStream,
        error: Terminal,
        ready: Ready,
        permit: OwnedSemaphorePermit,
    },
    Data(u32, Vec<u8>, OwnedSemaphorePermit),
    Control(Vec<u8>),
    Finish(u32),
}

struct Route {
    ready: Option<Ready>,
    data: mpsc::Sender<Bytes>,
    abort: CancellationToken,
    error: Terminal,
}
impl Route {
    fn fail(mut self, reason: String) {
        *self.error.lock().unwrap() = Some(io::Error::other(reason.clone()));
        self.abort.cancel();
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(Err(reason));
        }
    }
}

fn closed() -> Error {
    Error::Connect(io::ErrorKind::ConnectionAborted.into())
}

async fn open_stream(
    tx: &mpsc::Sender<Command>,
    address: &[u8],
    permit: OwnedSemaphorePermit,
    reused: bool,
) -> ConnectedStream {
    let (pipe, relay) = tokio::io::duplex(32 * 1024);
    let error = Arc::default();
    let (ready, result) = oneshot::channel();
    tx.send(Command::Open {
        address: address.to_vec(),
        pipe: relay,
        error: Arc::clone(&error),
        ready,
        permit,
    })
    .await
    .map_err(|_| closed())?;
    result
        .await
        .map_err(|_| closed())?
        .map_err(Error::Protocol)?;
    Ok(Connected {
        io: Box::new(Stream { pipe, error }),
        info: ConnectionInfo::new(reused, Arc::default()),
    })
}

fn start(mut session: Session, limit: usize, idle: Arc<Semaphore>) -> mpsc::Sender<Command> {
    let (tx, mut rx) = mpsc::channel::<Command>(limit * 2 + 4);
    let weak = tx.downgrade();
    tokio::spawn(async move {
        let routes: Routes = Arc::default();
        let version = AtomicU8::new(1);
        let read = async {
            let mut peer_version = 1;
            loop {
                let msg = match session.reader.next().await {
                    Ok(msg) => msg,
                    Err(error) => return Err::<(), _>(error),
                };
                let id = msg.id;
                match msg.command {
                    PSH if !msg.data.is_empty() => {
                        // A healthy burst can fill the queue before its relay is scheduled.
                        // Wait only on overflow, without holding the routing lock.
                        let (tx, data) = {
                            let active = routes.lock().unwrap();
                            let Some(route) = active.get(&id) else {
                                continue;
                            };
                            if route.abort.is_cancelled() {
                                continue;
                            }
                            match route.data.try_send(msg.data) {
                                Err(mpsc::error::TrySendError::Full(data)) => {
                                    (route.data.clone(), data)
                                }
                                _ => continue,
                            }
                        };
                        if time::timeout(Duration::from_millis(250), tx.send(data))
                            .await
                            .is_err()
                        {
                            if let Some(route) = routes.lock().unwrap().get(&id) {
                                *route.error.lock().unwrap() =
                                    Some(io::Error::other("AnyTLS receive backlog exceeded"));
                                route.abort.cancel();
                            }
                        }
                    }
                    FIN | SYN_ACK => {
                        let mut active = routes.lock().unwrap();
                        let Some(route) = active.get_mut(&id) else {
                            continue;
                        };
                        match msg.command {
                            SYN_ACK if !msg.data.is_empty() => {
                                active.remove(&id).unwrap().fail(refusal(&msg.data))
                            }
                            SYN_ACK => {
                                if let Some(ready) = route.ready.take() {
                                    let _ = ready.send(Ok(()));
                                }
                            }
                            FIN => {
                                let route = active.remove(&id).unwrap();
                                if route.ready.is_some() {
                                    route.fail("AnyTLS stream closed before confirmation".into());
                                }
                            }
                            _ => {}
                        }
                    }
                    HEART_REQUEST => {
                        let tx = weak.upgrade().ok_or(io::ErrorKind::BrokenPipe)?;
                        tx.send(Command::Control(packet(HEART_RESPONSE, id, &[])))
                            .await
                            .map_err(|_| io::ErrorKind::BrokenPipe)?;
                    }
                    _ => {
                        super::update_control(msg, &session.padding, &mut peer_version)?;
                        version.store(peer_version, Ordering::Release);
                    }
                }
            }
        };
        let write = async {
            let mut next = 0u32;
            let mut idle_since = None;
            loop {
                let cmd = if next != 0 && routes.lock().unwrap().is_empty() {
                    let Ok(_idle) = idle.try_acquire() else {
                        return Ok(());
                    };
                    let since = *idle_since.get_or_insert_with(time::Instant::now);
                    time::timeout_at(since + Duration::from_secs(60), rx.recv()).await?
                } else {
                    idle_since = None;
                    rx.recv().await
                };
                let Some(cmd) = cmd else {
                    return Ok::<(), io::Error>(());
                };
                match cmd {
                    Command::Open {
                        address,
                        pipe,
                        error,
                        ready,
                        permit,
                    } => {
                        if ready.is_closed() {
                            continue;
                        }
                        // Allocate and emit IDs on this single writer in strictly increasing order.
                        next = next
                            .checked_add(1)
                            .ok_or(io::ErrorKind::ConnectionAborted)?;
                        let id = next;
                        let mut buf = session.initial.take().unwrap_or_default();
                        frame(&mut buf, SYN, id, &[]);
                        frame(&mut buf, PSH, id, &address);
                        let (data, packets) = mpsc::channel(128);
                        let abort = CancellationToken::new();
                        let mut ready = Some(ready);
                        // v1 and fresh sessions may require application bytes before any reply.
                        let ack = if version.load(Ordering::Acquire) >= 2 {
                            ready.take()
                        } else {
                            None
                        };
                        routes.lock().unwrap().insert(
                            id,
                            Route {
                                ready: ack,
                                abort: abort.clone(),
                                data,
                                error,
                            },
                        );
                        time::timeout(CONTROL_TIMEOUT, session.writer.write(&buf)).await??;
                        if let Some(ready) = ready {
                            let _ = ready.send(Ok(()));
                        }
                        let tx = weak.upgrade().ok_or(io::ErrorKind::BrokenPipe)?;
                        tokio::spawn(relay(id, pipe, packets, tx, permit, abort));
                    }
                    Command::Control(buf) => {
                        time::timeout(CONTROL_TIMEOUT, session.writer.write(&buf)).await??
                    }
                    Command::Data(id, buf, _credit) => {
                        if routes.lock().unwrap().contains_key(&id) {
                            time::timeout(Duration::from_secs(30), session.writer.write(&buf))
                                .await??;
                        }
                    }
                    Command::Finish(id) => {
                        if routes.lock().unwrap().remove(&id).is_some() {
                            session.writer.control(FIN, id).await?;
                        }
                    }
                }
            }
        };
        let result = tokio::select! {r=read=>r,r=write=>r};
        rx.close();
        let reason = result
            .err()
            .map_or_else(|| "AnyTLS session closed".to_owned(), |e| e.to_string());
        for (_, route) in routes.lock().unwrap().drain() {
            route.fail(reason.clone());
        }
    });
    tx
}

async fn relay(
    id: u32,
    mut pipe: DuplexStream,
    mut packets: mpsc::Receiver<Bytes>,
    tx: mpsc::Sender<Command>,
    _permit: OwnedSemaphorePermit,
    abort: CancellationToken,
) {
    let (mut app_read, mut app_write) = tokio::io::split(&mut pipe);
    let down = async {
        while let Some(data) = packets.recv().await {
            if app_write.write_all(&data).await.is_err() {
                break;
            }
        }
    };
    let up = async {
        // A bulk upload may queue only two frames ahead of a sibling.
        let credits = Arc::new(Semaphore::new(2));
        let mut buf = vec![0; FRAME_PAYLOAD];
        while let Ok(n) = app_read.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let Ok(credit) = credits.clone().acquire_owned().await else {
                break;
            };
            if tx
                .send(Command::Data(id, packet(PSH, id, &buf[..n]), credit))
                .await
                .is_err()
            {
                break;
            }
        }
    };
    tokio::select! {
        _ = down => {},
        _ = up => {},
        _ = abort.cancelled() => {},
    }
    let _ = tx.send(Command::Finish(id)).await;
}

#[cfg(test)]
mod tests {
    use super::super::SERVER_SETTINGS;
    use super::*;

    #[test]
    fn reservations_share_dials_but_respect_exit_and_capacity() {
        let pool = Pool::new(2);
        let (one, permit) = pool.reserve(Exit::default());
        let (two, _two) = pool.reserve(Exit::default());
        let (three, _three) = pool.reserve(Exit::default());
        assert!(Arc::ptr_eq(&one, &two));
        assert!(!Arc::ptr_eq(&one, &three));
        drop(permit);
        let (other, _) = pool.reserve(Exit {
            dscp: Some(1),
            ..Default::default()
        });
        assert!(!Arc::ptr_eq(&other, &one) && !Arc::ptr_eq(&other, &three));
    }

    async fn setup() -> (mpsc::Sender<Command>, DuplexStream, Arc<Semaphore>) {
        let (a, b) = tokio::io::duplex(65536);
        let session = Session::new(Box::new(a), [0; 32], Arc::default(), 0)
            .await
            .unwrap();
        (
            start(session, 2, Arc::new(Semaphore::new(32))),
            b,
            Arc::new(Semaphore::new(2)),
        )
    }

    async fn open(tx: &mpsc::Sender<Command>, sem: &Arc<Semaphore>) -> ConnectedStream {
        open_stream(
            tx,
            &[1, 127, 0, 0, 1, 0, 80],
            sem.clone().try_acquire_owned().unwrap(),
            false,
        )
        .await
    }

    #[tokio::test]
    async fn refusal_and_fin_are_stream_local() {
        time::timeout(Duration::from_secs(2), async {
            let (tx, mut peer, sem) = setup().await;
            let mut first = open(&tx, &sem).await.unwrap().io;
            peer.write_all(&packet(SERVER_SETTINGS, 0, b"v=2"))
                .await
                .unwrap();
            peer.write_all(&packet(PSH, 1, b"a")).await.unwrap();
            assert_eq!(first.read_u8().await.unwrap(), b'a');
            let mut auth = [0; 34];
            peer.read_exact(&mut auth).await.unwrap();
            let mut pad = vec![0; u16::from_be_bytes([auth[32], auth[33]]) as usize];
            peer.read_exact(&mut pad).await.unwrap();
            let (r, mut w) = tokio::io::split(Box::new(peer) as BoxStream);
            let mut reader = super::super::Reader::new(r);
            let reject = async {
                loop {
                    let msg = reader.next().await.unwrap();
                    if msg.command == SYN && msg.id == 2 {
                        break;
                    }
                }
                w.write_all(&packet(SYN_ACK, 2, b"refused")).await.unwrap();
            };
            let (second, _) = tokio::join!(open(&tx, &sem), reject);
            assert!(matches!(second, Err(Error::Protocol(message)) if message.contains("refused")));
            w.write_all(&packet(PSH, 1, b"ok")).await.unwrap();
            w.write_all(&packet(FIN, 1, &[])).await.unwrap();
            let mut data = Vec::new();
            first.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"ok");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn stalled_reader_does_not_block_sibling() {
        time::timeout(Duration::from_secs(2), async {
            let (tx, mut peer, sem) = setup().await;
            let mut slow = open(&tx, &sem).await.unwrap().io;
            let mut fast = open(&tx, &sem).await.unwrap().io;
            for _ in 0..150 {
                peer.write_all(&packet(PSH, 1, &[0; 4096])).await.unwrap();
            }
            peer.write_all(&packet(PSH, 2, b"x")).await.unwrap();
            assert_eq!(fast.read_u8().await.unwrap(), b'x');
            let e = slow.read_to_end(&mut Vec::new()).await.unwrap_err();
            assert!(e.to_string().contains("backlog"));
            drop(peer);
            assert!(fast.read_u8().await.is_err());
        })
        .await
        .unwrap();
    }
}
