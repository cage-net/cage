use super::{Authentication, authority, h3::Session, with_timeout};
use crate::server::udp::{
    CapsuleReader, MAX_DATAGRAM_LEN, PREFIX, encode_capsule, encode_h3_datagram,
    encode_udp_payload, read_varint,
};
use bytes::Bytes;
use http::header;
use outbound::{Datagrams, Error, Exit, Io, Target};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use std::{collections::HashMap, io, sync::Arc, time::Instant};
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinHandle,
};

const MAX_TARGETS: usize = 64;
const PATH_VALUE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub(super) fn session(
    session: Arc<Session>,
    auth: Authentication,
    proxy: String,
    exit: Exit,
) -> Result<Box<dyn Datagrams>, Error> {
    if !session.supports_udp() {
        return Err(Error::Unsupported);
    }
    let (received, incoming) = mpsc::channel(128);
    Ok(Box::new(UdpSession {
        session,
        auth,
        proxy,
        exit,
        routes: Mutex::new(HashMap::new()),
        received,
        incoming: Mutex::new(incoming),
    }))
}

struct UdpSession {
    session: Arc<Session>,
    auth: Authentication,
    proxy: String,
    exit: Exit,
    routes: Mutex<HashMap<Target, Route>>,
    received: mpsc::Sender<(Target, Vec<u8>)>,
    incoming: Mutex<mpsc::Receiver<(Target, Vec<u8>)>>,
}

struct Route {
    outgoing: mpsc::Sender<Bytes>,
    driver: JoinHandle<()>,
    touched: Instant,
}

impl Drop for Route {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl UdpSession {
    async fn open(&self, target: &Target) -> Result<Route, Error> {
        authority(target)?;
        let host = tls::normalize_server_name(&target.host);
        let host = utf8_percent_encode(host, PATH_VALUE);
        let path = format!("{PREFIX}{host}/{}/", target.port);
        let uri = format!("https://{}{path}", self.proxy);
        let (mut stream, headers) =
            with_timeout(self.session.open(&uri, &path, &self.auth, self.exit, true)).await?;
        if [
            header::CONTENT_LENGTH,
            header::CONTENT_TYPE,
            header::TRANSFER_ENCODING,
        ]
        .iter()
        .any(|name| headers.contains_key(name))
        {
            let code = ::h3::error::Code::H3_MESSAGE_ERROR;
            stream.stop_stream(code);
            stream.stop_sending(code);
            return Err(Error::Protocol("CONNECT-UDP response contains disallowed content headers".into()));
        }

        let datagrams = self.session.datagram_context(&stream);
        let (delivery, mut datagram_rx) = mpsc::channel(32);
        let registration = datagrams.as_ref().map(|context| context.register(delivery));
        let (outgoing, mut outgoing_rx) = mpsc::channel::<Bytes>(32);
        let (mut send, mut recv) = stream.split();
        let received = self.received.clone();
        let target = target.clone();
        let driver = tokio::spawn(async move {
            let _registration = registration;
            let mut reader = CapsuleReader::default();
            tokio::select! {
                _ = async {
                    while let Some(data) = outgoing_rx.recv().await {
                        if let Some(context) = datagrams.as_ref()
                            && let Ok(packet) = encode_h3_datagram(context.qsid, &data)
                        {
                            match context.connection.send_datagram(packet) {
                                Ok(()) => continue,
                                Err(quinn::SendDatagramError::ConnectionLost(_)) => return,
                                Err(_) => {}
                            }
                        }
                        if send.send_data(encode_capsule(&data)).await.is_err() {
                            return;
                        }
                    }
                } => {}
                _ = async {
                    while let Ok(Some(payload)) = reader.next(&mut recv).await {
                        deliver(&received, &target, payload).await;
                    }
                } => {}
                _ = async {
                    if datagrams.is_none() {
                        std::future::pending::<()>().await;
                    }
                    while let Some(Ok(Some(payload))) = datagram_rx.recv().await {
                        deliver(&received, &target, payload).await;
                    }
                } => {}
            }
            let _ = send.finish().await;
        });
        Ok(Route {
            outgoing,
            driver,
            touched: Instant::now(),
        })
    }

    async fn route(&self, target: &Target) -> Result<mpsc::Sender<Bytes>, Error> {
        let mut routes = self.routes.lock().await;
        if let Some(route) = routes
            .get_mut(target)
            .filter(|route| !route.outgoing.is_closed())
        {
            route.touched = Instant::now();
            return Ok(route.outgoing.clone());
        }
        let route = self.open(target).await?;
        if !routes.contains_key(target)
            && routes.len() >= MAX_TARGETS
            && let Some(old) = routes
                .iter()
                .min_by_key(|(_, route)| route.touched)
                .map(|(target, _)| target.clone())
        {
            routes.remove(&old);
        }
        let outgoing = route.outgoing.clone();
        routes.insert(target.clone(), route);
        Ok(outgoing)
    }
}

async fn deliver(received: &mpsc::Sender<(Target, Vec<u8>)>, target: &Target, mut payload: Bytes) {
    if read_varint(&mut payload) == Some(0) && payload.len() <= MAX_DATAGRAM_LEN {
        let _ = received.send((target.clone(), payload.to_vec())).await;
    }
}

impl Datagrams for UdpSession {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            if payload.len() > MAX_DATAGRAM_LEN {
                return Ok(());
            }
            let sender = self.route(target).await.map_err(|error| match error {
                Error::Connect(error) => error,
                Error::InvalidTarget => io::ErrorKind::InvalidInput.into(),
                Error::Unsupported => io::ErrorKind::Unsupported.into(),
                Error::Protocol(message) => io::Error::other(message),
            })?;
            match sender.try_send(encode_udp_payload(payload)) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
                Err(mpsc::error::TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
            }
        })
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            let mut incoming = self.incoming.lock().await;
            tokio::select! {
                biased;
                datagram = incoming.recv() => datagram.ok_or_else(|| io::ErrorKind::UnexpectedEof.into()),
                _ = self.session.wait_closed() => Err(io::ErrorKind::ConnectionReset.into()),
            }
        })
    }
}
