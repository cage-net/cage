//! Shared QUIC ingress and HTTP/3 request handling.
use super::*;
use bytes::Buf;

pub(super) async fn handle_quic_connection(
    connection: quinn::Connection,
    local: SocketAddr,
    state: Arc<IngressState>,
) {
    let info = transport::quic::handshake_info(&connection);
    if info.alpn.as_deref() != Some(b"h3") {
        return;
    }
    let sni = info.server_name.as_deref().and_then(normalize_sni);
    if let Some(ConnTarget::Inbound(target)) =
        state.match_conn(sni.as_deref(), Some(b"h3"), info.ech_accepted)
    {
        target.serve_quic_session(connection, local).await;
        return;
    }
    if state.has_http_layer() {
        serve_h3(connection, sni, info.ech_accepted, local, state).await;
    }
}

type H3Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn serve_h3(
    connection: quinn::Connection,
    sni: Option<String>,
    ech_accepted: bool,
    local: SocketAddr,
    state: Arc<IngressState>,
) {
    let peer = connection.remote_address();
    let has_cable = state.http_routes.iter().any(|route| {
        matches!(&route.target,
        HttpTarget::Inbound(target) if matches!(&target.handler, ProtocolHandler::CageCable(_)))
    });
    let session = if has_cable {
        let Ok(session) = cage_cable::server::H3Session::new(connection.clone()) else {
            return;
        };
        Some(session)
    } else {
        None
    };
    let datagrams = connection.max_datagram_size().is_some()
        && state.http_routes.iter().any(|route| {
            matches!(&route.target, HttpTarget::Inbound(target)
            if matches!(&target.handler, ProtocolHandler::CageCable(handler)
                if handler.config().access.direct && handler.config().h3_datagram))
        });
    let mut builder = h3::server::builder();
    builder.enable_datagram(datagrams);
    let Ok(Ok(mut h3_conn)) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        builder.build(h3_quinn::Connection::new(connection.clone())),
    )
    .await
    else {
        return;
    };
    let mut datagram_tasks = JoinSet::new();
    if datagrams && let Some(session) = session.clone() {
        datagram_tasks.spawn(async move {
            session.read_datagrams().await;
        });
    }
    let guards = Arc::new(Mutex::new(HashMap::<
        String,
        Arc<cage_cable::server::H3Route>,
    >::new()));
    let mut flows = JoinSet::new();
    loop {
        let next = tokio::select! {
            _ = connection.closed() => return,
            next = next_request(h3_conn.accept(), &mut flows) => next,
        };
        let resolver = match next {
            Some(Ok(Some(resolver))) => resolver,
            Some(Ok(None)) => break,
            Some(Err(_)) => return,
            None => {
                let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, h3_conn.shutdown(0)).await;
                return;
            }
        };
        let state = state.clone();
        let sni = sni.clone();
        let guards = guards.clone();
        let session = session.clone();
        outbound::tcp_tuning::spawn(&mut flows, async move {
            let Ok(Ok((request, stream))) =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, resolver.resolve_request()).await
            else {
                return;
            };
            let host = request
                .uri()
                .authority()
                .map(|a| a.as_str())
                .or_else(|| {
                    request
                        .headers()
                        .get(http::header::HOST)
                        .and_then(|v| v.to_str().ok())
                })
                .and_then(normalize_http_host);
            let path = http_request_target(request.uri());
            let targets: Vec<HttpTarget> = state
                .match_http_iter(
                    sni.as_deref(),
                    Some(b"h3"),
                    ech_accepted,
                    host.as_deref(),
                    path,
                    request.headers(),
                )
                .collect();
            let mut current = Some((request, stream));
            for target in targets {
                let Some((req, st)) = current.take() else {
                    break;
                };
                match target {
                    HttpTarget::Inbound(target) => {
                        let ProtocolHandler::CageCable(handler) = &target.handler else {
                            return;
                        };
                        let Some(session) = session.as_ref() else {
                            send_h3_status(st, StatusCode::SERVICE_UNAVAILABLE).await;
                            return;
                        };
                        let guards_ref = &guards;
                        let target_name = &target.name;
                        match handler
                            .try_serve_h3_request_with_admission(
                                req,
                                st,
                                session,
                                peer,
                                local,
                                target.accepted.clone(),
                                || {
                                    let mut guards = guards_ref.lock().unwrap();
                                    if guards.contains_key(target_name) {
                                        true
                                    } else if let Some(route) = handler.h3_route(local) {
                                        guards.insert(target_name.clone(), route);
                                        true
                                    } else {
                                        false
                                    }
                                },
                            )
                            .await
                        {
                            cage_cable::server::IngressOutcome::Unrecognized(pair) => {
                                current = Some(pair);
                                continue;
                            }
                            cage_cable::server::IngressOutcome::Handled => return,
                        }
                    }
                    HttpTarget::Upstream(upstream) => {
                        proxy_h3_to_upstream(req, st, &upstream, peer).await;
                        return;
                    }
                    HttpTarget::Doh(queries) => {
                        let (mut send, recv) = st.split();
                        let request = req.map(|()| H3RecvBody {
                            recv,
                            data_done: false,
                            ended: false,
                        });
                        let (mut parts, wire) = queries
                            .doh(request, flow::Transport::Udp, peer, local)
                            .await
                            .into_parts();
                        parts.version = Version::HTTP_3;
                        if send
                            .send_response(Response::from_parts(parts, ()))
                            .await
                            .is_ok()
                            && (wire.is_empty() || send.send_data(wire).await.is_ok())
                        {
                            let _ = send.finish().await;
                        }
                        return;
                    }
                }
            }
            if let Some((req, st)) = current {
                match &state.fallback {
                    Some(upstream) => proxy_h3_to_upstream(req, st, upstream, peer).await,
                    None => send_h3_status(st, StatusCode::NOT_FOUND).await,
                }
            }
        });
    }
    let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        while flows.join_next().await.is_some() {}
    })
    .await;
}

async fn send_h3_status(stream: H3Stream, status: StatusCode) {
    let (mut send, mut recv) = stream.split();
    let response = cage_cable::default_http_response(status, Version::HTTP_3, false, ());
    if send.send_response(response).await.is_ok() {
        let _ = send.finish().await;
    }
    recv.stop_sending(h3::error::Code::H3_NO_ERROR);
}

struct H3RecvBody {
    recv: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
    data_done: bool,
    ended: bool,
}

impl Body for H3RecvBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, io::Error>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        if !self.data_done {
            match self.recv.poll_recv_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Some(mut chunk))) => {
                    let len = chunk.remaining();
                    return Poll::Ready(Some(Ok(http_body::Frame::data(chunk.copy_to_bytes(len)))));
                }
                Poll::Ready(Ok(None)) => self.data_done = true,
                Poll::Ready(Err(error)) => {
                    self.ended = true;
                    return Poll::Ready(Some(Err(io::Error::other(error))));
                }
            }
        }
        match self.recv.poll_recv_trailers(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.ended = true;
                match result {
                    Ok(Some(trailers)) => {
                        Poll::Ready(Some(Ok(http_body::Frame::trailers(trailers))))
                    }
                    Ok(None) => Poll::Ready(None),
                    Err(error) => Poll::Ready(Some(Err(io::Error::other(error)))),
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.ended
    }
}

async fn proxy_h3_to_upstream(
    request: Request<()>,
    stream: H3Stream,
    upstream: &HttpUpstream,
    peer: SocketAddr,
) {
    let (mut send, recv) = stream.split();
    let (parts, _) = request.into_parts();
    let body = H3RecvBody {
        recv,
        data_done: false,
        ended: false,
    };
    let (response, _driver) = match forward_to_http1(parts, body, upstream, peer).await {
        Ok(response) => response,
        Err(status) => {
            let response = cage_cable::default_http_response(status, Version::HTTP_3, false, ());
            if send.send_response(response).await.is_ok() {
                let _ = send.finish().await;
            }
            return;
        }
    };
    let (parts, mut body) = response.into_parts();
    let mut response = Response::new(());
    *response.status_mut() = parts.status;
    *response.version_mut() = Version::HTTP_3;
    copy_filtered_headers(&parts.headers, response.headers_mut(), false);
    if send.send_response(response).await.is_err() {
        return;
    }
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        match frame {
            Ok(frame) => match frame.into_data() {
                Ok(data) => {
                    if !data.is_empty() && send.send_data(data).await.is_err() {
                        return;
                    }
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        let _ = send.send_trailers(trailers).await;
                        return;
                    }
                }
            },
            Err(_) => {
                send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                return;
            }
        }
    }
    let _ = send.finish().await;
}
