//! WebSocket transport for the same durable v1 agent sync state machine.
use super::*;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
    },
};

pub(super) const SUBPROTOCOL: &str = "cage-agent-v1";
const PING_INTERVAL: Duration = Duration::from_secs(30);

pub(super) struct AgentSocket {
    stream: WebSocketStream<reqwest::Upgraded>,
    changed: bool,
}

enum Event {
    Changed,
    Poll(Poll),
    Pong,
    Other,
}

#[derive(Deserialize)]
struct Envelope<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
}

#[derive(Serialize)]
struct Request<'a, 'b> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(flatten)]
    payload: &'a PollRequest<'b>,
}

impl AgentSocket {
    /// Reuse the HTTP client's TLS verification, proxy policy and redirect policy.
    /// Only the explicitly negotiated subprotocol is compatible with the v1 state machine.
    pub(super) async fn connect(
        client: &reqwest::Client,
        endpoint: &reqwest::Url,
        token: &str,
    ) -> Result<Self, String> {
        timeout(POLL_TIMEOUT, async {
            let key = generate_key();
            let response = client
                .get(endpoint.clone())
                .version(reqwest::Version::HTTP_11)
                .bearer_auth(token)
                .header(http::header::CONNECTION, "upgrade")
                .header(http::header::UPGRADE, "websocket")
                .header(http::header::SEC_WEBSOCKET_KEY, &key)
                .header(http::header::SEC_WEBSOCKET_VERSION, "13")
                .header(http::header::SEC_WEBSOCKET_PROTOCOL, SUBPROTOCOL)
                .send()
                .await
                .map_err(|_| "Control plane WebSocket connection failed".to_owned())?;
            if response.status() != reqwest::StatusCode::SWITCHING_PROTOCOLS {
                return Err(format!("Control plane WebSocket returned HTTP {}", response.status()));
            }
            let headers = response.headers();
            let has_token = |name: http::header::HeaderName, token: &str| {
                headers.get_all(name).iter().any(|value| {
                    value.to_str().is_ok_and(|value| {
                        value
                            .split(',')
                            .any(|part| part.trim().eq_ignore_ascii_case(token))
                    })
                })
            };
            let expected = derive_accept_key(key.as_bytes());
            if !has_token(http::header::CONNECTION, "upgrade")
                || !has_token(http::header::UPGRADE, "websocket")
                || headers
                    .get_all(http::header::SEC_WEBSOCKET_ACCEPT)
                    .iter()
                    .count()
                    != 1
                || headers
                    .get_all(http::header::SEC_WEBSOCKET_PROTOCOL)
                    .iter()
                    .count()
                    != 1
                || headers
                    .get(http::header::SEC_WEBSOCKET_ACCEPT)
                    .and_then(|v| v.to_str().ok())
                    != Some(expected.as_str())
                || headers
                    .get(http::header::SEC_WEBSOCKET_PROTOCOL)
                    .and_then(|v| v.to_str().ok())
                    != Some(SUBPROTOCOL)
                || headers.contains_key(http::header::SEC_WEBSOCKET_EXTENSIONS)
            {
                return Err("Incompatible control plane WebSocket handshake".into());
            }
            let stream = response
                .upgrade()
                .await
                .map_err(|_| "Control plane WebSocket upgrade failed".to_owned())?;
            let config = WebSocketConfig::default()
                .max_message_size(Some(MAX_RESPONSE_BYTES))
                .max_frame_size(Some(MAX_RESPONSE_BYTES));
            Ok(Self {
                stream: WebSocketStream::from_raw_socket(stream, Role::Client, Some(config)).await,
                changed: false,
            })
        })
        .await
        .map_err(|_| "Control plane WebSocket handshake timed out".to_owned())?
    }

    async fn event(&mut self) -> Result<Event, String> {
        let message = self
            .stream
            .next()
            .await
            .ok_or_else(|| "Control plane WebSocket disconnected".to_owned())?
            .map_err(|_| "Control plane WebSocket read failed".to_owned())?;
        match message {
            Message::Text(text) => {
                let envelope = serde_json::from_str::<Envelope>(&text)
                    .map_err(|_| "Invalid control plane WebSocket response format".to_owned())?;
                match envelope.kind {
                    "control.poll" => decode_poll_response(text.as_bytes()).map(Event::Poll),
                    "control.changed" => Ok(Event::Changed),
                    "control.error" => Err("Control plane WebSocket sync failed".into()),
                    _ => Ok(Event::Other),
                }
            }
            Message::Ping(_) => {
                // Tungstenite enqueues the RFC 6455 Pong automatically.
                self.stream
                    .flush()
                    .await
                    .map_err(|_| "Control plane WebSocket write failed".to_owned())?;
                Ok(Event::Other)
            }
            Message::Pong(_) => Ok(Event::Pong),
            Message::Close(_) => Err("Control plane WebSocket closed".into()),
            Message::Binary(_) => Err("Control plane WebSocket requires JSON text messages".into()),
            _ => Ok(Event::Other),
        }
    }

    pub(super) async fn exchange(&mut self, payload: &PollRequest<'_>) -> Result<Poll, String> {
        timeout(POLL_TIMEOUT, async {
            let text = serde_json::to_string(&Request {
                kind: "agent.poll",
                payload,
            })
            .map_err(|_| "Failed to encode control plane request".to_owned())?;
            if text.len() > MAX_RESPONSE_BYTES {
                return Err("Control plane WebSocket request is too large".into());
            }
            self.stream
                .send(Message::Text(text.into()))
                .await
                .map_err(|_| "Control plane WebSocket write failed".to_owned())?;
            loop {
                match self.event().await? {
                    Event::Poll(poll) => return Ok(poll),
                    Event::Changed => self.changed = true,
                    _ => {}
                }
            }
        })
        .await
        .map_err(|_| "Control plane WebSocket sync timed out".to_owned())?
    }

    /// Wait for the next report or a server invalidation. During idle periods
    /// only RFC 6455 Ping/Pong is used; no application heartbeat is sent.
    pub(super) async fn wait(&mut self, until: Instant) -> Result<(), String> {
        if std::mem::take(&mut self.changed) {
            return Ok(());
        }
        let mut ping_at = Instant::now() + PING_INTERVAL;
        let mut awaiting_pong = false;
        loop {
            tokio::select! {
                _ = sleep_until(until) => return Ok(()),
                _ = sleep_until(ping_at) => {
                    if awaiting_pong {
                        return Err("Control plane WebSocket keepalive timed out".into());
                    }
                    timeout(POLL_TIMEOUT, self.stream.send(Message::Ping(Bytes::new())))
                        .await.map_err(|_| "Control plane WebSocket keepalive timed out".to_owned())?
                        .map_err(|_| "Control plane WebSocket write failed".to_owned())?;
                    awaiting_pong = true;
                    ping_at = Instant::now() + POLL_TIMEOUT;
                }
                event = self.event() => match event? {
                    Event::Changed => return Ok(()),
                    Event::Pong => {
                        awaiting_pong = false;
                        ping_at = Instant::now() + PING_INTERVAL;
                    }
                    Event::Poll(_) => return Err("Received unsolicited control plane sync response".into()),
                    Event::Other => {}
                }
            }
        }
    }
}
