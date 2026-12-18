//! Per-query telemetry facts for the DNS service. Each client query is instrumented once here and dispatched to quality statistics and query records;
//! each sink chooses what to retain: statistics omit query names and wire payloads, while records copy wire messages only when enabled.
use crate::{
    Service,
    records::{Attempt, Record, Recorder, Via},
};
use flow::Transport;
use std::{io, net::SocketAddr};
use tokio::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Answer,
    NxDomain,
    NoData,
    ServerError,
    Refused,
    Timeout,
    TransportError,
    InvalidResponse,
    Cancelled,
    NetworkUnavailable,
    Overloaded,
}
impl Outcome {
    pub fn code(self) -> &'static str {
        match self {
            Self::Answer => "answer",
            Self::NxDomain => "nxDomain",
            Self::NoData => "noData",
            Self::ServerError => "serverError",
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::TransportError => "transportError",
            Self::InvalidResponse => "invalidResponse",
            Self::Cancelled => "cancelled",
            Self::NetworkUnavailable => "networkUnavailable",
            Self::Overloaded => "overloaded",
        }
    }
    pub fn response(message: &hickory_proto::op::Message) -> Self {
        use hickory_proto::op::ResponseCode;
        match message.metadata.response_code {
            ResponseCode::NoError if message.answers.is_empty() => Self::NoData,
            ResponseCode::NoError => Self::Answer,
            ResponseCode::NXDomain => Self::NxDomain,
            ResponseCode::Refused => Self::Refused,
            _ => Self::ServerError,
        }
    }
    /// Unparseable messages are classified as invalid responses.
    pub fn wire(response: &[u8]) -> Self {
        crate::wire::parse(response)
            .map_or(Self::InvalidResponse, |message| Self::response(&message))
    }
    pub fn error(error: &io::Error) -> Self {
        use std::io::ErrorKind;
        match error.kind() {
            ErrorKind::TimedOut => Self::Timeout,
            ErrorKind::NetworkDown
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::NotConnected
            | ErrorKind::AddrNotAvailable => Self::NetworkUnavailable,
            ErrorKind::WouldBlock => Self::Overloaded,
            ErrorKind::InvalidData => Self::InvalidResponse,
            _ => Self::TransportError,
        }
    }
    /// On external cancellation, waits past the deadline are classified as timeouts.
    fn abandoned(deadline: Option<Instant>) -> Self {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            Self::Timeout
        } else {
            Self::Cancelled
        }
    }
}

/// Network identity context is used only for quality statistics.
fn network(service: &Service) -> Option<String> {
    #[cfg(feature = "quality-statistics")]
    return service.cache.network_identity();
    #[cfg(not(feature = "quality-statistics"))]
    {
        let _ = service;
        None
    }
}

struct Pending {
    index: usize,
    server: Option<SocketAddr>,
    #[cfg_attr(not(feature = "quality-statistics"), allow(dead_code))]
    network: Option<String>,
    start: Instant,
    deadline: Instant,
}

/// A single client query. Methods are no-ops when both statistics and recording are disabled; dropping before completion records cancellation or timeout.
pub(crate) struct Query<'a> {
    service: &'a Service,
    quality: bool,
    record: Option<Record>,
    #[cfg_attr(not(feature = "quality-statistics"), allow(dead_code))]
    network: Option<String>,
    start: Instant,
    /// Overall query deadline; `None` until upstream exchange begins.
    pub deadline: Option<Instant>,
    source: &'static str,
    resolver: Option<usize>,
    outcome: Option<Outcome>,
    pending: Option<Pending>,
    done: bool,
}
impl<'a> Query<'a> {
    /// Excluded from quality statistics when `quality` is false; no query record is emitted when `via` is `None`.
    pub fn start(
        service: &'a Service,
        quality: bool,
        via: Option<Via>,
        transport: Transport,
        request: &[u8],
    ) -> Self {
        #[cfg(feature = "quality-statistics")]
        let quality = quality && service.quality.get().is_some();
        #[cfg(not(feature = "quality-statistics"))]
        let quality = {
            let _ = quality;
            false
        };
        let record = via
            .filter(|_| Recorder::global().enabled())
            .map(|via| Record {
                time: crate::records::now(),
                elapsed_ms: None,
                source: via.source,
                transport,
                encrypted: via.encrypted,
                origin: via.origin,
                client: via.client,
                server: via.server,
                answered_by: None,
                resolver: None,
                outcome: None,
                request: request.to_vec(),
                response: None,
                attempts: Vec::new(),
            });
        Self {
            service,
            network: quality.then(|| network(service)).flatten(),
            quality,
            record,
            start: Instant::now(),
            deadline: None,
            source: "upstream",
            resolver: None,
            outcome: None,
            pending: None,
            done: false,
        }
    }
    /// Records the routing rule matched by this query; `None` means no rule matched.
    pub fn routed(&self, rule: Option<usize>) {
        #[cfg(feature = "quality-statistics")]
        if self.quality
            && let Some(observer) = self.service.quality.get()
        {
            observer.rule_hit(rule);
        }
        #[cfg(not(feature = "quality-statistics"))]
        let _ = rule;
    }
    fn active(&self) -> bool {
        self.quality || self.record.is_some()
    }
    /// Records an answer served without contacting an upstream: local answer, cache, overload rejection, or unsupported query.
    pub fn answered(&mut self, source: &'static str, resolver: Option<usize>, outcome: Outcome) {
        self.source = source;
        self.resolver = resolver;
        self.outcome = Some(outcome);
    }
    /// Starts an upstream exchange; the query is attributed to the most recently contacted upstream.
    pub fn begin(&mut self, index: usize, server: Option<SocketAddr>, deadline: Instant) {
        self.source = "upstream";
        self.resolver = Some(index);
        if self.active() {
            self.pending = Some(Pending {
                index,
                server,
                network: self.quality.then(|| network(self.service)).flatten(),
                start: Instant::now(),
                deadline,
            });
        }
    }
    /// Finishes the current exchange; the query outcome provisionally takes the latest exchange outcome.
    pub fn end(&mut self, outcome: Outcome) {
        self.outcome = Some(outcome);
        let Some(pending) = self.pending.take() else {
            return;
        };
        let elapsed_ms = pending.start.elapsed().as_secs_f64() * 1000.0;
        #[cfg(feature = "quality-statistics")]
        if self.quality
            && let Some(observer) = self.service.quality.get()
        {
            observer.emit(
                Some(pending.index),
                pending.network,
                "attempt",
                "upstream",
                outcome,
                elapsed_ms,
            );
        }
        if let Some(record) = &mut self.record {
            let upstream = &self.service.config.upstream[pending.index];
            record.attempts.push(Attempt {
                resolver: upstream.name.clone(),
                protocol: format!("{:?}", upstream.kind).to_ascii_lowercase(),
                server: pending.server.map(|server| server.to_string()),
                outcome: outcome.code().into(),
                elapsed_ms,
            });
        }
    }
    /// Sets an outcome not derived from a response, such as overall query timeout.
    pub fn set_outcome(&mut self, outcome: Outcome) {
        self.outcome = Some(outcome);
    }
    /// Discards unparseable requests without emitting statistics or records.
    pub fn discard(mut self) {
        self.done = true;
    }
    /// Transport errors determine the outcome directly; otherwise uses the recorded outcome or derives it from the response.
    pub fn finish(mut self, reply: &io::Result<Vec<u8>>) {
        let outcome = match reply {
            Ok(reply) => self.outcome.unwrap_or_else(|| Outcome::wire(reply)),
            Err(error) => Outcome::error(error),
        };
        self.emit(outcome, reply.as_ref().ok());
    }
    fn emit(&mut self, outcome: Outcome, response: Option<&Vec<u8>>) {
        self.done = true;
        if let Some(pending) = &self.pending {
            self.end(Outcome::abandoned(Some(pending.deadline)));
        }
        let elapsed_ms = self.start.elapsed().as_secs_f64() * 1000.0;
        // Unsupported queries and Fake IP answers bypass resolution and are excluded from quality statistics.
        #[cfg(feature = "quality-statistics")]
        if self.quality
            && !matches!(self.source, "unsupported" | "fakeIp")
            && let Some(observer) = self.service.quality.get()
        {
            observer.emit(
                self.resolver,
                self.network.take(),
                "query",
                self.source,
                outcome,
                elapsed_ms,
            );
        }
        if let Some(mut record) = self.record.take() {
            record.elapsed_ms = Some(elapsed_ms);
            record.answered_by = Some(self.source);
            record.resolver = self
                .resolver
                .and_then(|index| self.service.config.upstream.get(index))
                .map(|upstream| upstream.name.clone());
            record.outcome = Some(outcome);
            record.response = response.cloned();
            Recorder::global().push(record);
        }
    }
}
impl Drop for Query<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.emit(Outcome::abandoned(self.deadline), None);
        }
    }
}
