//! Dispatch, receipts, and replay handling for local control requests.
mod services;

use super::{Controller, State};
use crate::{
    Action, ErrorKind, PROTOCOL_VERSION, Request, Response, RuntimeStatus, events, providers,
    rule_test, stopped,
};
use engine::{Engine, LiveEngine, ProxyConfig};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Request execution failure; `kind` lets callers branch on the response, while `code`/`params` support client-side localization.
struct Failure {
    kind: Option<ErrorKind>,
    code: Option<String>,
    params: BTreeMap<String, String>,
    message: String,
}

impl Failure {
    fn coded(code: &str, message: impl Into<String>) -> Self {
        Self {
            kind: None,
            code: Some(code.to_owned()),
            params: BTreeMap::new(),
            message: message.into(),
        }
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        let (code, params) = classify_error(&message)
            .map(|(code, params)| (Some(code.to_owned()), params))
            .unwrap_or_default();
        Self {
            kind: None,
            code,
            params,
            message,
        }
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

/// Classifies frequent, user-actionable runtime errors into structured error codes for localized display in the desktop app and WebUI.
pub(super) fn classify_error(message: &str) -> Option<(&'static str, BTreeMap<String, String>)> {
    let empty = BTreeMap::new;
    let one = |k: &str, v: &str| {
        let mut map = BTreeMap::new();
        map.insert(k.to_owned(), v.to_owned());
        map
    };
    let two = |k1: &str, v1: &str, k2: &str, v2: &str| {
        let mut map = BTreeMap::new();
        map.insert(k1.to_owned(), v1.to_owned());
        map.insert(k2.to_owned(), v2.to_owned());
        map
    };
    match message {
        "Background service is stopping." => return Some(("service.stopping", empty())),
        "No proxy configuration is saved yet." => return Some(("service.notConfigured", empty())),
        "Configuration was updated elsewhere. Reload and try again." => {
            return Some(("service.configChanged", empty()));
        }
        "DNS is not enabled in the current configuration." => {
            return Some(("service.dnsDisabled", empty()));
        }
        "Proxy failed to finish starting." => return Some(("service.startIncomplete", empty())),
        "Listen address or capture scope changes require turning off the proxy first." => {
            return Some(("service.restartRequired", empty()));
        }
        "Capture mode and scope changes require editing the configuration file and restarting the service." => {
            return Some(("service.captureFixed", empty()));
        }
        "Proxy is already active." => return Some(("service.alreadyEnabled", empty())),
        "Connection has already closed." => return Some(("common.connectionClosed", empty())),
        "Management password must be between 15 and 256 characters." => {
            return Some(("auth.passwordLength", empty()));
        }
        "Authorization request has expired." => return Some(("auth.pairingExpired", empty())),
        "Maximum number of authorized devices reached. Revoke one and try again." => {
            return Some(("auth.deviceLimitReached", empty()));
        }
        "Connection history query is busy" => return Some(("history.busy", empty())),
        "Connection history query timed out"
        | "Connection history query timed out; narrow the query range" => {
            return Some(("history.timeout", empty()));
        }
        "Invalid connection history query" => return Some(("history.invalidQuery", empty())),
        "Connection history is unavailable; check runtime logs" => {
            return Some(("history.unavailable", empty()));
        }
        "Invalid connection ID" => return Some(("common.invalidConnectionId", empty())),
        "IP addresses only support PTR queries" => return Some(("dns.ipPtrOnly", empty())),
        "Subscription not found" => return Some(("provider.notFound", empty())),
        "Subscription requires sign-in" => return Some(("provider.authRequired", empty())),
        _ => {}
    }
    if let Some(name) = message.strip_prefix("Invalid domain name: ") {
        return Some(("dns.invalidDomain", one("name", name)));
    }
    if let Some(kind) = message.strip_prefix("Invalid DNS record type: ") {
        return Some(("dns.invalidRecordType", one("kind", kind)));
    }
    if let Some(detail) = message.strip_prefix("DNS query failed: ") {
        return Some(("dns.queryFailed", one("detail", detail)));
    }
    if let Some(detail) = message.strip_prefix("Invalid DNS response: ") {
        return Some(("dns.invalidResponse", one("detail", detail)));
    }
    if let Some(rest) = message.strip_prefix("Failed to bind control listener ")
        && let Some((address, detail)) = rest.split_once(": ")
    {
        return Some(("service.listenFailed", two("address", address, "detail", detail)));
    }
    if let Some(rest) = message.strip_prefix("Failed to bind ")
        && let Some((address, detail)) = rest.split_once(": ")
    {
        return Some(("service.listenFailed", two("address", address, "detail", detail)));
    }
    if let Some(detail) = message.strip_prefix("Failed to fetch subscription: ") {
        return Some(("provider.fetchFailed", one("detail", detail)));
    }
    if let Some(detail) = message.strip_prefix("Failed to parse subscription: ") {
        return Some(("provider.parseFailed", one("detail", detail)));
    }
    if let Some(name) = message.strip_prefix("Duplicate outbound name: ") {
        return Some(("config.duplicateName", one("name", name)));
    }
    if let Some(name) = message.strip_prefix("Unknown outbound: ") {
        return Some(("config.unknownOutbound", one("name", name)));
    }
    if let Some(name) = message.strip_prefix("Circular dialer reference: ") {
        return Some(("config.dialerCycle", one("name", name)));
    }
    if let Some(detail) = message.strip_prefix("Invalid TLS certificate: ") {
        return Some(("tls.certInvalid", one("detail", detail)));
    }
    if let Some(detail) = message.strip_prefix("TLS handshake failed: ") {
        return Some(("tls.handshakeFailed", one("detail", detail)));
    }
    None
}

pub(super) fn error_response(
    request_id: String,
    status: RuntimeStatus,
    code: Option<&str>,
    params: BTreeMap<String, String>,
    message: impl Into<String>,
    error_kind: Option<ErrorKind>,
) -> Response {
    let message = message.into();
    let (error_code, error_params) = match code {
        Some(code) => (Some(code.to_owned()), params),
        None => classify_error(&message)
            .map(|(code, params)| (Some(code.to_owned()), params))
            .unwrap_or_default(),
    };
    Response {
        request_id,
        status,
        snapshot: None,
        config: None,
        answer: None,
        error: Some(message),
        error_code,
        error_params,
        error_kind,
    }
}

pub(super) fn answer_response(
    request_id: String,
    status: RuntimeStatus,
    result: Result<Option<String>, String>,
) -> Response {
    match result {
        Ok(answer) => Response {
            request_id,
            status,
            snapshot: None,
            config: None,
            answer,
            error: None,
            error_code: None,
            error_params: BTreeMap::new(),
            error_kind: None,
        },
        Err(message) => error_response(request_id, status, None, BTreeMap::new(), message, None),
    }
}

#[derive(Default)]
struct Output {
    snapshot: Option<session::ConnectionSnapshot>,
    config: Option<ProxyConfig>,
    answer: Option<String>,
}

impl Controller {
    pub fn handle(&self, request: Request) -> Response {
        let mut state = self.state.lock().unwrap();
        self.refresh(&mut state);
        if request.protocol_version != PROTOCOL_VERSION {
            return error_response(
                request.request_id,
                self.status(&state),
                Some("service.protocolIncompatible"),
                BTreeMap::new(),
                "Incompatible background service protocol version. Update Cage and the background service.",
                None,
            );
        }
        if matches!(request.action, Action::DataUsage) {
            let status = self.status(&state);
            let directory = self
                .storage
                .state
                .parent()
                .unwrap_or(std::path::Path::new("."))
                .to_path_buf();
            drop(state);
            return match serde_json::to_string(&crate::data_usage(&directory)).ok() {
                Some(answer) => answer_response(request.request_id, status, Ok(Some(answer))),
                None => error_response(
                    request.request_id,
                    status,
                    Some("service.dataUsageUnavailable"),
                    BTreeMap::new(),
                    "Unable to read storage usage right now.",
                    None,
                ),
            };
        }
        if matches!(request.action, Action::MemoryUsage) {
            let status = self.status(&state);
            let engine = state.live.as_ref().map(LiveEngine::snapshot);
            let rule_source_bytes = state
                .saved
                .config
                .as_ref()
                .map_or(0, ProxyConfig::rule_source_bytes);
            drop(state);
            let answer = crate::memory::sample(
                engine.as_ref().map(|generation| generation.engine.as_ref()),
                rule_source_bytes,
                session::SessionManager::global(),
            )
            .and_then(|snapshot| serde_json::to_string(&snapshot).ok());
            return match answer {
                Some(answer) => answer_response(request.request_id, status, Ok(Some(answer))),
                None => error_response(
                    request.request_id,
                    status,
                    Some("service.memoryUsageUnavailable"),
                    BTreeMap::new(),
                    "Unable to read memory usage right now.",
                    None,
                ),
            };
        }
        if matches!(
            request.action,
            Action::NextLocalPairing | Action::DecideLocalPairing { .. }
        ) {
            let status = self.status(&state);
            drop(state);
            if !self.supports_local_pairing() || stopped(&self.shutdown) {
                return error_response(
                    request.request_id,
                    status,
                    Some("service.localPairingUnavailable"),
                    BTreeMap::new(),
                    "Local pairing is unavailable.",
                    None,
                );
            }
            let result = match request.action {
                Action::NextLocalPairing => {
                    serde_json::to_string(&self.management_auth.next_local_pairing())
                        .map(Some)
                        .map_err(|error| error.to_string())
                }
                Action::DecideLocalPairing { id, approve } => self
                    .management_auth
                    .decide_local_pairing(&id, approve)
                    .map(|()| None),
                _ => unreachable!(),
            };
            return answer_response(request.request_id, status, result);
        }
        // Password operations bypass the general action replay cache.
        if let Action::SetManagementPassword { password } = request.action {
            let status = self.status(&state);
            drop(state);
            let result = if stopped(&self.shutdown) {
                Err("Background service is stopping.".into())
            } else {
                self.management_auth.set_password(&password).map(|()| None)
            };
            return answer_response(request.request_id, status, result);
        }
        if let Action::NetworkDiagnostics {
            request: diagnostic,
        } = &request.action
        {
            let result = if stopped(&self.shutdown) {
                Err("Background service is stopping.".into())
            } else {
                self.diagnostics
                    .request(
                        diagnostic.clone(),
                        state.saved.config.clone(),
                        state.saved.revision,
                        self.backend_kind.as_str().into(),
                        session::SessionManager::global().instance_id().to_owned(),
                    )
                    .map(Some)
            };
            return answer_response(request.request_id, self.status(&state), result);
        }
        if let Action::Providers { request: operation } = &request.action {
            drop(state);
            let result = self.provider_request(operation.clone()).map(Some);
            let state = self.state.lock().unwrap();
            return answer_response(request.request_id, self.status(&state), result);
        }
        if matches!(
            request.action,
            Action::Acme { .. }
                | Action::TlsCapture { .. }
                | Action::RuleUsage { .. }
                | Action::ApplicationUsage { .. }
                | Action::Events { .. }
                | Action::LinkCheck { .. }
                | Action::LogSettings { .. }
                | Action::ReadLogs
                | Action::Measure { .. }
                | Action::Quality { .. }
                | Action::ResetQuality
                | Action::DnsQuality { .. }
                | Action::ResetDnsQuality
                | Action::DnsRecords { .. }
                | Action::History { .. }
        ) {
            return self.service_request(request, state);
        }
        if let Action::RuleTest { request: test } = &request.action {
            // Only capture a snapshot under the lock; DNS waits and rule-by-rule diagnostics must not block config updates or proxy toggling.
            let prepared = (|| {
                if stopped(&self.shutdown) {
                    return Err("Background service is stopping.".to_owned());
                }
                test.validate()?;
                let config = state
                    .saved
                    .config
                    .clone()
                    .ok_or("No proxy configuration is saved yet.")?;
                Ok((
                    state.live.as_ref().map(LiveEngine::snapshot),
                    config,
                    state.saved.revision,
                ))
            })();
            drop(state);
            let answer = prepared.and_then(|(snapshot, config, saved_revision)| {
                let exit = if test.resolve {
                    config.dns_exit()?
                } else {
                    outbound::Exit::default()
                };
                let (engine, revision, source) = if let Some(snapshot) = snapshot {
                    (
                        snapshot.engine,
                        snapshot.revision,
                        rule_test::Source::Running,
                    )
                } else {
                    (
                        Arc::new(Engine::new(&config)?),
                        saved_revision,
                        rule_test::Source::Saved,
                    )
                };
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                let report = runtime.block_on(engine.test_rule(test.clone(), exit))?;
                serde_json::to_string(&rule_test::Report {
                    source,
                    revision: Some(revision),
                    report,
                })
                .map_err(|e| e.to_string())
            });
            let state = self.state.lock().unwrap();
            return answer_response(request.request_id, self.status(&state), answer.map(Some));
        }
        if let Action::Lookup { name, kind } = &request.action {
            let prepared = self.resolver(&state);
            drop(state);
            let answer =
                prepared.and_then(|(service, exit)| lookup(service, exit, name, kind.as_deref()));
            let state = self.state.lock().unwrap();
            return answer_response(request.request_id, self.status(&state), answer.map(Some));
        }
        let fingerprint = serde_json::to_string(&request.action).unwrap();
        let mut action = request.action.clone();
        let mut initial_sources = None;
        let invalid_id = request.request_id.is_empty() || request.request_id.len() > 128;
        loop {
            if let Some((_, previous, reply)) = state
                .replies
                .iter()
                .find(|(id, _, _)| id == &request.request_id)
            {
                if previous == &fingerprint {
                    return reply.clone();
                }
                return error_response(
                    request.request_id,
                    self.status(&state),
                    Some("service.duplicateRequestId"),
                    BTreeMap::new(),
                    "Request ID was already used for another action.",
                    None,
                );
            }
            if initial_sources.is_some() || invalid_id || stopped(&self.shutdown) {
                break;
            }
            let use_saved = matches!(action, Action::Enable { config: None, .. });
            let mut saved = use_saved.then(|| state.saved.config.clone()).flatten();
            let submission = match &mut action {
                Action::Apply {
                    config,
                    expected_revision,
                } => Some((config, *expected_revision)),
                Action::Enable { config, expected_revision } if state.worker.is_none() => {
                    config.as_mut().or(saved.as_mut()).map(|config| (config, *expected_revision))
                }
                _ => None,
            };
            let Some((config, expected_revision)) = submission else {
                break;
            };
            let revision = Self::check_revision(&state, expected_revision);
            let ready = if use_saved {
                revision
            } else {
                revision.and_then(|()| self.inherit(config, state.saved.config.as_ref()))
            };
            if let Err(error) = ready {
                initial_sources = Some(Err(error));
                break;
            }
            // Allow status reads and other requests during downloads; re-check revision and request receipts afterward.
            drop(state);
            let downloaded = if use_saved {
                providers::prepare_geo(
                    config, Some(self.provider_directory()), None, engine::providers::GeoRefresh::Due,
                ).map(|_| Vec::new())
            } else {
                providers::prepare_submission(config, self.provider_directory())
            };
            state = self.state.lock().unwrap();
            self.refresh(&mut state);
            initial_sources = Some(Self::check_revision(&state, expected_revision).and(downloaded));
        }
        let previous_context = (state.saved.revision, state.saved.enabled);
        let previous_running = state.worker.is_some();
        let previous_config =
            matches!(request.action, Action::Apply { .. } | Action::Enable { .. })
                .then(|| state.saved.config.clone())
                .flatten();
        let result = if invalid_id {
            Err(Failure::coded("service.invalidRequestId", "Invalid request ID."))
        } else if stopped(&self.shutdown) && !matches!(request.action, Action::Status) {
            Err(Failure::coded("service.stopping", "Background service is stopping."))
        } else {
            initial_sources
                .unwrap_or_else(|| Ok(Vec::new()))
                .map_err(Failure::from)
                .and_then(|snapshots| self.execute(&mut state, action, &snapshots))
        };
        self.notify_config_transition(&state, previous_context, previous_config.as_ref());
        if previous_running != state.worker.is_some() && !matches!(request.action, Action::Shutdown)
        {
            self.runtime_events.sink.record(
                if state.worker.is_some() {
                    events::Kind::ProxyEnabled
                } else {
                    events::Kind::ProxyDisabled
                },
                events::Source::Backend,
            );
        }
        let (output, failure) = match result {
            Ok(output) => (output, None),
            Err(failure) => (Output::default(), Some(failure)),
        };
        if let Some(failure) = &failure {
            tracing::error!(request_id = %request.request_id, error = %failure.message, "runtime action failed");
        }
        let reply = Response {
            request_id: request.request_id.clone(),
            status: self.status(&state),
            snapshot: output.snapshot,
            config: output.config,
            answer: output.answer,
            error_kind: failure.as_ref().and_then(|failure| failure.kind),
            error_code: failure.as_ref().and_then(|failure| failure.code.clone()),
            error_params: failure
                .as_ref()
                .map(|failure| failure.params.clone())
                .unwrap_or_default(),
            error: failure.map(|failure| failure.message),
        };
        // Status reads do not consume action receipt cache slots; retrying the same write request will not re-execute it.
        if !matches!(
            request.action,
            Action::Status
                | Action::Snapshot
                | Action::ConnectionRates { .. }
                | Action::Stats
                | Action::Validate { .. }
                | Action::Config
        ) {
            state
                .replies
                .push_back((request.request_id, fingerprint, reply.clone()));
            if state.replies.len() > 128 {
                state.replies.pop_front();
            }
        }
        reply
    }

    /// Builds a DNS service from the saved configuration while the proxy is disabled.
    fn resolver(&self, state: &State) -> Result<(Arc<dns::Service>, outbound::Exit), String> {
        let config = state
            .saved
            .config
            .clone()
            .ok_or("No proxy configuration is saved yet.")?;
        let exit = config.dns_exit()?;
        let service = match &state.live {
            Some(live) => live.snapshot().engine.dns(),
            None => self.prepare_engine(&config)?.dns(),
        };
        Ok((
            service.ok_or("DNS is not enabled in the current configuration.")?,
            exit,
        ))
    }

    fn execute(
        &self,
        state: &mut State,
        action: Action,
        snapshots: &[providers::CachedSnapshot],
    ) -> Result<Output, Failure> {
        match action {
            Action::Status => {}
            Action::Validate { mut config } => {
                self.inherit(&mut config, state.saved.config.as_ref())?;
                self.check_capture(&config)?;
                self.validate(&config)?;
            }
            Action::Config => {
                return Ok(Output {
                    config: state.saved.config.clone(),
                    ..Output::default()
                });
            }
            Action::MemoryUsage
            | Action::DataUsage
            | Action::Acme { .. }
            | Action::SetManagementPassword { .. }
            | Action::NextLocalPairing
            | Action::DecideLocalPairing { .. }
            | Action::Providers { .. }
            | Action::TlsCapture { .. }
            | Action::RuleTest { .. }
            | Action::Lookup { .. }
            | Action::LogSettings { .. }
            | Action::ReadLogs
            | Action::Quality { .. }
            | Action::ApplicationUsage { .. }
            | Action::RuleUsage { .. }
            | Action::ResetQuality
            | Action::DnsQuality { .. }
            | Action::ResetDnsQuality
            | Action::DnsRecords { .. }
            | Action::History { .. }
            | Action::Events { .. }
            | Action::NetworkDiagnostics { .. }
            | Action::LinkCheck { .. }
            | Action::Measure { .. } => {
                unreachable!("Queries do not go through serialized write handling")
            }
            Action::Snapshot | Action::Stats => {
                let full = matches!(action, Action::Snapshot);
                let sessions = session::SessionManager::global();
                let mut snapshot = if full {
                    sessions.snapshot()
                } else {
                    sessions.summary()
                };
                let rates = self.traffic_rates.lock().unwrap();
                let now = events::now();
                if let Some(current) = rates.current(now) {
                    snapshot.stats.upload_speed = current.upload;
                    snapshot.stats.download_speed = current.download;
                }
                snapshot.rate_history = Some(if full {
                    rates.overview(now)
                } else {
                    Vec::new()
                });
                return Ok(Output {
                    snapshot: Some(snapshot),
                    ..Output::default()
                });
            }
            Action::ConnectionRates { id, instance_id } => {
                let owner = session::SessionManager::global().instance_id();
                let series = (instance_id == owner)
                    .then(|| {
                        self.traffic_rates
                            .lock()
                            .unwrap()
                            .connection(id, events::now())
                    })
                    .flatten();
                return Ok(Output {
                    answer: Some(
                        serde_json::to_string(&series).map_err(|error| error.to_string())?,
                    ),
                    ..Output::default()
                });
            }
            Action::Close { id } => {
                if !session::SessionManager::global().abort(id) {
                    return Err(Failure {
                        kind: Some(ErrorKind::NotFound),
                        code: Some("common.connectionClosed".into()),
                        params: BTreeMap::new(),
                        message: "Connection has already closed.".into(),
                    });
                }
            }
            Action::CloseAll => session::SessionManager::global().abort_all(),
            Action::Apply {
                config,
                expected_revision,
            } => {
                self.apply_config(state, config, expected_revision, snapshots)?;
            }
            Action::Enable {
                config,
                expected_revision,
            } => {
                self.enable_config(state, config, expected_revision, snapshots)?;
            }
            Action::Disable { expected_revision } => {
                self.disable_config(state, expected_revision)?
            }
            Action::Shutdown => self.stop(state)?,
        }
        Ok(Output::default())
    }
}

fn lookup(
    service: Arc<dns::Service>,
    exit: outbound::Exit,
    name: &str,
    kind: Option<&str>,
) -> Result<String, String> {
    let request = dns::lookup::request(name, kind)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let context = dns::QueryContext {
        transport: flow::Transport::Tcp,
        exit,
    };
    let response = runtime
        .block_on(service.exchange_diagnostic(context, &request))
        .map_err(|error| format!("DNS query failed: {error}"))?;
    dns::lookup::render(&response).map_err(|error| format!("Invalid DNS response: {error}"))
}

#[cfg(test)]
mod error_code_tests {
    use super::*;

    #[test]
    fn classifies_high_frequency_runtime_errors_with_params() {
        let (code, params) =
            classify_error("Failed to bind control listener 127.0.0.1:9090: address in use")
                .unwrap();
        assert_eq!(code, "service.listenFailed");
        assert_eq!(params.get("address").map(String::as_str), Some("127.0.0.1:9090"));
        assert_eq!(params.get("detail").map(String::as_str), Some("address in use"));

        let (code, params) = classify_error("Invalid domain name: bad..host").unwrap();
        assert_eq!(code, "dns.invalidDomain");
        assert_eq!(params.get("name").map(String::as_str), Some("bad..host"));

        let (code, params) = classify_error("Configuration was updated elsewhere. Reload and try again.").unwrap();
        assert_eq!(code, "service.configChanged");
        assert!(params.is_empty());

        assert!(classify_error("some low-frequency internal diagnostic detail").is_none());
    }
}
