//! Diagnostics, measurement, history, logging, and statistics services for control requests.
use super::{answer_response, error_response};
use crate::controller::State;
use crate::{Action, Controller, Request, Response, measurement, providers, stopped};
use std::{collections::BTreeMap, path::Path, sync::MutexGuard};

impl Controller {
    pub(super) fn service_request(
        &self,
        request: Request,
        state: MutexGuard<'_, State>,
    ) -> Response {
        let mut measurement = match &request.action {
            Action::Measure { request } => Some(request.clone()),
            _ => None,
        };
        // Measurements use the daemon's current loop-prevention egress rather than stale values from the WebUI or desktop app.
        if let Some(
            measurement::Request::StartLatency { config }
            | measurement::Request::StartSpeedtest { config, .. },
        ) = measurement.as_mut()
            && let Some(saved) = &state.saved.config
        {
            if let Err(message) = providers::hydrate(
                config,
                self.storage.state.parent().unwrap_or(Path::new(".")),
            ) {
                return error_response(
                    request.request_id,
                    self.status(&state),
                    None,
                    BTreeMap::new(),
                    message,
                    None,
                );
            }
            let (saved, effective) = match saved.effective().and_then(|saved| {
                config
                    .effective()
                    .map(|effective| (saved, effective.into_owned()))
            }) {
                Ok(configs) => configs,
                Err(message) => {
                    return error_response(
                        request.request_id,
                        self.status(&state),
                        None,
                        BTreeMap::new(),
                        message,
                        None,
                    );
                }
            };
            *config = effective;
            config.bypass_dscp = saved.bypass_dscp;
            config.egress = saved.egress.clone();
            config.inbounds = saved.inbounds.clone();
            // Measurement configs must not reapply stale platform egress settings from the WebUI, which could overwrite loop-prevention marks.
            config.platforms.clear();
        }
        let quality_current = state
            .saved
            .config
            .as_ref()
            .and_then(|config| config.effective().ok())
            .map(|config| config.quality_identities())
            .unwrap_or_default();
        drop(state);
        let answer = match &request.action {
            Action::Acme { request } => {
                #[cfg(feature = "acme")]
                {
                    handle_acme_action(request)
                }
                #[cfg(not(feature = "acme"))]
                {
                    let _ = request;
                    Err(engine::feature_disabled("acme"))
                }
            }
            Action::TlsCapture { request } => {
                #[cfg(feature = "mitm")]
                {
                    serde_json::from_value(request.clone())
                        .map_err(|e| e.to_string())
                        .and_then(|request| self.tls_capture.request(request))
                        .and_then(|v| serde_json::to_string(&v).map_err(|e| e.to_string()))
                }
                #[cfg(not(feature = "mitm"))]
                {
                    let _ = request;
                    Err(engine::feature_disabled("mitm"))
                }
            }
            Action::ApplicationUsage { request } => self
                .application_usage
                .request(request.clone())
                .and_then(|snapshot| serde_json::to_string(&snapshot).map_err(|e| e.to_string())),
            Action::RuleUsage { request } => self
                .rule_usage
                .request(request.clone())
                .and_then(|snapshot| serde_json::to_string(&snapshot).map_err(|e| e.to_string())),
            Action::LogSettings { level } => crate::logging::settings(*level)
                .and_then(|settings| serde_json::to_string(&settings).map_err(|e| e.to_string())),
            Action::ReadLogs => crate::logging::read(),
            Action::Events { request } => self
                .runtime_events
                .request(request.clone())
                .and_then(|page| serde_json::to_string(&page).map_err(|e| e.to_string())),
            Action::LinkCheck { request } => {
                if stopped(&self.shutdown) {
                    Err("Background service is stopping.".into())
                } else {
                    self.link_checks
                        .request(request.clone())
                        .and_then(|s| serde_json::to_string(&s).map_err(|e| e.to_string()))
                }
            }
            Action::History { request } => {
                #[cfg(feature = "connection-history")]
                {
                    self.history
                        .query(request.clone())
                        .and_then(|page| serde_json::to_string(&page).map_err(|e| e.to_string()))
                }
                #[cfg(not(feature = "connection-history"))]
                {
                    let _ = request;
                    Err(engine::feature_disabled("connection-history"))
                }
            }
            Action::DnsQuality { query } => self
                .dns_quality
                .query(query.clone())
                .and_then(|snapshot| serde_json::to_string(&snapshot).map_err(|e| e.to_string())),
            Action::ResetDnsQuality => self.dns_quality.reset().map(|()| "null".into()),
            Action::DnsRecords { request } => self
                .dns_records
                .query(request.clone())
                .and_then(|page| serde_json::to_string(&page).map_err(|e| e.to_string())),
            Action::ResetQuality => self.quality.reset().map(|()| "null".into()),
            Action::Quality { query } => {
                self.quality.query(query.clone()).and_then(|mut snapshot| {
                    snapshot.bandwidth = quality_current
                        .iter()
                        .map(|identity| {
                            let mut bandwidth = outbound::bandwidth::node(identity)
                                .snapshot(outbound::bandwidth::now());
                            bandwidth.identity = identity.clone();
                            bandwidth
                        })
                        .collect();
                    snapshot.current = quality_current;
                    serde_json::to_string(&snapshot).map_err(|e| e.to_string())
                })
            }
            Action::Measure { .. } => {
                if stopped(&self.shutdown) {
                    Err("Background service is stopping.".into())
                } else {
                    self.measurements.handle(measurement.unwrap())
                }
            }
            _ => unreachable!(),
        };
        let state = self.state.lock().unwrap();
        answer_response(request.request_id, self.status(&state), answer.map(Some))
    }
}

#[cfg(feature = "acme")]
fn handle_acme_action(request: &serde_json::Value) -> Result<String, String> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Request {
        #[serde(default = "default_operation", alias = "action")]
        operation: String,
        #[serde(default)]
        id: Option<String>,
    }
    fn default_operation() -> String {
        "status".into()
    }
    let req: Request =
        serde_json::from_value(request.clone()).map_err(|e| format!("Invalid ACME control parameters: {e}"))?;
    match req.operation.trim().to_ascii_lowercase().as_str() {
        "status" => serde_json::to_string(&acme::global_status()).map_err(|e| e.to_string()),
        "renew" => {
            let status = acme::trigger_global_renew_blocking(req.id.as_deref())?;
            serde_json::to_string(&status).map_err(|e| e.to_string())
        }
        other => Err(format!("Unsupported ACME operation: {other}")),
    }
}
