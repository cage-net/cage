//! Rule usage statistics share bounded aggregate storage and are configured and cleared independently per rule dataset.
use crate::usage;
use std::{path::Path, sync::Arc};

pub use runtime_api::rule_usage::{Query, Request};

pub struct Rules(usage::Usage);
impl Rules {
    pub(crate) fn start(
        directory: &Path,
        collector: Arc<session::usage::Collector>,
        sink: crate::events::Sink,
    ) -> Self {
        Self(usage::Usage::start_dataset(
            directory, collector, sink, true,
        ))
    }
    pub fn flush(&self) {
        self.0.flush();
    }
    pub fn request(&self, request: Request) -> Result<serde_json::Value, String> {
        let (request, identity_prefix) = match request {
            Request::Read { query } => {
                let valid_id = |id: &str| {
                    id == "default" || id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
                };
                if query.rule_id.as_ref().is_some_and(|id| !valid_id(id))
                    || query
                        .revision
                        .as_ref()
                        .is_some_and(|r| r.len() != 64 || !r.bytes().all(|b| b.is_ascii_hexdigit()))
                    || query.revision.is_some() && query.rule_id.is_none()
                    || query
                        .route
                        .as_deref()
                        .is_some_and(|r| !matches!(r, "proxy" | "direct" | "blocked" | "observed"))
                {
                    return Err("Invalid rule filter.".into());
                }
                let application = query
                    .rule_id
                    .as_ref()
                    .zip(query.revision.as_ref())
                    .map(|(id, revision)| format!("{id}:{revision}"));
                let identity_prefix = if application.is_none() {
                    query.rule_id.map(|id| format!("{id}:"))
                } else {
                    None
                };
                (
                    usage::Request::Read {
                        query: usage::Query {
                            since: query.since,
                            until: query.until,
                            application,
                            route: query.route,
                            ..Default::default()
                        },
                    },
                    identity_prefix,
                )
            }
            Request::Configure { enabled } => (usage::Request::Configure { enabled }, None),
            Request::Clear => (usage::Request::Clear, None),
        };
        let mut snapshot = serde_json::to_value(
            self.0.request_with_identity_prefix(request, identity_prefix)?,
        )
        .map_err(|e| e.to_string())?;
        for field in ["rows", "totals"] {
            for row in snapshot[field].as_array_mut().expect("aggregated rows") {
                let row = row.as_object_mut().expect("aggregated row object");
                let identity = row.remove("application").unwrap();
                let (id, revision) = identity
                    .as_str()
                    .unwrap()
                    .split_once(':')
                    .ok_or("Invalid rule identity")?;
                row.insert("ruleId".into(), id.into());
                row.insert("revision".into(), revision.into());
                let text = row.remove("name").unwrap();
                let target = row.remove("identifier").unwrap();
                row.insert("text".into(), text);
                row.insert("target".into(), target);
            }
        }
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use session::{ConnectionMeta, SessionManager};
    fn directory() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("cage-rule-usage-{}", session::instance_id()))
    }
    fn engine(line: &str) -> engine::Engine {
        engine::Engine::new(&serde_json::from_value(serde_json::json!({"rules":[line]})).unwrap())
            .unwrap()
    }
    fn metadata(engine: &engine::Engine, line: Option<&str>) -> ConnectionMeta {
        ConnectionMeta {
            matched_rule: line.map(str::to_owned),
            rule_identity: engine.rule_identity(line),
            ..Default::default()
        }
    }
    fn read(rules: &Rules) -> serde_json::Value {
        rules
            .request(Request::Read {
                query: Default::default(),
            })
            .unwrap()
    }
    #[test]
    fn outcomes_routes_long_bytes_and_cancellation_are_counted_once() {
        let directory = directory();
        let manager = Arc::new(SessionManager::default());
        let rules = Rules::start(&directory, manager.rule_usage.clone(), Default::default());
        assert_eq!(read(&rules)["enabled"], false);
        rules.request(Request::Configure { enabled: true }).unwrap();
        let engine = engine("MATCH,DIRECT");
        let flow = || metadata(&engine, Some("MATCH,DIRECT"));
        let active = manager.create_active(flow::Transport::Tcp, flow(), "DIRECT", false);
        manager.mark_connected(active.id);
        manager.mark_connected(active.id);
        active.record_upload_bytes(17, &manager);
        active.record_download(31, &manager);
        assert_eq!(read(&rules)["totals"][0]["downloadBytes"], 31);
        active.record_download(9, &manager);
        manager.fail_active(active.id, "Transfer interrupted", "synthetic");
        let failed = manager.create_active(flow::Transport::Tcp, flow(), "DIRECT", false);
        manager.fail_active(failed.id, "Connect failed", "synthetic");
        manager.fail_active(failed.id, "Duplicate failure", "synthetic");
        let cancelled = manager.create_active(flow::Transport::Tcp, flow(), "DIRECT", false);
        manager.close_cancelled(cancelled.id);
        manager.record_blocked(flow::Transport::Udp, flow());
        manager.record_bypassed(flow::Transport::Tcp, flow());
        let snapshot = read(&rules);
        let direct = snapshot["totals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["route"] == "direct")
            .unwrap();
        assert_eq!(direct["connections"], 3);
        assert_eq!(direct["connected"], 1);
        assert_eq!(direct["connectFailed"], 1);
        assert_eq!(direct["transferErrors"], 1);
        assert_eq!(direct["cancelled"], 1);
        assert_eq!(direct["downloadBytes"], 40);
        for route in ["blocked", "observed"] {
            let row = snapshot["totals"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["route"] == route)
                .unwrap();
            assert_eq!(row["connections"], 1);
            assert_eq!(row["connectFailed"], 0);
        }
        assert!(snapshot["rows"][0].get("application").is_none());
        drop(rules);
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn revision_filter_restart_and_independent_clear_preserve_application_usage() {
        let directory = directory();
        let manager = Arc::new(SessionManager::default());
        let rules = Rules::start(&directory, manager.rule_usage.clone(), Default::default());
        let app = usage::Usage::start(&directory, manager.usage.clone(), Default::default());
        rules.request(Request::Configure { enabled: true }).unwrap();
        app.request(usage::Request::Configure { enabled: true })
            .unwrap();
        let old = engine("MATCH,DIRECT");
        let new = engine("MATCH,REJECT");
        let old_flow = metadata(&old, Some("MATCH,DIRECT"));
        let new_flow = metadata(&new, Some("MATCH,REJECT"));
        let old_identity = old_flow.rule_identity.clone().unwrap();
        assert_eq!(old_identity.id, new_flow.rule_identity.as_ref().unwrap().id);
        let long = manager.create_active(flow::Transport::Tcp, old_flow, "DIRECT", false);
        long.record_download(12, &manager);
        manager.record_blocked(flow::Transport::Tcp, new_flow);
        let snapshot = rules
            .request(Request::Read {
                query: Query {
                    rule_id: Some(old_identity.id.clone()),
                    ..Default::default()
                },
            })
            .unwrap();
        assert_eq!(snapshot["rows"].as_array().unwrap().len(), 2);
        let snapshot = rules
            .request(Request::Read {
                query: Query {
                    rule_id: Some(old_identity.id.clone()),
                    revision: Some(old_identity.revision.clone()),
                    route: Some("direct".into()),
                    ..Default::default()
                },
            })
            .unwrap();
        assert_eq!(snapshot["rows"].as_array().unwrap().len(), 1);
        assert_eq!(snapshot["rows"][0]["text"], "MATCH,DIRECT");
        rules
            .request(Request::Configure { enabled: false })
            .unwrap();
        long.record_download(999, &manager);
        rules.request(Request::Configure { enabled: true }).unwrap();
        long.record_download(8, &manager);
        assert_eq!(
            read(&rules)["totals"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["route"] == "direct")
                .unwrap()["downloadBytes"],
            20
        );
        drop(rules);
        let rules = Rules::start(&directory, manager.rule_usage.clone(), Default::default());
        assert_eq!(read(&rules)["rows"].as_array().unwrap().len(), 2);
        let before = app
            .request(usage::Request::Read {
                query: Default::default(),
            })
            .unwrap()
            .totals
            .iter()
            .map(|r| r.stats.download_bytes)
            .sum::<u64>();
        let cleared = rules.request(Request::Clear).unwrap();
        assert_eq!(cleared["enabled"], true);
        assert!(cleared["rows"].as_array().unwrap().is_empty());
        assert_eq!(
            app.request(usage::Request::Read {
                query: Default::default()
            })
            .unwrap()
            .totals
            .iter()
            .map(|r| r.stats.download_bytes)
            .sum::<u64>(),
            before
        );
        long.record_download(5, &manager);
        let snapshot = read(&rules);
        assert_eq!(snapshot["totals"][0]["downloadBytes"], 5);
        assert_eq!(snapshot["totals"][0]["connections"], 0);
        drop(rules);
        drop(app);
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn missing_identity_is_reported_and_internal_routes_are_excluded() {
        let directory = directory();
        let manager = Arc::new(SessionManager::default());
        let rules = Rules::start(&directory, manager.rule_usage.clone(), Default::default());
        rules.request(Request::Configure { enabled: true }).unwrap();
        manager.record_blocked(flow::Transport::Tcp, Default::default());
        manager.record_blocked(
            flow::Transport::Tcp,
            ConnectionMeta {
                matched_rule: Some("DNS".into()),
                ..Default::default()
            },
        );
        let snapshot = read(&rules);
        assert_eq!(snapshot["dropped"], 1);
        assert!(snapshot["rows"].as_array().unwrap().is_empty());
        assert!(
            rules
                .request(Request::Read {
                    query: Query {
                        rule_id: Some("invalid".into()),
                        ..Default::default()
                    }
                })
                .is_err()
        );
        assert!(
            rules
                .request(Request::Read {
                    query: Query {
                        route: Some("invalid".into()),
                        ..Default::default()
                    }
                })
                .is_err()
        );
        drop(rules);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
