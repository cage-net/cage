//! Runtime state of a logical connection. Mutated exclusively during admission, then shared between the relay task and manager once registered.
use crate::{
    Active, Backend, ConnectionMeta, SessionGuard, SessionManager, Unforwarded, connection_timing,
    endpoint, usage::Context,
};
use flow::{AppProtocol, FlowDescriptor, RuleIdentity, Transport};
use outbound::{Outbound, QualityIdentity, Target, timing::Trace};
use std::{sync::Arc, time::Instant};

pub struct Connection<S = Active> {
    pub id: u64,
    pub(super) start_time_ms: u64,
    pub(super) start_instant: Instant,
    pub timing: Trace,
    pub(super) cancel: tokio_util::sync::CancellationToken,
    data: ConnectionData,
    state: S,
}

/// During admission, the inbound exclusively populates the flow descriptor.
pub struct Preparing;

/// Management clients can inspect admission info and live timing without waiting for the inbound to finish stream inspection.
#[derive(Clone)]
pub(super) struct PendingConnection {
    pub start_time: u64,
    pub started: Instant,
    pub transport: Transport,
    pub flow: ConnectionMeta,
    pub timing: Trace,
    pub cancel: tokio_util::sync::CancellationToken,
}

enum ConnectionData {
    Captured {
        flow: FlowDescriptor,
        backend: Backend,
        rule: RuleMatch,
        app: Option<Box<ApplicationDisplay>>,
        outbound: Option<String>,
    },
    Imported {
        meta: Box<ConnectionMeta>,
        transport: Transport,
    },
}

#[derive(Default)]
struct RuleMatch {
    text: Option<String>,
    identity: Option<RuleIdentity>,
    id: Option<Arc<str>>,
}

/// Platform-supplied owning application metadata for display and usage accounting.
pub struct ApplicationDisplay {
    pub name: String,
    pub identifier: String,
    pub path: String,
    pub application: Option<flow::ApplicationIdentity>,
}

/// Exclusive ownership during admission. Records a closed entry if dropped before handoff.
pub struct PreparationGuard<'a> {
    manager: &'a SessionManager,
    connection: Option<Connection<Preparing>>,
}

pub struct SelectedOutbound<'a> {
    pub name: &'a str,
    pub proxied: bool,
    pub quality: Option<QualityIdentity>,
    pub outbound: Arc<dyn Outbound>,
}

/// Cleanup guard and dial parameters for a relay task. Shared `Connection` state lives inside the guard.
pub struct ForwardingConnection<'a> {
    pub guard: SessionGuard<'a>,
    pub outbound: Arc<dyn Outbound>,
    pub target: Target,
}

impl Connection<Preparing> {
    pub fn admit(
        manager: &SessionManager,
        backend: Backend,
        flow: FlowDescriptor,
    ) -> PreparationGuard<'_> {
        Self::admit_with_application(manager, backend, flow, None)
    }

    pub fn admit_with_application(
        manager: &SessionManager,
        backend: Backend,
        mut flow: FlowDescriptor,
        app: Option<ApplicationDisplay>,
    ) -> PreparationGuard<'_> {
        let start = manager.begin();
        flow.id = start.id;
        let connection = Self {
            id: start.id,
            start_time_ms: start.time_ms,
            start_instant: start.instant,
            timing: connection_timing(flow.transport),
            data: ConnectionData::Captured {
                flow,
                backend,
                rule: RuleMatch::default(),
                app: app.map(Box::new),
                outbound: None,
            },
            cancel: Default::default(),
            state: Preparing,
        };
        let pending = PendingConnection {
            start_time: start.time_ms,
            started: start.instant,
            transport: connection.transport(),
            flow: connection.base_metadata(),
            timing: connection.timing.clone(),
            cancel: connection.cancel.clone(),
        };
        manager.active.lock().unwrap().insert(
            start.id,
            crate::LiveConnection::Preparing(Arc::new(pending)),
        );
        PreparationGuard {
            manager,
            connection: Some(connection),
        }
    }

    pub(super) fn import(
        manager: &SessionManager,
        transport: Transport,
        mut flow: ConnectionMeta,
    ) -> Self {
        let start = manager.begin();
        let timing = connection_timing(transport);
        flow.record_rule_id();
        Self {
            id: start.id,
            start_time_ms: start.time_ms,
            start_instant: start.instant,
            timing,
            data: ConnectionData::Imported {
                meta: Box::new(flow),
                transport,
            },
            cancel: Default::default(),
            state: Preparing,
        }
    }

    pub(super) fn activate(self, state: Active) -> Connection<Active> {
        let Self {
            id,
            start_time_ms,
            start_instant,
            timing,
            data,
            cancel,
            state: Preparing,
        } = self;
        Connection {
            id,
            start_time_ms,
            start_instant,
            timing,
            data,
            cancel,
            state,
        }
    }
}

impl<S> Connection<S> {
    pub fn descriptor(&self) -> Option<&FlowDescriptor> {
        match &self.data {
            ConnectionData::Captured { flow, .. } => Some(flow),
            ConnectionData::Imported { .. } => None,
        }
    }

    pub fn transport(&self) -> Transport {
        match &self.data {
            ConnectionData::Captured { flow, .. } => flow.transport,
            ConnectionData::Imported { transport, .. } => *transport,
        }
    }

    pub(super) fn set_outbound(&mut self, name: &str) {
        let (outbound, trace) = match &mut self.data {
            ConnectionData::Captured { outbound, flow, .. } => (outbound, &mut flow.route_trace),
            ConnectionData::Imported { meta, .. } => {
                (&mut meta.outbound_name, &mut meta.route_trace)
            }
        };
        *outbound = Some(name.to_owned());
        flow::RouteTrace::resolve_pass_fallback(trace, name);
    }

    pub(super) fn make_origin(&self, instance: &str) -> outbound::origin::Origin {
        let context = self.usage_context();
        let source = match &self.data {
            ConnectionData::Captured { flow, .. } => flow.source.as_ref(),
            ConnectionData::Imported { meta, .. } => meta.source.as_ref(),
        };
        let dns_flow = match &self.data {
            ConnectionData::Captured { flow, rule, .. } if rule.text.as_deref() == Some("DNS") => {
                Some(Box::new(flow.clone()))
            }
            _ => None,
        };
        outbound::origin::Origin {
            dns_flow,
            connection: Some((instance.to_owned(), self.id)),
            app_name: context.app_name.to_owned(),
            app_identifier: context.app_identifier.to_owned(),
            app_path: context.app_path.to_owned(),
            client: source.map(|source| endpoint(&source.host, source.port)),
            route: context.outbound.unwrap_or_default().to_owned(),
        }
    }

    pub(super) fn inbound(&self) -> Option<&flow::InboundContext> {
        match &self.data {
            ConnectionData::Captured { flow, .. } => flow.inbound.as_ref(),
            ConnectionData::Imported { meta, .. } => meta.inbound.as_ref(),
        }
    }

    pub(super) fn protocol(&self) -> Option<&str> {
        match &self.data {
            ConnectionData::Captured { flow, rule, .. } => flow
                .protocol
                .map(AppProtocol::name)
                .or_else(|| crate::is_dns(flow, rule.text.as_deref()).then_some("dns")),
            ConnectionData::Imported { meta, .. } => meta.protocol.as_deref(),
        }
    }

    pub(super) fn usage_context(&self) -> Context<'_> {
        match &self.data {
            ConnectionData::Captured {
                flow,
                rule,
                app,
                outbound,
                ..
            } => {
                let (app_name, app_identifier, app_path) = if let Some(app) = app {
                    (
                        app.name.as_str(),
                        app.identifier.as_str(),
                        app.path.as_str(),
                    )
                } else {
                    let path = flow
                        .application
                        .as_ref()
                        .and_then(|app| app.executable.as_deref())
                        .unwrap_or_default();
                    let identifier = flow
                        .application
                        .as_ref()
                        .and_then(|app| app.bundle_id.as_deref())
                        .unwrap_or_default();
                    (
                        path.rsplit(['/', '\\']).next().unwrap_or_default(),
                        identifier,
                        path,
                    )
                };
                Context {
                    matched_rule: rule.text.as_deref(),
                    rule_identity: rule.identity.as_ref(),
                    app_name,
                    app_identifier,
                    app_path,
                    target_host: &flow.destination.host,
                    outbound: outbound.as_deref(),
                }
            }
            ConnectionData::Imported { meta, .. } => Context::from(meta.as_ref()),
        }
    }

    pub(super) fn base_metadata(&self) -> ConnectionMeta {
        match &self.data {
            ConnectionData::Captured {
                flow,
                backend,
                rule,
                app,
                outbound,
            } => {
                let mut metadata =
                    ConnectionMeta::from_descriptor(flow, *backend, rule.text.as_deref());
                metadata.rule_id = rule.id.clone();
                metadata.outbound_name = outbound.clone();
                if let Some(app) = app {
                    metadata.app_name.clone_from(&app.name);
                    metadata.app_identifier.clone_from(&app.identifier);
                    metadata.app_path.clone_from(&app.path);
                    metadata.application.clone_from(&app.application);
                }
                metadata
            }
            ConnectionData::Imported { meta, .. } => meta.as_ref().clone(),
        }
    }
}

impl Connection<Active> {
    pub(super) fn active(&self) -> &Active {
        &self.state
    }

    /// Snapshot metadata for the active list or closed history. Pre-routing flow metadata is retained until close.
    pub fn snapshot_metadata(&self) -> ConnectionMeta {
        let mut metadata = self.base_metadata();
        if let Some(inspection) = self.state.observed.get() {
            metadata.protocol.get_or_insert_with(|| inspection.protocol.name().to_owned());
            if metadata.domain.is_none() && let Some(host) = &inspection.host {
                metadata.domain = Some(host.clone());
                let source = match inspection.protocol {
                    AppProtocol::Http | AppProtocol::HttpConnect => "http",
                    _ => "sni",
                };
                metadata.domain_source = Some(source.to_owned());
            }
        }
        metadata.quality.clone_from(&self.state.quality_identity);
        metadata
    }
}

impl<'a> PreparationGuard<'a> {
    fn connection(&self) -> &Connection<Preparing> {
        self.connection.as_ref().expect("connection has not been handed off yet")
    }

    pub fn descriptor(&self) -> &FlowDescriptor {
        self.connection().descriptor().expect("captured connection holds a flow descriptor")
    }

    pub fn descriptor_mut(&mut self) -> &mut FlowDescriptor {
        match &mut self.connection.as_mut().expect("connection has not been handed off yet").data {
            ConnectionData::Captured { flow, .. } => flow,
            ConnectionData::Imported { .. } => unreachable!("captured connection holds a flow descriptor"),
        }
    }

    pub fn timing(&self) -> &Trace {
        &self.connection().timing
    }

    /// Updates the snapshot visible while awaiting inspection after the inbound discovers new source or target info.
    pub fn publish_metadata(&self) {
        let conn = self.connection();
        let flow = conn.base_metadata();
        if let Some(crate::LiveConnection::Preparing(pending)) =
            self.manager.active.lock().unwrap().get_mut(&conn.id)
        {
            Arc::make_mut(pending).flow = flow;
        }
    }

    pub fn cancellation(&self) -> tokio_util::sync::CancellationToken {
        self.connection().cancel.clone()
    }

    pub fn set_rule(&mut self, text: Option<&str>, identity: Option<RuleIdentity>) {
        if let ConnectionData::Captured { rule, .. } =
            &mut self.connection.as_mut().expect("connection has not been handed off yet").data
        {
            rule.text = text.map(str::to_owned);
            rule.id = identity.as_ref().map(|rule| Arc::from(rule.id.as_str()));
            rule.identity = identity;
        }
    }

    pub fn reject(mut self, matched_rule: Option<&str>, identity: Option<RuleIdentity>) {
        self.set_rule(matched_rule, identity);
        self.record(Unforwarded::Blocked);
    }

    pub fn fail(
        mut self,
        matched_rule: Option<&str>,
        identity: Option<RuleIdentity>,
        reason: &'static str,
        error: String,
    ) {
        self.set_rule(matched_rule, identity);
        self.record(Unforwarded::Failed { reason, error });
    }

    /// Returns `false` if the connection was already disconnected; the inbound must close the stream instead of handing it back to the OS.
    pub fn record(mut self, outcome: Unforwarded) -> bool {
        let conn = self.connection.take().expect("connection has not been handed off yet");
        self.manager.record_connection(conn, outcome)
    }

    pub fn forward(
        mut self,
        matched_rule: Option<&str>,
        identity: Option<RuleIdentity>,
        selected: SelectedOutbound<'_>,
        target: Target,
    ) -> Option<ForwardingConnection<'a>> {
        self.set_rule(matched_rule, identity);
        let manager = self.manager;
        let connection = self.register(selected.name, selected.proxied, selected.quality)?;
        Some(ForwardingConnection {
            guard: SessionGuard::new(manager, connection),
            outbound: selected.outbound,
            target,
        })
    }

    /// Transfers a registered connection to the relay task, which becomes responsible for closing it.
    pub fn register(
        mut self,
        outbound: &str,
        proxied: bool,
        quality: Option<QualityIdentity>,
    ) -> Option<Arc<Connection<Active>>> {
        let conn = self.connection.take().expect("connection has not been handed off yet");
        self.manager
            .register_active(conn, outbound, proxied, quality)
    }
}

impl Drop for PreparationGuard<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.connection.take() {
            self.manager.record_connection(conn, Unforwarded::Cancelled);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preparing(manager: &SessionManager) -> PreparationGuard<'_> {
        Connection::admit(
            manager,
            Backend::Tun,
            FlowDescriptor {
                source_mac: None,
                route_trace: None,
                tags: Default::default(),
                id: 0,
                transport: Transport::Tcp,
                source: None,
                destination: flow::Endpoint {
                    host: "192.0.2.1".into(),
                    port: 443,
                },
                domain: None,
                domain_source: None,
                query_domain: None,
                protocol: None,
                application: None,
                network: flow::NetworkContext {
                    interface: None,
                    interface_type: None,
                    service: None,
                    is_bound: None,
                },
                inbound: None,
            },
        )
    }

    #[test]
    fn abort_all_prevents_registration_and_system_pass() {
        let manager = SessionManager::default();
        let cancelled_before_register = preparing(&manager);
        let cancelled_before_bypass = preparing(&manager);
        manager.abort_all();
        assert!(
            cancelled_before_register
                .register("DIRECT", false, None)
                .is_none()
        );
        assert!(!cancelled_before_bypass.record(Unforwarded::Bypassed));
        let snapshot = manager.snapshot();
        assert!(snapshot.active.is_empty());
        assert_eq!(snapshot.closed.len(), 2);
        assert!(
            snapshot
                .closed
                .iter()
                .all(|item| item.status_text == "Disconnected")
        );
        assert_eq!(snapshot.stats.total_direct_requests, 0);
    }

    #[test]
    fn history_uses_the_identity_assigned_before_routing() {
        let manager = SessionManager::default();
        manager.rule_usage.set_enabled(true);
        let mut forwarding = preparing(&manager);
        let descriptor = forwarding.descriptor_mut();
        descriptor.domain = Some("example.test".into());
        descriptor.network.interface = Some("en0".into());
        descriptor.network.service = Some("Wi-Fi".into());
        descriptor.tags.insert(
            "test".into(),
            flow::TagValue::String("same allocation".into()),
        );
        let domain = descriptor.domain.as_ref().unwrap().as_ptr();
        let interface = descriptor.network.interface.as_ref().unwrap().as_ptr();
        let flow::TagValue::String(tag) = &descriptor.tags["test"] else {
            unreachable!()
        };
        let tag = tag.as_ptr();
        forwarding.publish_metadata();
        let snapshot = manager.snapshot();
        let [pending] = snapshot.active.as_slice() else {
            panic!("expected exactly one preparing connection")
        };
        assert_eq!(pending.flow.domain.as_deref(), Some("example.test"));
        assert_eq!(
            pending.flow.network.as_ref().unwrap().interface.as_deref(),
            Some("en0")
        );
        let forwarded_id = forwarding.descriptor().id;
        assert_eq!(forwarding.connection().transport(), Transport::Tcp);
        let trace_id = forwarding.timing().id();
        forwarding.timing().span("stream-inspect").complete();
        let rejected = preparing(&manager);
        let rejected_id = rejected.descriptor().id;
        rejected.timing().span("rule").complete();
        let cancelled = preparing(&manager);
        let cancelled_id = cancelled.descriptor().id;
        let running = cancelled.timing().span("stream-inspect");

        rejected.reject(Some("MATCH,REJECT"), None);
        drop(cancelled);
        drop(running);
        let conn = forwarding
            .forward(
                Some("MATCH,DIRECT"),
                Some(RuleIdentity {
                    id: "a".repeat(64),
                    revision: "b".repeat(64),
                    text: "MATCH,DIRECT".into(),
                    target: "DIRECT".into(),
                }),
                SelectedOutbound {
                    name: "DIRECT",
                    proxied: false,
                    quality: None,
                    outbound: Arc::new(outbound::Direct),
                },
                Target {
                    host: "192.0.2.1".into(),
                    port: 443,
                },
            )
            .unwrap();
        assert_eq!(conn.guard.connection.id, forwarded_id);
        assert_eq!(conn.guard.connection.transport(), Transport::Tcp);
        assert_eq!(conn.guard.connection.timing.id(), trace_id);
        let descriptor = conn.guard.connection.descriptor().unwrap();
        assert_eq!(descriptor.domain.as_ref().unwrap().as_ptr(), domain);
        assert_eq!(
            descriptor.network.interface.as_ref().unwrap().as_ptr(),
            interface
        );
        let flow::TagValue::String(value) = &descriptor.tags["test"] else {
            unreachable!()
        };
        assert_eq!(value.as_ptr(), tag);
        assert_eq!(
            manager.snapshot().active[0]
                .flow
                .network
                .as_ref()
                .unwrap()
                .interface
                .as_deref(),
            Some("en0")
        );
        conn.guard.connection.record_upload_bytes(9, &manager);
        conn.guard.finish("Closed");
        let usage = manager.rule_usage.drain();
        let [usage] = usage.as_slice() else {
            panic!("expected only rule-identified connection in usage")
        };
        assert_eq!(
            usage.key.application,
            format!("{}:{}", "a".repeat(64), "b".repeat(64))
        );
        assert_eq!(usage.stats.upload_bytes, 9);

        let snapshot = manager.snapshot();
        assert!(snapshot.active.is_empty());
        assert_eq!(snapshot.closed.len(), 3);
        for (id, status, phase, completion) in [
            (forwarded_id, "Closed", "stream-inspect", "completed"),
            (rejected_id, "Blocked", "rule", "completed"),
            (cancelled_id, "Disconnected", "stream-inspect", "cancelled"),
        ] {
            let item = snapshot
                .closed
                .iter()
                .find(|item| item.id == id.to_string())
                .unwrap();
            assert_eq!(item.status_text, status);
            assert_eq!(item.transport, "TCP");
            if id == forwarded_id {
                assert_eq!(
                    item.flow.network.as_ref().unwrap().service.as_deref(),
                    Some("Wi-Fi")
                );
                assert_eq!(
                    item.flow.tags.get("test"),
                    Some(&flow::TagValue::String("same allocation".into()))
                );
            }
            let timing = item.timing.as_ref().unwrap();
            assert_eq!(timing.stages.len(), if id == forwarded_id { 2 } else { 1 });
            let stage = &timing.stages[0];
            assert_eq!(
                (stage.name.as_str(), stage.status.as_str()),
                (phase, completion)
            );
        }
    }
}
