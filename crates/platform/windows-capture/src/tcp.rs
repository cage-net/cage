use crate::routing;
use flow::FlowDescriptor;
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Reason a relay failed; `Display` produces the log message.
#[derive(Debug)]
pub(super) enum RelayError {
    /// Connection was disconnected.
    Cancelled,
    /// Connection stopped with the capture session.
    Stopped,
    /// Outbound connection could not be established.
    Connect(String),
    /// Established connection failed during transfer.
    Transfer(String),
    Other(String),
}

impl RelayError {
    fn transfer(context: impl std::fmt::Display, error: io::Error) -> Self {
        Self::Transfer(format!("{context}: {error}"))
    }
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("Disconnected"),
            Self::Stopped => f.write_str("Connection stopped with capture session"),
            Self::Connect(message) | Self::Transfer(message) | Self::Other(message) => {
                f.write_str(message)
            }
        }
    }
}

impl From<String> for RelayError {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

fn apply_inspection(flow: &mut FlowDescriptor, inspection: inspect::Inspection) {
    flow.protocol = Some(inspection.protocol);
    if let Some(host) = inspection.host {
        flow.domain = Some(host);
        flow.domain_source = Some(match inspection.protocol {
            inspect::AppProtocol::Http => flow::DomainSource::Http,
            _ => flow::DomainSource::Sni,
        });
    }
}

/// Relay a TCP connection captured by NetFilter.
#[tracing::instrument(name = "captured_tcp", skip_all, fields(capture_flow_id = flow.id, %target))]
pub(super) async fn relay_routed(
    mut client: tokio::net::TcpStream,
    stop: Arc<AtomicBool>,
    engine: Arc<engine::Engine>,
    flow: FlowDescriptor,
    target: SocketAddr,
) -> Result<(u64, u64), RelayError> {
    let manager = session::SessionManager::global();
    #[cfg(feature = "internal-diagnostics")]
    let capture_flow_id = flow.id;
    let mut conn = session::Connection::admit(manager, session::Backend::WindowsNetfilter, flow);
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut prefix = Vec::new();
    if target.port() == 443
        || target.port() == 80
        || engine.uses_domain()
        || engine.depends_on_protocol(conn.descriptor())
    {
        let timing = conn.timing().clone();
        let cancel = conn.cancellation();
        let inspect = async {
            loop {
                match inspect::stream(&prefix) {
                    inspect::Outcome::Done(inspection) => {
                        apply_inspection(conn.descriptor_mut(), inspection);
                        break;
                    }
                    inspect::Outcome::Unknown => break,
                    inspect::Outcome::Incomplete => {}
                }
                if prefix.len() >= inspect::MAX_BUFFER {
                    break;
                }
                let mut buffer = [0u8; 4096];
                let limit = buffer.len().min(inspect::MAX_BUFFER - prefix.len());
                let read = client.read(&mut buffer[..limit]);
                let count = if prefix.is_empty() {
                    match tokio::time::timeout(Duration::from_millis(200), read).await {
                        Ok(count) => count?,
                        Err(_) => break,
                    }
                } else {
                    read.await?
                };
                if count == 0 {
                    break;
                }
                prefix.extend_from_slice(&buffer[..count]);
            }
            Ok::<(), io::Error>(())
        };
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(RelayError::Cancelled),
            result = tokio::time::timeout(
                Duration::from_millis(500),
                timing.scope(outbound::timing::measure("stream-inspect", inspect)),
            ) => result,
        };
        if let Ok(Err(error)) = result {
            conn.fail(None, None, "Traffic detection failed", error.to_string());
            return Err(RelayError::transfer("TCP traffic detection failed", error));
        }
    }
    let span = conn.timing().span("rule");
    let (decision, rule) = routing::decide(&engine, conn.descriptor_mut());
    tracing::debug!(connection_id = conn.descriptor().id, ?decision, ?rule, domain = ?conn.descriptor().domain, process = ?conn.descriptor().application.as_ref().map(|app| &app.executable), "Rule evaluation complete");
    let identity = engine.hinted_rule_identity(conn.descriptor(), rule);
    let selection = routing::choose(&engine, decision);
    span.complete();
    let selected = match selection {
        Ok(Some(selected)) => selected,
        Ok(None) => {
            conn.reject(rule, identity);
            return Err(RelayError::Other("TCP connection rejected by rule".into()));
        }
        Err(error) => {
            conn.fail(rule, identity, "Outbound failed", error.clone());
            return Err(RelayError::Other(error));
        }
    };
    let route = selected.name;
    let outbound_target = outbound::Target {
        host: routing::target_host(conn.descriptor(), target.ip(), selected.proxied),
        port: target.port(),
    };
    #[cfg(feature = "internal-diagnostics")]
    let flow = FlowDescriptor {
        id: capture_flow_id,
        ..conn.descriptor().clone()
    };
    let Some(conn) = conn.forward(
        rule,
        identity,
        routing::selected_outbound(selected),
        outbound_target,
    ) else {
        return Err(RelayError::Cancelled);
    };
    let active = conn.guard.connection.clone();
    let connect_started = Instant::now();
    let connect_timeout = engine.tweak().connect_timeout();
    tracing::debug!(outbound = %route, host = %conn.target.host, port = conn.target.port, "Connecting to outbound");
    let stream_result = tokio::select! {
        biased;
        _ = active.cancelled() => Err(RelayError::Cancelled),
        _ = async { while !stop.load(Ordering::Acquire) { tokio::time::sleep(Duration::from_millis(10)).await; } } => Err(RelayError::Stopped),
        result = async {
            let upstream = session::relay::connect_tcp(&active, &*conn.outbound, &conn.target, outbound::Exit::default(), connect_timeout)
            .await
            .map_err(|error| RelayError::Connect(match error {
                session::relay::ConnectError::Timeout => format!("TCP outbound connect timed out for {target} (outbound {route}): exceeded {}s", connect_timeout.as_secs_f64()),
                session::relay::ConnectError::Outbound(error) => format!("TCP outbound connect failed for {target} (outbound {route}): {error:?}"),
            }))?;
            active.set_connection_info(upstream.info);
            let mut upstream = upstream.io;
            tracing::debug!(outbound = %route, elapsed_ms = connect_started.elapsed().as_millis() as u64, "Outbound connection established");
            manager.mark_connected(active.id);
            if !prefix.is_empty() {
                upstream
                    .write_all(&prefix)
                    .await
                    .map_err(|e| RelayError::transfer(format_args!("TCP initial payload write failed for {target} (outbound {route})"), e))?;
                active.record_upload(&prefix, manager);
                tracing::trace!(bytes = prefix.len(), "Sent TCP initial payload");
            }
            tracing::debug!("Starting bidirectional relay");
            let mut client = session::TrackedStream::new(client, active.clone(), manager);
            session::relay::relay_tcp(&mut client, &mut upstream)
                .await
                .map_err(|e| RelayError::transfer(format_args!("TCP data relay failed for {target} (outbound {route})"), e))
        } => result,
    };
    match &stream_result {
        _ if active.is_cancelled() || stop.load(Ordering::Acquire) => conn.guard.cancel(),
        Ok(_) => conn.guard.finish("Closed"),
        Err(RelayError::Connect(message)) => conn.guard.fail("Outbound failed", message),
        Err(e) => conn.guard.fail("Transfer interrupted", e.to_string()),
    }
    if let Err(error) = &stream_result {
        if stop.load(Ordering::Acquire) || active.is_cancelled() {
            tracing::debug!(%error, "TCP relay cancelled");
        } else {
            tracing::warn!(%error, "TCP relay failed");
        }
    }
    let (sent, received) = stream_result?;
    let total_sent = sent + prefix.len() as u64;
    tracing::debug!(outbound = %route, sent_bytes = total_sent, received_bytes = received, "TCP relay finished");
    #[cfg(feature = "internal-diagnostics")]
    println!(
        "{}",
        serde_json::json!({"flow":flow,"connectionId":active.id,"route":route,"redirected":true,"sentBytes":total_sent,"receivedBytes":received})
    );
    Ok((total_sent, received))
}
