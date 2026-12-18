//! Unified foreground and background connection management (`cage connections`).
use crate::cli::{self, ConnectionsAction};
use session::{ConnectionSnapshot, management::ConnectionHub};
use std::collections::HashSet;

#[cfg(feature = "daemon")]
use runtime_api::{Action, ClientError, RuntimeClient, portable_endpoint, service_endpoint};

#[cfg(feature = "daemon")]
const DAEMON_RUNTIME_NAME: &str = "Background Service";

pub async fn run(args: cli::Connections) -> Result<(), String> {
    tokio::task::spawn_blocking(move || run_blocking(args))
        .await
        .map_err(|error| error.to_string())?
}

fn run_blocking(args: cli::Connections) -> Result<(), String> {
    #[cfg(feature = "daemon")]
    if let Some(endpoint) = resolve_daemon_endpoint(args.endpoint, args.instance.is_some())? {
        return run_on_daemon(&endpoint, args.action);
    }
    if let Some(instance) = args.instance {
        let trimmed = instance.trim();
        if trimmed.is_empty() {
            return Err("instance ID must not be empty".into());
        }
        return run_on_instance(trimmed, args.action);
    }
    match args.action {
        ConnectionsAction::List => {
            let snapshots = collect_all_snapshots();
            if snapshots.is_empty() {
                return Err("no running proxy instance found".into());
            }
            let output = if snapshots.len() == 1 {
                let (name, snapshot) = snapshots.into_iter().next().unwrap();
                ConnectionHub::normalize_snapshot(&name, snapshot)
            } else {
                ConnectionHub::default().merge_snapshots(snapshots, true)
            };
            print_snapshot(&output)
        }
        ConnectionsAction::Close { id: Some(id), .. } => {
            let (instance, local) = session::management::split_connection_id(&id)?;
            close_by_instance(instance, local)
        }
        ConnectionsAction::Close { id: None, .. } => {
            let candidates = collect_live_instances();
            match candidates.as_slice() {
                [] => Err("no running proxy instance found".into()),
                [only] => close_all_candidate(only),
                many => {
                    let labels: Vec<String> = many
                        .iter()
                        .map(|candidate| format!("{} ({})", candidate.instance_id, candidate.name))
                        .collect();
                    #[cfg(feature = "daemon")]
                    let hint = "specify the target instance with --endpoint or --instance";
                    #[cfg(not(feature = "daemon"))]
                    let hint = "specify the target instance with --instance";
                    Err(format!(
                        "multiple running proxy instances detected ({}); {hint}",
                        labels.join(", ")
                    ))
                }
            }
        }
    }
}

#[cfg(feature = "daemon")]
fn resolve_daemon_endpoint(
    explicit: Option<String>,
    has_instance: bool,
) -> Result<Option<String>, String> {
    if let Some(endpoint) = explicit {
        let trimmed = endpoint.trim();
        if trimmed.is_empty() {
            return Err("control endpoint must not be empty".into());
        }
        return Ok(Some(trimmed.to_owned()));
    }
    if !has_instance && let Ok(endpoint) = std::env::var("CAGE_CONTROL_ENDPOINT") {
        let trimmed = endpoint.trim();
        if trimmed.is_empty() {
            return Err("environment variable CAGE_CONTROL_ENDPOINT must not be empty".into());
        }
        return Ok(Some(trimmed.to_owned()));
    }
    Ok(None)
}

#[cfg(feature = "daemon")]
fn run_on_daemon(endpoint: &str, action: ConnectionsAction) -> Result<(), String> {
    let client = RuntimeClient::new(endpoint.to_owned());
    let wrap = |error: ClientError| format!("failed to connect to control endpoint '{endpoint}': {error}");
    match action {
        ConnectionsAction::List => {
            let snapshot = client
                .call(Action::Snapshot)
                .map_err(wrap)?
                .snapshot
                .ok_or("invalid daemon snapshot")?;
            print_snapshot(&ConnectionHub::normalize_snapshot(
                DAEMON_RUNTIME_NAME,
                snapshot,
            ))
        }
        ConnectionsAction::Close { id: Some(id), .. } => {
            let (instance, local) = session::management::split_connection_id(&id)?;
            let status = client.status().map_err(wrap)?;
            if status.instance_id != instance {
                return Err(format!(
                    "connection '{id}' does not belong to target instance '{}'",
                    status.instance_id
                ));
            }
            client.call(Action::Close { id: local }).map_err(wrap)?;
            Ok(())
        }
        ConnectionsAction::Close { id: None, .. } => {
            client.call(Action::CloseAll).map_err(wrap)?;
            Ok(())
        }
    }
}

fn run_on_instance(target: &str, action: ConnectionsAction) -> Result<(), String> {
    match action {
        ConnectionsAction::List => {
            let Some((name, snapshot)) = collect_all_snapshots()
                .into_iter()
                .find(|(_, snapshot)| snapshot.instance_id == target)
            else {
                return Err(format!("running instance '{target}' not found"));
            };
            print_snapshot(&ConnectionHub::normalize_snapshot(&name, snapshot))
        }
        ConnectionsAction::Close { id: Some(id), .. } => {
            let (instance, local) = session::management::split_connection_id(&id)?;
            if instance != target {
                return Err(format!(
                    "connection '{id}' does not belong to target instance '{target}'"
                ));
            }
            close_by_instance(instance, local)
        }
        ConnectionsAction::Close { id: None, .. } => {
            #[cfg(any(feature = "serve", feature = "tun"))]
            if ConnectionHub::try_close_all_instance(target)? {
                return Ok(());
            }
            #[cfg(feature = "daemon")]
            if let Some(client) = find_daemon_by_instance(target) {
                client.call(Action::CloseAll).map_err(|e| e.to_string())?;
                return Ok(());
            }
            Err(format!("running instance '{target}' not found"))
        }
    }
}

fn close_by_instance(instance: &str, local: u64) -> Result<(), String> {
    #[cfg(any(feature = "serve", feature = "tun"))]
    if ConnectionHub::try_close_local(instance, local)? {
        return Ok(());
    }
    #[cfg(feature = "daemon")]
    if let Some(client) = find_daemon_by_instance(instance) {
        client
            .call(Action::Close { id: local })
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    Err(format!("running instance '{instance}' not found"))
}

enum CandidateKind {
    #[cfg(any(feature = "serve", feature = "tun"))]
    Foreground,
    #[cfg(feature = "daemon")]
    Daemon(String),
}

struct LiveCandidate {
    instance_id: String,
    name: String,
    kind: CandidateKind,
}

fn collect_live_instances() -> Vec<LiveCandidate> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    #[cfg(any(feature = "serve", feature = "tun"))]
    for (instance_id, name) in ConnectionHub::live_instances() {
        if seen.insert(instance_id.clone()) {
            out.push(LiveCandidate {
                instance_id,
                name,
                kind: CandidateKind::Foreground,
            });
        }
    }
    #[cfg(feature = "daemon")]
    for endpoint in default_daemon_endpoints() {
        let client = RuntimeClient::new(endpoint.clone());
        if let Ok(status) = client.status()
            && seen.insert(status.instance_id.clone())
        {
            out.push(LiveCandidate {
                instance_id: status.instance_id,
                name: DAEMON_RUNTIME_NAME.into(),
                kind: CandidateKind::Daemon(endpoint),
            });
        }
    }
    out
}

fn close_all_candidate(candidate: &LiveCandidate) -> Result<(), String> {
    match &candidate.kind {
        #[cfg(any(feature = "serve", feature = "tun"))]
        CandidateKind::Foreground => {
            if ConnectionHub::try_close_all_instance(&candidate.instance_id)? {
                Ok(())
            } else {
                Err(format!(
                    "running instance '{}' not found",
                    candidate.instance_id
                ))
            }
        }
        #[cfg(feature = "daemon")]
        CandidateKind::Daemon(endpoint) => {
            RuntimeClient::new(endpoint.clone())
                .call(Action::CloseAll)
                .map_err(|e| format!("failed to connect to control endpoint '{endpoint}': {e}"))?;
            Ok(())
        }
    }
}

fn collect_all_snapshots() -> Vec<(String, ConnectionSnapshot)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    #[cfg(any(feature = "serve", feature = "tun"))]
    for (name, snapshot) in ConnectionHub::raw_snapshots(true) {
        if seen.insert(snapshot.instance_id.clone()) {
            out.push((name, snapshot));
        }
    }
    #[cfg(feature = "daemon")]
    for endpoint in default_daemon_endpoints() {
        let client = RuntimeClient::new(endpoint);
        if let Ok(response) = client.call(Action::Snapshot)
            && let Some(snapshot) = response.snapshot
            && seen.insert(snapshot.instance_id.clone())
        {
            out.push((DAEMON_RUNTIME_NAME.into(), snapshot));
        }
    }
    out
}

#[cfg(feature = "daemon")]
fn default_daemon_endpoints() -> Vec<String> {
    let mut endpoints = vec![service_endpoint(), portable_endpoint()];
    endpoints.dedup();
    endpoints
}

#[cfg(feature = "daemon")]
fn find_daemon_by_instance(target: &str) -> Option<RuntimeClient> {
    for endpoint in default_daemon_endpoints() {
        let client = RuntimeClient::new(endpoint);
        if let Ok(status) = client.status()
            && status.instance_id == target
        {
            return Some(client);
        }
    }
    None
}

fn print_snapshot(snapshot: &ConnectionSnapshot) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string(snapshot).map_err(|error| error.to_string())?
    );
    Ok(())
}
