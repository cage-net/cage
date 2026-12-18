//! Observable outcomes for two-leg links; target state only advances via server-reported events.
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum Event {
    Accepted,
    Associated,
    Connected,
    Sent,
    Replied,
    Failed {
        stage: String,
        code: String,
        message: String,
    },
}
impl Event {
    pub fn failure(stage: &str, error: &io::Error) -> Self {
        let code = match error.kind() {
            io::ErrorKind::PermissionDenied => "denied",
            io::ErrorKind::ConnectionRefused => "refused",
            io::ErrorKind::TimedOut => "timeout",
            io::ErrorKind::NetworkUnreachable => "networkUnreachable",
            io::ErrorKind::HostUnreachable => "hostUnreachable",
            io::ErrorKind::NotFound => "notFound",
            io::ErrorKind::ConnectionReset => "reset",
            io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => "invalid",
            _ => "io",
        };
        Self::Failed {
            stage: if error.kind() == io::ErrorKind::NotFound
                && matches!(stage, "send" | "connect")
                && (error.to_string().starts_with("failed to resolve target")
                    || error.to_string() == "domain resolved to no addresses")
            {
                "resolve".into()
            } else {
                stage.into()
            },
            code: code.into(),
            message: error.to_string().chars().take(512).collect(),
        }
    }
    pub fn error(&self) -> Option<io::Error> {
        let Self::Failed { code, message, .. } = self else {
            return None;
        };
        let kind = match code.as_str() {
            "denied" => io::ErrorKind::PermissionDenied,
            "refused" => io::ErrorKind::ConnectionRefused,
            "timeout" => io::ErrorKind::TimedOut,
            "networkUnreachable" => io::ErrorKind::NetworkUnreachable,
            "hostUnreachable" => io::ErrorKind::HostUnreachable,
            "notFound" => io::ErrorKind::NotFound,
            "reset" => io::ErrorKind::ConnectionReset,
            _ => io::ErrorKind::Other,
        };
        Some(io::Error::new(kind, format!("server to target: {message}")))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub carrier: String,
    pub client_server: String,
    pub request_accepted: bool,
    pub server_target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_error: Option<Event>,
    /// Status reported by the proxy about its own failure. Neither leg is
    /// necessarily broken, and the target might not have been attempted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_status: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport_error: Option<String>,
}
impl Snapshot {
    pub fn apply(&mut self, event: Event) {
        if self.target_error.is_some() {
            return;
        }
        match &event {
            Event::Accepted => self.request_accepted = true,
            Event::Associated => self.server_target = "associated".into(),
            Event::Connected => self.server_target = "connected".into(),
            Event::Sent if self.server_target != "replied" => self.server_target = "sent".into(),
            Event::Sent => {}
            Event::Replied => self.server_target = "replied".into(),
            Event::Failed { .. } => {
                self.server_target = "failed".into();
                self.target_error = Some(event);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn delayed_sent_and_transport_failure_preserve_confirmed_remote_results() {
        let trace = crate::timing::Trace::default();
        trace.link_start("h3");
        trace.link_connected();
        trace.link_event(Event::Accepted);
        trace.link_event(Event::Replied);
        trace.link_event(Event::Sent);
        assert_eq!(trace.snapshot().link.unwrap().server_target, "replied");
        trace.link_event(Event::failure(
            "receive",
            &io::ErrorKind::ConnectionReset.into(),
        ));
        trace.link_lost(&io::ErrorKind::BrokenPipe.into());
        let frozen = trace.finish().link.unwrap();
        assert!(frozen.request_accepted);
        assert!(frozen.target_error.is_some());
        assert!(frozen.transport_error.is_some());
        trace.link_start("h2");
        trace.link_event(Event::Connected);
        assert_eq!(trace.snapshot().link.unwrap().server_target, "failed");
    }
}
