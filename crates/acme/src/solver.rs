//! ACME challenge types and lifecycle of temporary validation resources.
use std::{future::Future, pin::Pin};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    Http01,
    Dns01,
    DnsPersist01,
    TlsAlpn01,
}

impl ChallengeKind {
    pub fn as_acme_type(self) -> &'static str {
        match self {
            Self::Http01 => "http-01",
            Self::Dns01 => "dns-01",
            Self::DnsPersist01 => "dns-persist-01",
            Self::TlsAlpn01 => "tls-alpn-01",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PendingChallenge {
    pub kind: ChallengeKind,
    pub host: crate::HostId,
    pub token: String,
    pub key_authorization: String,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Handle holding prepared challenge resources; explicit cleanup or Drop reclaims temporary resources (such as port 80 or webroot files).
pub trait ChallengeGuard: Send + Sync {
    fn cleanup(self: Box<Self>) -> BoxFuture<'static, ()>;
}

pub trait ChallengeSolver: Send + Sync {
    fn supports(&self, kind: ChallengeKind) -> bool;
    fn prepare<'a>(
        &'a self,
        challenges: &'a [PendingChallenge],
    ) -> BoxFuture<'a, Result<Box<dyn ChallengeGuard>, String>>;
}
