//! Request-scoped evidence for automatic retries. A nested dial shares the
//! caller's evidence, including when a timeout drops an in-flight future.
pub use cage_proto::{
    retry::{RetryKind, UnprocessedTransport},
    status::StatusCode,
};
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Legacy = 0,
    NotSubmitted = 1,
    PossiblySubmitted = 2,
    Confirmed = 3,
}

#[derive(Clone, Default)]
pub struct Tracker(Arc<AtomicU8>);

tokio::task_local! { static CURRENT: Tracker; }

impl Tracker {
    pub fn current() -> Option<Self> {
        CURRENT.try_with(Clone::clone).ok()
    }
    pub fn inherited() -> Self {
        Self::current().unwrap_or_default()
    }
    pub async fn scope<F: std::future::Future>(&self, future: F) -> F::Output {
        CURRENT.scope(self.clone(), future).await
    }
    pub fn state(&self) -> State {
        match self.0.load(Ordering::Acquire) {
            0 => State::Legacy,
            1 => State::NotSubmitted,
            2 => State::PossiblySubmitted,
            _ => State::Confirmed,
        }
    }
    pub fn advance(&self, state: State) {
        self.0.fetch_max(state as u8, Ordering::AcqRel);
    }
    pub fn may_retry(&self) -> bool {
        matches!(self.state(), State::Legacy | State::NotSubmitted)
    }

    pub fn is_confirmed(&self) -> bool {
        self.state() == State::Confirmed
    }

    /// Classify retry eligibility combining monotonic submission progress with
    /// explicit protocol or transport non-processing proofs on `error`.
    pub fn retry_kind(&self, error: &std::io::Error) -> Option<cage_proto::retry::RetryKind> {
        let state = self.state();
        cage_proto::retry::retry_kind_from_error(
            matches!(state, State::PossiblySubmitted | State::Confirmed),
            state == State::Confirmed,
            error,
        )
    }

    pub fn outbound_retry_kind(&self, error: &crate::Error) -> Option<cage_proto::retry::RetryKind> {
        match error {
            crate::Error::Connect(err) => self.retry_kind(err),
            crate::Error::Unsupported => self
                .may_retry()
                .then_some(cage_proto::retry::RetryKind::Unsupported),
            crate::Error::InvalidTarget | crate::Error::Protocol(_) => None,
        }
    }

    /// Whether switching to another healthy proxy node is safe for this failed attempt.
    pub fn may_failover_node(&self, error: &crate::Error) -> bool {
        self.outbound_retry_kind(error)
            .is_some_and(cage_proto::retry::RetryKind::permits_node_failover)
    }
}
pub fn advance(state: State) {
    let _ = CURRENT.try_with(|tracker| tracker.advance(state));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn submission_survives_timeout_and_nested_scope() {
        let tracker = Tracker::default();
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(1),
            tracker.scope(async {
                let inner = Tracker::inherited();
                inner
                    .scope(async {
                        advance(State::NotSubmitted);
                        advance(State::PossiblySubmitted);
                        std::future::pending::<()>().await;
                    })
                    .await
            }),
        )
        .await;
        assert_eq!(tracker.state(), State::PossiblySubmitted);
        assert!(!tracker.may_retry());
        tracker.scope(async { advance(State::NotSubmitted) }).await;
        assert!(!tracker.may_retry());
    }
}
