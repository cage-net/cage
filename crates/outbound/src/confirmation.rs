//! Request-local confirmation policy. Only entrypoints that own both the
//! relay and the completion notification may opt into pipelined pending.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Policy {
    #[default]
    ConfirmBeforeSuccess,
    PipelinedPending,
}

tokio::task_local! { static CURRENT: Policy; }

pub fn current() -> Policy {
    CURRENT.try_with(|p| *p).unwrap_or_default()
}

pub async fn scope<F: std::future::Future>(policy: Policy, future: F) -> F::Output {
    CURRENT.scope(policy, future).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn defaults_to_sync_and_nested_dials_can_restore_it() {
        assert_eq!(current(), Policy::ConfirmBeforeSuccess);
        scope(Policy::PipelinedPending, async {
            assert_eq!(current(), Policy::PipelinedPending);
            scope(Policy::ConfirmBeforeSuccess, async {
                assert_eq!(current(), Policy::ConfirmBeforeSuccess);
            })
            .await;
            assert_eq!(current(), Policy::PipelinedPending);
        })
        .await;
        assert_eq!(current(), Policy::ConfirmBeforeSuccess);
    }
}
