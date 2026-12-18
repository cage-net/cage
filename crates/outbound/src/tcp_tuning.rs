//! TCP tuning follows the configuration owning a listener or outbound, not a process-wide mutable variable.
use crate::{
    BoxStream, Connecting, ConnectingWithInfo, Datagrams, Exit, Outbound, Target, UdpConnecting,
};
use std::{future::Future, sync::Arc};

pub type Provider = Arc<dyn Fn() -> Option<u32> + Send + Sync>;

tokio::task_local! {
    static TUNING: Option<Provider>;
}

pub fn current() -> Option<u32> {
    TUNING
        .try_with(|provider| provider.as_ref().and_then(|f| f()))
        .ok()
        .flatten()
}

pub fn scope<F: Future>(provider: Provider, future: F) -> impl Future<Output = F::Output> {
    TUNING.scope(Some(provider), future)
}

pub fn scope_value<F: Future>(value: Option<u32>, future: F) -> impl Future<Output = F::Output> {
    scope(Arc::new(move || value), future)
}

/// Child tasks are separate Tokio tasks; explicitly inherit the owning configuration.
pub fn inherit<F: Future>(future: F) -> impl Future<Output = F::Output> {
    TUNING.scope(TUNING.try_with(Clone::clone).ok().flatten(), future)
}

pub fn spawn<F>(tasks: &mut tokio::task::JoinSet<F::Output>, future: F) -> tokio::task::AbortHandle
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tasks.spawn(inherit(future))
}

/// Sockets whose original path had no LOWAT policy keep their system default unless explicitly configured.
pub fn apply_current(stream: &tokio::net::TcpStream) -> std::io::Result<()> {
    apply_override(stream, current())
}

pub fn apply_override(stream: &tokio::net::TcpStream, value: Option<u32>) -> std::io::Result<()> {
    if let Some(lowat) = value {
        if let Err(error) = crate::set_tcp_not_sent_lowat(stream, lowat) {
            tracing::warn!(%error, lowat, "failed to set TCP_NOTSENT_LOWAT");
            return Err(error);
        }
    }
    Ok(())
}

/// Carry the configuration snapshot across spawned dial attempts and protocol prewarming.
pub struct Tuned {
    inner: Arc<dyn Outbound>,
    lowat: u32,
}

impl Tuned {
    pub fn wrap(inner: Arc<dyn Outbound>, lowat: Option<u32>) -> Arc<dyn Outbound> {
        match lowat {
            Some(lowat) => Arc::new(Self { inner, lowat }),
            None => inner,
        }
    }

    fn exit(&self, mut exit: Exit) -> Exit {
        exit.tcp_not_sent_lowat = Some(self.lowat);
        exit
    }
}

impl Outbound for Tuned {
    fn selected_outbound(&self) -> Option<Arc<dyn Outbound>> {
        self.inner
            .selected_outbound()
            .map(|o| Self::wrap(o, Some(self.lowat)))
    }
    fn selected_outbound_for(&self, host: &str) -> Option<Arc<dyn Outbound>> {
        self.inner
            .selected_outbound_for(host)
            .map(|o| Self::wrap(o, Some(self.lowat)))
    }
    fn request_guard(&self) -> Option<crate::bandwidth::RequestGuard> {
        self.inner.request_guard()
    }
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        self.inner.connect_tcp(target, self.exit(exit))
    }
    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        self.inner.connect_tcp_with_info(target, self.exit(exit))
    }
    fn connect_tcp_with_initial<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
        initial: &'a [u8],
    ) -> ConnectingWithInfo<'a, BoxStream> {
        self.inner
            .connect_tcp_with_initial(target, self.exit(exit), initial)
    }
    fn connect_udp_target<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        self.inner.connect_udp_target(target, self.exit(exit))
    }
    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        self.inner.udp_session(self.exit(exit))
    }
    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        self.inner.udp_session_with_info(self.exit(exit))
    }
}
