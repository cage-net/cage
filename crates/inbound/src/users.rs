//! Atomic user-table publishing, revision validation, and protocol projections. An empty table rejects all users.
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{Arc, RwLock},
};

#[derive(Clone, PartialEq, Eq)]
pub struct UserEntry {
    pub user_id: Arc<str>,
    pub uuid: [u8; 16],
    pub password: Arc<str>,
    pub previous_password: Option<Arc<str>>,
    pub vless_vision: bool,
    pub rate_limit: Option<outbound::rate_limit::RateLimit>,
    pub max_connections: Option<u32>,
}

#[derive(Default)]
pub struct UserRegistrySnapshot {
    authorizations: HashMap<Arc<str>, Authorization>,
    limiters: HashMap<Arc<str>, Arc<outbound::rate_limit::RateLimiter>>,
    pub revision: u64,
    pub by_id: HashMap<Arc<str>, Arc<UserEntry>>,
    pub by_uuid: HashMap<[u8; 16], Arc<UserEntry>>,
    pub by_password: HashMap<Arc<str>, Arc<UserEntry>>,
}

#[derive(Clone, Default)]
pub struct DynamicUserRegistry(Arc<RwLock<Arc<UserRegistrySnapshot>>>, bool);

impl UserRegistrySnapshot {
    pub fn authorization_for(&self, id: &str) -> Option<Authorization> {
        self.authorizations.get(id).filter(|auth| auth.is_valid()).cloned()
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
impl DynamicUserRegistry {
    /// Named users authenticate by identity and may share the same password.
    pub fn named_users() -> Self {
        Self(Default::default(), true)
    }

    pub fn snapshot(&self) -> Arc<UserRegistrySnapshot> {
        self.0.read().unwrap().clone()
    }

    fn build(
        revision: u64,
        users: impl IntoIterator<Item = UserEntry>,
        named_users: bool,
    ) -> io::Result<UserRegistrySnapshot> {
        let mut snapshot = UserRegistrySnapshot {
            revision,
            ..Default::default()
        };
        for user in users {
            if user.user_id.is_empty() {
                return Err(invalid("empty user ID"));
            }
            let user = Arc::new(user);
            if snapshot
                .by_id
                .insert(user.user_id.clone(), user.clone())
                .is_some()
                || snapshot.by_uuid.insert(user.uuid, user.clone()).is_some()
                || !named_users && snapshot
                    .by_password
                    .insert(user.password.clone(), user.clone())
                    .is_some()
            {
                return Err(invalid("duplicate user ID or credentials"));
            }
        }
        Ok(snapshot)
    }

    fn publish(current: &mut Arc<UserRegistrySnapshot>, mut next: Arc<UserRegistrySnapshot>) {
        let target = Arc::get_mut(&mut next).unwrap();
        limiter_hub().lock().unwrap().retain(|_, limiter| limiter.strong_count() != 0);
        for (id, user) in &target.by_id {
            let token = current
                .by_id
                .get(id)
                .filter(|previous| {
                    previous.uuid == user.uuid
                        && previous.password == user.password
                        && previous.previous_password == user.previous_password
                        && previous.vless_vision == user.vless_vision
                })
                .and_then(|_| current.authorizations.get(id))
                .cloned()
                .unwrap_or_else(|| Authorization::new(user.max_connections));
            token.0.send_if_modified(|state| {
                if state.max_connections == user.max_connections {
                    return false;
                }
                state.max_connections = user.max_connections;
                true
            });
            target.authorizations.insert(id.clone(), token);
            target.limiters.insert(id.clone(), shared_limiter(id, user.rate_limit.unwrap_or_default()));
        }
        for (id, token) in &current.authorizations {
            if target
                .authorizations
                .get(id)
                .is_none_or(|next| !token.0.same_channel(&next.0))
            {
                token.0.send_modify(|state| state.revoked = true);
            }
        }
        *current = next;
    }

    pub fn validate(users: Vec<UserEntry>) -> io::Result<()> { Self::build(1, users, false).map(|_| ()) }

    pub fn sync(&self, revision: u64, users: Vec<UserEntry>) -> io::Result<()> {
        let next = Arc::new(Self::build(revision, users, self.1)?);
        let mut current = self.0.write().unwrap();
        if revision <= current.revision {
            return Err(invalid("user table revision did not advance"));
        }
        Self::publish(&mut current, next);
        Ok(())
    }

    pub fn patch(
        &self,
        from: u64,
        to: u64,
        upsert: Vec<UserEntry>,
        revoke: &[String],
    ) -> io::Result<()> {
        let mut current = self.0.write().unwrap();
        if current.revision != from || to <= from {
            return Err(invalid("user table revision mismatch; full sync required"));
        }
        let mut ids = HashSet::new();
        if upsert.iter().any(|u| {
            !ids.insert(u.user_id.clone())
                || revoke.iter().any(|id| id.as_str() == u.user_id.as_ref())
        }) {
            return Err(invalid("user patch contains duplicate or conflicting operations"));
        }
        let mut users = current.by_id.clone();
        for id in revoke {
            users.remove(id.as_str());
        }
        for user in upsert {
            users.insert(user.user_id.clone(), Arc::new(user));
        }
        let next = Self::build(to, users.into_values().map(|u| (*u).clone()), self.1)?;
        Self::publish(&mut current, Arc::new(next));
        Ok(())
    }
}

/// Shared protocol projection for static and dynamic user tables, constructed only during new-connection handshakes.
pub struct UserSource<T> {
    initial: Arc<T>,
    dynamic: Option<(DynamicUserRegistry, fn(&UserRegistrySnapshot) -> T)>,
    cache: std::sync::Mutex<Option<(Arc<UserRegistrySnapshot>, Arc<T>)>>,
}
impl<T> UserSource<T> {
    pub fn new(initial: T) -> Self {
        Self {
            initial: Arc::new(initial),
            dynamic: None,
            cache: Default::default(),
        }
    }
    pub fn with_registry(
        mut self,
        registry: DynamicUserRegistry,
        project: fn(&UserRegistrySnapshot) -> T,
    ) -> Self {
        self.dynamic = Some((registry, project));
        self
    }
    pub fn connection(&self) -> (Arc<T>, Authentication) {
        match &self.dynamic {
            Some((registry, project)) => {
                let snapshot = registry.snapshot();
                (
                    self.view(snapshot.clone(), *project),
                    Authentication::new(Some(snapshot)),
                )
            }
            None => (self.initial.clone(), Authentication::new(None)),
        }
    }
    fn view(
        &self,
        snapshot: Arc<UserRegistrySnapshot>,
        project: fn(&UserRegistrySnapshot) -> T,
    ) -> Arc<T> {
        let mut cache = self.cache.lock().unwrap();
        if let Some((previous, view)) = &*cache {
            if Arc::ptr_eq(previous, &snapshot) {
                return view.clone();
            }
        }
        let view = Arc::new(project(&snapshot));
        *cache = Some((snapshot, view.clone()));
        view
    }
    pub fn snapshot(&self) -> Arc<T> {
        match &self.dynamic {
            Some((registry, project)) => {
                let snapshot = registry.snapshot();
                let mut cache = self.cache.lock().unwrap();
                if let Some((previous, view)) = &*cache {
                    if Arc::ptr_eq(previous, &snapshot) {
                        return view.clone();
                    }
                }
                let view = Arc::new(project(&snapshot));
                *cache = Some((snapshot, view.clone()));
                view
            }
            None => self.initial.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn user(id: &str, uuid: u8, password: &str) -> UserEntry {
        UserEntry {
            user_id: id.into(),
            uuid: [uuid; 16],
            password: password.into(),
            previous_password: None,
            vless_vision: false,
            rate_limit: None,
            max_connections: None,
        }
    }
    #[test]
    fn atomic_patch_and_rotation() {
        let registry = DynamicUserRegistry::default();
        registry
            .sync(1, vec![user("a", 1, "a"), user("b", 2, "b")])
            .unwrap();
        let old = registry.snapshot();
        registry
            .patch(1, 2, vec![user("a", 3, "new")], &[])
            .unwrap();
        assert!(old.by_uuid.contains_key(&[1; 16]));
        assert!(!registry.snapshot().by_uuid.contains_key(&[1; 16]));
        assert!(registry.snapshot().by_uuid.contains_key(&[2; 16]));
        assert!(registry.patch(1, 3, vec![], &[]).is_err());
        assert!(
            registry
                .patch(2, 3, vec![user("a", 2, "collision")], &[])
                .is_err()
        );
        assert_eq!(registry.snapshot().revision, 2);
        registry.sync(3, vec![]).unwrap();
        assert!(registry.snapshot().by_id.is_empty());
    }
}

/// Lifetime token for an authenticated user. Permanently revoked when deleted or rotated; re-adding the user does not restore prior connections.
#[derive(Clone)]
pub struct Authorization(tokio::sync::watch::Sender<AuthorizationState>);

struct AuthorizationState {
    revoked: bool,
    max_connections: Option<u32>,
}

impl Authorization {
    fn new(max_connections: Option<u32>) -> Self {
        Self(tokio::sync::watch::channel(AuthorizationState {
            revoked: false,
            max_connections,
        }).0)
    }
    pub fn is_valid(&self) -> bool {
        !self.0.borrow().revoked
    }
    pub fn max_connections(&self) -> Option<std::num::NonZeroU32> {
        self.0.borrow().max_connections.and_then(std::num::NonZeroU32::new)
    }
    pub async fn cancelled(&self) {
        let mut rx = self.0.subscribe();
        rx.wait_for(|state| state.revoked).await.ok();
    }
}

#[derive(Clone)]
pub struct Authentication {
    snapshot: Option<Arc<UserRegistrySnapshot>>,
    bound: Arc<std::sync::Mutex<Option<(Arc<str>, Authorization)>>>,
    changed: tokio::sync::watch::Sender<u64>,
    closers: Arc<std::sync::Mutex<Vec<Box<dyn FnOnce() + Send>>>>,
}
tokio::task_local! { static AUTHENTICATION: Authentication; }
impl Authentication {
    pub fn new(snapshot: Option<Arc<UserRegistrySnapshot>>) -> Self {
        Self {
            snapshot,
            bound: Default::default(),
            changed: tokio::sync::watch::channel(0).0,
            closers: Default::default(),
        }
    }
    fn bind(&self, user: &Arc<UserEntry>) -> io::Result<()> {
        let Some(snapshot) = &self.snapshot else {
            return Ok(());
        };
        let authorization = snapshot
            .authorizations
            .get(user.user_id.as_ref())
            .ok_or_else(denied)?
            .clone();
        if !authorization.is_valid() {
            return Err(denied());
        }
        let mut bound = self.bound.lock().unwrap();
        if let Some((id, previous)) = &*bound {
            if id != &user.user_id || !previous.is_valid() {
                return Err(denied());
            }
        } else {
            *bound = Some((user.user_id.clone(), authorization));
            self.changed.send_modify(|rev| *rev += 1);
        }
        Ok(())
    }
    pub fn authorize_uuid(&self, uuid: &[u8; 16]) -> io::Result<()> {
        let Some(snapshot) = &self.snapshot else {
            return Ok(());
        };
        self.bind(snapshot.by_uuid.get(uuid).ok_or_else(denied)?)
    }
    pub fn check(&self) -> io::Result<()> {
        if self
            .bound
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(_, auth)| !auth.is_valid())
        {
            Err(denied())
        } else {
            Ok(())
        }
    }
    async fn cancelled(&self) {
        let mut changed = self.changed.subscribe();
        loop {
            let bound = self.bound.lock().unwrap().clone();
            if let Some((_, auth)) = bound {
                auth.cancelled().await;
                return;
            }
            changed.changed().await.ok();
        }
    }
    pub async fn run<F: std::future::Future<Output = ()>>(&self, future: F) {
        struct Close(Authentication);
        impl Drop for Close {
            fn drop(&mut self) {
                let revoked = self.0.check().is_err();
                for close in self.0.closers.lock().unwrap().drain(..) {
                    if revoked {
                        close();
                    }
                }
            }
        }
        let _close = Close(self.clone());
        AUTHENTICATION
            .scope(self.clone(), async {
                tokio::select! { biased; _ = self.cancelled() => {}, _ = future => {} }
            })
            .await;
    }
    /// Lets the protocol send its own termination frame and close the carrier, preventing revocation from being misclassified as a recoverable network drop.
    pub async fn run_to_completion<F: std::future::Future<Output = ()>>(&self, future: F) {
        AUTHENTICATION.scope(self.clone(), future).await;
        let revoked = self.check().is_err();
        for close in self.closers.lock().unwrap().drain(..) {
            if revoked {
                close();
            }
        }
    }
    pub fn sender(
        &self,
        accepted: tokio::sync::mpsc::Sender<crate::Accepted>,
    ) -> tokio::sync::mpsc::Sender<crate::Accepted> {
        if self.snapshot.is_none() {
            return accepted;
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel::<crate::Accepted>(accepted.max_capacity());
        let auth = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = auth.cancelled() => break,
                    _ = accepted.closed() => break,
                    item = rx.recv() => {
                        let Some(mut item) = item else { break };
                        if auth.check().is_err() { break; }
                        item.request.authorization = auth.bound.lock().unwrap().as_ref().map(|(_, token)| token.clone());
                        item.request.user_id = auth.bound.lock().unwrap().as_ref().map(|(id, _)| id.to_string());
                        if let crate::Kind::Datagrams(acceptor) = item.request.kind {
                            item.request.kind = crate::Kind::Datagrams(Box::new(AuthorizedAcceptor { inner: acceptor, auth: auth.clone() }));
                        }
                        item.stream = Box::new(AuthorizedStream { inner: item.stream, auth: auth.clone(), cancelled: Box::pin({ let auth = auth.clone(); async move { auth.cancelled().await } }) });
                        tokio::select! { biased; _ = auth.cancelled() => break, result = accepted.send(item) => { if result.is_err() { break; } } }
                    }
                }
            }
        });
        tx
    }
}
fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "user authorization revoked")
}
pub fn authorize_uuid(uuid: &[u8; 16]) -> io::Result<()> {
    AUTHENTICATION
        .try_with(|auth| auth.authorize_uuid(uuid))
        .unwrap_or(Ok(()))
}
pub fn authorize_password(password: &str) -> io::Result<()> {
    AUTHENTICATION
        .try_with(|auth| {
            let Some(snapshot) = &auth.snapshot else {
                return Ok(());
            };
            auth.bind(snapshot.by_password.get(password).ok_or_else(denied)?)
        })
        .unwrap_or(Ok(()))
}
pub fn authorization() -> Option<Authorization> {
    AUTHENTICATION
        .try_with(|auth| {
            auth.bound
                .lock()
                .unwrap()
                .as_ref()
                .map(|(_, token)| token.clone())
        })
        .ok()
        .flatten()
}
pub fn on_revoke(close: impl FnOnce() + Send + 'static) {
    let _ = AUTHENTICATION.try_with(|auth| auth.closers.lock().unwrap().push(Box::new(close)));
}
/// Spawns a child task that inherits the connection's authentication context.
pub fn spawn<F>(tasks: &mut tokio::task::JoinSet<F::Output>, future: F)
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let auth = AUTHENTICATION.try_with(Clone::clone).ok();
    tasks.spawn(outbound::tcp_tuning::inherit(async move {
        match auth {
            Some(auth) => AUTHENTICATION.scope(auth, future).await,
            None => future.await,
        }
    }));
}

struct AuthorizedStream {
    inner: outbound::BoxStream,
    auth: Authentication,
    cancelled: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
}
impl AuthorizedStream {
    fn check(&mut self, cx: &mut std::task::Context<'_>) -> io::Result<()> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            return Err(denied());
        }
        self.auth.check()
    }
}
impl tokio::io::AsyncRead for AuthorizedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if let Err(error) = self.check(cx) {
            return std::task::Poll::Ready(Err(error));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for AuthorizedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if let Err(error) = self.check(cx) {
            return std::task::Poll::Ready(Err(error));
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if let Err(error) = self.check(cx) {
            return std::task::Poll::Ready(Err(error));
        }
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Used by protocol auth paths that match precomputed digests.
pub fn authorize_password_matching(matches: impl Fn(&str) -> bool) -> io::Result<()> {
    AUTHENTICATION
        .try_with(|auth| {
            let Some(snapshot) = &auth.snapshot else {
                return Ok(());
            };
            let user = snapshot
                .by_password
                .iter()
                .find(|(password, _)| matches(password))
                .map(|(_, user)| user)
                .ok_or_else(denied)?;
            auth.bind(user)
        })
        .unwrap_or(Ok(()))
}

#[cfg(test)]
mod authorization_tests {
    use super::*;
    fn entry(id: &str, uuid: u8) -> UserEntry {
        UserEntry {
            user_id: id.into(),
            uuid: [uuid; 16],
            password: id.into(),
            previous_password: None,
            vless_vision: false,
            rate_limit: None,
            max_connections: None,
        }
    }
    #[tokio::test]
    async fn revocation_is_permanent_and_other_users_survive() {
        let registry = DynamicUserRegistry::default();
        registry
            .sync(1, vec![entry("a", 1), entry("b", 2)])
            .unwrap();
        let old = registry.snapshot();
        let a = old.authorizations["a"].clone();
        let b = old.authorizations["b"].clone();
        let mut updated = entry("a", 1);
        updated.max_connections = Some(2);
        registry.patch(1, 2, vec![updated], &[]).unwrap();
        assert!(a.is_valid(), "changing limits alone should not disconnect the user");
        registry.patch(2, 3, vec![], &["a".into()]).unwrap();
        a.cancelled().await;
        assert!(b.is_valid());
        registry.patch(3, 4, vec![entry("a", 1)], &[]).unwrap();
        assert!(!a.is_valid());
        assert!(registry.snapshot().authorizations["a"].is_valid());
        let stale = Authentication::new(Some(old));
        stale
            .run(async {
                assert!(authorize_uuid(&[1; 16]).is_err());
            })
            .await;
    }
    #[tokio::test]
    async fn cancelling_scope_closes_only_the_authenticated_user() {
        let registry = DynamicUserRegistry::default();
        registry
            .sync(1, vec![entry("a", 1), entry("b", 2)])
            .unwrap();
        let auth = Authentication::new(Some(registry.snapshot()));
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = closed.clone();
        auth.run(async {
            authorize_uuid(&[1; 16]).unwrap();
            assert!(authorize_uuid(&[2; 16]).is_err(), "connection identity cannot be switched");
            on_revoke(move || flag.store(true, std::sync::atomic::Ordering::SeqCst));
            registry.patch(1, 2, vec![], &["a".into()]).unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        assert!(closed.load(std::sync::atomic::Ordering::SeqCst));
    }
}

struct AuthorizedAcceptor {
    inner: Box<dyn crate::DatagramAcceptor>,
    auth: Authentication,
}
impl crate::DatagramAcceptor for AuthorizedAcceptor {
    fn bind_before_open(&self) -> bool { self.inner.bind_before_open() }
    fn initial_datagram(&self, bytes: &[u8]) -> io::Result<Option<crate::InitialDatagram>> {
        self.auth.check()?;
        self.inner.initial_datagram(bytes)
    }
    fn consume_initial_datagram(&self) {
        self.inner.consume_initial_datagram();
    }
    fn open(
        self: Box<Self>,
        control: outbound::BoxStream,
        context: crate::DatagramContext,
    ) -> outbound::Io<'static, Arc<dyn crate::DatagramIngress>> {
        Box::pin(async move {
            self.auth.check()?;
            let inner = tokio::select! { biased; _ = self.auth.cancelled() => return Err(denied()), inner = self.inner.open(control, context) => inner? };
            Ok(Arc::new(AuthorizedIngress {
                inner,
                auth: self.auth,
            }) as Arc<dyn crate::DatagramIngress>)
        })
    }
}
struct AuthorizedIngress {
    inner: Arc<dyn crate::DatagramIngress>,
    auth: Authentication,
}
impl crate::DatagramIngress for AuthorizedIngress {
    fn requires_bound_peer(&self) -> bool { self.inner.requires_bound_peer() }
    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }
    fn source_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.source_addr()
    }
    fn wants_timing(&self) -> bool {
        self.inner.wants_timing()
    }
    fn report_timing<'a>(
        &'a self,
        target: &'a outbound::Target,
        trace: &'a outbound::timing::Trace,
        final_record: bool,
    ) -> outbound::Io<'a, ()> {
        self.inner.report_timing(target, trace, final_record)
    }
    fn report<'a>(
        &'a self,
        target: &'a outbound::Target,
        event: outbound::link::Event,
    ) -> outbound::Io<'a, ()> {
        self.inner.report(target, event)
    }
}
impl outbound::Datagrams for AuthorizedIngress {
    fn supports_half_close(&self) -> bool { self.inner.supports_half_close() }
    fn shutdown_send(&self) -> outbound::Io<'_, ()> { self.inner.shutdown_send() }
    fn send_to<'a>(
        &'a self,
        target: &'a outbound::Target,
        payload: &'a [u8],
    ) -> outbound::Io<'a, ()> {
        Box::pin(async move {
            self.auth.check()?;
            tokio::select! { biased; _ = self.auth.cancelled() => Err(denied()), result = self.inner.send_to(target, payload) => result }
        })
    }
    fn recv_from(&self) -> outbound::Io<'_, (outbound::Target, Vec<u8>)> {
        Box::pin(async move {
            self.auth.check()?;
            tokio::select! { biased; _ = self.auth.cancelled() => Err(denied()), result = self.inner.recv_from() => result }
        })
    }
}

fn limiter_hub() -> &'static std::sync::Mutex<HashMap<Arc<str>, std::sync::Weak<outbound::rate_limit::RateLimiter>>> {
    static LIMITERS: std::sync::OnceLock<std::sync::Mutex<HashMap<Arc<str>, std::sync::Weak<outbound::rate_limit::RateLimiter>>>> = std::sync::OnceLock::new();
    LIMITERS.get_or_init(Default::default)
}
fn shared_limiter(id: &Arc<str>, limit: outbound::rate_limit::RateLimit) -> Arc<outbound::rate_limit::RateLimiter> {
    let mut hub = limiter_hub().lock().unwrap();
    let limiter = hub.get(id).and_then(std::sync::Weak::upgrade).unwrap_or_else(|| Arc::new(outbound::rate_limit::RateLimiter::new(limit)));
    limiter.update(limit);
    hub.insert(id.clone(), Arc::downgrade(&limiter));
    limiter
}
pub fn rate_limiter(id: &str) -> Option<Arc<outbound::rate_limit::RateLimiter>> {
    limiter_hub().lock().unwrap().get(id).and_then(std::sync::Weak::upgrade)
}

#[cfg(test)]
mod rate_tests {
    use super::*;
    use outbound::rate_limit::RateLimit;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test(start_paused = true)]
    async fn user_directions_shared_across_registries_and_update_live() {
        let user = UserEntry { user_id: "user-rate-test".into(), uuid: [7;16], password: "rate-secret".into(), previous_password: None, vless_vision: false, rate_limit: Some(RateLimit { upload:10000, download:20000 }), max_connections:None };
        let a = DynamicUserRegistry::default(); let b = DynamicUserRegistry::default();
        a.sync(1, vec![user.clone()]).unwrap(); b.sync(1,vec![user.clone()]).unwrap();
        let limiter_a = a.snapshot().limiters["user-rate-test"].clone();
        let limiter_b = b.snapshot().limiters["user-rate-test"].clone();
        assert!(Arc::ptr_eq(&limiter_a, &limiter_b));
        let (one, mut peer_one) = tokio::io::duplex(65536);
        let (two, _peer_two) = tokio::io::duplex(65536);
        let mut one = limiter_a.stream(Box::new(one)); let mut two = limiter_b.stream(Box::new(two));
        let start = tokio::time::Instant::now();
        let (r1,r2) = tokio::join!(one.write_all(&[0;2000]),two.write_all(&[0;2000]));r1.unwrap();r2.unwrap();
        assert!(start.elapsed() >= std::time::Duration::from_millis(380));
        peer_one.write_all(&[1;2000]).await.unwrap();
        let start = tokio::time::Instant::now();let mut reply = [0;2000];one.read_exact(&mut reply).await.unwrap();
        assert!(start.elapsed() >= std::time::Duration::from_millis(80));
        assert!(start.elapsed() < std::time::Duration::from_millis(120));
        let token = a.snapshot().authorizations["user-rate-test"].clone();
        a.patch(1,2,vec![UserEntry { rate_limit: Some(RateLimit { upload:0, download:0 }), ..user }],&[]).unwrap();
        assert!(token.is_valid());
        let start = tokio::time::Instant::now();one.write_all(&[0;2000]).await.unwrap();
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    }
}
