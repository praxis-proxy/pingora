// Copyright 2026 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The listening service
//!
//! A [Service] (listening service) responds to incoming requests on its endpoints.
//! Each [Service] can be configured with custom application logic (e.g. an `HTTPProxy`) and one or
//! more endpoints to listen to.

use crate::apps::ServerApp;
use crate::listeners::tls::TlsSettings;
#[cfg(feature = "connection_filter")]
use crate::listeners::AcceptAllFilter;
use crate::listeners::{
    ConnectionFilter, ListenerConfig, Listeners, ServerAddress, TcpSocketOptions, TransportStack,
};
use crate::protocols::http::custom::server::Session as CustomServerSession;
use crate::protocols::Stream;
#[cfg(unix)]
use crate::server::ListenFds;
use crate::server::{RuntimeOpts, ShutdownWatch};
use crate::services::Service as ServiceTrait;

use async_trait::async_trait;
use log::{debug, error, info};
use pingora_error::{Error, ErrorType, OkOrErr as _, Result};
use pingora_runtime::current_handle;
use pingora_timeout::timeout;
use std::fs::Permissions;
use std::io::ErrorKind;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

/// Override the runtime options used to run a listening service.
pub type RuntimeOptsOverride = Arc<dyn Fn(&RuntimeOpts) -> Option<RuntimeOpts> + Send + Sync>;

/// The type of service that is associated with a list of listening endpoints and a particular application
pub struct Service<A, DS = ()>
where
    DS: CustomServerSession,
{
    name: String,
    listeners: Listeners,
    app_logic: Option<A>,
    _custom_session: PhantomData<fn() -> DS>,
    /// The number of preferred threads. `None` to follow global setting.
    pub threads: Option<usize>,
    runtime_opts_override: Option<RuntimeOptsOverride>,
    #[cfg(feature = "connection_filter")]
    connection_filter: Arc<dyn ConnectionFilter>,
}

impl<A, DS> Service<A, DS>
where
    DS: CustomServerSession,
{
    /// Create a new [`Service`] with a concrete custom downstream session type.
    pub fn new_with_custom_session(name: String, app_logic: A) -> Self {
        Service {
            name,
            listeners: Listeners::new(),
            app_logic: Some(app_logic),
            _custom_session: PhantomData,
            threads: None,
            runtime_opts_override: None,
            #[cfg(feature = "connection_filter")]
            connection_filter: Arc::new(AcceptAllFilter),
        }
    }

    /// Create a new [`Service`] with listeners and a concrete custom downstream session type.
    pub fn with_listeners_and_custom_session(
        name: String,
        listeners: Listeners,
        app_logic: A,
    ) -> Self {
        Service {
            name,
            listeners,
            app_logic: Some(app_logic),
            _custom_session: PhantomData,
            threads: None,
            runtime_opts_override: None,
            #[cfg(feature = "connection_filter")]
            connection_filter: Arc::new(AcceptAllFilter),
        }
    }

    /// Set a runtime options override for this service.
    ///
    /// Returning [`None`] from the override uses the global runtime options.
    pub fn set_runtime_opts_override(&mut self, override_fn: RuntimeOptsOverride) {
        self.runtime_opts_override = Some(override_fn);
    }

    /// Set a custom connection filter for this service.
    ///
    /// The connection filter will be applied to all incoming connections
    /// on all endpoints of this service. Connections that don't pass the
    /// filter will be dropped immediately at the TCP level, before TLS
    /// handshake or any HTTP processing.
    ///
    /// # Feature Flag
    ///
    /// This method requires the `connection_filter` feature to be enabled.
    /// When the feature is disabled, this method is a no-op.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use std::sync::Arc;
    /// # use pingora_core::listeners::{ConnectionFilter, AcceptAllFilter};
    /// # struct MyService;
    /// # impl MyService {
    /// #   fn new() -> Self { MyService }
    /// # }
    /// let mut service = MyService::new();
    /// let filter = Arc::new(AcceptAllFilter);
    /// service.set_connection_filter(filter);
    /// ```
    #[cfg(feature = "connection_filter")]
    pub fn set_connection_filter(&mut self, filter: Arc<dyn ConnectionFilter>) {
        self.connection_filter = filter.clone();
        self.listeners.set_connection_filter(filter);
    }

    #[cfg(not(feature = "connection_filter"))]
    pub fn set_connection_filter(&mut self, _filter: Arc<dyn ConnectionFilter>) {}

    /// Get the [`Listeners`], mostly to add more endpoints.
    pub fn endpoints(&mut self) -> &mut Listeners {
        &mut self.listeners
    }

    // the follow add* function has no effect if the server is already started

    /// Add a TCP listening endpoint with the given address (e.g., `127.0.0.1:8000`).
    pub fn add_tcp(&mut self, addr: &str) {
        self.listeners.add_tcp(addr);
    }

    /// Add a listening endpoint configured by a [`ListenerConfig`].
    pub fn add_listener(&mut self, endpoint: ListenerConfig) {
        self.listeners.add_listener(endpoint);
    }

    /// Add a TCP listening endpoint with the given [`TcpSocketOptions`].
    pub fn add_tcp_with_settings(&mut self, addr: &str, sock_opt: TcpSocketOptions) {
        self.listeners.add_tcp_with_settings(addr, sock_opt);
    }

    /// Add a Unix domain socket listening endpoint with the given path.
    ///
    /// Optionally take a permission of the socket file. The default is read and write access for
    /// everyone (0o666).
    #[cfg(unix)]
    pub fn add_uds(&mut self, addr: &str, perm: Option<Permissions>) {
        self.listeners.add_uds(addr, perm);
    }

    /// Add a TLS listening endpoint with the given certificate and key paths.
    pub fn add_tls(&mut self, addr: &str, cert_path: &str, key_path: &str) -> Result<()> {
        self.listeners.add_tls(addr, cert_path, key_path)
    }

    /// Add a TLS listening endpoint with the given [`TlsSettings`] and [`TcpSocketOptions`].
    pub fn add_tls_with_settings(
        &mut self,
        addr: &str,
        sock_opt: Option<TcpSocketOptions>,
        settings: TlsSettings,
    ) {
        self.listeners
            .add_tls_with_settings(addr, sock_opt, settings)
    }

    /// Add an endpoint according to the given [`ServerAddress`]
    pub fn add_address(&mut self, addr: ServerAddress) {
        self.listeners.add_address(addr);
    }

    /// Get a reference to the application inside this service
    pub fn app_logic(&self) -> Option<&A> {
        self.app_logic.as_ref()
    }

    /// Get a mutable reference to the application inside this service
    pub fn app_logic_mut(&mut self) -> Option<&mut A> {
        self.app_logic.as_mut()
    }
}

impl<A> Service<A, ()> {
    /// Create a new [`Service`] with the given application (see [`crate::apps`]).
    pub fn new(name: String, app_logic: A) -> Self {
        Self::new_with_custom_session(name, app_logic)
    }

    /// Create a new [`Service`] with the given application (see [`crate::apps`]) and the given
    /// [`Listeners`].
    pub fn with_listeners(name: String, listeners: Listeners, app_logic: A) -> Self {
        Self::with_listeners_and_custom_session(name, listeners, app_logic)
    }
}

impl<A, DS> Service<A, DS>
where
    A: ServerApp<DS> + Send + Sync + 'static,
    DS: CustomServerSession,
{
    pub async fn handle_event(event: Stream, app_logic: Arc<A>, shutdown: ShutdownWatch) {
        debug!("new event!");
        let mut reuse_event = app_logic.process_new(event, &shutdown).await;
        while let Some(event) = reuse_event {
            // TODO: with no steal runtime, consider spawn() the next event on
            // another thread for more evenly load balancing
            debug!("new reusable event!");
            reuse_event = app_logic.process_new(event, &shutdown).await;
        }
    }

    async fn run_endpoint(
        app_logic: Arc<A>,
        mut stack: TransportStack,
        mut shutdown: ShutdownWatch,
    ) {
        // the accept loop, until the system is shutting down
        loop {
            let new_io = tokio::select! { // TODO: consider biased for perf reason?
                new_io = stack.accept() => new_io,
                shutdown_signal = shutdown.changed() => {
                    match shutdown_signal {
                        Ok(()) => {
                            if !*shutdown.borrow() {
                                // happen in the initial read
                                continue;
                            }
                            info!("Shutting down {}", stack.as_str());
                            break;
                        }
                        Err(e) => {
                            error!("shutdown_signal error {e}");
                            break;
                        }
                    }
                }
            };
            match new_io {
                Ok(io) => {
                    let app = app_logic.clone();
                    let shutdown = shutdown.clone();
                    current_handle().spawn(async move {
                        let peer_addr = io.peer_addr();
                        match timeout(Duration::from_secs(60), io.handshake()).await {
                            Ok(handshake) => {
                                match handshake {
                                    Ok(io) => Self::handle_event(io, app, shutdown).await,
                                    Err(e) => {
                                        // TODO: Maybe IOApp trait needs a fn to handle/filter out this error
                                        if handshake_was_abandoned(&e) {
                                            if let Some(addr) = peer_addr {
                                                debug!(
                                                    "Downstream handshake abandoned by {}: {e}",
                                                    addr
                                                );
                                            } else {
                                                debug!("Downstream handshake abandoned: {e}");
                                            }
                                        } else if let Some(addr) = peer_addr {
                                            error!("Downstream handshake error from {}: {e}", addr);
                                        } else {
                                            error!("Downstream handshake error: {e}");
                                        }
                                    }
                                }
                            }
                            Err(_) => {
                                error!("Downstream handshake timeout");
                            }
                        }
                    });
                }
                Err(e) => {
                    error!("Accept() failed {e}");
                    if let Some(io_error) = e
                        .root_cause()
                        .downcast_ref::<std::io::Error>()
                        .and_then(|e| e.raw_os_error())
                    {
                        // 24: too many open files. In this case accept() will continue return this
                        // error without blocking, which could use up all the resources
                        if io_error == 24 {
                            // call sleep to calm the thread down and wait for others to release
                            // some resources
                            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        }
                    }
                }
            }
        }

        stack.cleanup();
    }

    /// Start this service and call `ready` once all endpoints are listening and
    /// their accept tasks have been spawned. On Unix, `fds` can supply inherited
    /// sockets during a graceful upgrade.
    ///
    /// The callback runs inline and should return promptly. This future then
    /// waits for the accept tasks to stop and application cleanup to finish.
    /// If the service observes shutdown during startup, it skips `ready` and
    /// returns `Ok(())` after cleanup.
    ///
    /// If a caller uses [`ServiceReadyNotifier`], keep it outside the callback
    /// until startup succeeds or the caller handles the error. Dropping the
    /// notifier also releases dependent services.
    ///
    /// # Errors
    ///
    /// Returns an error without calling `ready` if a socket fails to bind,
    /// no endpoints are configured, or `listeners_per_fd` is zero.
    ///
    /// A startup failure is terminal. Shut down the server and discard the
    /// Unix `fds` table, which can contain descriptors already closed during
    /// partial startup. Dropping the table leaves unadopted inherited sockets
    /// open. If the process stays alive, track inherited descriptors separately
    /// and close only those the listeners never adopted.
    ///
    /// Starting the same service again returns an error.
    ///
    /// # Panics
    ///
    /// TLS setup can panic after a socket binds. For example, Rustls and s2n
    /// load certificate and key files at startup and panic if loading fails.
    ///
    /// [`ServiceReadyNotifier`]: crate::services::ServiceReadyNotifier
    pub async fn start_service_with_ready<Ready: FnOnce() + Send>(
        &mut self,
        #[cfg(unix)] fds: Option<ListenFds>,
        shutdown: ShutdownWatch,
        listeners_per_fd: usize,
        ready: Ready,
    ) -> Result<()> {
        let app_logic = self
            .app_logic
            .take()
            .or_err(ErrorType::InternalError, "service already started")?;
        if listeners_per_fd == 0 {
            return Error::e_explain(ErrorType::BindError, "no accept tasks per listener");
        }

        let endpoints = self
            .listeners
            .build(
                #[cfg(unix)]
                fds,
            )
            .await?;
        if endpoints.is_empty() {
            return Error::e_explain(ErrorType::BindError, "no listening endpoints");
        }

        self.serve(app_logic, endpoints, shutdown, listeners_per_fd, ready)
            .await;
        Ok(())
    }

    /// Run the accept tasks for a fully built set of endpoints until shutdown.
    async fn serve<Ready: FnOnce() + Send>(
        &mut self,
        app_logic: A,
        endpoints: Vec<TransportStack>,
        shutdown: ShutdownWatch,
        listeners_per_fd: usize,
        ready: Ready,
    ) {
        let runtime = current_handle();
        let app_logic = Arc::new(app_logic);

        let mut handlers = Vec::new();

        // A bind retry can finish after shutdown. A closed watch also stops
        // the accept loop, even if the last value was false.
        let shutting_down = || shutdown.has_changed().is_err() || *shutdown.borrow();
        for endpoint in endpoints {
            if shutting_down() {
                break;
            }
            for _ in 0..listeners_per_fd {
                let shutdown = shutdown.clone();
                let my_app_logic = app_logic.clone();
                let endpoint = endpoint.clone();

                let jh = runtime.spawn(async move {
                    Self::run_endpoint(my_app_logic, endpoint, shutdown).await;
                });

                handlers.push(jh);
            }
        }

        if !shutting_down() {
            ready();
        }
        futures::future::join_all(handlers).await;
        self.listeners.cleanup();
        app_logic.cleanup().await;
    }
}

#[async_trait]
impl<A, DS> ServiceTrait for Service<A, DS>
where
    A: ServerApp<DS> + Send + Sync + 'static,
    DS: CustomServerSession,
{
    async fn start_service(
        &mut self,
        #[cfg(unix)] fds: Option<ListenFds>,
        shutdown: ShutdownWatch,
        listeners_per_fd: usize,
    ) {
        let endpoints = self
            .listeners
            .build(
                #[cfg(unix)]
                fds,
            )
            .await
            .expect("Failed to build listeners");

        let app_logic = self
            .app_logic
            .take()
            .expect("can only start_service() once");
        self.serve(app_logic, endpoints, shutdown, listeners_per_fd, || {})
            .await;
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn threads(&self) -> Option<usize> {
        self.threads
    }

    fn runtime_opts_override(&self, global: &RuntimeOpts) -> Option<RuntimeOpts> {
        self.runtime_opts_override
            .as_ref()
            .and_then(|override_fn| override_fn(global))
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        Some(self.listeners.addresses())
    }

    fn is_listening(&self) -> bool {
        true
    }
}

/// Whether a failed downstream handshake only means the client went away.
///
/// TCP health checks (Kubernetes probes, load balancers) and port scanners
/// connect to a TLS listener and hang up without ever sending a ClientHello.
/// That fails the handshake with an [`ErrorKind::UnexpectedEof`] at the bottom
/// of the error chain, and a client that resets or aborts the connection
/// shows up as [`ErrorKind::ConnectionReset`], [`ErrorKind::ConnectionAborted`]
/// or [`ErrorKind::BrokenPipe`]. None of those deserve an error log line every
/// few seconds. Anything else, such as a TLS protocol error, a received alert,
/// or a missing client certificate, is a real failure.
///
/// Only the rustls backend keeps the [`std::io::Error`] as the root cause of a
/// handshake error. The boringssl, openssl and s2n backends still flatten it
/// into the error's context, so their TLS failures always count as real.
///
/// Known limitation: a client that rejects the server certificate and hangs up
/// without sending an alert looks exactly like a health check, so it is counted
/// as abandoned too.
pub(crate) fn handshake_was_abandoned(e: &Error) -> bool {
    e.root_cause()
        .downcast_ref::<std::io::Error>()
        .is_some_and(|io_err| {
            matches!(
                io_err.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingora_error::ErrorType::TLSHandshakeFailure;
    use std::io;
    use std::net::TcpListener;
    use tokio::sync::watch;

    #[tokio::test(start_paused = true)]
    async fn later_bind_failure_returns_an_error_without_signaling_ready() -> io::Result<()> {
        let occupied = TcpListener::bind("127.0.0.1:0")?;
        let mut service = Service::new("group".to_owned(), CloseConnection);
        service.add_tcp("127.0.0.1:0");
        service.add_tcp(&occupied.local_addr()?.to_string());

        assert_startup_error(&mut service, 1, ErrorType::BindError).await;
        assert_startup_error(&mut service, 1, ErrorType::InternalError).await;
        Ok(())
    }

    #[tokio::test]
    async fn no_accept_tasks_is_a_startup_error() {
        for (listeners, tasks) in [(Listeners::new(), 1), (Listeners::tcp("127.0.0.1:0"), 0)] {
            let mut service =
                Service::with_listeners("empty".to_owned(), listeners, CloseConnection);
            assert_startup_error(&mut service, tasks, ErrorType::BindError).await;
        }
    }

    #[tokio::test]
    #[should_panic(expected = "Failed to build listeners")]
    async fn trait_startup_still_panics_on_a_listener_error() {
        let mut service = Service::new("invalid".to_owned(), CloseConnection);
        service.add_tcp("127.0.0.1:bad-port");
        let (_stop, shutdown) = watch::channel(false);
        service
            .start_service(
                #[cfg(unix)]
                None,
                shutdown,
                1,
            )
            .await;
    }

    /// A handshake error shaped the way the rustls accept path builds one.
    fn handshake_error(kind: ErrorKind) -> Box<Error> {
        let io_err = io::Error::new(kind, "handshake io error");
        let inner = Error::because(TLSHandshakeFailure, "tls connect error", io_err);
        Error::because(TLSHandshakeFailure, "TLS accept() failed", inner)
    }

    #[test]
    fn test_client_going_away_is_abandoned() {
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
        ] {
            assert!(handshake_was_abandoned(&handshake_error(kind)), "{kind:?}");
        }
    }

    #[test]
    fn test_real_failures_are_not_abandoned() {
        // InvalidData is what tokio-rustls reports for a protocol error, a
        // received alert, or a rejected client certificate.
        for kind in [
            ErrorKind::InvalidData,
            ErrorKind::TimedOut,
            ErrorKind::PermissionDenied,
            ErrorKind::WriteZero,
            ErrorKind::Other,
        ] {
            assert!(!handshake_was_abandoned(&handshake_error(kind)), "{kind:?}");
        }
    }

    #[test]
    fn test_error_without_io_cause_is_not_abandoned() {
        // The cause flattened into the context, as the other TLS backends do.
        let flattened = Error::explain(
            TLSHandshakeFailure,
            "TLS accept() failed: tls handshake eof",
        );
        assert!(!handshake_was_abandoned(&flattened), "{flattened}");

        let not_io = Error::because(TLSHandshakeFailure, "TLS accept() failed", std::fmt::Error);
        assert!(!handshake_was_abandoned(&not_io), "{not_io}");
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    /// Drop any connections accepted by a test listener.
    struct CloseConnection;

    #[async_trait]
    impl ServerApp for CloseConnection {
        async fn process_new(
            self: &Arc<Self>,
            _session: Stream,
            _shutdown: &ShutdownWatch,
        ) -> Option<Stream> {
            None
        }
    }

    /// Check that startup fails before a readiness notification.
    async fn assert_startup_error(
        service: &mut Service<CloseConnection>,
        tasks: usize,
        expected: ErrorType,
    ) {
        let (stop, shutdown) = watch::channel(false);
        let mut ready = false;
        let result = service
            .start_service_with_ready(
                #[cfg(unix)]
                None,
                shutdown,
                tasks,
                || {
                    ready = true;
                    stop.send_replace(true);
                },
            )
            .await;
        assert!(
            matches!(&result, Err(err) if err.etype() == &expected),
            "expected {expected:?} during startup, got {result:?}"
        );
        assert!(!ready, "a failed listener group cannot be ready");
    }
}
