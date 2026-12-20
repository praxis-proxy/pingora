// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Praxis Contributors

//! Listener activation during a graceful upgrade.

#![cfg(unix)]

use std::net::{SocketAddr, TcpListener};
use std::os::fd::IntoRawFd as _;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::FutureExt as _;
use pingora_core::apps::ServerApp;
use pingora_core::protocols::Stream;
use pingora_core::server::{Fds, ListenFds, ShutdownWatch};
use pingora_core::services::listening::Service;
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio::sync::{watch, Notify};
use tokio::time::timeout;

#[tokio::test]
async fn ready_waits_for_both_inherited_and_new_sockets() -> TestResult {
    let (fds, inherited) = inherited_listener()?;
    let occupied = TcpListener::bind("127.0.0.1:0")?;
    let blocked = occupied.local_addr()?;
    let events = Events::default();
    let mut service = Service::new("group".to_owned(), events.clone());
    service.add_tcp(&inherited.to_string());
    service.add_tcp(&blocked.to_string());

    let (stop, shutdown) = watch::channel(false);
    let ready = Notify::new();
    let runtime = Handle::current().metrics();
    let initial_tasks = runtime.num_alive_tasks();
    let mut serving = pin!(
        service.start_service_with_ready(Some(fds), shutdown, 2, || {
            assert_eq!(
                runtime.num_alive_tasks().saturating_sub(initial_tasks),
                4,
                "both accept tasks per endpoint must be spawned before readiness"
            );
            ready.notify_one();
        })
    );
    assert!(futures::poll!(serving.as_mut()).is_pending());
    assert!(
        ready.notified().now_or_never().is_none(),
        "one active socket must not signal group readiness"
    );
    drop(occupied);

    timeout(Duration::from_secs(10), async {
        tokio::select! {
            result = serving.as_mut() => return Err(format!("unexpected exit: {result:?}").into()),
            () = ready.notified() => {}
        }
        for address in [inherited, blocked] {
            let _connection = TcpStream::connect(address).await?;
            events.accepted.notified().await;
        }

        assert!(
            events.cleaned_up.notified().now_or_never().is_none(),
            "application cleanup must wait until shutdown"
        );
        stop.send(true)?;
        serving.await?;
        assert!(events.cleaned_up.notified().now_or_never().is_some());
        Ok(())
    })
    .await?
}

#[tokio::test(start_paused = true)]
async fn shutdown_during_bind_retry_skips_readiness() -> TestResult {
    let occupied = TcpListener::bind("127.0.0.1:0")?;
    let events = Events::default();
    let mut service = Service::new("delayed".to_owned(), events.clone());
    service.add_tcp(&occupied.local_addr()?.to_string());

    let (stop, shutdown) = watch::channel(false);
    let mut serving = pin!(service.start_service_with_ready(None, shutdown, 1, || {
        panic!("a stopping service must not publish readiness");
    }));
    assert!(futures::poll!(serving.as_mut()).is_pending());
    stop.send(true)?;
    drop(occupied);

    timeout(Duration::from_secs(10), serving).await??;
    assert!(events.cleaned_up.notified().now_or_never().is_some());
    Ok(())
}

// ---------------------------------------------------------------------------
// Test Utilities
// ---------------------------------------------------------------------------

/// Propagate errors from both listener activation and the test client.
type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Transfer ownership of a listening socket as a previous process would.
fn inherited_listener() -> std::io::Result<(ListenFds, SocketAddr)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let mut fds = Fds::new();
    fds.add(address.to_string(), listener.into_raw_fd());
    Ok((Arc::new(parking_lot::Mutex::new(fds)), address))
}

/// Observe accepted connections and completion of application cleanup.
#[derive(Clone, Default)]
struct Events {
    accepted: Arc<Notify>,
    cleaned_up: Arc<Notify>,
}

#[async_trait]
impl ServerApp for Events {
    async fn process_new(
        self: &Arc<Self>,
        _session: Stream,
        _shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        self.accepted.notify_one();
        None
    }

    async fn cleanup(&self) {
        self.cleaned_up.notify_one();
    }
}
