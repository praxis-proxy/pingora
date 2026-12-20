// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Praxis Contributors

//! HTTP/2 downstream body timeouts through the public server session API.

use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use h2::client::{ResponseFuture, SendRequest};
use pingora_core::protocols::http::{
    v2::server::{handshake, H2Accept, HttpSession},
    ServerSession,
};
use pingora_core::ErrorType;
use pingora_http::ResponseHeader;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

/// Per-stream wait for the next body chunk in simulated time.
const IDLE: Duration = Duration::from_secs(2);

#[tokio::test(start_paused = true)]
async fn stalled_upload_times_out_while_siblings_continue() -> TestResult {
    with_connection(async |mut connection| {
        let (mut session, response, mut upload) = connection.open().await?;
        session.set_read_timeout(Some(IDLE));
        upload.send_data(Bytes::from_static(b"prefix"), false)?;
        let data = session.read_body_or_idle(false).await?;
        assert_eq!(data.as_deref(), Some(&b"prefix"[..]), "read partial body");

        let result = {
            let stalled = session.read_body_or_idle(false);
            tokio::pin!(stalled);
            assert!(
                futures::poll!(&mut stalled).is_pending(),
                "waiting for DATA"
            );
            connection.probe().await?;
            stalled.await
        };
        assert!(
            matches!(result, Err(error) if error.etype() == &ErrorType::ReadTimedout),
            "ordinary forwarding should report an idle read"
        );
        assert_eq!(session.body_bytes_read(), 6, "only the prefix was read");
        session.respond_error(400).await?;
        assert_eq!(response.await?.status(), 400, "handler can still reply");
        drop(session);
        connection.probe().await
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn pre_read_times_out_before_the_first_chunk() -> TestResult {
    with_connection(async |mut connection| {
        let (mut session, _response, _upload) = connection.open().await?;
        session.set_read_timeout(Some(IDLE));
        let result = timeout(IDLE * 2, session.read_request_body()).await?;
        assert!(
            matches!(result, Err(error) if error.etype() == &ErrorType::ReadTimedout),
            "waiting for the first request body chunk should time out"
        );
        Ok(())
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn each_body_chunk_starts_a_fresh_read_budget() -> TestResult {
    with_connection(async |mut connection| {
        let (mut session, _response, mut upload) = connection.open().await?;
        session.set_read_timeout(Some(IDLE));
        assert_eq!(session.get_read_timeout(), Some(IDLE), "stream timeout");
        for chunk in [b"a", b"b", b"c"] {
            let send = async {
                sleep(IDLE * 3 / 4).await;
                upload.send_data(Bytes::from_static(chunk), chunk == b"c")
            };
            let (data, sent) = tokio::join!(session.read_request_body(), send);
            sent?;
            assert_eq!(data?.as_deref(), Some(chunk.as_slice()), "paced upload");
        }
        assert_eq!(session.read_request_body().await?, None, "body ended");
        assert!(
            timeout(IDLE * 2, session.read_body_or_idle(true))
                .await
                .is_err(),
            "waiting for a reset after end of stream has no read deadline"
        );
        Ok(())
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn cancelled_forwarding_read_keeps_its_idle_budget() -> TestResult {
    with_connection(async |mut connection| {
        let (mut session, _response, _upload) = connection.open().await?;
        session.set_read_timeout(Some(IDLE));
        assert!(
            timeout(IDLE * 3 / 4, session.read_body_or_idle(false))
                .await
                .is_err(),
            "an upstream event interrupted the downstream read"
        );
        let result = timeout(IDLE / 2, session.read_body_or_idle(false)).await?;
        assert!(
            matches!(result, Err(err) if err.etype() == &ErrorType::ReadTimedout),
            "resuming a pending read must not restart its timer"
        );
        Ok(())
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn expired_forwarding_read_completes_on_the_first_poll_after_resuming() -> TestResult {
    with_connection(async |mut connection| {
        let (mut session, _response, _upload) = connection.open().await?;
        session.set_read_timeout(Some(IDLE));
        let interrupted = timeout(IDLE / 2, session.read_body_or_idle(false)).await;
        assert!(interrupted.is_err(), "forwarding interrupted the pending read");

        // Resume between timer ticks, after the original deadline has passed.
        sleep(IDLE).await;
        tokio::time::advance(Duration::from_micros(500)).await;
        let resumed = session.read_body_or_idle(false);
        tokio::pin!(resumed);
        assert!(
            matches!(futures::poll!(resumed), Poll::Ready(Err(err)) if err.etype() == &ErrorType::ReadTimedout),
            "an expired read must not wait for another timer tick"
        );
        Ok(())
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn clearing_the_timeout_allows_a_long_wait_and_preserves_reset_errors() -> TestResult {
    with_connection(async |mut connection| {
        let (mut session, _response, mut upload) = connection.open().await?;
        assert_eq!(session.get_read_timeout(), None, "unset by default");
        session.set_read_timeout(Some(IDLE));
        session.set_read_timeout(None);
        assert_eq!(session.get_read_timeout(), None, "timeout cleared");
        let waiting = timeout(IDLE * 2, session.read_request_body()).await;
        assert!(
            waiting.is_err(),
            "without a timeout the upload is still pending"
        );
        session.set_read_timeout(Some(IDLE));
        upload.send_reset(h2::Reason::CANCEL);
        let reset = session.read_request_body().await;
        assert!(
            matches!(reset, Err(err) if err.etype() == &ErrorType::ReadError),
            "client reset remains a read error"
        );
        Ok(())
    })
    .await
}

// ---------------------------------------------------------------------------
// Test Utilities
// ---------------------------------------------------------------------------

/// Propagate errors from either end of the client/server connection.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Open streams on one in-memory HTTP/2 connection.
struct Connection {
    /// Client half.
    client: SendRequest<Bytes>,
    /// Sessions accepted by Pingora.
    sessions: mpsc::Receiver<HttpSession>,
}

impl Connection {
    /// Start a request without ending its body.
    async fn open(&mut self) -> TestResult<(ServerSession, ResponseFuture, h2::SendStream<Bytes>)> {
        let request = http::Request::post("https://fixture/").body(())?;
        std::future::poll_fn(|context| self.client.poll_ready(context)).await?;
        let (response, upload) = self.client.send_request(request, false)?;
        let session = self.sessions.recv().await.ok_or("connection closed")?;
        Ok((ServerSession::new_http2(session), response, upload))
    }

    /// Verify a healthy client stream can complete on this connection.
    async fn probe(&mut self) -> TestResult {
        let (mut session, response, mut upload) = self.open().await?;
        assert_eq!(
            session.get_read_timeout(),
            None,
            "independent stream budget"
        );
        upload.send_data(Bytes::from_static(b"ok"), true)?;
        assert_eq!(
            session.read_request_body().await?.as_deref(),
            Some(&b"ok"[..]),
            "sibling body"
        );
        session
            .write_response_header(Box::new(ResponseHeader::build(200, None)?))
            .await?;
        session.finish_body().await?;
        assert_eq!(response.await?.status(), 200, "sibling response");
        Ok(())
    }
}

/// Drive both peers while the test controls uploads and server reads.
async fn with_connection(check: impl AsyncFnOnce(Connection) -> TestResult) -> TestResult {
    timeout(IDLE * 10, async {
        let (client, server) = tokio::io::duplex(65_536);
        let (client, driver) = h2::client::handshake(client).await?;
        let client_driver = tokio::spawn(driver);
        let mut server = handshake(Box::new(server), None).await?;
        let (sender, sessions) = mpsc::channel(1);
        let server_driver = tokio::spawn(async move {
            while let Ok(Some(H2Accept::Session(session))) =
                HttpSession::from_h2_conn(&mut server, Default::default()).await
            {
                if sender.send(session).await.is_err() {
                    break;
                }
            }
        });
        let result = check(Connection { client, sessions }).await;
        client_driver.abort();
        server_driver.abort();
        result
    })
    .await?
}
