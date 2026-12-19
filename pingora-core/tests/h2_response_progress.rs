// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Praxis Contributors

//! HTTP/2 response accounting when the peer controls progress within one write.

use std::time::Duration;

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use pingora_core::protocols::http::{
    v2::server::{handshake, H2Accept, HttpSession},
    ServerSession,
};
use pingora_core::ErrorType;
use pingora_http::ResponseHeader;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const BODY: Bytes = Bytes::from_static(b"0123456789abcdef");
const PREFIX: &[u8] = b"0123456";

#[tokio::test]
async fn reset_after_first_window_preserves_progress() -> TestResult {
    with_response(PREFIX.len(), async |mut session, mut body, mut request| {
        let initial = b"before!";
        session
            .write_response_body(Bytes::from_static(initial), false)
            .await?;
        let data = body.data().await.ok_or("missing initial response body")??;
        assert_eq!(
            data,
            initial.as_slice(),
            "peer should receive the initial window"
        );
        body.flow_control().release_capacity(data.len())?;
        assert_eq!(
            session.body_bytes_sent(),
            initial.len(),
            "completed write should count the initial window"
        );

        let write = session.write_response_body(BODY, true);
        let reset = async {
            let data = body.data().await.ok_or("missing response body")??;
            assert_eq!(data, PREFIX, "peer should receive the prefix before reset");
            request.send_reset(h2::Reason::CANCEL);
            Ok::<_, Box<dyn std::error::Error>>(())
        };

        let (result, reset) = tokio::join!(write, reset);
        reset?;
        assert!(
            matches!(result, Err(err) if err.etype() == &ErrorType::H2Error),
            "peer reset should fail the pending write with an HTTP/2 error"
        );
        assert_eq!(
            session.body_bytes_sent(),
            initial.len() + PREFIX.len(),
            "reset should retain both the completed write and the accepted prefix"
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn cancelling_a_pending_write_preserves_progress() -> TestResult {
    with_response(PREFIX.len(), async |mut session, mut body, _request| {
        tokio::select! {
            result = session.write_response_body(BODY, true) =>
                return Err(format!("write finished before cancellation: {result:?}").into()),
            data = body.data() => assert_eq!(data.ok_or("missing response body")??, PREFIX, "peer should receive the prefix before cancellation"),
        }
        assert_eq!(session.body_bytes_sent(), PREFIX.len(), "cancellation should retain the accepted prefix");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn cancelling_before_any_capacity_counts_zero() -> TestResult {
    with_response(0, async |mut session, _body, _request| {
        {
            let write = session.write_response_body(BODY, true);
            tokio::pin!(write);
            assert!(
                futures::poll!(write).is_pending(),
                "write should remain pending without capacity"
            );
        }
        assert_eq!(
            session.body_bytes_sent(),
            0,
            "cancellation without capacity should count no bytes"
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn completed_write_counts_each_window_once() -> TestResult {
    with_response(PREFIX.len(), async |mut session, mut body, _request| {
        let receive = async {
            let mut received = Vec::new();
            while let Some(data) = body.data().await {
                let data = data?;
                received.extend_from_slice(&data);
                body.flow_control().release_capacity(data.len())?;
            }
            Ok::<_, h2::Error>(received)
        };
        let (result, received) = tokio::join!(session.write_response_body(BODY, true), receive);
        result?;
        assert_eq!(received?, BODY, "peer should receive the complete response");
        assert_eq!(
            session.body_bytes_sent(),
            BODY.len(),
            "completed write should count each window exactly once"
        );
        Ok(())
    })
    .await
}

// ---------------------------------------------------------------------------
// Test Utilities
// ---------------------------------------------------------------------------

/// Propagate errors from both ends of the in-memory connection.
type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Start one response with a peer-controlled window and bound stalled writes.
async fn with_response<Check>(window: usize, check: Check) -> TestResult
where
    Check: AsyncFnOnce(ServerSession, RecvStream, SendStream<Bytes>) -> TestResult,
{
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, server) = tokio::io::duplex(65_536);
        let (sender, connection) = h2::client::Builder::new()
            .initial_window_size(window.try_into()?)
            .handshake(client)
            .await?;
        let client_driver = tokio::spawn(connection);
        let request = http::Request::get("https://fixture/").body(())?;
        let (response, send) = sender.ready().await?.send_request(request, true)?;

        let mut connection = handshake(Box::new(server), None).await?;
        let Some(H2Accept::Session(mut session)) =
            HttpSession::from_h2_conn(&mut connection, Default::default()).await?
        else {
            return Err("expected an HTTP/2 request".into());
        };
        let server_driver = tokio::spawn(async move { connection.accept().await });
        session.write_response_header(Box::new(ResponseHeader::build(200, None)?), false)?;

        let session = ServerSession::new_http2(session);
        let result = check(session, response.await?.into_body(), send).await;
        client_driver.abort();
        server_driver.abort();
        result
    })
    .await?
}
