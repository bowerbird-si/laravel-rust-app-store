//! Exercise notification authentication through the Laravel router.

#![cfg(feature = "laravel")]
#![allow(
    clippy::unwrap_used,
    reason = "broken test fixture setup should fail immediately"
)]

#[path = "../examples/support/mod.rs"]
mod support;

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use laravel::{
    Application,
    axum::body::{Bytes, to_bytes},
    http::{Middleware, Next, Request, Response, StatusCode, Streamed, middleware::SpoofMethods},
    testing::{MakesHttpRequests, TestResponse},
};
use laravel_rust_app_store::{VerifyAppStoreNotification, verified_notification};
use serde_json::json;
use support::{Chain, ChainConfig, NOW, PRODUCT, notification, renewal, tamper_signature, transaction};

const PATH: &str = "/app-store/notifications";

/// Re-chunk the test client's buffered request before the middleware under test runs.
#[derive(Clone, Copy)]
struct ChunkRequest;

impl Middleware for ChunkRequest {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let (parts, body) = request.into_http().into_parts();
        let body = to_bytes(body, 64 * 1024).await.unwrap();
        let split = body.len().saturating_sub(1);
        let chunks = Streamed::channel(move |sender| async move {
            sender.send(body.slice(..split)).await?;
            sender.send(body.slice(split..)).await?;
            Ok(())
        });
        let body = Response::new(chunks).into_http().into_body();
        let request = laravel::axum::http::Request::from_parts(parts, body);
        Ok(next.run(Request::from_http(request)).await)
    }
}

struct Receiver {
    app: Application,
    calls: Arc<AtomicUsize>,
}

impl Receiver {
    fn new(chain: &Chain, cap: usize) -> Self {
        let middleware = VerifyAppStoreNotification::new(chain.verifier().unwrap())
            .with_max_body_bytes(cap)
            .with_clock(|| NOW);
        let calls = Arc::new(AtomicUsize::new(0));
        let handler_calls = calls.clone();
        let app = Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_middleware(|middleware, _| {
                middleware.remove::<SpoofMethods>();
            })
            .with_routing(move |routing, _| {
                routing.routes(move |router| {
                    let receive = move |request: Request| {
                        let handler_calls = handler_calls.clone();
                        async move {
                            handler_calls.fetch_add(1, Ordering::Relaxed);
                            let verified = verified_notification(&request).unwrap();
                            assert_eq!(verified.payload.notification_type, "DID_RENEW");
                            assert_eq!(verified.transaction.as_ref().unwrap().product_id, PRODUCT);
                            assert_eq!(verified.renewal_info.as_ref().unwrap().auto_renew_status, Some(1));
                            (StatusCode::OK, request.content().unwrap().to_vec())
                        }
                    };
                    router
                        .post(PATH, receive)
                        .middleware(ChunkRequest)
                        .middleware(middleware);
                });
            })
            .create();
        Self { app, calls }
    }

    async fn send(&self, body: impl Into<Bytes>) -> TestResponse {
        self.app
            .post(PATH)
            .header("content-type", "application/json")
            .body(body)
            .await
    }

    async fn rejects(&self, body: impl Into<Bytes>, status: StatusCode) {
        let before = self.calls.load(Ordering::Relaxed);
        self.send(body).await.assert_status(status);
        assert_eq!(self.calls.load(Ordering::Relaxed), before);
    }
}

fn notification_jws(chain: &Chain) -> String {
    let tx = chain.sign(&transaction()).unwrap();
    let renewal = chain.sign(&renewal()).unwrap();
    chain.sign(&notification(Some(&tx), Some(&renewal))).unwrap()
}

fn envelope(jws: &str) -> String {
    json!({"signedPayload": jws}).to_string()
}

#[laravel::test]
async fn verifies_streamed_notification_at_cap_and_exposes_nested_payloads() {
    let chain = Chain::new(ChainConfig::default()).unwrap();
    let body = envelope(&notification_jws(&chain));
    let receiver = Receiver::new(&chain, body.len());
    receiver.send(body.clone()).await.assert_ok().assert_see(&body);
    assert_eq!(receiver.calls.load(Ordering::Relaxed), 1);
}

#[laravel::test]
async fn rejects_tampered_outer_and_nested_jws_before_routing() {
    let chain = Chain::new(ChainConfig::default()).unwrap();
    let receiver = Receiver::new(&chain, 64 * 1024);
    let signed = notification_jws(&chain);
    let (header, rest) = signed.split_once('.').unwrap();
    let (_, signature) = rest.split_once('.').unwrap();
    let bad_payload = format!("{header}.e30.{signature}");
    let bad_outer_signature = tamper_signature(&signed).unwrap();
    let bad_tx = tamper_signature(&chain.sign(&transaction()).unwrap()).unwrap();
    let bad_nested_signature = chain.sign(&notification(Some(&bad_tx), None)).unwrap();
    for invalid in [bad_payload, bad_outer_signature, bad_nested_signature] {
        receiver
            .rejects(envelope(&invalid), StatusCode::UNAUTHORIZED)
            .await;
    }
}

#[laravel::test]
async fn rejects_malformed_missing_empty_and_duplicate_envelope_fields() {
    let chain = Chain::new(ChainConfig::default()).unwrap();
    let receiver = Receiver::new(&chain, 64 * 1024);
    for invalid in [
        "{",
        "{}",
        r#"{"signedPayload":""}"#,
        r#"{"signedPayload":3}"#,
        r#"{"signedPayload":"x","signedPayload":"y"}"#,
        r#"["jws"]"#,
    ] {
        receiver.rejects(invalid, StatusCode::BAD_REQUEST).await;
    }
}

#[laravel::test]
async fn rejects_stream_one_byte_over_cap() {
    let chain = Chain::new(ChainConfig::default()).unwrap();
    let body = envelope(&notification_jws(&chain));
    let receiver = Receiver::new(&chain, body.len() - 1);
    receiver.rejects(body, StatusCode::PAYLOAD_TOO_LARGE).await;
}
