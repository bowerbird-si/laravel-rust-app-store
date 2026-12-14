use std::{fmt, future::poll_fn, pin::Pin, sync::Arc};

use laravel::{
    axum::body::HttpBody as _,
    http::{Middleware, Next, Request, Response, StatusCode},
};

use crate::{AppStoreError, AppStoreVerifier, VerifiedNotification, envelope::signed_payload};

/// Default notification request body cap in bytes.
///
/// ```
/// assert_eq!(laravel_rust_app_store::DEFAULT_MAX_BODY_BYTES, 64 * 1024);
/// ```
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;

/// Authenticate an App Store Server Notifications V2 JSON request before routing it to a handler.
///
/// Downstream handlers receive the verified notification as a request extension and may
/// still read the original JSON body. Place this middleware before any middleware that
/// consumes the JSON body. Laravel's global `SpoofMethods` middleware can consume
/// form-encoded bodies before route middleware runs. Remove it globally if this byte
/// limit must also govern requests carrying a form content type.
///
/// ```
/// use laravel::routing::Router;
/// use laravel_rust_app_store::{AppStoreVerifier, VerifyAppStoreNotification};
///
/// fn routes(router: &mut Router, verifier: AppStoreVerifier) {
///     router.post("/app-store/notifications", || async { "received" })
///         .middleware(VerifyAppStoreNotification::new(verifier));
/// }
/// ```
#[derive(Clone)]
pub struct VerifyAppStoreNotification {
    verifier: AppStoreVerifier,
    max_body_bytes: usize,
    clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
}

impl fmt::Debug for VerifyAppStoreNotification {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifyAppStoreNotification")
            .field("verifier", &self.verifier)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("custom_clock", &self.clock.is_some())
            .finish()
    }
}

impl VerifyAppStoreNotification {
    /// Use the given verifier, the current UTC time and the default 64 KiB body cap.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreVerifier, VerifyAppStoreNotification};
    /// fn middleware(verifier: AppStoreVerifier) -> VerifyAppStoreNotification {
    ///     VerifyAppStoreNotification::new(verifier)
    /// }
    /// ```
    pub const fn new(verifier: AppStoreVerifier) -> Self {
        Self {
            verifier,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            clock: None,
        }
    }

    /// Set the inclusive byte cap for the entire JSON body.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreVerifier, VerifyAppStoreNotification};
    /// fn middleware(verifier: AppStoreVerifier) -> VerifyAppStoreNotification {
    ///     VerifyAppStoreNotification::new(verifier).with_max_body_bytes(128 * 1024)
    /// }
    /// ```
    #[must_use]
    pub const fn with_max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    /// Supply a trusted clock returning a UTC Unix timestamp in seconds.
    ///
    /// Each request samples the clock once for all certificate path checks.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreVerifier, VerifyAppStoreNotification};
    /// fn test_middleware(verifier: AppStoreVerifier) -> VerifyAppStoreNotification {
    ///     VerifyAppStoreNotification::new(verifier).with_clock(|| 1_800_000_000)
    /// }
    /// ```
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.clock = Some(Arc::new(clock));
        self
    }

    async fn authenticate(&self, request: Request) -> Result<Request, StatusCode> {
        let mut request = request.into_http();
        let mut body = std::mem::take(request.body_mut());
        let mut bytes = Vec::new();
        while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
            let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
            let chunk = frame.into_data().map_err(|_| StatusCode::BAD_REQUEST)?;
            if chunk.len() > self.max_body_bytes - bytes.len() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            bytes.extend_from_slice(&chunk);
        }

        let jws = signed_payload(&bytes).ok_or(StatusCode::BAD_REQUEST)?;
        let verified = match &self.clock {
            Some(clock) => self.verifier.verify_notification_at(&jws, clock()),
            None => self.verifier.verify_notification(&jws),
        }
        .map_err(|error| match error {
            AppStoreError::InvalidClock => StatusCode::INTERNAL_SERVER_ERROR,
            AppStoreError::JwsTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            _ => StatusCode::UNAUTHORIZED,
        })?;
        request.extensions_mut().insert(verified);
        *request.body_mut() = bytes.into();
        Ok(Request::from_http(request))
    }
}

impl Middleware for VerifyAppStoreNotification {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        match self.authenticate(request).await {
            Ok(request) => Ok(next.run(request).await),
            Err(status) => Ok(Response::new(status)),
        }
    }
}

/// Borrow the notification authenticated by [`VerifyAppStoreNotification`].
///
/// ```
/// use laravel::http::Request;
/// use laravel_rust_app_store::verified_notification;
///
/// fn event_id(request: &Request) -> Option<&str> {
///     verified_notification(request).map(|event| event.payload.notification_uuid.as_str())
/// }
/// ```
pub fn verified_notification(request: &Request) -> Option<&VerifiedNotification> {
    request.extension::<VerifiedNotification>()
}
