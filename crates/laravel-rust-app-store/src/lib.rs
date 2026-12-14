//! Apple StoreKit 2 JWS and App Store Server Notifications V2 cryptographic verifier with x5c Apple Root CA - G3 chain validation for Laravel for Rust.
//!
//! ```
//! assert_eq!(laravel_rust_app_store::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod certificate;
#[cfg(feature = "laravel")]
mod envelope;
mod error;
#[cfg(feature = "laravel")]
mod middleware;
mod payload;
mod tiers;
mod verifier;

pub use error::AppStoreError;
#[cfg(feature = "laravel")]
pub use middleware::{DEFAULT_MAX_BODY_BYTES, VerifyAppStoreNotification, verified_notification};
pub use payload::{
    AppStoreEnvironment, AppTransaction, ExternalPurchaseToken, RenewalInfo, ServerNotificationAppData,
    ServerNotificationData, ServerNotificationSummary, ServerNotificationUnclaimInfo,
    ServerNotificationV2Payload, StoreKitTransaction, VerifiedNotification,
};
pub use tiers::{EntitlementStatus, ProductTierMap};
pub use verifier::{AppStoreVerifier, AppStoreVerifierBuilder};

/// DER-encoded Apple Root CA - G3.
///
/// SHA-256: `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`.
///
/// ```
/// use laravel_rust_app_store::APPLE_ROOT_CA_G3_DER;
/// assert_eq!(APPLE_ROOT_CA_G3_DER.len(), 583);
/// ```
pub const APPLE_ROOT_CA_G3_DER: &[u8] = include_bytes!("../certs/AppleRootCA-G3.cer");

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_app_store::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
