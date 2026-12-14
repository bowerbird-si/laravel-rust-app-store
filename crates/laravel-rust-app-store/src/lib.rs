//! Apple StoreKit 2 JWS and App Store Server Notifications V2 cryptographic verifier with x5c Apple Root CA - G3 chain validation for Laravel for Rust.
//!
//! ```
//! assert_eq!(laravel_rust_app_store::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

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
