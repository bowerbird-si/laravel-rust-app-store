# Cookbook

## Verify a StoreKit 2 Transaction and Resolve Entitlements

Verify a client-submitted StoreKit 2 signed transaction JWS, evaluate revocation and expiry at the current UTC millisecond timestamp, and map its `product_id` through your application's `ProductTierMap`:

```rust
use laravel_rust_app_store::{
    AppStoreEnvironment, AppStoreError, AppStoreVerifier, EntitlementStatus, ProductTierMap,
};

fn sync_purchase(
    signed_transaction_jws: &str,
    now_ms: i64,
) -> Result<Option<String>, AppStoreError> {
    let verifier = AppStoreVerifier::builder(AppStoreEnvironment::Production, "com.example.app")
        .with_app_apple_id(123_456_789)
        .build()?;

    let transaction = verifier.verify_transaction(signed_transaction_jws)?;

    let mut tiers = ProductTierMap::new().with_default_tier("free");
    tiers.insert("com.example.app.plus.monthly", "plus");
    tiers.insert("com.example.app.plus.yearly", "plus");

    if transaction.entitlement_status(now_ms) == EntitlementStatus::Revoked {
        return Ok(Some("free".to_owned()));
    }

    Ok(tiers
        .resolve_transaction(&transaction, now_ms)
        .map(str::to_owned))
}
```

## Verify Historical Payloads at an Explicit Timestamp

Live verification uses the current UTC wall clock (`SystemTime::now()`). When re-verifying archived payloads or running deterministic tests against time-bounded certificates, pass an explicit UTC Unix timestamp in seconds:

```rust
use laravel_rust_app_store::{AppStoreError, AppStoreVerifier, VerifiedNotification};

fn verify_archived(
    verifier: &AppStoreVerifier,
    signed_payload: &str,
    received_at_unix_secs: u64,
) -> Result<VerifiedNotification, AppStoreError> {
    verifier.verify_notification_at(signed_payload, received_at_unix_secs)
}
```

## Verify Sandbox Notifications Separately from Production

Always construct separate verifiers for `Sandbox` and `Production` endpoints so a Sandbox notification can never activate a Production entitlement. In `Sandbox`, `app_apple_id` is optional unless you want to enforce it:

```rust
use laravel_rust_app_store::{AppStoreEnvironment, AppStoreError, AppStoreVerifier};

fn sandbox_verifier() -> Result<AppStoreVerifier, AppStoreError> {
    AppStoreVerifier::builder(AppStoreEnvironment::Sandbox, "com.example.app")
        .with_max_jws_bytes(128 * 1024)
        .build()
}
```

## Add Another Trusted Root Certificate

`AppStoreVerifier::builder` pins `APPLE_ROOT_CA_G3_DER` by default. If Apple introduces an additional root certificate during a root transition, append its DER bytes without dropping G3:

```rust
use laravel_rust_app_store::{AppStoreEnvironment, AppStoreError, AppStoreVerifier};

fn verifier_with_extra_root(extra_root_der: Vec<u8>) -> Result<AppStoreVerifier, AppStoreError> {
    AppStoreVerifier::builder(AppStoreEnvironment::Production, "com.example.app")
        .with_app_apple_id(123_456_789)
        .with_additional_root_der(extra_root_der)
        .build()
}
```

For isolated integration tests with synthetic three-certificate chains, replace the trust set with `.with_root_certificates_der(vec![test_root_der])`.

## Standalone Usage Without Laravel

With `default-features = false`, the full verifier, payload types, and `ProductTierMap` are available without depending on `laravel-rust`:

```bash
cargo add laravel-rust-app-store --no-default-features
```
