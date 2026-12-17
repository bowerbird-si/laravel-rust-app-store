# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.1

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-app-store = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-app-store = "0.2"
```


## [0.1.0] - 2026-12-14

### Added

- `AppStoreVerifier` and `AppStoreVerifierBuilder` with bundled Apple Root CA - G3 (`APPLE_ROOT_CA_G3_DER`), full three-certificate `x5c` X.509 v3 profile and RFC 5280 chain verification (`rustls-webpki`), raw 64-byte ES256 JWS signature verification (`aws-lc-rs`), and strict `bundleId`, `environment`, and `appAppleId` claim checks with zero unverified decode fallback.
- Verified payload types (`StoreKitTransaction`, `RenewalInfo`, `AppTransaction`, `ServerNotificationV2Payload`, `ServerNotificationData`, `ServerNotificationSummary`, `ServerNotificationAppData`, `ExternalPurchaseToken`, `ServerNotificationUnclaimInfo`, `VerifiedNotification`) enforcing Apple's mutually exclusive V2 containers with automatic cryptographic verification of nested `signedTransactionInfo`, `signedRenewalInfo`, and `signedAppTransactionInfo` payloads.
- Caller-configured `ProductTierMap` and `EntitlementStatus` for revocation- and expiry-aware tier resolution.
- `VerifyAppStoreNotification` route middleware and `verified_notification` extension accessor for Laravel for Rust 0.3 (behind the default `laravel` feature), with incremental request body capping (`DEFAULT_MAX_BODY_BYTES`).
- Threat model (`design/threat-model.md`), standalone `fuzz/` crate with three libFuzzer targets (`verify_jws_and_x5c`, `verify_notification`, `product_tier_map`) and 18 committed synthetic seeds, and runnable `quickstart` and `laravel_route` examples.
