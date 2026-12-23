# `laravel-rust-app-store`

Apple StoreKit 2 JWS and App Store Server Notifications V2 cryptographic verifier with `x5c` Apple Root CA - G3 chain validation for Laravel for Rust.

Community package, not affiliated with Laravel.

> **Community package.** Not affiliated with or endorsed by Apple Inc. or Laravel.

## What It Provides

- **Cryptographic JWS and `x5c` verification (`AppStoreVerifier`)**: verifies compact ES256 JWS signatures and three-certificate X.509 v3 `x5c` chains to pinned Apple Root CA - G3 (`APPLE_ROOT_CA_G3_DER`) before decoding any payload JSON.
- **Automatic nested JWS verification (`VerifiedNotification`)**: `verify_notification` and `verify_notification_at` cryptographically authenticate both the outer notification and any nested `signedTransactionInfo` and `signedRenewalInfo` payloads.
- **Strict identity checks**: validates `bundleId`, `environment` (`Production` or `Sandbox`), and `appAppleId` (required for `Production`).
- **Caller-configured entitlement tiers (`ProductTierMap`, `EntitlementStatus`)**: maps verified product identifiers to application tiers while accounting for revocation and expiry.
- **Laravel for Rust 0.5 route middleware (`VerifyAppStoreNotification`)**: streams and bounds incoming JSON notification bodies incrementally, rejects malformed or unverified requests before invoking the handler, and attaches `VerifiedNotification` to request extensions. Disable default features (`default-features = false`) for framework-free usage.

## Documentation

- [Getting Started](getting-started.md) — installation, production verifier setup, and Laravel route wiring
- [Cookbook](cookbook.md) — StoreKit 2 transactions, nested renewal info, custom trust anchors, and standalone usage
- [Security](security.md) — certificate pinning, offline chain validation, replay deduplication, and `SpoofMethods`
- [Troubleshooting](troubleshooting.md) — common verification, environment, and certificate errors
