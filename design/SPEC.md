# Specification: `laravel-rust-app-store`

## Purpose

`laravel-rust-app-store` verifies Apple StoreKit 2 JWS payloads (`StoreKitTransaction`, `RenewalInfo`) and App Store Server Notifications V2 (`VerifiedNotification`) for Laravel for Rust 0.3 applications and framework-free Rust services.

Every verification path validates the compact JWS structure, the three-certificate `x5c` X.509 v3 chain against a pinned trust anchor (Apple Root CA - G3 by default), Apple's App Store certificate marker OIDs, and the raw 64-byte ES256 signature before decoding the payload JSON. The crate intentionally exposes no unverified JWS decoding API.

## Scope for v0.1.0

1. **Pinned root trust anchors (`APPLE_ROOT_CA_G3_DER`)**
   - Bundles Apple Root CA - G3 (`certs/AppleRootCA-G3.cer`, 583 bytes DER, SHA-256 `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`).
   - Callers can append extra root DERs via `AppStoreVerifierBuilder::with_additional_root_der` or replace the root set via `with_root_certificates_der`.

2. **Cryptographic JWS and `x5c` verifier (`AppStoreVerifier`)**
   - Validates compact JWS framing, protected header (`alg == "ES256"`, no `crit` or `b64` parameters, `x5c` length 3), certificate size caps (16 KiB DER per certificate), and inclusive JWS byte limit (default 64 KiB, configurable from 1 byte to 1 MiB).
   - Validates `x5c[2]` equals a pinned trust anchor DER and lies within its validity window at the verification timestamp.
   - Validates X.509 v3 certificate profiles via `x509-parser`: leaf marker OID `1.2.840.113635.100.6.11.1`, leaf `BasicConstraints.cA == false`, leaf `KeyUsage::digitalSignature` (if present), leaf EC P-256 uncompressed public key (65 bytes starting with `0x04`); intermediate marker OID `1.2.840.113635.100.6.2.1`, intermediate `BasicConstraints.cA == true`, intermediate `KeyUsage::keyCertSign` (if present).
   - Validates RFC 5280 chain signatures, validity windows, and extended key usage (absent EKU or `id-kp-codeSigning` `1.3.6.1.5.5.7.3.3`) via `rustls-webpki`, enforcing a one-intermediate path (`leaf -> intermediate -> pinned root`).
   - Verifies the exact 64-byte IEEE P1363 ES256 signature over `"{header_b64}.{payload_b64}"` via `aws-lc-rs` (`ECDSA_P256_SHA256_FIXED`).
   - Validates authenticated claims: `bundleId`, `environment` (`Production` or `Sandbox`), and `appAppleId` (required by the builder for `Production`, validated when configured).
   - `verify_notification` and `verify_notification_at` enforce mutual exclusivity across all five Apple V2 notification containers (`data`, `summary`, `appData`, `externalPurchaseToken`, `unclaimInfo`), validate each container's identity claims, and automatically verify nested `data.signedTransactionInfo`, `data.signedRenewalInfo`, and `appData.signedAppTransactionInfo` at the same timestamp before returning `VerifiedNotification`.

3. **Caller-configured entitlement mapping (`ProductTierMap`, `EntitlementStatus`)**
   - Maps verified product identifiers to caller-defined tier names with optional fallback.
   - `StoreKitTransaction::entitlement_status(now_ms)` evaluates revocation (`revocation_date.is_some()`) before expiry (`expires_date <= Some(now_ms)`).
   - `ProductTierMap::resolve_transaction` returns the fallback tier (or `None`) for expired or revoked transactions.

4. **Laravel for Rust 0.3 route middleware (default `laravel` feature)**
   - `VerifyAppStoreNotification` streams and bounds the request body incrementally (default 64 KiB via `DEFAULT_MAX_BODY_BYTES`), rejects trailers and framing errors, parses `{"signedPayload": "..."}`, verifies the outer and nested JWS payloads before calling the handler, attaches `VerifiedNotification` to request extensions (`verified_notification(&request)`), and restores the original body bytes.
   - Disabling default features (`default-features = false`) removes the `laravel-rust` dependency while preserving the full cryptographic verifier and tier mapper.

## Explicit Non-Goals for v0.1.0

- Online certificate revocation checks (OCSP / CRL fetching). Verification is local and offline at the selected UTC timestamp.
- App Store Server API outbound HTTP calls (lookup/history/consumption endpoints) or StoreKit Xcode local test certificates (`"Xcode"` environment is rejected).
- Persistent notification deduplication (`notificationUUID` storage) or database subscription state storage; applications own idempotency and persistence.
- Any unverified payload decoding helper.
