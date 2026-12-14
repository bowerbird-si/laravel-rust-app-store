# Threat Model

`laravel-rust-app-store` is a security-sensitive crate (`security_sensitive = true`) that sits on the trust boundary between untrusted network callers (App Store Server Notifications V2 endpoints or client-submitted StoreKit 2 JWS payloads) and application entitlement logic.

## Assets

- Integrity and authenticity of StoreKit 2 transactions (`StoreKitTransaction`), subscription renewal records (`RenewalInfo`), and App Store Server Notifications V2 (`VerifiedNotification`).
- Application entitlement boundaries (bundle identity, environment separation between `Production` and `Sandbox`, and `appAppleId` isolation).
- Availability of the HTTP endpoint receiving untrusted JSON notification bodies.

## Threats and Implemented Controls

1. **Unverified JWS payload acceptance or algorithm downgrade**
   - *Control:* The crate exposes no unverified JWS decoding API. `AppStoreVerifier::authenticate` (`crates/laravel-rust-app-store/src/verifier.rs`) enforces an inclusive compact JWS byte limit (default 64 KiB, configurable 1 byte to 1 MiB), restricts characters to URL-safe base64url plus `.`, requires exactly three non-empty segments, parses the protected JSON object header, requires `alg == "ES256"`, and rejects `crit` or `b64` header parameters. Payload base64url decoding and JSON deserialization occur only after `x5c` chain and ES256 signature verification succeed.

2. **Untrusted, self-signed, substituted, or non-App-Store certificate chains**
   - *Control:* `verify_chain` (`crates/laravel-rust-app-store/src/certificate.rs`) requires `x5c` to contain exactly three standard-base64 DER certificates (`[leaf, intermediate, root]`), each capped at 16 KiB DER. `x5c[2]` must match a configured pinned root byte for byte (default: embedded `APPLE_ROOT_CA_G3_DER`, SHA-256 `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`), and `PinnedRoot::check_time` verifies that the verification timestamp lies within the pinned root's inclusive `notBefore..=notAfter` window.
   - *Control:* `parse_v3`, `check_profiles`, and `leaf_public_key` require X.509 v3 certificates, unique Apple leaf marker OID `1.2.840.113635.100.6.11.1` on `x5c[0]`, unique Apple intermediate marker OID `1.2.840.113635.100.6.2.1` on `x5c[1]`, `BasicConstraints.cA == false` on the leaf and `cA == true` on the intermediate, `KeyUsage::digitalSignature` on the leaf when present, `KeyUsage::keyCertSign` on the intermediate when present, and an EC `secp256r1` (P-256) uncompressed 65-byte leaf public key (`0x04 || x || y`, zero unused bits).
   - *Control:* `rustls-webpki`'s `EndEntityCert::verify_for_usage` validates the RFC 5280 cryptographic chain against the matched pinned `TrustAnchor` with `webpki::ALL_VERIFICATION_ALGS` at the trusted UTC timestamp, enforces `path.intermediate_certificates().count() == 1` so the supplied intermediate cannot be bypassed, and applies `AppStoreLeafEkuValidator` (permitting absent EKU or `id-kp-codeSigning` `1.3.6.1.5.5.7.3.3` while rejecting unrelated or empty EKU extensions).

3. **Malformed or non-canonical ES256 signatures**
   - *Control:* `authenticate` decodes the JWS signature segment with `URL_SAFE_NO_PAD`, requires an exact length of 64 bytes (raw IEEE P1363 `r || s`, rejecting ASN.1 DER-encoded ECDSA signatures), and verifies it over `"{header_b64}.{payload_b64}"` using `aws-lc-rs`'s `ECDSA_P256_SHA256_FIXED`.

4. **Timestamp manipulation via unverified payload `signedDate`**
   - *Control:* `verify_transaction`, `verify_renewal_info`, and `verify_notification` sample the host UTC clock (`SystemTime::now()`). The `*_at` methods accept an explicit caller-supplied UTC Unix timestamp. Unverified payload fields are never used to select the certificate validation time.

5. **Cross-app, cross-environment, or tampered nested JWS replay**
   - *Control:* `AppStoreVerifierBuilder::build` rejects empty/control-character bundle IDs and requires a positive `app_apple_id` when configured for `AppStoreEnvironment::Production`. `AppStoreEnvironment::from_str` accepts only `"Production"` and `"Sandbox"` (rejecting `"Xcode"` and unknown values).
   - *Control:* `verify_transaction_at` enforces `bundleId`, `environment`, and `appAppleId` (when configured and present). `verify_renewal_info_at` enforces `environment`. `verify_app_transaction_at` enforces `bundleId`, `receiptType`, and `appAppleId` (when configured).
   - *Control:* `verify_notification_at` enforces Apple's mutual-exclusivity rule across all five V2 containers (`data`, `summary`, `appData`, `externalPurchaseToken`, `unclaimInfo`), rejecting payloads with zero (`MissingNotificationIdentity`) or more than one (`MultipleNotificationContainers`) container. It validates `bundleId`, `environment` (derived from `externalPurchaseId`'s `SANDBOX` prefix for `externalPurchaseToken`, rejecting empty identifiers), and `appAppleId` (when configured), and automatically verifies nested `data.signedTransactionInfo`, `data.signedRenewalInfo`, and `appData.signedAppTransactionInfo` at the same timestamp before returning `VerifiedNotification`.

6. **Unbounded HTTP request body allocation and premature handler execution**
   - *Control:* `VerifyAppStoreNotification` (`crates/laravel-rust-app-store/src/middleware.rs`) reads the request body frame by frame, rejects frame errors or HTTP trailers (`400 Bad Request`), enforces `max_body_bytes` incrementally without underflow (`413 Payload Too Large`, default 64 KiB via `DEFAULT_MAX_BODY_BYTES`), parses `{"signedPayload": "..."}` via `envelope::signed_payload` (`400 Bad Request` on invalid JSON or missing/empty/duplicate field), samples the clock after body collection, and calls the inner route handler only after outer and nested verification succeeds. Verification failures return `401 Unauthorized` (or `413` on `JwsTooLarge` and `500` on `InvalidClock`) without leaking internal verification error details.

7. **Memory safety and panic freedom**
   - *Control:* The workspace sets `unsafe_code = "forbid"`, `missing_docs = "deny"`, `clippy::unwrap_used = "deny"`, and `clippy::expect_used = "deny"`. Library sources contain no explicit `unwrap()`, `expect()`, or `panic!()` calls.

## Fuzzing Coverage

The standalone `fuzz/` crate provides three libFuzzer targets backed by 18 committed synthetic corpus files (six per target in `fuzz/corpus/<target>/seed_01` through `seed_06`):

- `verify_jws_and_x5c` (`fuzz/fuzz_targets/verify_jws_and_x5c.rs`): feeds arbitrary UTF-8 byte inputs into `AppStoreVerifier::verify_transaction_at`, `verify_renewal_info_at`, and `verify_app_transaction_at` against a synthetic pinned three-certificate test chain.
- `verify_notification` (`fuzz/fuzz_targets/verify_notification.rs`): feeds arbitrary UTF-8 byte inputs into `AppStoreVerifier::verify_notification_at`, exercising outer notification verification, container exclusivity, identity claim validation, and nested JWS verification.
- `product_tier_map` (`fuzz/fuzz_targets/product_tier_map.rs`): exercises `envelope::signed_payload` on arbitrary raw bytes, derives arbitrary `i64` timestamps directly from the leading raw bytes before UTF-8 decoding the remainder, and checks `ProductTierMap` insertion, resolution, expiry, and revocation edge cases.

## Application Responsibilities and Explicit Limitations

- **Offline certificate validation only:** v0.1.0 validates certificate chains locally against pinned roots at the chosen timestamp and does not perform online OCSP or CRL revocation checks.
- **Replay deduplication and state ordering:** Applications must deduplicate notifications by `payload.notification_uuid` and persist monotonic transaction state (`signed_date` / `transaction_id`) to handle App Store retries and out-of-order deliveries.
- **Global form-body middleware in Laravel:** Laravel 0.3's global `SpoofMethods` middleware can inspect or buffer form-encoded `POST` bodies before route middleware runs. Applications that require `VerifyAppStoreNotification`'s byte cap to govern form-typed requests must remove `SpoofMethods` in `Application::configure().with_middleware(...)`.
- **Host clock accuracy:** Live verification relies on an NTP-synchronized host clock (`SystemTime::now()`).
- **Transaction entitlement checks:** Callers must check `StoreKitTransaction::entitlement_status(now_ms)` or `ProductTierMap::resolve_transaction` rather than assuming every verified transaction grants an active entitlement (revoked or expired transactions can still have valid Apple signatures).
