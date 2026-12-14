# Security

`laravel-rust-app-store` is a security-sensitive package (`security_sensitive = true`). Review the threat model in [design/threat-model.md](https://github.com/bowerbird-si/laravel-rust-app-store/blob/main/design/threat-model.md) before deploying to production.

## Cryptographic Verification Guarantees

- **No unverified decode path:** The crate exposes no helper to inspect JWS payloads without cryptographic verification. Payload JSON is decoded only after the `x5c` certificate chain and ES256 signature succeed.
- **Pinned Apple Root CA - G3:** By default, `x5c[2]` must match the bundled Apple Root CA - G3 DER bytes (`APPLE_ROOT_CA_G3_DER`, SHA-256 `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`) and lie within its validity window.
- **Certificate profile and path checks:** The verifier enforces `alg == "ES256"`, rejects `crit` and `b64` header parameters, requires exactly three `x5c` certificates (16 KiB DER cap each), requires Apple leaf OID `1.2.840.113635.100.6.11.1` (`cA == false`, P-256 uncompressed key) and intermediate OID `1.2.840.113635.100.6.2.1` (`cA == true`), validates the RFC 5280 one-intermediate path with `rustls-webpki`, and checks the raw 64-byte IEEE P1363 ES256 signature with `aws-lc-rs`.
- **Nested JWS verification and container exclusivity:** `verify_notification` and `verify_notification_at` enforce Apple's mutual-exclusivity rule across all five V2 containers (`data`, `summary`, `appData`, `externalPurchaseToken`, `unclaimInfo`), validate app identity on the present container, and cryptographically verify nested `data.signedTransactionInfo`, `data.signedRenewalInfo`, and `appData.signedAppTransactionInfo` before returning `VerifiedNotification`.

## Application Responsibilities

1. **Deduplicate notifications and guard against out-of-order delivery:** Store processed `notification.payload.notification_uuid` values so retried App Store deliveries are idempotent, and compare `signed_date` / transaction state monotonically before downgrading or upgrading an account.
2. **Offline validation only:** v0.1.0 validates certificate chains locally against pinned roots at the host UTC clock (or caller-supplied timestamp). It does not make outbound OCSP or CRL revocation requests.
3. **Keep host clocks NTP-synchronized:** Live verification checks certificate validity against `SystemTime::now()`. Unverified payload `signedDate` fields are never used as the certificate verification clock.
4. **Enforce separate `Production` and `Sandbox` verifiers:** Do not accept `Sandbox` payloads on production entitlement endpoints. Always configure `with_app_apple_id(...)` in `Production`.
5. **Check revocation and expiry on every transaction:** A revoked or expired transaction still carries a valid Apple signature. Use `StoreKitTransaction::entitlement_status(now_ms)` or `ProductTierMap::resolve_transaction` before granting access.
6. **Disable global `SpoofMethods` in Laravel when bounding form requests:** Laravel 0.3's default global `SpoofMethods` middleware can inspect or buffer form-encoded `POST` bodies before route middleware runs. Remove `SpoofMethods` inside `Application::configure().with_middleware(...)` if `VerifyAppStoreNotification`'s byte limit must govern all incoming `POST` content types.
7. **Adjust both body and JWS limits together if raising caps:** `DEFAULT_MAX_BODY_BYTES` and `AppStoreVerifier`'s default `max_jws_bytes` are both 64 KiB. If you increase `VerifyAppStoreNotification::with_max_body_bytes`, configure `AppStoreVerifierBuilder::with_max_jws_bytes` accordingly.

## Vulnerability Reporting

See [SECURITY.md](https://github.com/bowerbird-si/laravel-rust-app-store/blob/main/SECURITY.md) for responsible disclosure instructions.
