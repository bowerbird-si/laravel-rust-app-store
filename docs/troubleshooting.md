# Troubleshooting

## `AppStoreError::MissingAppAppleId` when building a verifier

`AppStoreEnvironment::Production` requires `.with_app_apple_id(app_apple_id)` with a positive `i64` identifier from App Store Connect. Pass `.with_app_apple_id(...)` for Production, or use `AppStoreEnvironment::Sandbox` for Sandbox endpoints.

## `AppStoreError::EnvironmentMismatch` or `AppStoreError::UnsupportedEnvironment`

- Ensure Sandbox notifications are routed to a verifier built with `AppStoreEnvironment::Sandbox`, and Production notifications to `AppStoreEnvironment::Production`.
- Payloads signed by Xcode's local StoreKit testing environment (`"Xcode"`) are intentionally rejected because they do not chain to Apple Root CA - G3.

## `AppStoreError::UntrustedRoot` or `AppStoreError::InvalidCertificateChain`

- Confirm the host clock is synchronized with NTP (`verify_*` checks leaf, intermediate, and root certificate validity against `SystemTime::now()`).
- If re-verifying an archived historical notification whose signing leaf has since expired, use `verify_notification_at` / `verify_transaction_at` with the UTC Unix timestamp recorded when the notification was originally received.
- If Apple rotates to a new root certificate in the future, append its DER bytes with `.with_additional_root_der(...)`.

## `413 Payload Too Large` on the Laravel notification route

`VerifyAppStoreNotification` caps the incoming JSON request body at `DEFAULT_MAX_BODY_BYTES` (64 KiB), and `AppStoreVerifier` caps each compact JWS at 64 KiB by default. Raise both with `.with_max_body_bytes(...)` and `.with_max_jws_bytes(...)` if your notifications exceed 64 KiB.

## `400 Bad Request` vs `401 Unauthorized` on the Laravel route

- `400 Bad Request`: the request body had a read error or HTTP trailer, was not a JSON object, or lacked a non-empty string `"signedPayload"` field.
- `401 Unauthorized`: the outer notification JWS or a nested `signedTransactionInfo` / `signedRenewalInfo` JWS failed `x5c` chain validation, ES256 signature verification, or `bundleId` / `environment` / `appAppleId` claim checks.
