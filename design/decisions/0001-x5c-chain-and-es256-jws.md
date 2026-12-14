# 0001: Pin Apple Root CA - G3 and Verify `x5c` Chains with `rustls-webpki` and `aws-lc-rs`

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

App Store Server Notifications V2 and StoreKit 2 transactions are delivered as compact ES256 JWS tokens carrying an `x5c` certificate chain. Decoding the base64url payload segment without validating the `x5c` certificate chain and ES256 signature lets any attacker forge purchases, subscription renewals, or refunds.

We also need a dependency set that passes `cargo deny check` cleanly under Rust 1.99 and edition 2024 without unsafe code in crate sources.

## Decision

1. **Bundle Apple Root CA - G3 (`certs/AppleRootCA-G3.cer`) as the default pinned trust anchor** (`APPLE_ROOT_CA_G3_DER`, SHA-256 `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`), while allowing callers to add or replace DER roots for additional Apple roots or deterministic test chains.
2. **Validate certificate profiles with `x509-parser` and chains with `rustls-webpki` (`aws-lc-rs` backend)**, checking:
   - exact `x5c` length of 3 (`[leaf, intermediate, root]`);
   - byte-for-byte match of `x5c[2]` against a pinned root and explicit root validity check at the verification timestamp;
   - Apple marker OIDs (`1.2.840.113635.100.6.11.1` on leaf, `1.2.840.113635.100.6.2.1` on intermediate), CA basic constraints, key usage, P-256 uncompressed leaf key, and a strict one-intermediate path;
   - custom `ExtendedKeyUsageValidator` permitting absent EKU or `id-kp-codeSigning` (`1.3.6.1.5.5.7.3.3`) while rejecting unrelated or empty EKU extensions.
3. **Verify the raw 64-byte IEEE P1363 ES256 JWS signature with `aws-lc-rs` (`ECDSA_P256_SHA256_FIXED`)** over the exact compact signing input before base64url-decoding or JSON-parsing the payload.
4. **Expose no unverified payload decode function**, and verify nested `signedTransactionInfo` and `signedRenewalInfo` JWS strings inside `verify_notification` / `verify_notification_at` automatically.
5. **Sample the verification clock from the host (`SystemTime::now()`) or a caller-supplied UTC Unix timestamp**, never from an unverified payload's `signedDate`.

## Consequences

- `cargo deny check` passes with zero advisories (`aws-lc-rs` and `rustls-webpki` avoid `p256 0.13` / `crypto-bigint 0.5.5` timing-advisory chains).
- Forged, truncated, self-signed, cross-app, cross-environment, or expired chains are rejected before any application payload is deserialized.
- Online OCSP/CRL revocation checks are intentionally out of scope for v0.1.0 and are documented as a trust boundary in `design/threat-model.md` and `docs/security.md`.
