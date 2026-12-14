use std::{
    fmt,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, de::IgnoredAny};
use serde_json::value::RawValue;

use crate::{
    APPLE_ROOT_CA_G3_DER, AppStoreEnvironment, AppStoreError, AppTransaction, RenewalInfo,
    ServerNotificationV2Payload, StoreKitTransaction, VerifiedNotification,
    certificate::{PinnedRoot, verify_chain},
};

const DEFAULT_MAX_JWS_BYTES: usize = 64 * 1024;
const MAX_JWS_BYTES: usize = 1024 * 1024;

/// Configures a verifier for one App Store environment and app.
///
/// ```
/// use laravel_rust_app_store::{AppStoreEnvironment, AppStoreVerifier};
///
/// let verifier = AppStoreVerifier::builder(AppStoreEnvironment::Production, "com.example.app")
///     .with_app_apple_id(123456789)
///     .build()?;
/// # Ok::<(), laravel_rust_app_store::AppStoreError>(())
/// ```
pub struct AppStoreVerifierBuilder {
    environment: AppStoreEnvironment,
    bundle_id: String,
    app_apple_id: Option<i64>,
    roots: Vec<Vec<u8>>,
    max_jws_bytes: usize,
}

impl fmt::Debug for AppStoreVerifierBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppStoreVerifierBuilder")
            .field("environment", &self.environment)
            .field("bundle_id", &self.bundle_id)
            .field("app_apple_id", &self.app_apple_id)
            .field("pinned_roots", &self.roots.len())
            .field("max_jws_bytes", &self.max_jws_bytes)
            .finish()
    }
}

impl AppStoreVerifierBuilder {
    /// Set the numeric App Store application identifier. Production requires a positive ID.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreEnvironment, AppStoreVerifier};
    /// let builder = AppStoreVerifier::builder(AppStoreEnvironment::Production, "com.example.app")
    ///     .with_app_apple_id(123456789);
    /// assert!(builder.build().is_ok());
    /// ```
    #[must_use]
    pub const fn with_app_apple_id(mut self, app_apple_id: i64) -> Self {
        self.app_apple_id = Some(app_apple_id);
        self
    }

    /// Append a trusted root to the current DER trust set.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreEnvironment, AppStoreVerifier};
    /// fn add_root(der: Vec<u8>) -> laravel_rust_app_store::AppStoreVerifierBuilder {
    ///     AppStoreVerifier::builder(AppStoreEnvironment::Sandbox, "com.example.app")
    ///         .with_additional_root_der(der)
    /// }
    /// ```
    #[must_use]
    pub fn with_additional_root_der(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.roots.push(der.into());
        self
    }

    /// Replace the trust set with caller-supplied DER roots.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreEnvironment, AppStoreVerifier, APPLE_ROOT_CA_G3_DER};
    /// let verifier = AppStoreVerifier::builder(AppStoreEnvironment::Sandbox, "com.example.app")
    ///     .with_root_certificates_der(vec![APPLE_ROOT_CA_G3_DER.to_vec()])
    ///     .build()?;
    /// # Ok::<(), laravel_rust_app_store::AppStoreError>(())
    /// ```
    #[must_use]
    pub fn with_root_certificates_der(mut self, roots: Vec<Vec<u8>>) -> Self {
        self.roots = roots;
        self
    }

    /// Set the inclusive compact JWS byte limit, between 1 byte and 1 MiB.
    ///
    /// The default is 64 KiB. The limit applies independently to the outer JWS and each nested JWS.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreEnvironment, AppStoreVerifier};
    /// let verifier = AppStoreVerifier::builder(AppStoreEnvironment::Sandbox, "com.example.app")
    ///     .with_max_jws_bytes(128 * 1024)
    ///     .build()?;
    /// # Ok::<(), laravel_rust_app_store::AppStoreError>(())
    /// ```
    #[must_use]
    pub const fn with_max_jws_bytes(mut self, max_bytes: usize) -> Self {
        self.max_jws_bytes = max_bytes;
        self
    }

    /// Validate the configuration and construct the verifier.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreEnvironment, AppStoreVerifier};
    /// let verifier = AppStoreVerifier::builder(AppStoreEnvironment::Sandbox, "com.example.app").build()?;
    /// # Ok::<(), laravel_rust_app_store::AppStoreError>(())
    /// ```
    pub fn build(self) -> Result<AppStoreVerifier, AppStoreError> {
        if self.bundle_id.is_empty()
            || self
                .bundle_id
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(AppStoreError::InvalidBundleId);
        }
        if self.environment == AppStoreEnvironment::Production && self.app_apple_id.is_none() {
            return Err(AppStoreError::MissingAppAppleId);
        }
        if self.app_apple_id.is_some_and(|id| id <= 0) {
            return Err(AppStoreError::InvalidAppAppleId);
        }
        if !(1..=MAX_JWS_BYTES).contains(&self.max_jws_bytes) {
            return Err(AppStoreError::InvalidJwsLimit);
        }
        if self.roots.is_empty() {
            return Err(AppStoreError::InvalidTrustAnchors);
        }
        let roots = self
            .roots
            .into_iter()
            .map(PinnedRoot::new)
            .collect::<Result<_, _>>()?;
        Ok(AppStoreVerifier {
            environment: self.environment,
            bundle_id: self.bundle_id,
            app_apple_id: self.app_apple_id,
            roots,
            max_jws_bytes: self.max_jws_bytes,
        })
    }
}

/// Authenticates StoreKit 2 JWS and App Store notifications for one application.
///
/// The default trust set contains Apple Root CA - G3. Verification checks certificate paths
/// at the selected time and runs locally, without consulting an online revocation service.
///
/// ```
/// use laravel_rust_app_store::{AppStoreEnvironment, AppStoreVerifier};
///
/// let verifier = AppStoreVerifier::builder(AppStoreEnvironment::Sandbox, "com.example.app").build()?;
/// assert!(verifier.verify_transaction("malformed").is_err());
/// # Ok::<(), laravel_rust_app_store::AppStoreError>(())
/// ```
#[derive(Clone)]
pub struct AppStoreVerifier {
    environment: AppStoreEnvironment,
    bundle_id: String,
    app_apple_id: Option<i64>,
    roots: Arc<[PinnedRoot]>,
    max_jws_bytes: usize,
}

impl fmt::Debug for AppStoreVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppStoreVerifier")
            .field("environment", &self.environment)
            .field("bundle_id", &self.bundle_id)
            .field("app_apple_id", &self.app_apple_id)
            .field("pinned_roots", &self.roots.len())
            .field("max_jws_bytes", &self.max_jws_bytes)
            .finish()
    }
}

impl AppStoreVerifier {
    /// Configure an app and environment with Apple Root CA - G3 and a 64 KiB JWS limit.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreEnvironment, AppStoreVerifier};
    /// let builder = AppStoreVerifier::builder(AppStoreEnvironment::Sandbox, "com.example.app");
    /// assert!(builder.build().is_ok());
    /// ```
    pub fn builder(
        environment: AppStoreEnvironment,
        bundle_id: impl Into<String>,
    ) -> AppStoreVerifierBuilder {
        AppStoreVerifierBuilder {
            environment,
            bundle_id: bundle_id.into(),
            app_apple_id: None,
            roots: vec![APPLE_ROOT_CA_G3_DER.to_vec()],
            max_jws_bytes: DEFAULT_MAX_JWS_BYTES,
        }
    }

    /// Verify and decode a transaction using the current UTC time for certificate validation.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreError, AppStoreVerifier};
    /// fn product(verifier: &AppStoreVerifier, jws: &str) -> Result<String, AppStoreError> {
    ///     Ok(verifier.verify_transaction(jws)?.product_id)
    /// }
    /// ```
    pub fn verify_transaction(&self, jws: &str) -> Result<StoreKitTransaction, AppStoreError> {
        self.verify_transaction_at(jws, current_unix_secs()?)
    }

    /// Verify and decode a transaction at a caller-supplied UTC Unix timestamp in seconds.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreError, AppStoreVerifier};
    /// fn product(verifier: &AppStoreVerifier, jws: &str, received_at: u64) -> Result<String, AppStoreError> {
    ///     Ok(verifier.verify_transaction_at(jws, received_at)?.product_id)
    /// }
    /// ```
    pub fn verify_transaction_at(
        &self,
        jws: &str,
        unix_secs: u64,
    ) -> Result<StoreKitTransaction, AppStoreError> {
        let payload = self.authenticate(jws, unix_secs)?;
        let claims: AppClaims = parse_payload(&payload)?;
        self.check_identity(&claims, false)?;
        parse_payload(&payload)
    }

    /// Verify and decode renewal information using the current UTC time for certificate validation.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreError, AppStoreVerifier};
    /// fn original_purchase(verifier: &AppStoreVerifier, jws: &str) -> Result<String, AppStoreError> {
    ///     Ok(verifier.verify_renewal_info(jws)?.original_transaction_id)
    /// }
    /// ```
    pub fn verify_renewal_info(&self, jws: &str) -> Result<RenewalInfo, AppStoreError> {
        self.verify_renewal_info_at(jws, current_unix_secs()?)
    }

    /// Verify and decode renewal information at a caller-supplied UTC Unix timestamp in seconds.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreError, AppStoreVerifier, RenewalInfo};
    /// fn renewal(verifier: &AppStoreVerifier, jws: &str, received_at: u64) -> Result<RenewalInfo, AppStoreError> {
    ///     verifier.verify_renewal_info_at(jws, received_at)
    /// }
    /// ```
    pub fn verify_renewal_info_at(&self, jws: &str, unix_secs: u64) -> Result<RenewalInfo, AppStoreError> {
        let payload = self.authenticate(jws, unix_secs)?;
        let claims: RenewalClaims = parse_payload(&payload)?;
        self.check_environment(claims.environment.as_deref())?;
        parse_payload(&payload)
    }

    /// Verify and decode an app transaction using the current UTC time for certificate validation.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreError, AppStoreVerifier, AppTransaction};
    /// fn app_tx(verifier: &AppStoreVerifier, jws: &str) -> Result<AppTransaction, AppStoreError> {
    ///     verifier.verify_app_transaction(jws)
    /// }
    /// ```
    pub fn verify_app_transaction(&self, jws: &str) -> Result<AppTransaction, AppStoreError> {
        self.verify_app_transaction_at(jws, current_unix_secs()?)
    }

    /// Verify and decode an app transaction at a caller-supplied UTC Unix timestamp in seconds.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreError, AppStoreVerifier, AppTransaction};
    /// fn app_tx(verifier: &AppStoreVerifier, jws: &str, received_at: u64) -> Result<AppTransaction, AppStoreError> {
    ///     verifier.verify_app_transaction_at(jws, received_at)
    /// }
    /// ```
    pub fn verify_app_transaction_at(
        &self,
        jws: &str,
        unix_secs: u64,
    ) -> Result<AppTransaction, AppStoreError> {
        let payload = self.authenticate(jws, unix_secs)?;
        let claims: AppTransactionClaims = parse_payload(&payload)?;
        let identity = AppClaims {
            bundle_id: claims.bundle_id,
            environment: claims.receipt_type,
            app_apple_id: claims.app_apple_id,
        };
        self.check_identity(&identity, true)?;
        parse_payload(&payload)
    }

    /// Verify a notification and all nested signed payloads using the current UTC time.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreError, AppStoreVerifier};
    /// fn event_id(verifier: &AppStoreVerifier, jws: &str) -> Result<String, AppStoreError> {
    ///     Ok(verifier.verify_notification(jws)?.payload.notification_uuid)
    /// }
    /// ```
    pub fn verify_notification(&self, jws: &str) -> Result<VerifiedNotification, AppStoreError> {
        self.verify_notification_at(jws, current_unix_secs()?)
    }

    /// Verify a notification and all nested signed payloads at the same UTC Unix timestamp in seconds.
    ///
    /// ```
    /// # use laravel_rust_app_store::{AppStoreError, AppStoreVerifier};
    /// fn event_id(verifier: &AppStoreVerifier, jws: &str, received_at: u64) -> Result<String, AppStoreError> {
    ///     Ok(verifier.verify_notification_at(jws, received_at)?.payload.notification_uuid)
    /// }
    /// ```
    pub fn verify_notification_at(
        &self,
        jws: &str,
        unix_secs: u64,
    ) -> Result<VerifiedNotification, AppStoreError> {
        let bytes = self.authenticate(jws, unix_secs)?;
        let claims: NotificationClaims<'_> = parse_payload(&bytes)?;
        let standard_containers = [claims.data, claims.summary, claims.app_data, claims.unclaim_info];
        let container_count = standard_containers.into_iter().filter(Option::is_some).count()
            + usize::from(claims.external_purchase_token.is_some());
        match container_count {
            0 => return Err(AppStoreError::MissingNotificationIdentity),
            1 => {}
            _ => return Err(AppStoreError::MultipleNotificationContainers),
        }
        if let Some(value) = standard_containers.into_iter().flatten().next() {
            let identity: AppClaims = parse_payload(value.get().as_bytes())?;
            self.check_identity(&identity, true)?;
        } else if let Some(value) = claims.external_purchase_token {
            let token: ExternalPurchaseClaims = parse_payload(value.get().as_bytes())?;
            let Some(purchase_id) = token.external_purchase_id.as_deref() else {
                return Err(AppStoreError::InvalidPayload);
            };
            if purchase_id.is_empty() {
                return Err(AppStoreError::InvalidPayload);
            }
            let environment = if purchase_id.starts_with("SANDBOX") {
                "Sandbox"
            } else {
                "Production"
            };
            let identity = AppClaims {
                bundle_id: token.bundle_id,
                environment: Some(environment.to_owned()),
                app_apple_id: token.app_apple_id,
            };
            self.check_identity(&identity, true)?;
        }
        let payload: ServerNotificationV2Payload = parse_payload(&bytes)?;
        let data = payload.data.as_ref();
        let transaction = data
            .and_then(|data| data.signed_transaction_info.as_deref())
            .map(|jws| self.verify_transaction_at(jws, unix_secs))
            .transpose()?;
        let renewal_info = data
            .and_then(|data| data.signed_renewal_info.as_deref())
            .map(|jws| self.verify_renewal_info_at(jws, unix_secs))
            .transpose()?;
        let app_transaction = payload
            .app_data
            .as_ref()
            .and_then(|app_data| app_data.signed_app_transaction_info.as_deref())
            .map(|jws| self.verify_app_transaction_at(jws, unix_secs))
            .transpose()?;
        Ok(VerifiedNotification {
            payload,
            transaction,
            renewal_info,
            app_transaction,
        })
    }

    fn check_environment(&self, environment: Option<&str>) -> Result<(), AppStoreError> {
        let environment = environment.ok_or(AppStoreError::MissingEnvironment)?.parse()?;
        if self.environment != environment {
            return Err(AppStoreError::EnvironmentMismatch);
        }
        Ok(())
    }

    fn check_identity(&self, claims: &AppClaims, require_app_id: bool) -> Result<(), AppStoreError> {
        let bundle_id = claims
            .bundle_id
            .as_deref()
            .ok_or(AppStoreError::MissingBundleId)?;
        if self.bundle_id != bundle_id {
            return Err(AppStoreError::BundleIdMismatch);
        }
        self.check_environment(claims.environment.as_deref())?;
        if let Some(expected) = self.app_apple_id {
            match claims.app_apple_id {
                Some(actual) if expected != actual => return Err(AppStoreError::AppAppleIdMismatch),
                None if require_app_id => return Err(AppStoreError::MissingAppAppleId),
                _ => {}
            }
        }
        Ok(())
    }

    fn authenticate(&self, jws: &str, unix_secs: u64) -> Result<Vec<u8>, AppStoreError> {
        if jws.len() > self.max_jws_bytes {
            return Err(AppStoreError::JwsTooLarge);
        }
        if !jws
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(AppStoreError::InvalidJws);
        }
        let (signing_input, signature) = jws.rsplit_once('.').ok_or(AppStoreError::InvalidJws)?;
        let (header, payload) = signing_input.split_once('.').ok_or(AppStoreError::InvalidJws)?;
        if header.is_empty() || payload.is_empty() || signature.is_empty() || payload.contains('.') {
            return Err(AppStoreError::InvalidJws);
        }

        let header = URL_SAFE_NO_PAD
            .decode(header)
            .map_err(|_| AppStoreError::InvalidHeader)?;
        let header: ProtectedHeader = parse_payload(&header).map_err(|_| AppStoreError::InvalidHeader)?;
        if header.alg.as_deref() != Some("ES256") {
            return Err(AppStoreError::UnsupportedAlgorithm);
        }
        if header.crit || header.b64 {
            return Err(AppStoreError::InvalidHeader);
        }
        let chain = header.x5c.ok_or(AppStoreError::InvalidCertificateList)?;
        let chain = chain
            .try_into()
            .map_err(|_| AppStoreError::InvalidCertificateList)?;

        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| AppStoreError::InvalidSignature)?;
        if signature.len() != 64 {
            return Err(AppStoreError::InvalidSignature);
        }

        let key = verify_chain(chain, &self.roots, unix_secs)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key)
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| AppStoreError::InvalidSignature)?;

        URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| AppStoreError::InvalidPayload)
    }
}

#[derive(Deserialize)]
struct ProtectedHeader {
    alg: Option<String>,
    x5c: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    crit: bool,
    #[serde(default, deserialize_with = "present")]
    b64: bool,
}

fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer).map(|_| true)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppClaims {
    bundle_id: Option<String>,
    environment: Option<String>,
    app_apple_id: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppTransactionClaims {
    bundle_id: Option<String>,
    receipt_type: Option<String>,
    app_apple_id: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExternalPurchaseClaims {
    external_purchase_id: Option<String>,
    bundle_id: Option<String>,
    app_apple_id: Option<i64>,
}

#[derive(Deserialize)]
struct RenewalClaims {
    environment: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NotificationClaims<'a> {
    #[serde(borrow)]
    data: Option<&'a RawValue>,
    #[serde(borrow)]
    summary: Option<&'a RawValue>,
    #[serde(borrow)]
    app_data: Option<&'a RawValue>,
    #[serde(borrow)]
    external_purchase_token: Option<&'a RawValue>,
    #[serde(borrow)]
    unclaim_info: Option<&'a RawValue>,
}

fn parse_payload<'a, T: Deserialize<'a>>(payload: &'a [u8]) -> Result<T, AppStoreError> {
    if payload.iter().copied().find(|byte| !byte.is_ascii_whitespace()) != Some(b'{') {
        return Err(AppStoreError::InvalidPayload);
    }
    serde_json::from_slice(payload).map_err(|_| AppStoreError::InvalidPayload)
}

fn current_unix_secs() -> Result<u64, AppStoreError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| AppStoreError::InvalidClock)
}
