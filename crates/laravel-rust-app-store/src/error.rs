/// A verification or configuration failure.
///
/// ```
/// use laravel_rust_app_store::{AppStoreEnvironment, AppStoreError, AppStoreVerifier};
///
/// let result = AppStoreVerifier::builder(AppStoreEnvironment::Production, "com.example.app").build();
/// assert!(matches!(result, Err(AppStoreError::MissingAppAppleId)));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AppStoreError {
    /// The configured bundle identifier is empty or contains whitespace or control characters.
    #[error("invalid bundle identifier configuration")]
    InvalidBundleId,
    /// The configured application identifier is outside the supported range.
    #[error("invalid App Store application identifier configuration")]
    InvalidAppAppleId,
    /// An App Store application identifier is required.
    #[error("missing App Store application identifier")]
    MissingAppAppleId,
    /// The configured JWS byte limit is outside the supported range.
    #[error("invalid JWS byte limit")]
    InvalidJwsLimit,
    /// The root set is empty or contains a malformed or unsupported root.
    #[error("invalid pinned root certificates")]
    InvalidTrustAnchors,
    /// The JWS exceeds the configured byte limit.
    #[error("JWS exceeds the configured byte limit")]
    JwsTooLarge,
    /// The compact JWS is structurally invalid.
    #[error("invalid compact JWS")]
    InvalidJws,
    /// The protected JWS header is invalid or contains unsupported critical parameters.
    #[error("invalid protected JWS header")]
    InvalidHeader,
    /// The protected JWS algorithm is absent or differs from ES256.
    #[error("unsupported JWS algorithm")]
    UnsupportedAlgorithm,
    /// The JWS certificate list or one of its certificates is malformed.
    #[error("invalid JWS certificate list")]
    InvalidCertificateList,
    /// The final certificate in the JWS is outside the configured trust anchors.
    #[error("untrusted JWS root certificate")]
    UntrustedRoot,
    /// A certificate fails the App Store certificate profile.
    #[error("invalid App Store signing certificate profile")]
    InvalidCertificateProfile,
    /// The certificate path failed validation at the supplied time.
    #[error("App Store signing certificate path verification failed")]
    InvalidCertificateChain,
    /// The signature is malformed or fails verification.
    #[error("invalid JWS signature")]
    InvalidSignature,
    /// The authenticated payload has invalid encoding, JSON or field types.
    #[error("invalid signed App Store payload")]
    InvalidPayload,
    /// The authenticated payload lacks a bundle identifier.
    #[error("missing bundle identifier")]
    MissingBundleId,
    /// The authenticated bundle identifier differs from the configured bundle identifier.
    #[error("bundle identifier mismatch")]
    BundleIdMismatch,
    /// The authenticated payload lacks a signing environment.
    #[error("missing App Store environment")]
    MissingEnvironment,
    /// The authenticated environment differs from the configured environment.
    #[error("App Store environment mismatch")]
    EnvironmentMismatch,
    /// The environment is outside the supported App Store environments.
    #[error("unsupported App Store environment")]
    UnsupportedEnvironment,
    /// The authenticated application identifier differs from the configured identifier.
    #[error("App Store application identifier mismatch")]
    AppAppleIdMismatch,
    /// The notification lacks any identity-bearing container (`data`, `summary`, `appData`, `externalPurchaseToken`, or `unclaimInfo`).
    #[error("missing App Store notification identity")]
    MissingNotificationIdentity,
    /// The notification contains more than one mutually exclusive container.
    #[error("multiple mutually exclusive App Store notification containers")]
    MultipleNotificationContainers,
    /// The system time could not be represented as seconds since the Unix epoch.
    #[error("invalid system clock")]
    InvalidClock,
}
