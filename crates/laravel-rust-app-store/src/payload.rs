use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::AppStoreError;

/// App Store signing environment.
///
/// ```
/// use laravel_rust_app_store::AppStoreEnvironment;
///
/// assert_eq!("Sandbox".parse(), Ok(AppStoreEnvironment::Sandbox));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AppStoreEnvironment {
    /// The live App Store.
    Production,
    /// The App Store sandbox.
    Sandbox,
}

impl FromStr for AppStoreEnvironment {
    type Err = AppStoreError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "Production" => Ok(Self::Production),
            "Sandbox" => Ok(Self::Sandbox),
            _ => Err(AppStoreError::UnsupportedEnvironment),
        }
    }
}

/// A StoreKit 2 transaction payload.
///
/// Use [`AppStoreVerifier::verify_transaction`](crate::AppStoreVerifier::verify_transaction)
/// to obtain this payload from a signed transaction. Timestamp fields use Unix milliseconds.
///
/// ```
/// use laravel_rust_app_store::{AppStoreError, AppStoreVerifier, StoreKitTransaction};
///
/// fn transaction(verifier: &AppStoreVerifier, jws: &str) -> Result<StoreKitTransaction, AppStoreError> {
///     verifier.verify_transaction(jws)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct StoreKitTransaction {
    /// Unique identifier for this purchase or renewal.
    pub transaction_id: String,
    /// Identifier of the original purchase.
    pub original_transaction_id: String,
    /// In-app purchase product identifier.
    pub product_id: String,
    /// App bundle identifier.
    pub bundle_id: String,
    /// App Store signing environment.
    pub environment: AppStoreEnvironment,
    /// Purchase timestamp.
    pub purchase_date: Option<i64>,
    /// Original purchase timestamp.
    pub original_purchase_date: Option<i64>,
    /// Subscription expiration timestamp.
    pub expires_date: Option<i64>,
    /// Refund or revocation timestamp.
    pub revocation_date: Option<i64>,
    /// App Store reason code for revocation.
    pub revocation_reason: Option<i32>,
    /// App-supplied UUID linking the purchase to an account.
    pub app_account_token: Option<String>,
    /// Numeric App Store application identifier, when present.
    pub app_apple_id: Option<i64>,
    /// Timestamp at which the App Store signed the transaction.
    pub signed_date: Option<i64>,
    /// App Store ownership category, such as a purchase or Family Sharing.
    pub in_app_ownership_type: Option<String>,
    /// App Store in-app purchase type.
    #[serde(rename = "type")]
    pub transaction_type: Option<String>,
    /// Identifier of the subscription purchase event across devices.
    pub web_order_line_item_id: Option<String>,
    /// Identifier of the subscription group.
    pub subscription_group_identifier: Option<String>,
    /// App Store storefront country or region code.
    pub storefront: Option<String>,
    /// App Store storefront identifier.
    pub storefront_id: Option<String>,
    /// ISO 4217 purchase currency code.
    pub currency: Option<String>,
    /// Purchase price in milliunits of the stated currency.
    pub price: Option<i64>,
    /// Quantity purchased.
    pub quantity: Option<i32>,
    /// Whether this transaction precedes a subscription upgrade.
    pub is_upgraded: Option<bool>,
    /// App Store offer type code.
    pub offer_type: Option<i32>,
    /// Identifier of the applied offer.
    pub offer_identifier: Option<String>,
}

/// App Store renewal information for an auto-renewable subscription.
///
/// Use [`AppStoreVerifier::verify_renewal_info`](crate::AppStoreVerifier::verify_renewal_info)
/// to obtain this payload from signed renewal information. Timestamp fields use Unix milliseconds.
///
/// ```
/// use laravel_rust_app_store::{AppStoreError, AppStoreVerifier, RenewalInfo};
///
/// fn renewal(verifier: &AppStoreVerifier, jws: &str) -> Result<RenewalInfo, AppStoreError> {
///     verifier.verify_renewal_info(jws)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RenewalInfo {
    /// Original subscription purchase identifier.
    pub original_transaction_id: String,
    /// Product identifier scheduled for auto-renewal.
    pub auto_renew_product_id: Option<String>,
    /// Current subscription product identifier.
    pub product_id: Option<String>,
    /// App Store auto-renewal status code.
    pub auto_renew_status: Option<i32>,
    /// App Store signing environment.
    pub environment: AppStoreEnvironment,
    /// App Store reason code for expiration.
    pub expiration_intent: Option<i32>,
    /// Billing grace period expiration timestamp.
    pub grace_period_expires_date: Option<i64>,
    /// Whether the App Store is retrying subscription billing.
    pub is_in_billing_retry_period: Option<bool>,
    /// Identifier of the renewal offer.
    pub offer_identifier: Option<String>,
    /// App Store renewal offer type code.
    pub offer_type: Option<i32>,
    /// App Store status code for a pending price increase.
    pub price_increase_status: Option<i32>,
    /// Start timestamp of the most recent continuous subscription period.
    pub recent_subscription_start_date: Option<i64>,
    /// Scheduled renewal timestamp.
    pub renewal_date: Option<i64>,
    /// Timestamp at which the App Store signed the renewal information.
    pub signed_date: Option<i64>,
    /// Renewal price in milliunits of the stated currency.
    pub renewal_price: Option<i64>,
    /// ISO 4217 renewal currency code.
    pub currency: Option<String>,
    /// Identifiers of win-back offers available to the customer.
    pub eligible_win_back_offer_ids: Option<Vec<String>>,
}

/// Outer App Store Server Notifications V2 payload.
///
/// Exactly one of `data`, `summary`, `app_data`, `external_purchase_token`, or
/// `unclaim_info` is present on a valid notification.
///
/// ```
/// use laravel_rust_app_store::VerifiedNotification;
///
/// fn event_type(notification: &VerifiedNotification) -> &str {
///     &notification.payload.notification_type
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ServerNotificationV2Payload {
    /// App Store notification type.
    pub notification_type: String,
    /// App Store notification subtype, when applicable.
    pub subtype: Option<String>,
    /// Unique identifier of the notification, suitable for deduplication.
    #[serde(rename = "notificationUUID")]
    pub notification_uuid: String,
    /// Notification schema version.
    pub version: Option<String>,
    /// App Store signing timestamp in Unix milliseconds.
    pub signed_date: Option<i64>,
    /// App identity and signed purchase details, when applicable.
    pub data: Option<ServerNotificationData>,
    /// App identity and summary of a renewal-date extension, when applicable.
    pub summary: Option<ServerNotificationSummary>,
    /// App identity and signed app transaction details, such as `RESCIND_CONSENT`.
    pub app_data: Option<ServerNotificationAppData>,
    /// External purchase token identity and metadata for `EXTERNAL_PURCHASE_TOKEN`.
    pub external_purchase_token: Option<ExternalPurchaseToken>,
    /// Group subscription unclaimed seat details for `UNCLAIM_SEATS`.
    pub unclaim_info: Option<ServerNotificationUnclaimInfo>,
}

/// App metadata and signed app transaction details carried by `appData` notifications.
///
/// ```
/// use laravel_rust_app_store::ServerNotificationAppData;
///
/// fn bundle(app_data: &ServerNotificationAppData) -> &str {
///     &app_data.bundle_id
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ServerNotificationAppData {
    /// App bundle identifier.
    pub bundle_id: String,
    /// App Store signing environment.
    pub environment: AppStoreEnvironment,
    /// Numeric App Store application identifier.
    pub app_apple_id: Option<i64>,
    /// Compact JWS for the app transaction.
    pub signed_app_transaction_info: Option<String>,
}

/// StoreKit 2 app transaction payload decoded from `signedAppTransactionInfo`.
///
/// Use [`AppStoreVerifier::verify_app_transaction`](crate::AppStoreVerifier::verify_app_transaction)
/// to obtain this payload from a signed app transaction. Timestamp fields use Unix milliseconds.
///
/// ```
/// use laravel_rust_app_store::{AppStoreError, AppStoreVerifier, AppTransaction};
///
/// fn app_tx(verifier: &AppStoreVerifier, jws: &str) -> Result<AppTransaction, AppStoreError> {
///     verifier.verify_app_transaction(jws)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AppTransaction {
    /// App bundle identifier.
    pub bundle_id: String,
    /// App Store receipt environment (`Production` or `Sandbox`).
    pub receipt_type: AppStoreEnvironment,
    /// Numeric App Store application identifier, when present.
    pub app_apple_id: Option<i64>,
    /// Current app version string.
    pub application_version: Option<String>,
    /// External version identifier.
    pub version_external_identifier: Option<i64>,
    /// Timestamp of the original app purchase.
    pub original_purchase_date: Option<i64>,
    /// App version originally purchased by the customer.
    pub original_application_version: Option<String>,
    /// Base64-encoded device verification value.
    pub device_verification: Option<String>,
    /// UUID nonce used to compute `device_verification`.
    pub device_verification_nonce: Option<String>,
    /// Pre-order timestamp, if the app was pre-ordered.
    pub preorder_date: Option<i64>,
    /// Timestamp when the App Store signed the app transaction.
    pub receipt_creation_date: Option<i64>,
    /// Unique identifier for the app transaction.
    pub app_transaction_id: Option<String>,
    /// Platform on which the app was originally purchased.
    pub original_platform: Option<String>,
}

/// External purchase token metadata carried by `EXTERNAL_PURCHASE_TOKEN` notifications.
///
/// ```
/// use laravel_rust_app_store::ExternalPurchaseToken;
///
/// fn bundle(token: &ExternalPurchaseToken) -> &str {
///     &token.bundle_id
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ExternalPurchaseToken {
    /// Unique external purchase token identifier (prefixed with `SANDBOX` in the Sandbox environment).
    pub external_purchase_id: String,
    /// App bundle identifier.
    pub bundle_id: String,
    /// Numeric App Store application identifier.
    pub app_apple_id: Option<i64>,
    /// Timestamp when the system created the external purchase token.
    pub token_creation_date: Option<i64>,
    /// Timestamp when a custom link token expires.
    pub token_expiration_date: Option<i64>,
    /// External purchase token type.
    pub token_type: Option<String>,
}

/// Unclaimed seat details carried by `UNCLAIM_SEATS` notifications.
///
/// ```
/// use laravel_rust_app_store::ServerNotificationUnclaimInfo;
///
/// fn bundle(info: &ServerNotificationUnclaimInfo) -> &str {
///     &info.bundle_id
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ServerNotificationUnclaimInfo {
    /// App bundle identifier.
    pub bundle_id: String,
    /// App Store signing environment.
    pub environment: AppStoreEnvironment,
    /// Numeric App Store application identifier.
    pub app_apple_id: Option<i64>,
    /// Original transaction identifier of the group subscription.
    pub original_transaction_id: Option<String>,
    /// Identifiers of seat claims automatically unclaimed by the App Store.
    pub unclaim_seat_ids: Option<Vec<String>>,
}

/// App metadata and signed purchase details carried by a notification.
///
/// ```
/// use laravel_rust_app_store::ServerNotificationData;
///
/// fn bundle(data: &ServerNotificationData) -> &str {
///     &data.bundle_id
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ServerNotificationData {
    /// App bundle identifier.
    pub bundle_id: String,
    /// App Store signing environment.
    pub environment: AppStoreEnvironment,
    /// Numeric App Store application identifier.
    pub app_apple_id: Option<i64>,
    /// App build version.
    pub bundle_version: Option<String>,
    /// App Store subscription status code.
    pub status: Option<i32>,
    /// Compact JWS for the transaction.
    pub signed_transaction_info: Option<String>,
    /// Compact JWS for the renewal information.
    pub signed_renewal_info: Option<String>,
}

/// Summary of an App Store renewal-date extension request.
///
/// ```
/// use laravel_rust_app_store::ServerNotificationSummary;
///
/// fn successful_extensions(summary: &ServerNotificationSummary) -> Option<i64> {
///     summary.succeeded_count
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ServerNotificationSummary {
    /// App bundle identifier.
    pub bundle_id: String,
    /// App Store signing environment.
    pub environment: AppStoreEnvironment,
    /// Numeric App Store application identifier.
    pub app_apple_id: Option<i64>,
    /// Caller-supplied extension request identifier.
    pub request_identifier: Option<String>,
    /// In-app purchase product identifier.
    pub product_id: Option<String>,
    /// Storefront country or region codes covered by the request.
    pub storefront_country_codes: Option<Vec<String>>,
    /// Number of successfully extended subscriptions.
    pub succeeded_count: Option<i64>,
    /// Number of subscriptions that failed to extend.
    pub failed_count: Option<i64>,
}

/// A notification authenticated by the verifier, including every nested JWS present.
///
/// ```
/// use laravel_rust_app_store::{AppStoreError, AppStoreVerifier, VerifiedNotification};
///
/// fn notification(verifier: &AppStoreVerifier, jws: &str) -> Result<VerifiedNotification, AppStoreError> {
///     verifier.verify_notification(jws)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedNotification {
    /// The verified outer notification payload.
    pub payload: ServerNotificationV2Payload,
    /// The verified nested transaction from `data.signedTransactionInfo`, if present.
    pub transaction: Option<StoreKitTransaction>,
    /// The verified nested renewal information from `data.signedRenewalInfo`, if present.
    pub renewal_info: Option<RenewalInfo>,
    /// The verified nested app transaction from `appData.signedAppTransactionInfo`, if present.
    pub app_transaction: Option<AppTransaction>,
}
