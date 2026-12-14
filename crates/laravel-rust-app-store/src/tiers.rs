use std::collections::HashMap;

use crate::StoreKitTransaction;

/// Entitlement status at a caller-selected time.
///
/// ```
/// use laravel_rust_app_store::{EntitlementStatus, StoreKitTransaction};
///
/// fn is_active(tx: &StoreKitTransaction, now_ms: i64) -> bool {
///     tx.entitlement_status(now_ms) == EntitlementStatus::Active
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntitlementStatus {
    /// The transaction is unrevoked and has no past or current expiration.
    Active,
    /// The transaction expires at or before the supplied time.
    Expired,
    /// The transaction carries a revocation timestamp.
    Revoked,
}

impl StoreKitTransaction {
    /// Evaluate expiry and revocation at a Unix millisecond timestamp. Revocation takes precedence.
    ///
    /// ```
    /// use laravel_rust_app_store::{EntitlementStatus, StoreKitTransaction};
    ///
    /// fn status(tx: &StoreKitTransaction) -> EntitlementStatus {
    ///     tx.entitlement_status(1_800_000_000_000)
    /// }
    /// ```
    pub fn entitlement_status(&self, now_ms: i64) -> EntitlementStatus {
        if self.revocation_date.is_some() {
            EntitlementStatus::Revoked
        } else if self.expires_date.is_some_and(|expires| expires <= now_ms) {
            EntitlementStatus::Expired
        } else {
            EntitlementStatus::Active
        }
    }
}

/// Caller-configured mapping from App Store product identifiers to application tiers.
///
/// ```
/// use laravel_rust_app_store::ProductTierMap;
///
/// let mut tiers = ProductTierMap::new().with_default_tier("basic");
/// tiers.insert("com.example.subscription.monthly", "subscriber");
/// assert_eq!(tiers.resolve("com.example.subscription.monthly"), Some("subscriber"));
/// ```
#[derive(Debug, Clone, Default)]
pub struct ProductTierMap {
    tiers: HashMap<String, String>,
    default_tier: Option<String>,
}

impl ProductTierMap {
    /// Create an empty mapping with no fallback tier.
    ///
    /// ```
    /// let tiers = laravel_rust_app_store::ProductTierMap::new();
    /// assert_eq!(tiers.resolve("com.example.product"), None);
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a tier for a product, returning the previous tier for that identifier.
    ///
    /// ```
    /// let mut tiers = laravel_rust_app_store::ProductTierMap::new();
    /// assert_eq!(tiers.insert("com.example.product", "subscriber"), None);
    /// ```
    pub fn insert(&mut self, product_id: impl Into<String>, tier: impl Into<String>) -> Option<String> {
        self.tiers.insert(product_id.into(), tier.into())
    }

    /// Set the fallback for unmapped products and inactive transactions.
    ///
    /// ```
    /// let tiers = laravel_rust_app_store::ProductTierMap::new().with_default_tier("basic");
    /// assert_eq!(tiers.resolve("com.example.unknown"), Some("basic"));
    /// ```
    #[must_use]
    pub fn with_default_tier(mut self, tier: impl Into<String>) -> Self {
        self.default_tier = Some(tier.into());
        self
    }

    /// Look up the product tier, with the configured fallback for unmapped products.
    ///
    /// ```
    /// let mut tiers = laravel_rust_app_store::ProductTierMap::new();
    /// tiers.insert("com.example.product", "subscriber");
    /// assert_eq!(tiers.resolve("com.example.product"), Some("subscriber"));
    /// ```
    pub fn resolve(&self, product_id: &str) -> Option<&str> {
        self.tiers
            .get(product_id)
            .map(String::as_str)
            .or(self.default_tier.as_deref())
    }

    /// Resolve a previously verified transaction at a Unix millisecond timestamp.
    ///
    /// Expired and revoked transactions receive the fallback tier, if one is configured.
    ///
    /// ```
    /// use laravel_rust_app_store::{ProductTierMap, StoreKitTransaction};
    ///
    /// fn tier<'a>(tiers: &'a ProductTierMap, tx: &StoreKitTransaction, now_ms: i64) -> Option<&'a str> {
    ///     tiers.resolve_transaction(tx, now_ms)
    /// }
    /// ```
    pub fn resolve_transaction(&self, tx: &StoreKitTransaction, now_ms: i64) -> Option<&str> {
        match tx.entitlement_status(now_ms) {
            EntitlementStatus::Active => self.resolve(&tx.product_id),
            EntitlementStatus::Expired | EntitlementStatus::Revoked => self.default_tier.as_deref(),
        }
    }
}
