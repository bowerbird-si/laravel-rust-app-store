//! Verify signed StoreKit payloads offline using an ephemeral synthetic test chain.

mod support;

use aws_lc_rs::digest::{SHA256, digest};
use laravel_rust_app_store::{APPLE_ROOT_CA_G3_DER, ProductTierMap};
use support::{Chain, ChainConfig, NOW, NOW_MS, PRODUCT, notification, renewal, transaction};

const FINGERPRINT: &str = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fingerprint: String = digest(&SHA256, APPLE_ROOT_CA_G3_DER)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(fingerprint, FINGERPRINT);

    let chain = Chain::new(ChainConfig::default())?;
    let verifier = chain.verifier()?;
    let transaction_jws = chain.sign(&transaction())?;
    let renewal_jws = chain.sign(&renewal())?;
    let notification_jws = chain.sign(&notification(Some(&transaction_jws), Some(&renewal_jws)))?;
    let transaction = verifier.verify_transaction_at(&transaction_jws, NOW)?;
    let notification = verifier.verify_notification_at(&notification_jws, NOW)?;

    let mut tiers = ProductTierMap::new();
    tiers.insert(PRODUCT, "subscriber");
    assert_eq!(
        tiers.resolve_transaction(&transaction, NOW_MS),
        Some("subscriber")
    );
    assert_eq!(notification.transaction.as_ref(), Some(&transaction));
    assert!(notification.renewal_info.is_some());
    println!(
        "Verified transaction {} and notification {}",
        transaction.transaction_id, notification.payload.notification_uuid
    );
    println!("Apple Root CA - G3 SHA-256 {fingerprint}");
    Ok(())
}
