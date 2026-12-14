#![no_main]

#[path = "../../crates/laravel-rust-app-store/src/envelope.rs"]
mod envelope;
#[path = "../support/mod.rs"]
mod support;

use std::sync::LazyLock;

use laravel_rust_app_store::{ProductTierMap, StoreKitTransaction};
use libfuzzer_sys::fuzz_target;
use support::{NOW, TRANSACTION, VERIFIER};

static TRANSACTION_FIXTURE: LazyLock<StoreKitTransaction> = LazyLock::new(|| {
    VERIFIER
        .verify_transaction_at(TRANSACTION, NOW)
        .expect("verified transaction fixture")
});

fuzz_target!(|input: &[u8]| {
    let _ = envelope::signed_payload(input);

    // Derive the i64 timestamp from arbitrary raw bytes before UTF-8 validation
    // so every 64-bit timestamp pattern (including non-UTF-8 bytes) is reachable.
    let mut timestamp = [0u8; 8];
    let ts_len = input.len().min(timestamp.len());
    timestamp[..ts_len].copy_from_slice(&input[..ts_len]);
    let now = i64::from_le_bytes(timestamp);

    let text = std::str::from_utf8(&input[ts_len..]).unwrap_or("com.example.product\0subscriber");
    let (product, tier) = text.split_once('\0').unwrap_or((text, "subscriber"));
    let mut tiers = ProductTierMap::new();
    assert_eq!(tiers.insert(product, tier), None);
    assert_eq!(tiers.resolve(product), Some(tier));
    assert_eq!(tiers.insert(product, tier), Some(tier.to_owned()));

    let mut transaction = TRANSACTION_FIXTURE.clone();
    transaction.product_id = product.to_owned();
    transaction.expires_date = Some(now.saturating_add(1));
    assert_eq!(
        tiers.resolve_transaction(&transaction, now),
        (now < i64::MAX).then_some(tier)
    );

    transaction.expires_date = Some(now);
    assert_eq!(tiers.resolve_transaction(&transaction, now), None);
    let tiers = tiers.with_default_tier("basic");
    assert_eq!(tiers.resolve_transaction(&transaction, now), Some("basic"));

    transaction.revocation_date = Some(now);
    transaction.expires_date = None;
    assert_eq!(tiers.resolve_transaction(&transaction, now), Some("basic"));
});
