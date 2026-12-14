# Getting Started

## Requirements

- Rust **1.99** or newer (edition 2024)
- Laravel for Rust **0.3** (enabled by default via the `laravel` feature; disable with `default-features = false` for standalone use)

## Installation

Add `laravel-rust-app-store` to your application's `Cargo.toml`:

```bash
cargo add laravel-rust-app-store
```

For framework-free usage without `laravel-rust`:

```bash
cargo add laravel-rust-app-store --no-default-features
```

## Configure a Production Verifier and Route

In `Production`, Apple requires `app_apple_id` alongside your `bundle_id`. The verifier pins Apple Root CA - G3 (`APPLE_ROOT_CA_G3_DER`) by default.

Remove Laravel's global `SpoofMethods` middleware if you want `VerifyAppStoreNotification`'s request body limit to govern form-encoded `POST` requests before route middleware runs:

```rust,no_run
use laravel::{
    Application,
    http::{Request, StatusCode, middleware::SpoofMethods},
};
use laravel_rust_app_store::{
    AppStoreEnvironment, AppStoreVerifier, VerifyAppStoreNotification, verified_notification,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let verifier = AppStoreVerifier::builder(
        AppStoreEnvironment::Production,
        std::env::var("APP_STORE_BUNDLE_ID")?,
    )
    .with_app_apple_id(std::env::var("APP_STORE_APPLE_ID")?.parse()?)
    .build()?;

    let _app = Application::configure()
        .with_middleware(|middleware, _| {
            middleware.remove::<SpoofMethods>();
        })
        .with_routing(move |routing, _| {
            routing.routes(move |router| {
                router
                    .post("/app-store/notifications", handle_notification)
                    .middleware(VerifyAppStoreNotification::new(verifier));
            });
        })
        .try_create()?;

    Ok(())
}

async fn handle_notification(request: Request) -> StatusCode {
    let Some(notification) = verified_notification(&request) else {
        return StatusCode::UNAUTHORIZED;
    };

    println!(
        "Verified {} ({})",
        notification.payload.notification_type, notification.payload.notification_uuid
    );

    if let Some(tx) = &notification.transaction {
        println!("Transaction {} for product {}", tx.transaction_id, tx.product_id);
    }

    StatusCode::NO_CONTENT
}
```

## Next Steps

- Map verified transactions to application tiers in the [Cookbook](cookbook.md).
- Review certificate pinning, replay deduplication, and offline validation limits in [Security](security.md).
