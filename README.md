# laravel-rust-app-store

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-rust-app-store/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-rust-app-store/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![crates.io](https://img.shields.io/crates/v/laravel-rust-app-store?style=flat&logo=rust&label=crates.io)](https://crates.io/crates/laravel-rust-app-store) [![docs.rs](https://img.shields.io/docsrs/laravel-rust-app-store?style=flat&logo=docsdotrs&label=docs.rs)](https://docs.rs/laravel-rust-app-store) [![MSRV 1.99](https://img.shields.io/badge/MSRV-1.99-blue?style=flat&logo=rust)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Apple StoreKit 2 JWS and App Store Server Notifications V2 cryptographic verifier with `x5c` Apple Root CA - G3 chain validation for Laravel for Rust.

Community package, not affiliated with Laravel.

Every verification path checks the compact JWS structure, three-certificate `x5c` X.509 v3 chain against a pinned trust anchor (`APPLE_ROOT_CA_G3_DER` by default), Apple certificate marker OIDs, and the raw 64-byte ES256 signature before decoding any payload JSON. The crate exposes no unverified JWS decode fallback.

## Quick start

```toml
[dependencies]
laravel-rust-app-store = "0.3"
```

```rust
use laravel::{
    Application,
    http::{Request, StatusCode, middleware::SpoofMethods},
};
use laravel_rust_app_store::{
    AppStoreEnvironment, AppStoreVerifier, VerifyAppStoreNotification, verified_notification,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bundle_id = std::env::var("APP_STORE_BUNDLE_ID")?;
    let app_apple_id = std::env::var("APP_STORE_APPLE_ID")?.parse()?;
    let verifier = AppStoreVerifier::builder(AppStoreEnvironment::Production, bundle_id)
        .with_app_apple_id(app_apple_id)
        .build()?;
    let _application = Application::configure()
        .with_middleware(|middleware, _| {
            middleware.remove::<SpoofMethods>();
        })
        .with_routing(move |routing, _| {
            routing.routes(move |router| {
                router
                    .post("/app-store/notifications", receive)
                    .middleware(VerifyAppStoreNotification::new(verifier));
            });
        })
        .try_create()?;
    Ok(())
}

async fn receive(request: Request) -> StatusCode {
    if let Some(notification) = verified_notification(&request) {
        println!(
            "Verified App Store notification {}",
            notification.payload.notification_uuid
        );
        StatusCode::NO_CONTENT
    } else {
        StatusCode::UNAUTHORIZED
    }
}
```

See [`crates/laravel-rust-app-store/examples/laravel_route.rs`](https://github.com/bowerbird-si/laravel-rust-app-store/blob/main/crates/laravel-rust-app-store/examples/laravel_route.rs) and the runnable standalone verification walkthrough in [`crates/laravel-rust-app-store/examples/quickstart.rs`](https://github.com/bowerbird-si/laravel-rust-app-store/blob/main/crates/laravel-rust-app-store/examples/quickstart.rs); CI builds both and runs `quickstart`.

For framework-free usage without `laravel-rust`:

```toml
[dependencies]
laravel-rust-app-store = { version = "0.3", default-features = false }
```

## Documentation

- [Getting Started](https://github.com/bowerbird-si/laravel-rust-app-store/blob/main/docs/getting-started.md) — installation, production verifier configuration, and Laravel for Rust 0.5 route wiring
- [Cookbook](https://github.com/bowerbird-si/laravel-rust-app-store/blob/main/docs/cookbook.md) — StoreKit 2 transactions, historical timestamp verification, custom roots, and `ProductTierMap`
- [Security](https://github.com/bowerbird-si/laravel-rust-app-store/blob/main/docs/security.md) — pinned Apple Root CA - G3, offline validation scope, replay deduplication, and `SpoofMethods`
- [Threat Model](https://github.com/bowerbird-si/laravel-rust-app-store/blob/main/design/threat-model.md) — assets, controls, and fuzzing targets
- [Troubleshooting](https://github.com/bowerbird-si/laravel-rust-app-store/blob/main/docs/troubleshooting.md) — common verification and middleware status codes

## Compatibility

<!-- kit:compatibility -->
| Crate | Framework | Lowest supported | Latest tested | MSRV |
| --- | --- | --- | --- | --- |
| `laravel-rust-app-store` | `laravel-rust` 0.5 | 0.5.0 | 0.5.0 | 1.99 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
23 tests · 3 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-go-app-store`](https://github.com/bowerbird-si/laravel-go-app-store): the Go version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](https://github.com/bowerbird-si/laravel-rust-app-store/blob/main/CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Built for Laravel for Rust. Bundles Apple's public Root CA - G3 certificate; see [NOTICE](NOTICE) for source and SHA-256 fingerprint attribution.

## Status and licence

Maintenance status: active. MIT licensed, see [LICENSE](LICENSE) and [NOTICE](NOTICE).

Community package, not affiliated with Apple Inc. or Laravel.
