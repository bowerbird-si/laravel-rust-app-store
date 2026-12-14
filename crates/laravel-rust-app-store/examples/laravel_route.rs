//! Register a route for authenticated App Store Server Notifications V2.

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
