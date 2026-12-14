//! Test trust is derived once from the immutable, checked-in synthetic transaction seed.

use std::sync::LazyLock;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use laravel_rust_app_store::{AppStoreEnvironment, AppStoreVerifier};
use serde::Deserialize;

pub const NOW: u64 = 1_800_000_000;
pub const TRANSACTION: &str = include_str!("../../corpus/verify_jws_and_x5c/seed_01");

pub static VERIFIER: LazyLock<AppStoreVerifier> = LazyLock::new(|| {
    #[derive(Deserialize)]
    struct Header {
        x5c: [String; 3],
    }

    let (header, _) = TRANSACTION.split_once('.').expect("compact fixture");
    let header = URL_SAFE_NO_PAD.decode(header).expect("base64url fixture header");
    let header: Header = serde_json::from_slice(&header).expect("JSON fixture header");
    let root = STANDARD.decode(&header.x5c[2]).expect("base64 fixture root");
    AppStoreVerifier::builder(AppStoreEnvironment::Sandbox, "com.example.app")
        .with_root_certificates_der(vec![root])
        .build()
        .expect("pinned synthetic fixture root")
});
