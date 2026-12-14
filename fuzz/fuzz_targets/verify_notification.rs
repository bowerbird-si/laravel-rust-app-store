#![no_main]

#[path = "../support/mod.rs"]
mod support;

use libfuzzer_sys::fuzz_target;
use support::{NOW, VERIFIER};

fuzz_target!(|input: &[u8]| {
    if let Ok(jws) = std::str::from_utf8(input) {
        let _ = VERIFIER.verify_notification_at(jws, NOW);
    }
});
