//! Conformance tests using ephemeral App Store signing chains and compact JWS.

#![allow(
    clippy::unwrap_used,
    reason = "broken test fixture setup should fail immediately"
)]

#[path = "../examples/support/mod.rs"]
mod support;

use aws_lc_rs::digest::{SHA256, digest};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use laravel_rust_app_store::{
    APPLE_ROOT_CA_G3_DER,
    AppStoreEnvironment::{Production, Sandbox},
    AppStoreError as Error, AppStoreVerifier, EntitlementStatus, ProductTierMap,
};
use rustls_pki_types::CertificateDer;
use serde_json::{Value, json};
use support::{
    APPLE_ID, BUNDLE, CODE_SIGNING, Chain, ChainConfig, EMAIL_PROTECTION, NOT_AFTER, NOT_BEFORE, NOW, NOW_MS,
    PRODUCT, SERVER_AUTH, notification, renewal, tamper_signature, transaction,
};

fn chain() -> Chain {
    Chain::new(ChainConfig::default()).unwrap()
}

fn encode(chain: &Chain, header: &Value, payload: &Value) -> String {
    chain
        .sign_bytes(header.to_string().as_bytes(), payload.to_string().as_bytes())
        .unwrap()
}

#[test]
fn apple_root_fingerprint_and_certificate_profile() {
    let fingerprint: String = digest(&SHA256, APPLE_ROOT_CA_G3_DER)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        fingerprint,
        "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"
    );
    assert_eq!(APPLE_ROOT_CA_G3_DER.len(), 583);
    let (trailing, root) = x509_parser::parse_x509_certificate(APPLE_ROOT_CA_G3_DER).unwrap();
    assert!(trailing.is_empty());
    assert_eq!(root.version(), x509_parser::prelude::X509Version::V3);
    assert!(root.basic_constraints().unwrap().unwrap().value.ca);
    webpki::anchor_from_trusted_cert(&CertificateDer::from(APPLE_ROOT_CA_G3_DER)).unwrap();
    assert!(AppStoreVerifier::builder(Sandbox, BUNDLE).build().is_ok());
}

#[test]
fn valid_transaction_renewal_and_nested_notification() {
    let chain = chain();
    let verifier = verifier_with_root_and_apple(&chain);
    let transaction_jws = chain.sign(&transaction()).unwrap();
    let renewal_jws = chain.sign(&renewal()).unwrap();
    let notification_jws = chain
        .sign(&notification(Some(&transaction_jws), Some(&renewal_jws)))
        .unwrap();
    let transaction = verifier.verify_transaction_at(&transaction_jws, NOW).unwrap();
    assert_eq!(transaction.product_id, PRODUCT);
    assert_eq!(
        transaction.transaction_type.as_deref(),
        Some("Auto-Renewable Subscription")
    );
    assert_eq!(
        transaction,
        verifier.verify_transaction(&transaction_jws).unwrap()
    );

    let renewal = verifier.verify_renewal_info_at(&renewal_jws, NOW).unwrap();
    assert_eq!(renewal.auto_renew_status, Some(1));
    assert_eq!(
        renewal.eligible_win_back_offer_ids.as_deref(),
        Some(["win-back-001".to_owned()].as_slice())
    );
    assert_eq!(renewal, verifier.verify_renewal_info(&renewal_jws).unwrap());

    let notification = verifier.verify_notification_at(&notification_jws, NOW).unwrap();
    assert_eq!(notification.payload.notification_type, "DID_RENEW");
    assert_eq!(
        notification.payload.notification_uuid,
        "00000000-0000-4000-8000-000000000001"
    );
    assert_eq!(notification.transaction, Some(transaction));
    assert_eq!(notification.renewal_info, Some(renewal));
    assert_eq!(
        notification,
        verifier.verify_notification(&notification_jws).unwrap()
    );
}

fn verifier_with_root_and_apple(chain: &Chain) -> AppStoreVerifier {
    AppStoreVerifier::builder(Sandbox, BUNDLE)
        .with_additional_root_der(chain.root.clone())
        .build()
        .unwrap()
}

#[test]
fn signed_bytes_are_authenticated_before_json_decoding() {
    let chain = chain();
    let verifier = chain.verifier().unwrap();
    let signed = chain.sign(&transaction()).unwrap();
    let parts: Vec<_> = signed.split('.').collect();
    let mut changed_header = chain.header();
    changed_header["typ"] = json!("JWT");
    let changed_header = URL_SAFE_NO_PAD.encode(changed_header.to_string());
    let changed_payload = URL_SAFE_NO_PAD.encode(b"malformed JSON");
    for tampered in [
        format!("{changed_header}.{}.{}", parts[1], parts[2]),
        format!("{}.{changed_payload}.{}", parts[0], parts[2]),
        tamper_signature(&signed).unwrap(),
    ] {
        assert_eq!(
            verifier.verify_transaction_at(&tampered, NOW),
            Err(Error::InvalidSignature)
        );
    }
    let signed_invalid_json = chain
        .sign_bytes(chain.header().to_string().as_bytes(), b"malformed JSON")
        .unwrap();
    assert_eq!(
        verifier.verify_transaction_at(&signed_invalid_json, NOW),
        Err(Error::InvalidPayload)
    );

    let signed_invalid_base64 = chain
        .sign_bytes(chain.header().to_string().as_bytes(), b"{}")
        .unwrap();
    let parts: Vec<_> = signed_invalid_base64.split('.').collect();
    let tampered = format!("{}.A.{}", parts[0], parts[2]);
    assert_eq!(
        verifier.verify_transaction_at(&tampered, NOW),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn rejects_wrong_signature_length_and_asn1_ecdsa_signature() {
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair},
    };

    let chain = chain();
    let verifier = chain.verifier().unwrap();
    let jws = chain.sign(&transaction()).unwrap();
    let (input, _) = jws.rsplit_once('.').unwrap();
    let rng = SystemRandom::new();
    let algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let key = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(algorithm, key.as_ref()).unwrap();
    let der = key.sign(&rng, input.as_bytes()).unwrap();
    for invalid in [&[0; 63][..], &[0; 65][..], der.as_ref()] {
        let jws = format!("{input}.{}", URL_SAFE_NO_PAD.encode(invalid));
        assert_eq!(
            verifier.verify_transaction_at(&jws, NOW),
            Err(Error::InvalidSignature)
        );
    }
}

#[test]
fn enforces_compact_shape_alphabet_and_inclusive_input_cap() {
    let chain = chain();
    let jws = chain.sign(&transaction()).unwrap();
    let verifier = AppStoreVerifier::builder(Sandbox, BUNDLE)
        .with_root_certificates_der(vec![chain.root])
        .with_max_jws_bytes(jws.len())
        .build()
        .unwrap();
    assert!(verifier.verify_transaction_at(&jws, NOW).is_ok());
    assert_eq!(
        verifier.verify_transaction_at(&format!("{jws} "), NOW),
        Err(Error::JwsTooLarge)
    );
    for malformed in [
        "",
        "a.b",
        ".a.b",
        "a..b",
        "a.b.",
        "a.b.c.d",
        "a.b.c=",
        "a.b.+",
        "a.\0.c",
        "a.\t.c",
        "a.\u{85}.c",
        "a.b.c\n",
    ] {
        assert_eq!(
            verifier.verify_transaction_at(malformed, NOW),
            Err(Error::InvalidJws)
        );
    }
}

#[test]
fn rejects_unsupported_algorithms_critical_parameters_and_array_headers() {
    let chain = chain();
    let verifier = chain.verifier().unwrap();
    let tx = transaction();
    for alg in [Some("none"), Some("RS256"), Some("ES384"), None] {
        let mut header = chain.header();
        match alg {
            Some(alg) => header["alg"] = json!(alg),
            None => {
                header.as_object_mut().unwrap().remove("alg");
            }
        }
        let jws = encode(&chain, &header, &tx);
        assert_eq!(
            verifier.verify_transaction_at(&jws, NOW),
            Err(Error::UnsupportedAlgorithm)
        );
    }
    for (field, value) in [
        ("crit", json!(["other"])),
        ("crit", Value::Null),
        ("b64", json!(false)),
    ] {
        let mut header = chain.header();
        header[field] = value;
        assert_eq!(
            verifier.verify_transaction_at(&encode(&chain, &header, &tx), NOW),
            Err(Error::InvalidHeader)
        );
    }
    let header = json!(["ES256", chain.header()["x5c"]]);
    assert_eq!(
        verifier.verify_transaction_at(&encode(&chain, &header, &tx), NOW),
        Err(Error::InvalidHeader)
    );
    let header = chain.header().to_string().replacen('{', r#"{"alg":"none","#, 1);
    let jws = chain
        .sign_bytes(header.as_bytes(), tx.to_string().as_bytes())
        .unwrap();
    assert_eq!(
        verifier.verify_transaction_at(&jws, NOW),
        Err(Error::InvalidHeader)
    );
}

#[test]
fn enforces_exact_x5c_size_standard_base64_and_der() {
    let chain = chain();
    let verifier = chain.verifier().unwrap();
    let tx = transaction();
    for count in [0, 1, 2, 4] {
        let header = json!({"alg": "ES256", "x5c": vec!["AA=="; count]});
        assert_eq!(
            verifier.verify_transaction_at(&encode(&chain, &header, &tx), NOW),
            Err(Error::InvalidCertificateList)
        );
    }
    let mut header = chain.header();
    for bad_leaf in [
        "".to_owned(),
        "AA_=".to_owned(),
        STANDARD.encode(vec![0; 16 * 1024 + 1]),
    ] {
        header["x5c"][0] = json!(bad_leaf);
        assert_eq!(
            verifier.verify_transaction_at(&encode(&chain, &header, &tx), NOW),
            Err(Error::InvalidCertificateList)
        );
    }
    let mut leaf = chain.leaf.clone();
    leaf.push(0);
    header["x5c"][0] = json!(STANDARD.encode(leaf));
    assert_eq!(
        verifier.verify_transaction_at(&encode(&chain, &header, &tx), NOW),
        Err(Error::InvalidCertificateProfile)
    );
}

#[test]
fn rejects_unpinned_root_substituted_root_and_unused_intermediate() {
    let chain = chain();
    let verifier = chain.verifier().unwrap();
    let other = Chain::new(ChainConfig::default()).unwrap();
    let signed = other.sign(&transaction()).unwrap();
    assert_eq!(
        verifier.verify_transaction_at(&signed, NOW),
        Err(Error::UntrustedRoot)
    );
    let mut header = other.header();
    header["x5c"][2] = json!(STANDARD.encode(&chain.root));
    let signed = encode(&other, &header, &transaction());
    assert_eq!(
        verifier.verify_transaction_at(&signed, NOW),
        Err(Error::InvalidCertificateChain)
    );

    let direct = Chain::new(ChainConfig {
        leaf_direct_to_root: true,
        ..ChainConfig::default()
    })
    .unwrap();
    let signed = direct.sign(&transaction()).unwrap();
    assert_eq!(
        direct.verifier().unwrap().verify_transaction_at(&signed, NOW),
        Err(Error::InvalidCertificateChain)
    );
}

#[test]
fn enforces_apple_markers_ca_constraints_p256_and_key_usage() {
    for config in [
        ChainConfig {
            leaf_marker: false,
            ..ChainConfig::default()
        },
        ChainConfig {
            intermediate_marker: false,
            ..ChainConfig::default()
        },
        ChainConfig {
            leaf_ca: true,
            ..ChainConfig::default()
        },
        ChainConfig {
            intermediate_ca: false,
            ..ChainConfig::default()
        },
        ChainConfig {
            leaf_p384: true,
            ..ChainConfig::default()
        },
        ChainConfig {
            leaf_key_usage: Some(0x20),
            ..ChainConfig::default()
        },
        ChainConfig {
            intermediate_key_usage: Some(0x02),
            ..ChainConfig::default()
        },
    ] {
        let chain = Chain::new(config).unwrap();
        let signed = chain.sign(&transaction()).unwrap();
        assert_eq!(
            chain.verifier().unwrap().verify_transaction_at(&signed, NOW),
            Err(Error::InvalidCertificateProfile)
        );
    }
}

#[test]
fn permits_absent_eku_or_code_signing_and_rejects_unrelated_or_empty_eku() {
    for (eku, accepted) in [
        (None, true),
        (Some(&[CODE_SIGNING][..]), true),
        (Some(&[SERVER_AUTH, CODE_SIGNING][..]), true),
        (Some(&[SERVER_AUTH][..]), false),
        (Some(&[EMAIL_PROTECTION][..]), false),
        (Some(&[][..]), false),
    ] {
        let chain = Chain::new(ChainConfig {
            leaf_eku: eku,
            ..ChainConfig::default()
        })
        .unwrap();
        let signed = chain.sign(&transaction()).unwrap();
        let result = chain.verifier().unwrap().verify_transaction_at(&signed, NOW);
        if accepted {
            assert!(result.is_ok(), "{result:?}");
        } else {
            assert_eq!(result, Err(Error::InvalidCertificateChain));
        }
    }
}

#[test]
fn validates_each_certificate_at_inclusive_bounds_using_the_trusted_timestamp() {
    let expired = ("200101000000Z", "250101000000Z");
    let future = ("300101000000Z", "400101000000Z");
    for config in [
        ChainConfig {
            leaf_validity: expired,
            ..ChainConfig::default()
        },
        ChainConfig {
            intermediate_validity: expired,
            ..ChainConfig::default()
        },
        ChainConfig {
            root_validity: expired,
            ..ChainConfig::default()
        },
        ChainConfig {
            leaf_validity: future,
            ..ChainConfig::default()
        },
        ChainConfig {
            intermediate_validity: future,
            ..ChainConfig::default()
        },
        ChainConfig {
            root_validity: future,
            ..ChainConfig::default()
        },
    ] {
        let chain = Chain::new(config).unwrap();
        let mut tx = transaction();
        tx["signedDate"] = json!(1_650_000_000_000_i64);
        let signed = chain.sign(&tx).unwrap();
        assert_eq!(
            chain.verifier().unwrap().verify_transaction_at(&signed, NOW),
            Err(Error::InvalidCertificateChain)
        );
    }

    let chain = chain();
    let verifier = chain.verifier().unwrap();
    let signed = chain.sign(&transaction()).unwrap();
    assert!(verifier.verify_transaction_at(&signed, NOT_BEFORE).is_ok());
    assert!(verifier.verify_transaction_at(&signed, NOT_AFTER).is_ok());
    for time in [NOT_BEFORE - 1, NOT_AFTER + 1, u64::MAX] {
        assert_eq!(
            verifier.verify_transaction_at(&signed, time),
            Err(Error::InvalidCertificateChain)
        );
    }
}

#[test]
fn builder_rejects_invalid_settings() {
    for bundle in [
        "",
        " com.example.app",
        "com.example.app ",
        "com.\u{a0}app",
        "com.\0app",
    ] {
        assert_eq!(
            AppStoreVerifier::builder(Sandbox, bundle).build().unwrap_err(),
            Error::InvalidBundleId
        );
    }
    assert_eq!(
        AppStoreVerifier::builder(Production, BUNDLE).build().unwrap_err(),
        Error::MissingAppAppleId
    );
    assert_eq!(
        AppStoreVerifier::builder(Sandbox, BUNDLE)
            .with_app_apple_id(0)
            .build()
            .unwrap_err(),
        Error::InvalidAppAppleId
    );
    for cap in [0, 1024 * 1024 + 1] {
        assert_eq!(
            AppStoreVerifier::builder(Sandbox, BUNDLE)
                .with_max_jws_bytes(cap)
                .build()
                .unwrap_err(),
            Error::InvalidJwsLimit
        );
    }
    let mut root_with_trailing_bytes = APPLE_ROOT_CA_G3_DER.to_vec();
    root_with_trailing_bytes.push(0);
    for roots in [vec![], vec![vec![0]], vec![root_with_trailing_bytes]] {
        assert_eq!(
            AppStoreVerifier::builder(Sandbox, BUNDLE)
                .with_root_certificates_der(roots)
                .build()
                .unwrap_err(),
            Error::InvalidTrustAnchors
        );
    }
}

#[test]
fn validates_transaction_and_renewal_claims() {
    let chain = chain();
    let verifier = chain.verifier().unwrap();
    let production = AppStoreVerifier::builder(Production, BUNDLE)
        .with_root_certificates_der(vec![chain.root.clone()])
        .with_app_apple_id(APPLE_ID)
        .build()
        .unwrap();
    assert_eq!(
        "Xcode".parse::<laravel_rust_app_store::AppStoreEnvironment>(),
        Err(Error::UnsupportedEnvironment)
    );
    assert_eq!(serde_json::to_string(&Sandbox).unwrap(), r#""Sandbox""#);

    for (field, value, error) in [
        ("bundleId", json!("com.example.other"), Error::BundleIdMismatch),
        ("bundleId", Value::Null, Error::MissingBundleId),
        ("environment", json!("Production"), Error::EnvironmentMismatch),
        ("environment", json!("Xcode"), Error::UnsupportedEnvironment),
        ("environment", Value::Null, Error::MissingEnvironment),
    ] {
        let mut tx = transaction();
        tx[field] = value;
        assert_eq!(
            verifier.verify_transaction_at(&chain.sign(&tx).unwrap(), NOW),
            Err(error)
        );
    }
    let mut tx = transaction();
    tx["environment"] = json!("Production");
    assert!(
        production
            .verify_transaction_at(&chain.sign(&tx).unwrap(), NOW)
            .is_ok()
    );
    tx["appAppleId"] = json!(APPLE_ID + 1);
    assert_eq!(
        production.verify_transaction_at(&chain.sign(&tx).unwrap(), NOW),
        Err(Error::AppAppleIdMismatch)
    );
    tx["appAppleId"] = json!(APPLE_ID);
    assert!(
        production
            .verify_transaction_at(&chain.sign(&tx).unwrap(), NOW)
            .is_ok()
    );

    for (value, error) in [
        (json!("Production"), Error::EnvironmentMismatch),
        (json!("Xcode"), Error::UnsupportedEnvironment),
        (Value::Null, Error::MissingEnvironment),
    ] {
        let mut renewal = renewal();
        renewal["environment"] = value;
        assert_eq!(
            verifier.verify_renewal_info_at(&chain.sign(&renewal).unwrap(), NOW),
            Err(error)
        );
    }
}

#[test]
fn validates_notification_data_and_summary_claims() {
    let chain = chain();
    let verifier = chain.verifier().unwrap();
    let production = AppStoreVerifier::builder(Production, BUNDLE)
        .with_root_certificates_der(vec![chain.root.clone()])
        .with_app_apple_id(APPLE_ID)
        .build()
        .unwrap();
    let mut note = notification(None, None);
    note["data"] = Value::Null;
    assert_eq!(
        verifier.verify_notification_at(&chain.sign(&note).unwrap(), NOW),
        Err(Error::MissingNotificationIdentity)
    );
    note["summary"] = json!({"environment": "Production", "bundleId": BUNDLE});
    assert_eq!(
        production.verify_notification_at(&chain.sign(&note).unwrap(), NOW),
        Err(Error::MissingAppAppleId)
    );
    note["summary"]["appAppleId"] = json!(APPLE_ID + 1);
    assert_eq!(
        production.verify_notification_at(&chain.sign(&note).unwrap(), NOW),
        Err(Error::AppAppleIdMismatch)
    );
    note["summary"]["appAppleId"] = json!(APPLE_ID);
    assert!(
        production
            .verify_notification_at(&chain.sign(&note).unwrap(), NOW)
            .is_ok()
    );

    let sandbox_with_id = AppStoreVerifier::builder(Sandbox, BUNDLE)
        .with_root_certificates_der(vec![chain.root.clone()])
        .with_app_apple_id(APPLE_ID)
        .build()
        .unwrap();
    let sandbox_notification = notification(None, None);
    assert_eq!(
        sandbox_with_id.verify_notification_at(&chain.sign(&sandbox_notification).unwrap(), NOW),
        Err(Error::MissingAppAppleId)
    );

    for (field, value, error) in [
        ("bundleId", json!("com.example.other"), Error::BundleIdMismatch),
        ("bundleId", Value::Null, Error::MissingBundleId),
        ("environment", json!("Sandbox"), Error::EnvironmentMismatch),
        ("environment", Value::Null, Error::MissingEnvironment),
    ] {
        let mut note = note.clone();
        note["summary"] = Value::Null;
        note["data"] = json!({"bundleId": BUNDLE, "environment": "Production", "appAppleId": APPLE_ID});
        note["data"][field] = value;
        assert_eq!(
            production.verify_notification_at(&chain.sign(&note).unwrap(), NOW),
            Err(error)
        );
    }

    let mut note = notification(None, None);
    note["data"] = json!([BUNDLE, "Sandbox"]);
    assert_eq!(
        verifier.verify_notification_at(&chain.sign(&note).unwrap(), NOW),
        Err(Error::InvalidPayload)
    );
}

#[test]
fn validates_all_five_mutually_exclusive_notification_containers() {
    let chain = chain();
    let sandbox = chain.verifier().unwrap();
    let production = AppStoreVerifier::builder(Production, BUNDLE)
        .with_root_certificates_der(vec![chain.root.clone()])
        .with_app_apple_id(APPLE_ID)
        .build()
        .unwrap();

    // Reject multiple mutually exclusive containers even when claims match.
    let mut both_data_and_summary = notification(None, None);
    both_data_and_summary["summary"] = json!({
        "bundleId": BUNDLE,
        "environment": "Sandbox",
        "succeededCount": 1
    });
    assert_eq!(
        sandbox.verify_notification_at(&chain.sign(&both_data_and_summary).unwrap(), NOW),
        Err(Error::MultipleNotificationContainers)
    );

    let mut data_and_app_data = notification(None, None);
    data_and_app_data["appData"] = json!({
        "bundleId": BUNDLE,
        "environment": "Sandbox"
    });
    assert_eq!(
        sandbox.verify_notification_at(&chain.sign(&data_and_app_data).unwrap(), NOW),
        Err(Error::MultipleNotificationContainers)
    );

    let mut summary_and_unclaim = json!({
        "notificationType": "UNCLAIM_SEATS",
        "notificationUUID": "00000000-0000-4000-8000-000000000002",
        "summary": { "bundleId": BUNDLE, "environment": "Sandbox" },
        "unclaimInfo": { "bundleId": BUNDLE, "environment": "Sandbox" }
    });
    assert_eq!(
        sandbox.verify_notification_at(&chain.sign(&summary_and_unclaim).unwrap(), NOW),
        Err(Error::MultipleNotificationContainers)
    );
    summary_and_unclaim["summary"] = Value::Null;
    summary_and_unclaim["externalPurchaseToken"] = json!({
        "externalPurchaseId": "SANDBOX_token_001",
        "bundleId": BUNDLE
    });
    assert_eq!(
        sandbox.verify_notification_at(&chain.sign(&summary_and_unclaim).unwrap(), NOW),
        Err(Error::MultipleNotificationContainers)
    );

    // 1. appData with valid and invalid nested signedAppTransactionInfo.
    let app_tx_payload = json!({
        "bundleId": BUNDLE,
        "receiptType": "Production",
        "appAppleId": APPLE_ID,
        "applicationVersion": "2.1.0",
        "originalApplicationVersion": "1.0.0",
        "appTransactionId": "app-tx-100"
    });
    let signed_app_tx = chain.sign(&app_tx_payload).unwrap();
    let verified_app_tx = production.verify_app_transaction_at(&signed_app_tx, NOW).unwrap();
    assert_eq!(verified_app_tx.bundle_id, BUNDLE);
    assert_eq!(verified_app_tx.receipt_type, Production);
    assert_eq!(verified_app_tx.app_apple_id, Some(APPLE_ID));
    assert_eq!(verified_app_tx.app_transaction_id.as_deref(), Some("app-tx-100"));

    let app_data_note = json!({
        "notificationType": "RESCIND_CONSENT",
        "notificationUUID": "00000000-0000-4000-8000-000000000003",
        "appData": {
            "bundleId": BUNDLE,
            "environment": "Production",
            "appAppleId": APPLE_ID,
            "signedAppTransactionInfo": signed_app_tx
        }
    });
    let verified = production
        .verify_notification_at(&chain.sign(&app_data_note).unwrap(), NOW)
        .unwrap();
    assert!(verified.payload.app_data.is_some());
    assert_eq!(
        verified
            .app_transaction
            .as_ref()
            .unwrap()
            .app_transaction_id
            .as_deref(),
        Some("app-tx-100")
    );

    let bad_app_tx = tamper_signature(&signed_app_tx).unwrap();
    let bad_app_data_note = json!({
        "notificationType": "RESCIND_CONSENT",
        "notificationUUID": "00000000-0000-4000-8000-000000000004",
        "appData": {
            "bundleId": BUNDLE,
            "environment": "Production",
            "appAppleId": APPLE_ID,
            "signedAppTransactionInfo": bad_app_tx
        }
    });
    assert_eq!(
        production.verify_notification_at(&chain.sign(&bad_app_data_note).unwrap(), NOW),
        Err(Error::InvalidSignature)
    );

    let mut wrong_env_app_tx = app_tx_payload.clone();
    wrong_env_app_tx["receiptType"] = json!("Sandbox");
    let wrong_env_app_data_note = json!({
        "notificationType": "RESCIND_CONSENT",
        "notificationUUID": "00000000-0000-4000-8000-000000000005",
        "appData": {
            "bundleId": BUNDLE,
            "environment": "Production",
            "appAppleId": APPLE_ID,
            "signedAppTransactionInfo": chain.sign(&wrong_env_app_tx).unwrap()
        }
    });
    assert_eq!(
        production.verify_notification_at(&chain.sign(&wrong_env_app_data_note).unwrap(), NOW),
        Err(Error::EnvironmentMismatch)
    );

    // 2. externalPurchaseToken: SANDBOX prefix maps to Sandbox, otherwise Production.
    let sandbox_ext_note = json!({
        "notificationType": "EXTERNAL_PURCHASE_TOKEN",
        "subtype": "UNREPORTED",
        "notificationUUID": "00000000-0000-4000-8000-000000000006",
        "externalPurchaseToken": {
            "externalPurchaseId": "SANDBOX_ext_001",
            "bundleId": BUNDLE,
            "appAppleId": APPLE_ID,
            "tokenCreationDate": NOW_MS
        }
    });
    let signed_sandbox_ext = chain.sign(&sandbox_ext_note).unwrap();
    let verified_ext = sandbox.verify_notification_at(&signed_sandbox_ext, NOW).unwrap();
    assert_eq!(
        verified_ext
            .payload
            .external_purchase_token
            .as_ref()
            .unwrap()
            .external_purchase_id,
        "SANDBOX_ext_001"
    );
    assert_eq!(
        production.verify_notification_at(&signed_sandbox_ext, NOW),
        Err(Error::EnvironmentMismatch)
    );

    let prod_ext_note = json!({
        "notificationType": "EXTERNAL_PURCHASE_TOKEN",
        "subtype": "UNREPORTED",
        "notificationUUID": "00000000-0000-4000-8000-000000000007",
        "externalPurchaseToken": {
            "externalPurchaseId": "prod_ext_001",
            "bundleId": BUNDLE,
            "appAppleId": APPLE_ID,
            "tokenCreationDate": NOW_MS
        }
    });
    let signed_prod_ext = chain.sign(&prod_ext_note).unwrap();
    assert!(production.verify_notification_at(&signed_prod_ext, NOW).is_ok());
    assert_eq!(
        sandbox.verify_notification_at(&signed_prod_ext, NOW),
        Err(Error::EnvironmentMismatch)
    );

    let empty_ext_note = json!({
        "notificationType": "EXTERNAL_PURCHASE_TOKEN",
        "notificationUUID": "00000000-0000-4000-8000-000000000008",
        "externalPurchaseToken": {
            "externalPurchaseId": "",
            "bundleId": BUNDLE,
            "appAppleId": APPLE_ID
        }
    });
    assert_eq!(
        production.verify_notification_at(&chain.sign(&empty_ext_note).unwrap(), NOW),
        Err(Error::InvalidPayload)
    );

    // 3. unclaimInfo: validates bundleId, environment, and appAppleId.
    let unclaim_note = json!({
        "notificationType": "UNCLAIM_SEATS",
        "notificationUUID": "00000000-0000-4000-8000-000000000009",
        "unclaimInfo": {
            "bundleId": BUNDLE,
            "environment": "Production",
            "appAppleId": APPLE_ID,
            "originalTransactionId": "10001",
            "unclaimSeatIds": ["seat-1", "seat-2"]
        }
    });
    let signed_unclaim = chain.sign(&unclaim_note).unwrap();
    let verified_unclaim = production.verify_notification_at(&signed_unclaim, NOW).unwrap();
    assert_eq!(
        verified_unclaim
            .payload
            .unclaim_info
            .as_ref()
            .unwrap()
            .unclaim_seat_ids
            .as_deref(),
        Some(&["seat-1".to_owned(), "seat-2".to_owned()][..])
    );
    assert_eq!(
        sandbox.verify_notification_at(&signed_unclaim, NOW),
        Err(Error::EnvironmentMismatch)
    );
}

#[test]
fn rejects_invalid_nested_signatures_claims_and_certificates() {
    let chain = chain();
    let verifier = chain.verifier().unwrap();
    let signed_tx = chain.sign(&transaction()).unwrap();
    let signed_renewal = chain.sign(&renewal()).unwrap();
    let bad_tx = tamper_signature(&signed_tx).unwrap();
    let bad_renewal = tamper_signature(&signed_renewal).unwrap();

    let mut tx = transaction();
    tx["bundleId"] = json!("com.example.other");
    let foreign_tx = chain.sign(&tx).unwrap();
    tx["bundleId"] = json!(BUNDLE);
    tx["environment"] = json!("Production");
    let wrong_env_tx = chain.sign(&tx).unwrap();
    let mut renewal = renewal();
    renewal["environment"] = json!("Production");
    let foreign_renewal = chain.sign(&renewal).unwrap();

    for (tx, renewal, expected) in [
        (&bad_tx, &signed_renewal, Error::InvalidSignature),
        (&signed_tx, &bad_renewal, Error::InvalidSignature),
        (&foreign_tx, &signed_renewal, Error::BundleIdMismatch),
        (&wrong_env_tx, &signed_renewal, Error::EnvironmentMismatch),
        (&signed_tx, &foreign_renewal, Error::EnvironmentMismatch),
    ] {
        let signed = chain.sign(&notification(Some(tx), Some(renewal))).unwrap();
        assert_eq!(verifier.verify_notification_at(&signed, NOW), Err(expected));
    }

    let expired_leaf = Chain::new(ChainConfig {
        leaf_validity: ("200101000000Z", "250101000000Z"),
        ..ChainConfig::default()
    })
    .unwrap();
    let verifier = AppStoreVerifier::builder(Sandbox, BUNDLE)
        .with_root_certificates_der(vec![chain.root.clone(), expired_leaf.root.clone()])
        .build()
        .unwrap();
    let signed = chain
        .sign(&notification(
            Some(&expired_leaf.sign(&transaction()).unwrap()),
            None,
        ))
        .unwrap();
    assert_eq!(
        verifier.verify_notification_at(&signed, NOW),
        Err(Error::InvalidCertificateChain)
    );
}

#[test]
fn resolves_active_expired_revoked_unmapped_and_default_tiers() {
    let chain = chain();
    let verifier = chain.verifier().unwrap();
    let mut tx = verifier
        .verify_transaction_at(&chain.sign(&transaction()).unwrap(), NOW)
        .unwrap();
    let mut tiers = ProductTierMap::new();
    assert_eq!(tiers.resolve_transaction(&tx, NOW_MS), None);
    assert_eq!(tiers.insert(PRODUCT, "subscriber"), None);
    assert_eq!(tx.entitlement_status(NOW_MS), EntitlementStatus::Active);
    assert_eq!(tiers.resolve_transaction(&tx, NOW_MS), Some("subscriber"));

    tx.expires_date = Some(NOW_MS);
    assert_eq!(tx.entitlement_status(NOW_MS), EntitlementStatus::Expired);
    assert_eq!(tiers.resolve_transaction(&tx, NOW_MS), None);
    let tiers = tiers.with_default_tier("basic");
    assert_eq!(tiers.resolve_transaction(&tx, NOW_MS), Some("basic"));

    tx.revocation_date = Some(NOW_MS + 1);
    assert_eq!(tx.entitlement_status(NOW_MS), EntitlementStatus::Revoked);
    assert_eq!(tiers.resolve_transaction(&tx, NOW_MS), Some("basic"));

    tx.revocation_date = None;
    tx.expires_date = None;
    tx.product_id = "com.example.unmapped".to_owned();
    assert_eq!(tx.entitlement_status(NOW_MS), EntitlementStatus::Active);
    assert_eq!(tiers.resolve_transaction(&tx, NOW_MS), Some("basic"));
}
