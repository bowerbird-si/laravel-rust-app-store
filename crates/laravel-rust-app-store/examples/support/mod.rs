//! Synthetic certificates and JWS used by the example and conformance tests.
#![allow(
    dead_code,
    reason = "each example and test binary uses a subset of the shared fixtures"
)]

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING,
        EcdsaKeyPair, EcdsaSigningAlgorithm, KeyPair as _,
    },
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use laravel_rust_app_store::{AppStoreEnvironment, AppStoreError, AppStoreVerifier};
use serde_json::{Value, json};

pub const NOW: u64 = 1_800_000_000;
pub const NOW_MS: i64 = 1_800_000_000_000;
pub const BUNDLE: &str = "com.example.app";
pub const PRODUCT: &str = "com.example.subscription.monthly";
pub const APPLE_ID: i64 = 123456789;
pub const NOT_BEFORE: u64 = 1_577_836_800; // 2020-01-01T00:00:00Z
pub const NOT_AFTER: u64 = 2_208_988_800; // 2040-01-01T00:00:00Z
pub const VALIDITY: (&str, &str) = ("200101000000Z", "400101000000Z");

const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
const P384: &[u8] = &[0x2b, 0x81, 4, 0, 0x22];
const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
const ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3];
const LEAF_MARKER: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 6, 11, 1];
const INTERMEDIATE_MARKER: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 6, 2, 1];
pub const SERVER_AUTH: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];
pub const CODE_SIGNING: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 3];
pub const EMAIL_PROTECTION: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 4];

const ROOT: &str = "Example Test Root";
const INTERMEDIATE: &str = "Example Test Intermediate";
const LEAF: &str = "Example Test Leaf";

pub struct ChainConfig {
    pub root_validity: (&'static str, &'static str),
    pub intermediate_validity: (&'static str, &'static str),
    pub leaf_validity: (&'static str, &'static str),
    pub intermediate_marker: bool,
    pub leaf_marker: bool,
    pub intermediate_ca: bool,
    pub leaf_ca: bool,
    pub leaf_p384: bool,
    pub leaf_direct_to_root: bool,
    pub leaf_eku: Option<&'static [&'static [u8]]>,
    pub leaf_key_usage: Option<u8>,
    pub intermediate_key_usage: Option<u8>,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            root_validity: VALIDITY,
            intermediate_validity: VALIDITY,
            leaf_validity: VALIDITY,
            intermediate_marker: true,
            leaf_marker: true,
            intermediate_ca: true,
            leaf_ca: false,
            leaf_p384: false,
            leaf_direct_to_root: false,
            leaf_eku: None,
            leaf_key_usage: Some(0x80),
            intermediate_key_usage: Some(0x06),
        }
    }
}

pub struct Chain {
    pub root: Vec<u8>,
    pub intermediate: Vec<u8>,
    pub leaf: Vec<u8>,
    leaf_key: EcdsaKeyPair,
}

impl Chain {
    pub fn new(config: ChainConfig) -> Result<Self, &'static str> {
        let root_key = generate_key(&ECDSA_P384_SHA384_ASN1_SIGNING)?;
        let intermediate_key = generate_key(&ECDSA_P256_SHA256_ASN1_SIGNING)?;
        let leaf_key = generate_key(&ECDSA_P256_SHA256_FIXED_SIGNING)?;
        let alternate_leaf_key = if config.leaf_p384 {
            Some(generate_key(&ECDSA_P384_SHA384_ASN1_SIGNING)?)
        } else {
            None
        };
        let root = certificate(
            Certificate {
                serial: 1,
                name: ROOT,
                issuer: ROOT,
                validity: config.root_validity,
                ca: true,
                marker: None,
                eku: None,
                key_usage: Some(0x06),
            },
            &root_key,
            P384,
            &root_key,
            ECDSA_SHA384,
        )?;
        let intermediate = certificate(
            Certificate {
                serial: 2,
                name: INTERMEDIATE,
                issuer: ROOT,
                validity: config.intermediate_validity,
                ca: config.intermediate_ca,
                marker: config.intermediate_marker.then_some(INTERMEDIATE_MARKER),
                eku: None,
                key_usage: config.intermediate_key_usage,
            },
            &intermediate_key,
            P256,
            &root_key,
            ECDSA_SHA384,
        )?;
        let (issuer, issuer_key, signature_algorithm) = if config.leaf_direct_to_root {
            (ROOT, &root_key, ECDSA_SHA384)
        } else {
            (INTERMEDIATE, &intermediate_key, ECDSA_SHA256)
        };
        let leaf = certificate(
            Certificate {
                serial: 3,
                name: LEAF,
                issuer,
                validity: config.leaf_validity,
                ca: config.leaf_ca,
                marker: config.leaf_marker.then_some(LEAF_MARKER),
                eku: config.leaf_eku,
                key_usage: config.leaf_key_usage,
            },
            alternate_leaf_key.as_ref().unwrap_or(&leaf_key),
            if config.leaf_p384 { P384 } else { P256 },
            issuer_key,
            signature_algorithm,
        )?;

        Ok(Self {
            root,
            intermediate,
            leaf,
            leaf_key,
        })
    }

    pub fn verifier(&self) -> Result<AppStoreVerifier, AppStoreError> {
        AppStoreVerifier::builder(AppStoreEnvironment::Sandbox, BUNDLE)
            .with_root_certificates_der(vec![self.root.clone()])
            .build()
    }

    pub fn header(&self) -> Value {
        json!({
            "alg": "ES256",
            "x5c": ([&self.leaf, &self.intermediate, &self.root].map(|der| STANDARD.encode(der))),
        })
    }

    pub fn sign(&self, payload: &Value) -> Result<String, &'static str> {
        self.sign_bytes(
            self.header().to_string().as_bytes(),
            payload.to_string().as_bytes(),
        )
    }

    pub fn sign_bytes(&self, header: &[u8], payload: &[u8]) -> Result<String, &'static str> {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let signature = self
            .leaf_key
            .sign(&SystemRandom::new(), input.as_bytes())
            .map_err(|_| "could not sign synthetic JWS")?;
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref())))
    }
}

pub fn transaction() -> Value {
    json!({
        "transactionId": "tx-001",
        "originalTransactionId": "original-001",
        "productId": PRODUCT,
        "bundleId": BUNDLE,
        "environment": "Sandbox",
        "expiresDate": NOW_MS + 60_000,
        "signedDate": NOW_MS,
        "transactionReason": "PURCHASE",
        "type": "Auto-Renewable Subscription",
    })
}

pub fn renewal() -> Value {
    json!({
        "originalTransactionId": "original-001",
        "autoRenewProductId": PRODUCT,
        "productId": PRODUCT,
        "autoRenewStatus": 1,
        "environment": "Sandbox",
        "renewalDate": NOW_MS + 60_000,
        "eligibleWinBackOfferIds": ["win-back-001"],
    })
}

pub fn notification(transaction: Option<&str>, renewal: Option<&str>) -> Value {
    json!({
        "notificationType": "DID_RENEW",
        "notificationUUID": "00000000-0000-4000-8000-000000000001",
        "version": "2.0",
        "data": {
            "bundleId": BUNDLE,
            "environment": "Sandbox",
            "signedTransactionInfo": transaction,
            "signedRenewalInfo": renewal,
        }
    })
}

pub fn tamper_signature(jws: &str) -> Option<String> {
    let (input, signature) = jws.rsplit_once('.')?;
    let mut broken = URL_SAFE_NO_PAD.decode(signature).ok()?;
    *broken.first_mut()? ^= 1;
    Some(format!("{input}.{}", URL_SAFE_NO_PAD.encode(broken)))
}

fn generate_key(algorithm: &'static EcdsaSigningAlgorithm) -> Result<EcdsaKeyPair, &'static str> {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &SystemRandom::new())
        .map_err(|_| "could not generate synthetic EC key")?;
    EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref()).map_err(|_| "could not read synthetic EC key")
}

struct Certificate {
    serial: u8,
    name: &'static str,
    issuer: &'static str,
    validity: (&'static str, &'static str),
    ca: bool,
    marker: Option<&'static [u8]>,
    eku: Option<&'static [&'static [u8]]>,
    key_usage: Option<u8>,
}

fn certificate(
    config: Certificate,
    subject_key: &EcdsaKeyPair,
    subject_curve: &[u8],
    issuer_key: &EcdsaKeyPair,
    signature_oid: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let algorithm = sequence([tlv(0x06, signature_oid)]);
    let spki = sequence([
        sequence([tlv(0x06, EC_PUBLIC_KEY), tlv(0x06, subject_curve)]),
        bit_string(subject_key.public_key().as_ref()),
    ]);
    let constraints = sequence(config.ca.then(|| tlv(0x01, &[0xff])));
    let mut extensions = vec![extension(&[0x55, 0x1d, 0x13], true, &constraints)];
    if let Some(key_usage) = config.key_usage {
        let bits = tlv(0x03, &[key_usage.trailing_zeros().min(7) as u8, key_usage]);
        extensions.push(extension(&[0x55, 0x1d, 0x0f], true, &bits));
    }
    if let Some(marker) = config.marker {
        extensions.push(extension(marker, false, &tlv(0x05, &[])));
    }
    if let Some(eku) = config.eku {
        extensions.push(extension(
            &[0x55, 0x1d, 0x25],
            false,
            &sequence(eku.iter().map(|oid| tlv(0x06, oid))),
        ));
    }
    let tbs = sequence([
        tlv(0xa0, &tlv(0x02, &[2])), // Explicit X.509 v3 version.
        tlv(0x02, &[config.serial]),
        algorithm.clone(),
        name(config.issuer),
        sequence([
            tlv(0x17, config.validity.0.as_bytes()),
            tlv(0x17, config.validity.1.as_bytes()),
        ]),
        name(config.name),
        spki,
        tlv(0xa3, &sequence(extensions)),
    ]);
    let signature = issuer_key
        .sign(&SystemRandom::new(), &tbs)
        .map_err(|_| "could not sign synthetic certificate")?;
    Ok(sequence([tbs, algorithm, bit_string(signature.as_ref())]))
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut fields = vec![tlv(0x06, oid)];
    if critical {
        fields.push(tlv(0x01, &[0xff]));
    }
    fields.push(tlv(0x04, value));
    sequence(fields)
}

fn name(common_name: &str) -> Vec<u8> {
    sequence([tlv(
        0x31,
        &sequence([tlv(0x06, &[0x55, 4, 3]), tlv(0x0c, common_name.as_bytes())]),
    )])
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut value = vec![0];
    value.extend_from_slice(bytes);
    tlv(0x03, &value)
}

fn sequence(items: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    tlv(0x30, &items.into_iter().flatten().collect::<Vec<_>>())
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    if value.len() < 128 {
        bytes.push(value.len() as u8);
    } else {
        let length = value.len().to_be_bytes();
        let start = length.iter().position(|byte| *byte != 0).unwrap_or(length.len());
        bytes.push(0x80 | (length.len() - start) as u8);
        bytes.extend_from_slice(&length[start..]);
    }
    bytes.extend_from_slice(value);
    bytes
}
