use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeId, KeyPurposeIdIter, KeyUsage};
use x509_parser::{
    asn1_rs::{Oid, oid},
    parse_x509_certificate,
    prelude::{X509Certificate, X509Version},
};

use crate::AppStoreError;

const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;
const MAX_CERTIFICATE_BASE64_BYTES: usize = MAX_CERTIFICATE_BYTES.div_ceil(3) * 4;
const APPLE_LEAF_MARKER: Oid<'static> = oid!(1.2.840.113635.100.6.11.1);
const APPLE_INTERMEDIATE_MARKER: Oid<'static> = oid!(1.2.840.113635.100.6.2.1);
const EC_PUBLIC_KEY: Oid<'static> = oid!(1.2.840.10045.2.1);
const P256: Oid<'static> = oid!(1.2.840.10045.3.1.7);
const CODE_SIGNING: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 3];

pub(crate) struct PinnedRoot {
    der: Vec<u8>,
    anchor: TrustAnchor<'static>,
    not_before: i64,
    not_after: i64,
}

impl PinnedRoot {
    pub(crate) fn new(der: Vec<u8>) -> Result<Self, AppStoreError> {
        if der.len() > MAX_CERTIFICATE_BYTES {
            return Err(AppStoreError::InvalidTrustAnchors);
        }
        let cert = parse_v3(&der).map_err(|_| AppStoreError::InvalidTrustAnchors)?;
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        let certificate_der = CertificateDer::from(der.as_slice());
        let anchor = webpki::anchor_from_trusted_cert(&certificate_der)
            .map_err(|_| AppStoreError::InvalidTrustAnchors)?
            .to_owned();
        if not_before > not_after {
            return Err(AppStoreError::InvalidTrustAnchors);
        }
        Ok(Self {
            der,
            anchor,
            not_before,
            not_after,
        })
    }

    fn check_time(&self, unix_secs: u64) -> Result<(), AppStoreError> {
        let unix_secs = i64::try_from(unix_secs).map_err(|_| AppStoreError::InvalidCertificateChain)?;
        if !(self.not_before..=self.not_after).contains(&unix_secs) {
            return Err(AppStoreError::InvalidCertificateChain);
        }
        Ok(())
    }
}

pub(crate) fn verify_chain(
    x5c: [String; 3],
    roots: &[PinnedRoot],
    unix_secs: u64,
) -> Result<[u8; 65], AppStoreError> {
    let [leaf, intermediate, root] = x5c;
    let root = decode_certificate(&root)?;
    let pinned = roots
        .iter()
        .find(|pinned| pinned.der == root)
        .ok_or(AppStoreError::UntrustedRoot)?;
    pinned.check_time(unix_secs)?;

    let leaf = decode_certificate(&leaf)?;
    let intermediate = decode_certificate(&intermediate)?;
    let leaf_cert = parse_v3(&leaf)?;
    let intermediate_cert = parse_v3(&intermediate)?;
    check_profiles(&leaf_cert, &intermediate_cert)?;
    let key = leaf_public_key(&leaf_cert)?;

    let leaf_der = CertificateDer::from(leaf.as_slice());
    let intermediates = [CertificateDer::from(intermediate.as_slice())];
    let end_entity =
        EndEntityCert::try_from(&leaf_der).map_err(|_| AppStoreError::InvalidCertificateProfile)?;

    end_entity
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            std::slice::from_ref(&pinned.anchor),
            &intermediates,
            UnixTime::since_unix_epoch(Duration::from_secs(unix_secs)),
            &AppStoreLeafEkuValidator,
            None,
            Some(&|path| {
                // webpki can otherwise build a direct leaf-to-root path and ignore the supplied intermediate.
                if path.intermediate_certificates().count() == 1 {
                    Ok(())
                } else {
                    Err(webpki::Error::UnknownIssuer)
                }
            }),
        )
        .map_err(|_| AppStoreError::InvalidCertificateChain)?;
    Ok(key)
}

fn decode_certificate(encoded: &str) -> Result<Vec<u8>, AppStoreError> {
    if encoded.is_empty() || encoded.len() > MAX_CERTIFICATE_BASE64_BYTES {
        return Err(AppStoreError::InvalidCertificateList);
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| AppStoreError::InvalidCertificateList)?;
    if bytes.len() > MAX_CERTIFICATE_BYTES {
        return Err(AppStoreError::InvalidCertificateList);
    }
    Ok(bytes)
}

fn parse_v3(der: &[u8]) -> Result<X509Certificate<'_>, AppStoreError> {
    match parse_x509_certificate(der) {
        Ok(([], cert)) if cert.version() == X509Version::V3 => Ok(cert),
        _ => Err(AppStoreError::InvalidCertificateProfile),
    }
}

fn check_profiles(
    leaf: &X509Certificate<'_>,
    intermediate: &X509Certificate<'_>,
) -> Result<(), AppStoreError> {
    let invalid = |_| AppStoreError::InvalidCertificateProfile;
    let leaf_marker = leaf.get_extension_unique(&APPLE_LEAF_MARKER).map_err(invalid)?;
    let intermediate_marker = intermediate
        .get_extension_unique(&APPLE_INTERMEDIATE_MARKER)
        .map_err(invalid)?;
    let leaf_ca = leaf
        .basic_constraints()
        .map_err(invalid)?
        .is_some_and(|ext| ext.value.ca);
    let intermediate_ca = intermediate
        .basic_constraints()
        .map_err(invalid)?
        .is_some_and(|ext| ext.value.ca);
    let leaf_invalid_ku = leaf
        .key_usage()
        .map_err(invalid)?
        .is_some_and(|ext| !ext.value.digital_signature());
    let intermediate_invalid_ku = intermediate
        .key_usage()
        .map_err(invalid)?
        .is_some_and(|ext| !ext.value.key_cert_sign());
    if leaf_marker.is_none()
        || intermediate_marker.is_none()
        || leaf_ca
        || !intermediate_ca
        || leaf_invalid_ku
        || intermediate_invalid_ku
    {
        return Err(AppStoreError::InvalidCertificateProfile);
    }
    Ok(())
}

fn leaf_public_key(leaf: &X509Certificate<'_>) -> Result<[u8; 65], AppStoreError> {
    let spki = leaf.public_key();
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok());
    if spki.algorithm.algorithm != EC_PUBLIC_KEY
        || curve != Some(P256)
        || spki.subject_public_key.unused_bits != 0
    {
        return Err(AppStoreError::InvalidCertificateProfile);
    }
    let key: [u8; 65] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| AppStoreError::InvalidCertificateProfile)?;
    if key[0] != 4 {
        return Err(AppStoreError::InvalidCertificateProfile);
    }
    Ok(key)
}

struct AppStoreLeafEkuValidator;

impl ExtendedKeyUsageValidator for AppStoreLeafEkuValidator {
    fn validate(&self, purposes: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        // webpki passes an empty iterator for absent EKU and rejects an empty EKU extension itself.
        // This validator also applies to intermediates, so their EKU constraints are inherited.
        let mut present = Vec::new();
        let mut code_signing = false;
        for purpose in purposes {
            let purpose = purpose?;
            code_signing |= purpose == KeyPurposeId::new(CODE_SIGNING);
            present.push(purpose.to_decoded_oid());
        }
        if code_signing || present.is_empty() {
            Ok(())
        } else {
            Err(webpki::Error::RequiredEkuNotFoundContext(
                webpki::RequiredEkuNotFoundContext {
                    required: KeyUsage::required_if_present(CODE_SIGNING),
                    present,
                },
            ))
        }
    }
}
