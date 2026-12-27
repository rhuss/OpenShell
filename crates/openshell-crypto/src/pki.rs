// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Backend-owned keys with rcgen used for certificate encoding and policy.

mod issuer;
pub use issuer::issuer_from_der;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use x509_parser::certificate::X509Certificate;

use crate::CryptoError;

/// Backend-owned signing key.
///
/// Signatures use the declared rcgen algorithm's
/// encoding (DER ECDSA or raw Ed25519/RSA). Retain provider resources for the
/// full key lifetime; failed operations must never fall back to another backend.
pub trait SigningKey: Send + Sync {
    /// Certificate signing algorithm.
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm;
    /// Algorithm-specific public key bytes expected by rcgen remote keys.
    fn public_key_raw(&self) -> &[u8];
    /// Sign an unhashed message.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error>;
    /// Export PKCS#8 DER, or return an error for non-exportable keys.
    fn export_pkcs8_der(&self) -> Result<Vec<u8>, rcgen::Error>;
}

/// Owns a backend key and implements rcgen's signing contract directly.
/// Private key export remains a separate, fallible backend operation.
pub struct KeyPair {
    backend: Arc<dyn SigningKey>,
}
impl rcgen::PublicKeyData for KeyPair {
    fn der_bytes(&self) -> &[u8] {
        self.backend.public_key_raw()
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.backend.algorithm()
    }
}
impl rcgen::SigningKey for KeyPair {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.backend.sign(message)
    }
}

impl KeyPair {
    /// Wrap an independently implemented key without selecting crypto.
    pub fn new(key: Box<dyn SigningKey>) -> Result<Self, rcgen::Error> {
        let backend: Arc<dyn SigningKey> = Arc::from(key);
        Ok(Self { backend })
    }
    /// Import PEM through the selected backend.
    pub fn from_pem(pem: &str) -> Result<Self, rcgen::Error> {
        crate::default_context().backend().import_keypair_pem(pem)
    }
    /// Import PKCS#8 DER through the selected backend.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, rcgen::Error> {
        crate::default_context().backend().import_keypair_der(der)
    }
    /// Export the private key in PKCS#8 DER format, if permitted.
    pub fn serialize_der(&self) -> Result<Vec<u8>, rcgen::Error> {
        self.backend.export_pkcs8_der()
    }
    /// Export the private key in PKCS#8 PEM format, if permitted.
    pub fn serialize_pem(&self) -> Result<String, rcgen::Error> {
        let line_ending = if cfg!(target_family = "windows") {
            pem::LineEnding::CRLF
        } else {
            pem::LineEnding::LF
        };
        Ok(pem::encode_config(
            &pem::Pem::new("PRIVATE KEY", self.serialize_der()?),
            pem::EncodeConfig::new().set_line_ending(line_ending),
        ))
    }
    /// Public key in `SubjectPublicKeyInfo` DER format.
    #[must_use]
    pub fn public_key_der(&self) -> Vec<u8> {
        rcgen::PublicKeyData::subject_public_key_info(self)
    }
    /// Raw public key bytes in the certificate's algorithm encoding.
    #[must_use]
    pub fn public_key_raw(&self) -> &[u8] {
        self.backend.public_key_raw()
    }
    /// Public key in `SubjectPublicKeyInfo` PEM format.
    #[must_use]
    pub fn public_key_pem(&self) -> String {
        pem::encode_config(
            &pem::Pem::new("PUBLIC KEY", self.public_key_der()),
            pem::EncodeConfig::new().set_line_ending(if cfg!(target_family = "windows") {
                pem::LineEnding::CRLF
            } else {
                pem::LineEnding::LF
            }),
        )
    }
    /// Signing algorithm.
    #[must_use]
    pub fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.backend.algorithm()
    }
}

/// Generate the existing default P-256 certificate key.
pub fn generate_keypair() -> Result<KeyPair, rcgen::Error> {
    generate_keypair_for(&rcgen::PKCS_ECDSA_P256_SHA256)
}
/// Generate a key through the selected backend.
pub fn generate_keypair_for(
    algorithm: &'static rcgen::SignatureAlgorithm,
) -> Result<KeyPair, rcgen::Error> {
    crate::default_context()
        .backend()
        .generate_keypair(algorithm)
}
/// Generate the existing Ed25519 JWT key.
pub fn generate_jwt_keypair() -> Result<KeyPair, rcgen::Error> {
    generate_keypair_for(&rcgen::PKCS_ED25519)
}
/// Encoded certificate and public issuance parameters, with no private key.
/// Parameters are retained because rcgen 0.14 separates certificates and issuers.
#[derive(Clone, Debug)]
pub struct Certificate {
    inner: rcgen::Certificate,
    params: rcgen::CertificateParams,
}
impl Certificate {
    /// DER certificate bytes.
    #[must_use]
    pub fn der(&self) -> &rustls::pki_types::CertificateDer<'static> {
        self.inner.der()
    }
    /// PEM certificate text.
    #[must_use]
    pub fn pem(&self) -> String {
        self.inner.pem()
    }
    /// Move the public issuer parameters and backend key into an issuer.
    #[must_use]
    pub fn into_issuer(self, key: KeyPair) -> rcgen::Issuer<'static, KeyPair> {
        rcgen::Issuer::new(self.params, key)
    }
}

/// Encode and sign a certificate using its backend-owned key.
pub fn self_signed(
    params: rcgen::CertificateParams,
    key: &KeyPair,
) -> Result<Certificate, rcgen::Error> {
    let params = prepare_params(params, key)?;
    let inner = params.self_signed(key)?;
    Ok(Certificate { inner, params })
}
/// Encode and sign a certificate using the backend-owned issuer key.
pub fn signed_by(
    params: rcgen::CertificateParams,
    key: &impl rcgen::PublicKeyData,
    issuer: &Certificate,
    issuer_key: &KeyPair,
) -> Result<Certificate, rcgen::Error> {
    let params = prepare_params(params, key)?;
    let issuer = rcgen::Issuer::from_params(&issuer.params, issuer_key);
    let inner = params.signed_by(key, &issuer)?;
    Ok(Certificate { inner, params })
}
/// Encode and sign using an issuer loaded from a persisted CA or generated locally.
pub fn signed_by_issuer(
    params: rcgen::CertificateParams,
    key: &KeyPair,
    issuer: &rcgen::Issuer<'_, impl rcgen::SigningKey>,
) -> Result<Certificate, rcgen::Error> {
    let params = prepare_params(params, key)?;
    let inner = params.signed_by(key, issuer)?;
    Ok(Certificate { inner, params })
}

/// A generated certificate and its backend-owned private key.
pub struct CertifiedKey {
    /// Generated self-signed certificate.
    pub cert: Certificate,
    /// Backend-owned key used to sign it.
    pub key_pair: KeyPair,
}
/// Generate a default certificate and key, primarily for local fixtures.
pub fn generate_simple_self_signed(
    names: impl Into<Vec<String>>,
) -> Result<CertifiedKey, rcgen::Error> {
    let key_pair = generate_keypair()?;
    let cert = self_signed(rcgen::CertificateParams::new(names)?, &key_pair)?;
    Ok(CertifiedKey { cert, key_pair })
}

/// Longest lifetime of a dedicated tether client certificate.
pub const MAX_CLIENT_VALIDITY_MS: i64 = 90 * 24 * 60 * 60 * 1000;

/// A verified CSR public key. The associated private key never crosses the facade.
#[derive(Clone, Debug)]
pub struct VerifiedKey {
    public_key: rcgen::PublicKey,
}

impl VerifiedKey {
    /// Public key in `SubjectPublicKeyInfo` DER format.
    #[must_use]
    pub fn public_key_der(&self) -> Vec<u8> {
        rcgen::PublicKeyData::subject_public_key_info(&self.public_key)
    }
}

/// Public certificate material returned to a tether client.
#[derive(Clone, Debug)]
pub struct ClientChain {
    /// Public one-use issuer certificate DER.
    pub issuer_der: Vec<u8>,
    /// Client-only leaf certificate DER.
    pub leaf_der: Vec<u8>,
}

/// Create a proof-of-possession PKCS#10 request with no requested privileges.
pub fn create_request(key: &KeyPair) -> Result<Vec<u8>, CryptoError> {
    let request = rcgen::CertificateParams::default()
        .serialize_request(key)
        .map_err(|_| CryptoError::Operation)?;
    Ok(request.der().as_ref().to_vec())
}

/// Parse and verify a CSR, rejecting requested certificate privileges.
#[cfg(feature = "csr")]
pub fn verify_request(der: &[u8]) -> Result<VerifiedKey, CryptoError> {
    const MAX_REQUEST_BYTES: usize = 65_536;
    if der.is_empty() || der.len() > MAX_REQUEST_BYTES {
        return Err(CryptoError::Certificate);
    }
    let request = rustls::pki_types::CertificateSigningRequestDer::from(der.to_vec());
    let parsed = rcgen::CertificateSigningRequestParams::from_der(&request)
        .map_err(|_| CryptoError::Certificate)?;
    if parsed.params.is_ca != rcgen::IsCa::NoCa
        || !parsed.params.key_usages.is_empty()
        || !parsed.params.extended_key_usages.is_empty()
        || !parsed.params.subject_alt_names.is_empty()
    {
        return Err(CryptoError::Certificate);
    }
    Ok(VerifiedKey {
        public_key: parsed.public_key,
    })
}

/// Issue a client-only certificate from a fresh one-use issuer.
///
/// The validity ends at `expires_at_ms`, capped at [`MAX_CLIENT_VALIDITY_MS`]
/// from now. The issuer private key is dropped when this function returns.
/// Only the public issuer and leaf certificates are exposed to the caller.
pub fn issue_client(
    key: &VerifiedKey,
    subject: &str,
    expires_at_ms: i64,
) -> Result<ClientChain, CryptoError> {
    let operation = |_: rcgen::Error| CryptoError::Operation;
    let now_ms = system_time_ms().ok_or(CryptoError::Operation)?;
    let expires_at_ms = expires_at_ms.min(now_ms.saturating_add(MAX_CLIENT_VALIDITY_MS));
    if expires_at_ms <= now_ms {
        return Err(CryptoError::Operation);
    }
    let not_before = offset_time(now_ms.saturating_sub(300_000)).map_err(operation)?;
    let not_after = offset_time(expires_at_ms).map_err(operation)?;

    let issuer_key = generate_keypair().map_err(operation)?;
    let mut issuer_params = rcgen::CertificateParams::default();
    issuer_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "OpenShell Tether Client Issuer");
    issuer_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    issuer_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    issuer_params.not_before = not_before;
    issuer_params.not_after = not_after;
    let issuer = self_signed(issuer_params, &issuer_key).map_err(operation)?;

    let mut leaf_params = rcgen::CertificateParams::default();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, subject);
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    leaf_params.not_before = not_before;
    leaf_params.not_after = not_after;
    let leaf = signed_by(leaf_params, &key.public_key, &issuer, &issuer_key).map_err(operation)?;

    Ok(ClientChain {
        issuer_der: issuer.der().as_ref().to_vec(),
        leaf_der: leaf.der().as_ref().to_vec(),
    })
}

/// Decode the first certificate block in a PEM bundle.
pub fn certificate_der_from_pem(input: &str) -> Result<Vec<u8>, CryptoError> {
    let certificate = pem::parse(input).map_err(|_| CryptoError::Certificate)?;
    if certificate.tag() != "CERTIFICATE" {
        return Err(CryptoError::Certificate);
    }
    Ok(certificate.into_contents())
}

/// Read the not-after timestamp of a DER certificate.
pub fn certificate_expiry_ms(der: &[u8]) -> Option<i64> {
    parse_certificate(der)
        .ok()?
        .validity()
        .not_after
        .timestamp()
        .checked_mul(1000)
}

/// Compare the certificate's public key with a backend-owned key.
pub fn certificate_matches_key(der: &[u8], key: &KeyPair) -> Result<bool, CryptoError> {
    let certificate = parse_certificate(der)?;
    Ok(certificate.public_key().subject_public_key.data == key.public_key_raw())
}

/// Check the dedicated tether client leaf profile: an end-entity
/// certificate for digital signatures, extended key usage limited to client
/// authentication, and exactly one common name equal to `subject`.
///
/// This checks the certificate's own content only. Callers bind it to a key,
/// issuer, or pinned digest separately.
pub fn check_dedicated_client_leaf(leaf_der: &[u8], subject: &str) -> Result<(), CryptoError> {
    parse_dedicated_client_leaf(leaf_der, subject).map(|_| ())
}

/// Verify a dedicated client leaf for `key`, issued by `issuer_der`, using the
/// configured TLS provider.
pub fn verify_dedicated_client_certificate(
    leaf_der: &[u8],
    issuer_der: &[u8],
    key: &KeyPair,
    subject: &str,
) -> Result<(), CryptoError> {
    use rustls::pki_types::{CertificateDer, UnixTime};
    use rustls::server::WebPkiClientVerifier;

    let leaf = parse_dedicated_client_leaf(leaf_der, subject)?;
    if leaf.public_key().subject_public_key.data != key.public_key_raw() {
        return Err(CryptoError::Certificate);
    }

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(issuer_der))
        .map_err(|_| CryptoError::Certificate)?;
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        crate::tls::configuration_provider(),
    )
    .build()
    .map_err(|_| CryptoError::Operation)?;
    verifier
        .verify_client_cert(&CertificateDer::from(leaf_der), &[], UnixTime::now())
        .map_err(|_| CryptoError::Certificate)?;
    Ok(())
}

/// Compare a one-use secret digest without leaking which byte differed.
#[must_use]
pub fn secret_matches(expected: &[u8; 32], supplied: &[u8]) -> bool {
    if supplied.len() != expected.len() {
        return false;
    }
    let difference = expected
        .iter()
        .zip(supplied)
        .fold(0_u8, |difference, (expected, supplied)| {
            difference | (expected ^ supplied)
        });
    difference == 0
}

fn parse_certificate(der: &[u8]) -> Result<X509Certificate<'_>, CryptoError> {
    let (rest, certificate) =
        x509_parser::parse_x509_certificate(der).map_err(|_| CryptoError::Certificate)?;
    if !rest.is_empty() {
        return Err(CryptoError::Certificate);
    }
    Ok(certificate)
}

fn parse_dedicated_client_leaf<'a>(
    leaf_der: &'a [u8],
    subject: &str,
) -> Result<X509Certificate<'a>, CryptoError> {
    let leaf = parse_certificate(leaf_der)?;
    let usage = leaf.key_usage().map_err(|_| CryptoError::Certificate)?;
    let eku = leaf
        .extended_key_usage()
        .map_err(|_| CryptoError::Certificate)?;
    let single_name = {
        let mut names = leaf.subject().iter_common_name();
        let first = names.next().and_then(|name| name.as_str().ok());
        (first, names.next().is_none())
    };
    if leaf.is_ca()
        || !usage
            .is_some_and(|usage| usage.value.digital_signature() && !usage.value.key_cert_sign())
        || !eku.is_some_and(|eku| eku.value.client_auth && !eku.value.server_auth && !eku.value.any)
        || subject.is_empty()
        || single_name != (Some(subject), true)
    {
        return Err(CryptoError::Certificate);
    }
    Ok(leaf)
}

fn system_time_ms() -> Option<i64> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis(),
    )
    .ok()
}

fn offset_time(unix_ms: i64) -> Result<OffsetDateTime, rcgen::Error> {
    OffsetDateTime::from_unix_timestamp(unix_ms.div_euclid(1000)).map_err(|_| rcgen::Error::Time)
}

// Preserve rcgen's default serial and key-ID derivation while routing hashing
// through the selected backend, including builds without rcgen's crypto feature.
fn prepare_params(
    mut params: rcgen::CertificateParams,
    key: &impl rcgen::PublicKeyData,
) -> Result<rcgen::CertificateParams, rcgen::Error> {
    let hash = |bytes: &[u8]| crate::sha256(bytes).map_err(|_| rcgen::Error::RemoteKeyError);
    if params.serial_number.is_none() {
        let digest = hash(key.der_bytes())?;
        let mut serial = digest[..20].to_vec();
        serial[0] &= 0x7f;
        params.serial_number = Some(serial.into());
    }
    // rcgen defaults to SHA-256 with built-in crypto enabled, or an empty
    // pre-specified ID without it. Compare with its default rather than gating
    // on our own backend feature: another dependency may enable rcgen crypto.
    let derive =
        params.key_identifier_method == rcgen::CertificateParams::default().key_identifier_method;
    if !derive
        && !matches!(
            params.key_identifier_method,
            rcgen::KeyIdMethod::PreSpecified(_)
        )
    {
        return Err(rcgen::Error::UnsupportedSignatureAlgorithm);
    }
    if derive {
        params.key_identifier_method =
            rcgen::KeyIdMethod::PreSpecified(hash(&key.subject_public_key_info())?[..20].to_vec());
    }
    Ok(params)
}

#[cfg(all(test, feature = "aws-lc"))]
mod tests {
    use super::*;

    #[cfg(feature = "csr")]
    fn request_with(
        configure: impl FnOnce(&mut rcgen::CertificateParams),
        key: &KeyPair,
    ) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::default();
        configure(&mut params);
        params.serialize_request(key).unwrap().der().to_vec()
    }

    #[cfg(feature = "csr")]
    #[test]
    fn tether_proof_and_usage() {
        let key = generate_keypair().unwrap();
        let request = create_request(&key).unwrap();
        let verified = verify_request(&request).unwrap();
        assert_eq!(verified.public_key_der(), key.public_key_der());

        let mut tampered = request;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(verify_request(&tampered).is_err());

        // A request may carry no certificate privileges of its own.
        let privileged: [fn(&mut rcgen::CertificateParams); 4] = [
            |params| params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained),
            |params| params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign],
            |params| params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth],
            |params| {
                params.subject_alt_names = vec![rcgen::SanType::DnsName(
                    "gateway.example.test".try_into().unwrap(),
                )];
            },
        ];
        for configure in privileged {
            assert_eq!(
                verify_request(&request_with(configure, &key)).unwrap_err(),
                CryptoError::Certificate
            );
        }

        let now_ms: i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .try_into()
            .unwrap();
        let expires_at_ms = now_ms + 86_400_000;
        let chain = issue_client(&verified, "alice@example.test", expires_at_ms).unwrap();
        assert!(
            verify_dedicated_client_certificate(
                &chain.leaf_der,
                &chain.issuer_der,
                &key,
                "alice@example.test",
            )
            .is_ok()
        );
        assert!(check_dedicated_client_leaf(&chain.leaf_der, "alice@example.test").is_ok());
        assert!(
            verify_dedicated_client_certificate(
                &chain.leaf_der,
                &chain.issuer_der,
                &key,
                "someone@example.test",
            )
            .is_err()
        );
        let unrelated = issue_client(&verified, "alice@example.test", expires_at_ms).unwrap();
        assert!(
            verify_dedicated_client_certificate(
                &chain.leaf_der,
                &unrelated.issuer_der,
                &key,
                "alice@example.test",
            )
            .is_err()
        );
        // The leaf must certify the laptop's own key.
        let other = generate_keypair().unwrap();
        assert_eq!(
            verify_dedicated_client_certificate(
                &chain.leaf_der,
                &chain.issuer_der,
                &other,
                "alice@example.test",
            )
            .unwrap_err(),
            CryptoError::Certificate
        );
        assert!(certificate_matches_key(&chain.leaf_der, &key).unwrap());
        assert!(!certificate_matches_key(&chain.leaf_der, &other).unwrap());
        // The issuer is a CA, never a dedicated client leaf.
        assert!(check_dedicated_client_leaf(&chain.issuer_der, "alice@example.test").is_err());
        assert!(check_dedicated_client_leaf(&chain.leaf_der, "").is_err());

        let (_, issuer) = x509_parser::parse_x509_certificate(&chain.issuer_der).unwrap();
        let (_, leaf) = x509_parser::parse_x509_certificate(&chain.leaf_der).unwrap();
        leaf.verify_signature(Some(&issuer.tbs_certificate.subject_pki))
            .unwrap();
        assert!(!leaf.is_ca());
        let usage = leaf.key_usage().unwrap().unwrap();
        assert!(usage.value.digital_signature());
        assert!(!usage.value.key_cert_sign());
        let eku = leaf.extended_key_usage().unwrap().unwrap();
        assert!(eku.value.client_auth);
        assert!(leaf.subject().to_string().contains("alice@example.test"));
        assert_eq!(
            certificate_expiry_ms(&chain.leaf_der),
            Some(expires_at_ms.div_euclid(1000) * 1000)
        );

        assert!(secret_matches(&[7; 32], &[7; 32]));
        let mut wrong_secret = [7; 32];
        wrong_secret[0] = 6;
        assert!(!secret_matches(&[7; 32], &wrong_secret));
        assert!(!secret_matches(&[7; 32], &[7; 31]));
    }

    #[test]
    fn tether_pem_certificate() {
        let chain = generate_simple_self_signed(vec!["example.test".to_string()]).unwrap();
        let der = certificate_der_from_pem(&chain.cert.pem()).unwrap();
        assert_eq!(der, chain.cert.der().as_ref());
        assert_eq!(
            certificate_der_from_pem(&chain.key_pair.serialize_pem().unwrap()).unwrap_err(),
            CryptoError::Certificate
        );
        assert_eq!(
            certificate_der_from_pem("not pem").unwrap_err(),
            CryptoError::Certificate
        );
    }
}
