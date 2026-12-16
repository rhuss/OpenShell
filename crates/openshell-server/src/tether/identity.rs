// SPDX-License-Identifier: Apache-2.0

//! Validate the ordinary mTLS user and gateway server trust used for pairing.

use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use openshell_core::{Config, Error, Result};
use openshell_tether::{Digest, state::GrantRecord};
use rustls::client::danger::ServerCertVerifier as _;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, client::WebPkiServerVerifier};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::auth::identity::{Identity, IdentityProvider};

const MAX_CERTIFICATE_FILE_BYTES: u64 = 1024 * 1024;

/// Effective authorization scope represented by the approved source identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveScope {
    PlatformAdministrator,
    WorkspaceUser,
}

impl EffectiveScope {
    /// The label shown in the approval preview and recorded in audit events.
    pub fn label(self) -> &'static str {
        match self {
            Self::PlatformAdministrator => "platform administrator",
            Self::WorkspaceUser => "workspace user",
        }
    }
}

/// A verified ordinary user and gateway server trust ready for pairing.
#[derive(Debug, Clone)]
pub struct Approval {
    pub identity: Identity,
    pub effective_scope: EffectiveScope,
    pub server_ca_der: Vec<u8>,
    pub evidence_path: PathBuf,
    pub certificate_fingerprint: String,
    pub evidence_key_digest: Digest,
    pub expires_at_ms: i64,
}

/// Verify an ordinary user certificate against the configured client CA.
#[cfg(test)]
pub fn verify_user(config: &Config, evidence: &Path) -> Result<Identity> {
    let chain = load_certificate_file(evidence)?;
    verify_user_chain(config, &chain)
}

fn verify_user_chain(config: &Config, chain: &[CertificateDer<'static>]) -> Result<Identity> {
    let roots = root_store(client_ca_path(config)?)?;
    verify_user_chain_with(chain, roots)
}

fn client_ca_path(config: &Config) -> Result<&Path> {
    require_mtls(config)?;
    let Some(tls) = config.tls.as_ref() else {
        return Err(Error::config("tether approval requires gateway TLS"));
    };
    tls.client_ca_path
        .as_deref()
        .ok_or_else(|| Error::config("tether approval requires a configured TLS client CA"))
}

fn verify_user_chain_with(
    chain: &[CertificateDer<'static>],
    roots: RootCertStore,
) -> Result<Identity> {
    let Some((leaf, intermediates)) = split_chain(chain) else {
        return Err(Error::config(
            "tether user evidence contains no leaf certificate",
        ));
    };
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        openshell_crypto::tls::configuration_provider(),
    )
    .build()
    .map_err(|error| Error::config(format!("invalid tether client trust: {error}")))?;
    verifier
        .verify_client_cert(&leaf, intermediates, UnixTime::now())
        .map_err(|error| Error::config(format!("tether user certificate is invalid: {error}")))?;

    let certificate = parse_certificate(&leaf)?;
    reject_non_user_certificate(&certificate)?;
    let identity = identity_from_certificate(&certificate)?;
    reject_reserved_roles(&identity)?;
    Ok(identity)
}

/// Verify the selected user and the gateway's loopback server identity.
pub fn approval(config: &Config, user_cert: &Path, server_ca: &Path) -> Result<Approval> {
    let user_chain = load_certificate_file(user_cert)?;
    let identity = verify_user_chain(config, &user_chain)?;
    // The laptop profile trusts only the first certificate, so approval
    // verifies the gateway with that certificate alone.
    let server_ca_chain = load_certificate_file(server_ca)?;
    let Some(server_ca_certificate) = server_ca_chain.first() else {
        return Err(Error::config("tether server CA contains no certificate"));
    };
    verify_server_identity(config, server_ca_certificate.clone())?;

    let leaf = user_chain
        .first()
        .ok_or_else(|| Error::config("tether user evidence contains no certificate"))?;
    let parsed = parse_certificate(leaf)?;
    let digest = openshell_crypto::sha256(leaf.as_ref())
        .map_err(|_| Error::config("failed to fingerprint tether user certificate"))?;
    let fingerprint = hex::encode(digest);
    let expires_at_ms = parsed
        .validity()
        .not_after
        .timestamp()
        .checked_mul(1000)
        .ok_or_else(|| Error::config("tether user certificate expiry is invalid"))?;
    let effective_scope = effective_scope(config, &identity);

    Ok(Approval {
        identity,
        effective_scope,
        server_ca_der: server_ca_certificate.as_ref().to_vec(),
        evidence_path: user_cert.to_path_buf(),
        certificate_fingerprint: fingerprint,
        evidence_key_digest: evidence_key_digest(&parsed)?,
        expires_at_ms,
    })
}

/// Reads of approved-user evidence that exists but cannot be parsed, as while
/// another process rewrites it in place.
const EVIDENCE_READ_ATTEMPTS: u32 = 3;
const EVIDENCE_READ_RETRY: Duration = Duration::from_millis(100);

/// Why the approved user's current evidence was not accepted.
#[derive(Debug)]
enum EvidenceError {
    /// A certificate file exists but its contents could not be read or
    /// parsed. A concurrent in-place rewrite looks like this.
    Unreadable(Error),
    /// The evidence is missing, expired, or no longer verifies.
    Rejected(Error),
}

impl EvidenceError {
    fn into_inner(self) -> Error {
        match self {
            Self::Unreadable(error) | Self::Rejected(error) => error,
        }
    }
}

impl From<Error> for EvidenceError {
    fn from(error: Error) -> Self {
        Self::Rejected(error)
    }
}

/// Revalidate the approved user and derive their roles from current evidence.
///
/// Missing or failing evidence is rejected at once. Evidence that exists but
/// cannot be parsed is read again a few times first, so an in-place renewal
/// does not end the pairing's streams. This blocks; call it off the async
/// workers.
pub fn current_user(config: &Config, grant: &GrantRecord) -> Result<Identity> {
    let mut attempt = 1;
    loop {
        match check_current_user(config, grant) {
            Err(EvidenceError::Unreadable(_)) if attempt < EVIDENCE_READ_ATTEMPTS => {
                attempt += 1;
                std::thread::sleep(EVIDENCE_READ_RETRY);
            }
            result => return result.map_err(EvidenceError::into_inner),
        }
    }
}

fn check_current_user(
    config: &Config,
    grant: &GrantRecord,
) -> std::result::Result<Identity, EvidenceError> {
    let now = UnixTime::now().as_secs().saturating_mul(1000);
    if u64::try_from(grant.expires_at_ms)
        .ok()
        .is_none_or(|expiry| expiry <= now)
    {
        return Err(Error::config("tether grant has expired").into());
    }
    let chain = read_certificate_file(Path::new(&grant.evidence_path))?;
    let roots = read_root_store(client_ca_path(config)?)?;
    let identity = verify_user_chain_with(&chain, roots)?;
    let leaf = chain
        .first()
        .ok_or_else(|| Error::config("tether user evidence contains no leaf certificate"))?;
    let source_key = evidence_key_digest(&parse_certificate(leaf)?)?;
    if identity.subject != grant.subject || Some(source_key) != grant.evidence_key_digest {
        return Err(Error::config("tether evidence does not match the approved identity").into());
    }
    Ok(identity)
}

fn evidence_key_digest(certificate: &X509Certificate<'_>) -> Result<Digest> {
    openshell_crypto::sha256(certificate.public_key().raw)
        .map_err(|_| Error::config("failed to fingerprint tether user public key"))
}

fn require_mtls(config: &Config) -> Result<()> {
    if config.auth.allow_unauthenticated_users || !config.mtls_auth.enabled {
        return Err(Error::config(
            "tether approval requires ordinary mTLS user authentication",
        ));
    }
    Ok(())
}

fn load_certificate_file(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    read_certificate_file(path).map_err(EvidenceError::into_inner)
}

fn read_certificate_file(
    path: &Path,
) -> std::result::Result<Vec<CertificateDer<'static>>, EvidenceError> {
    let unreadable = EvidenceError::Unreadable;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| {
            Error::config(format!(
                "cannot open certificate {}: {error}",
                path.display()
            ))
        })?;
    let metadata = file.metadata().map_err(|error| {
        unreadable(Error::config(format!(
            "cannot inspect certificate {}: {error}",
            path.display()
        )))
    })?;
    if !metadata.is_file() {
        return Err(Error::config(format!(
            "certificate input {} is not a regular file",
            path.display()
        ))
        .into());
    }
    let mut contents = Vec::new();
    file.take(MAX_CERTIFICATE_FILE_BYTES + 1)
        .read_to_end(&mut contents)
        .map_err(|error| {
            unreadable(Error::config(format!(
                "cannot read certificate {}: {error}",
                path.display()
            )))
        })?;
    if contents.len() as u64 > MAX_CERTIFICATE_FILE_BYTES {
        return Err(Error::config(format!(
            "certificate input {} exceeds 1 MiB",
            path.display()
        ))
        .into());
    }
    let mut certificates = Vec::new();
    for pem in x509_parser::pem::Pem::iter_from_buffer(&contents) {
        let pem = pem.map_err(|error| {
            unreadable(Error::config(format!(
                "invalid PEM in {}: {error}",
                path.display()
            )))
        })?;
        if pem.label != "CERTIFICATE" {
            return Err(Error::config(format!(
                "certificate input {} contains a {} block; public certificate evidence only",
                path.display(),
                pem.label
            ))
            .into());
        }
        certificates.push(CertificateDer::from(pem.contents));
    }
    if certificates.is_empty() {
        return Err(unreadable(Error::config(format!(
            "certificate input {} contains no certificates",
            path.display()
        ))));
    }
    Ok(certificates)
}

fn root_store(path: &Path) -> Result<RootCertStore> {
    read_root_store(path).map_err(EvidenceError::into_inner)
}

fn read_root_store(path: &Path) -> std::result::Result<RootCertStore, EvidenceError> {
    let certificates = read_certificate_file(path)?;
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots
            .add(certificate)
            .map_err(|error| Error::config(format!("invalid tether trust certificate: {error}")))?;
    }
    Ok(roots)
}

fn split_chain<'a>(
    chain: &'a [CertificateDer<'static>],
) -> Option<(CertificateDer<'static>, &'a [CertificateDer<'static>])> {
    let leaf = chain.first()?.clone();
    Some((leaf, &chain[1..]))
}

fn parse_certificate<'a>(certificate: &'a CertificateDer<'a>) -> Result<X509Certificate<'a>> {
    let (_, parsed) = X509Certificate::from_der(certificate.as_ref())
        .map_err(|error| Error::config(format!("invalid tether certificate: {error}")))?;
    Ok(parsed)
}

fn reject_non_user_certificate(certificate: &X509Certificate<'_>) -> Result<()> {
    if certificate.is_ca() {
        return Err(Error::config("tether user certificate must not be a CA"));
    }
    let key_usage = certificate
        .key_usage()
        .map_err(|error| Error::config(format!("invalid tether certificate key usage: {error}")))?;
    if key_usage.is_some_and(|usage| usage.value.key_cert_sign()) {
        return Err(Error::config(
            "tether user certificate must not issue certificates",
        ));
    }
    let extended_usage = certificate
        .extended_key_usage()
        .map_err(|error| Error::config(format!("invalid tether certificate usage: {error}")))?;
    if let Some(usage) = extended_usage
        && (!usage.value.client_auth || usage.value.server_auth || usage.value.any)
    {
        return Err(Error::config(
            "tether user certificate must be client-auth only",
        ));
    }
    Ok(())
}

fn identity_from_certificate(certificate: &X509Certificate<'_>) -> Result<Identity> {
    let subject = certificate.subject();
    let mut common_names = subject.iter_common_name();
    let Some(common_name) = common_names
        .next()
        .and_then(|attribute| attribute.as_str().ok())
        .filter(|value| !value.is_empty() && *value == value.trim())
    else {
        return Err(Error::config("tether user certificate has no common name"));
    };
    if common_names.next().is_some() {
        return Err(Error::config(
            "tether user certificate has an ambiguous common name",
        ));
    }
    let roles = subject
        .iter_organizational_unit()
        .filter_map(|attribute| attribute.as_str().ok().map(str::to_string))
        .collect();
    Ok(Identity {
        subject: common_name.to_string(),
        display_name: Some(common_name.to_string()),
        roles,
        scopes: Vec::new(),
        provider: IdentityProvider::Mtls,
    })
}

fn reject_reserved_roles(identity: &Identity) -> Result<()> {
    if identity.roles.iter().any(|role| role == "operator") {
        return Err(Error::config(
            "operator certificates cannot be tether enrollment users",
        ));
    }
    if identity.roles.iter().any(|role| role == "discovery") {
        return Err(Error::config(
            "discovery certificates cannot be tether enrollment users",
        ));
    }
    Ok(())
}

fn verify_server_identity(config: &Config, server_ca: CertificateDer<'static>) -> Result<()> {
    let Some(tls) = config.tls.as_ref() else {
        return Err(Error::config("tether approval requires gateway TLS"));
    };
    let server_chain = load_certificate_file(&tls.cert_path)?;
    let Some((leaf, intermediates)) = split_chain(&server_chain) else {
        return Err(Error::config("gateway server certificate chain is empty"));
    };
    let mut roots = RootCertStore::empty();
    roots
        .add(server_ca)
        .map_err(|error| Error::config(format!("invalid tether server CA: {error}")))?;
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        openshell_crypto::tls::configuration_provider(),
    )
    .build()
    .map_err(|error| Error::config(format!("invalid tether server trust: {error}")))?;
    let server_name = ServerName::try_from("127.0.0.1")
        .map_err(|_| Error::config("invalid tether loopback server name"))?;
    verifier
        .verify_server_cert(&leaf, intermediates, &server_name, &[], UnixTime::now())
        .map_err(|error| {
            Error::config(format!(
                "gateway loopback identity is invalid: {error}; the first certificate in the server CA file must sign the gateway certificate"
            ))
        })?;
    Ok(())
}

fn effective_scope(config: &Config, identity: &Identity) -> EffectiveScope {
    let admin_role = config
        .oidc
        .as_ref()
        .map_or_else(String::new, |oidc| oidc.admin_role.clone());
    if crate::auth::workspace_authz::is_platform_admin_principal(&identity.roles, &admin_role) {
        EffectiveScope::PlatformAdministrator
    } else {
        EffectiveScope::WorkspaceUser
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use openshell_core::{OidcConfig, TlsConfig};
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose,
    };
    use std::path::PathBuf;

    type KeyPair = openshell_crypto::pki::KeyPair;
    type Certificate = openshell_crypto::pki::Certificate;

    fn create_ca() -> (Certificate, KeyPair) {
        let key = openshell_crypto::pki::generate_keypair().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "test-ca");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let certificate = openshell_crypto::pki::self_signed(params, &key).unwrap();
        (certificate, key)
    }

    fn create_leaf(
        ca: &Certificate,
        ca_key: &KeyPair,
        common_names: &[&str],
        roles: &[&str],
        expired: bool,
    ) -> (Certificate, KeyPair) {
        let key = openshell_crypto::pki::generate_keypair().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        for (index, common_name) in common_names.iter().enumerate() {
            // rcgen keeps one value per attribute type. Spell the CN OID
            // directly to encode a second common name.
            let attribute = if index == 0 {
                DnType::CommonName
            } else {
                DnType::CustomDnType(vec![2, 5, 4, 3])
            };
            params.distinguished_name.push(attribute, *common_name);
        }
        for role in roles {
            params
                .distinguished_name
                .push(DnType::OrganizationalUnitName, *role);
        }
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        if expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        }
        let certificate = openshell_crypto::pki::signed_by(params, &key, ca, ca_key).unwrap();
        (certificate, key)
    }

    fn create_server(ca: &Certificate, ca_key: &KeyPair) -> (Certificate, KeyPair) {
        let key = openshell_crypto::pki::generate_keypair().unwrap();
        let mut params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "127.0.0.1");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let certificate = openshell_crypto::pki::signed_by(params, &key, ca, ca_key).unwrap();
        (certificate, key)
    }

    fn write(path: &Path, contents: &str) -> PathBuf {
        std::fs::write(path, contents).unwrap();
        path.to_path_buf()
    }

    pub(in crate::tether) fn fixture() -> (tempfile::TempDir, Config, PathBuf, PathBuf, String) {
        let (directory, config, user_path, ca_path, ca, _) = fixture_with_ca();
        (directory, config, user_path, ca_path, ca.pem())
    }

    /// The fixture plus the configured client CA and its signing key.
    fn fixture_with_ca() -> (
        tempfile::TempDir,
        Config,
        PathBuf,
        PathBuf,
        Certificate,
        KeyPair,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let (ca, ca_key) = create_ca();
        let (user, _user_key) = create_leaf(&ca, &ca_key, &["alice"], &["openshell-user"], false);
        let (server, server_key) = create_server(&ca, &ca_key);
        let ca_path = write(&directory.path().join("ca.crt"), &ca.pem());
        let user_path = write(&directory.path().join("user.crt"), &user.pem());
        let server_cert_path = write(&directory.path().join("server.crt"), &server.pem());
        let server_key_path = write(
            &directory.path().join("server.key"),
            &server_key.serialize_pem().unwrap(),
        );
        let config = Config::new(Some(TlsConfig {
            cert_path: server_cert_path,
            key_path: server_key_path,
            client_ca_path: Some(ca_path.clone()),
            require_client_auth: true,
            external_cert_path: None,
            external_key_path: None,
            external_server_names: Vec::new(),
        }));
        let mut config = config;
        config.mtls_auth.enabled = true;
        (directory, config, user_path, ca_path, ca, ca_key)
    }

    fn rejection(config: &Config, path: &Path) -> String {
        match verify_user(config, path) {
            Ok(identity) => panic!("{} was accepted as {identity:?}", path.display()),
            Err(error) => error.to_string(),
        }
    }

    #[tokio::test]
    async fn tether_live_membership() {
        use crate::auth::principal::{Principal, UserPrincipal};
        use crate::auth::workspace_authz::{MinWorkspaceRole, authorize_workspace};
        use crate::persistence::ObjectType as _;
        use openshell_core::proto::{ObjectMeta, WorkspaceMember, WorkspaceRole};

        let (_directory, config, user_path, ca_path, _) = fixture();
        let approved = approval(&config, &user_path, &ca_path).unwrap();
        let mut grant = super::super::ingress::tests::grant(
            [42; 32],
            &approved.identity.subject,
            approved.expires_at_ms,
        );
        grant.evidence_path = user_path.to_string_lossy().into_owned();
        grant.evidence_key_digest = Some(approved.evidence_key_digest);
        let store = crate::persistence::test_store().await;

        let check = |admin_role| {
            let pair = [
                verify_user(&config, &user_path).unwrap(),
                current_user(&config, &grant).unwrap(),
            ];
            let store = &store;
            async move {
                let mut decisions = Vec::new();
                for identity in pair {
                    decisions.push(
                        authorize_workspace(
                            store,
                            admin_role,
                            &Principal::User(UserPrincipal { identity }),
                            "default",
                            MinWorkspaceRole::User,
                        )
                        .await
                        .is_ok(),
                    );
                }
                decisions
            }
        };
        assert_eq!(check("").await, [true, true]);
        assert_eq!(check("openshell-admin").await, [false, false]);
        store
            .put_message(&WorkspaceMember {
                metadata: Some(ObjectMeta {
                    id: "alice-membership".into(),
                    name: "alice".into(),
                    workspace: "default".into(),
                    ..Default::default()
                }),
                principal_subject: "alice".into(),
                role: WorkspaceRole::User.into(),
            })
            .await
            .unwrap();
        assert_eq!(check("openshell-admin").await, [true, true]);
        store
            .delete_by_name(WorkspaceMember::object_type(), "default", "alice")
            .await
            .unwrap();
        assert_eq!(check("openshell-admin").await, [false, false]);

        let original = std::fs::read(&user_path).unwrap();
        std::fs::write(&ca_path, create_ca().0.pem()).unwrap();
        assert!(current_user(&config, &grant).is_err());
        let (replacement_ca, replacement_key) = create_ca();
        let (replacement, _) = create_leaf(
            &replacement_ca,
            &replacement_key,
            &["alice"],
            &["openshell-admin"],
            false,
        );
        std::fs::write(&ca_path, replacement_ca.pem()).unwrap();
        std::fs::write(&user_path, replacement.pem()).unwrap();
        assert!(verify_user(&config, &user_path).is_ok());
        assert!(current_user(&config, &grant).is_err());
        std::fs::write(&user_path, original).unwrap();
    }

    #[test]
    fn tether_evidence_rewrite_is_transient() {
        let (_directory, config, user_path, ca_path, _) = fixture();
        let approved = approval(&config, &user_path, &ca_path).unwrap();
        let mut grant = super::super::ingress::tests::grant(
            [42; 32],
            &approved.identity.subject,
            approved.expires_at_ms,
        );
        grant.evidence_path = user_path.to_string_lossy().into_owned();
        grant.evidence_key_digest = Some(approved.evidence_key_digest);
        let original = std::fs::read(&user_path).unwrap();

        // A file caught mid-rewrite is unreadable; a missing one is rejected.
        std::fs::write(&user_path, &original[..original.len() / 2]).unwrap();
        assert!(matches!(
            check_current_user(&config, &grant),
            Err(EvidenceError::Unreadable(_))
        ));
        std::fs::write(&user_path, b"").unwrap();
        assert!(matches!(
            check_current_user(&config, &grant),
            Err(EvidenceError::Unreadable(_))
        ));
        std::fs::remove_file(&user_path).unwrap();
        assert!(matches!(
            check_current_user(&config, &grant),
            Err(EvidenceError::Rejected(_))
        ));

        // A rewrite that completes within the retry window keeps the user.
        std::fs::write(&user_path, b"").unwrap();
        let rewrite = std::thread::spawn(move || {
            std::thread::sleep(EVIDENCE_READ_RETRY / 2);
            std::fs::write(user_path, original).unwrap();
        });
        assert_eq!(current_user(&config, &grant).unwrap().subject, "alice");
        rewrite.join().unwrap();
    }

    #[test]
    fn tether_approval_identity() {
        let (directory, mut config, user_path, server_ca, ca, ca_key) = fixture_with_ca();
        let ca_pem = ca.pem();

        let identity = verify_user(&config, &user_path).unwrap();
        assert_eq!(identity.subject, "alice");
        assert_eq!(identity.roles, vec!["openshell-user".to_string()]);
        assert_eq!(identity.provider, IdentityProvider::Mtls);

        let approved = approval(&config, &user_path, &server_ca).unwrap();
        assert_eq!(approved.identity.subject, "alice");
        assert_eq!(
            approved.effective_scope,
            EffectiveScope::PlatformAdministrator
        );
        assert_eq!(approved.evidence_path, user_path);
        assert!(!approved.certificate_fingerprint.is_empty());
        assert!(approved.expires_at_ms > 0);
        assert!(!approved.server_ca_der.is_empty());

        // OIDC-only and edge/unauthenticated modes cannot select an mTLS user.
        config.oidc = Some(OidcConfig {
            issuer: "https://issuer.example.com".into(),
            ca_bundle: None,
            dangerously_allow_insecure_http: false,
            jwks_allowed_origins: Vec::new(),
            audience: "openshell".into(),
            jwks_ttl_secs: 3600,
            roles_claim: "realm_access.roles".into(),
            admin_role: "openshell-admin".into(),
            user_role: "openshell-user".into(),
            scopes_claim: String::new(),
        });
        config.mtls_auth.enabled = false;
        assert!(verify_user(&config, &user_path).is_err());
        config.mtls_auth.enabled = true;
        config.auth.allow_unauthenticated_users = true;
        assert!(verify_user(&config, &user_path).is_err());
        config.auth.allow_unauthenticated_users = false;

        // A configured admin role changes the displayed effective scope.
        let scoped_approval = approval(&config, &user_path, &server_ca).unwrap();
        assert_eq!(
            scoped_approval.effective_scope,
            EffectiveScope::WorkspaceUser
        );

        // Operator, discovery, private-key, CA, ambiguous, expired, untrusted,
        // and wrong-server-CA inputs are all rejected. Leaves come from the
        // configured client CA, so each one passes chain verification and
        // fails at the check it names.
        let (operator, _) = create_leaf(&ca, &ca_key, &["operator"], &["operator"], false);
        let operator_path = write(&directory.path().join("operator.crt"), &operator.pem());
        assert!(
            rejection(&config, &operator_path)
                .contains("operator certificates cannot be tether enrollment users")
        );

        let (discovery, _) = create_leaf(&ca, &ca_key, &["reader"], &["discovery"], false);
        let discovery_path = write(&directory.path().join("discovery.crt"), &discovery.pem());
        assert!(
            rejection(&config, &discovery_path)
                .contains("discovery certificates cannot be tether enrollment users")
        );

        let user_pem = std::fs::read_to_string(&user_path).unwrap();
        let private_key_input = format!(
            "{}\n{}",
            user_pem,
            openshell_crypto::pki::generate_keypair()
                .unwrap()
                .serialize_pem()
                .unwrap()
        );
        let private_key_path = write(
            &directory.path().join("private-input.crt"),
            &private_key_input,
        );
        assert!(rejection(&config, &private_key_path).contains("public certificate evidence only"));

        let ca_path = write(&directory.path().join("ca-evidence.crt"), &ca_pem);
        assert!(verify_user(&config, &ca_path).is_err());

        let (ambiguous, _) = create_leaf(&ca, &ca_key, &["alice", "bob"], &[], false);
        let ambiguous_path = write(&directory.path().join("ambiguous.crt"), &ambiguous.pem());
        assert!(rejection(&config, &ambiguous_path).contains("ambiguous common name"));

        let (expired, _) = create_leaf(&ca, &ca_key, &["expired"], &[], true);
        let expired_path = write(&directory.path().join("expired.crt"), &expired.pem());
        let expired_error = rejection(&config, &expired_path);
        assert!(
            expired_error.contains("tether user certificate is invalid")
                && expired_error.to_ascii_lowercase().contains("expired"),
            "{expired_error}"
        );

        let (other_ca, other_ca_key) = create_ca();
        let (untrusted, _) = create_leaf(&other_ca, &other_ca_key, &["untrusted"], &[], false);
        let untrusted_path = write(&directory.path().join("untrusted.crt"), &untrusted.pem());
        assert!(rejection(&config, &untrusted_path).contains("tether user certificate is invalid"));

        let other_ca_path = write(&directory.path().join("other-ca.crt"), &other_ca.pem());
        assert!(approval(&config, &user_path, &other_ca_path).is_err());

        // Only the first certificate of a CA bundle reaches the laptop, so it
        // alone must verify the gateway.
        let server_ca_pem = std::fs::read_to_string(&server_ca).unwrap();
        let trailing = write(
            &directory.path().join("trailing-ca.crt"),
            &format!("{}\n{server_ca_pem}", other_ca.pem()),
        );
        let error = approval(&config, &user_path, &trailing)
            .unwrap_err()
            .to_string();
        assert!(error.contains("first certificate"), "{error}");
        let leading = write(
            &directory.path().join("leading-ca.crt"),
            &format!("{server_ca_pem}\n{}", other_ca.pem()),
        );
        assert_eq!(
            approval(&config, &user_path, &leading)
                .unwrap()
                .server_ca_der,
            approved.server_ca_der
        );
    }
}
