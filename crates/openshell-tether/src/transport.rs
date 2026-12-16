// SPDX-License-Identifier: Apache-2.0

//! Authenticated transport identities and deadline-bounded TLS channels.

use openshell_core::net::{connect_tcp_nodelay_best_effort, set_tcp_nodelay_best_effort};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{RootCertStore, client::Resumption, server::WebPkiClientVerifier};
use std::time::Duration;
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use thiserror::Error;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::{
    TlsAcceptor, TlsConnector, client::TlsStream as ClientTlsStream,
    server::TlsStream as ServerTlsStream,
};

use crate::wire::Phase;

pub const CANDIDATE_BUDGET: Duration = Duration::from_secs(10);
const LAPTOP_SERVER_NAME: &str = "laptop.tether.invalid";

type Result<T, E = TransportError> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("tether candidate deadline exceeded")]
    Deadline,
    #[error("tether destination DNS lookup failed")]
    Dns,
    #[error("tether TCP connection failed")]
    Connect,
    #[error("tether TLS handshake failed")]
    Tls,
    #[error("tether peer verification failed")]
    Verification,
    #[error("tether transport certificate expired")]
    Expired,
    #[error("tether transport protocol is invalid")]
    Protocol,
    #[error("tether identity generation failed")]
    Identity,
    #[error("tether crypto operation failed")]
    Crypto,
}

impl TransportError {
    pub fn failure(&self) -> crate::FailureKind {
        use crate::FailureKind;
        match self {
            Self::Deadline => FailureKind::Timeout,
            Self::Dns => FailureKind::Dns,
            Self::Connect => FailureKind::Connect,
            Self::Tls => FailureKind::Tls,
            Self::Verification => FailureKind::PeerVerification,
            Self::Expired => FailureKind::Expired,
            Self::Protocol => FailureKind::Protocol,
            Self::Identity | Self::Crypto => FailureKind::Internal,
        }
    }
}

fn classify_handshake(error: std::io::Error) -> TransportError {
    use rustls::{AlertDescription, CertificateError, Error};
    match error
        .get_ref()
        .and_then(|error| error.downcast_ref::<Error>())
    {
        Some(
            Error::InvalidCertificate(
                CertificateError::Expired | CertificateError::ExpiredContext { .. },
            )
            | Error::AlertReceived(AlertDescription::CertificateExpired),
        ) => TransportError::Expired,
        Some(
            Error::InvalidCertificate(_)
            | Error::NoCertificatesPresented
            | Error::AlertReceived(
                AlertDescription::BadCertificate
                | AlertDescription::UnknownCA
                | AlertDescription::CertificateRequired
                | AlertDescription::CertificateUnknown,
            ),
        ) => TransportError::Verification,
        Some(
            Error::NoApplicationProtocol
            | Error::PeerIncompatible(_)
            | Error::AlertReceived(
                AlertDescription::NoApplicationProtocol | AlertDescription::ProtocolVersion,
            ),
        ) => TransportError::Protocol,
        _ => TransportError::Tls,
    }
}

#[derive(Clone)]
pub struct TransportIdentity {
    ca_der: Vec<u8>,
    certificate_der: Vec<u8>,
    leaf_digest: [u8; 32],
    private_key_pkcs8: Vec<u8>,
}

impl TransportIdentity {
    pub fn generate(side: crate::wire::Side) -> Result<Self> {
        let now = OffsetDateTime::now_utc();
        generate_with_validity(
            side,
            now - time::Duration::minutes(5),
            now + time::Duration::days(1),
        )
    }

    /// Rebuild a persisted transport leaf without its private CA material.
    pub fn from_parts(certificate_der: Vec<u8>, private_key_pkcs8: Vec<u8>) -> Result<Self> {
        let leaf_digest =
            openshell_crypto::sha256(&certificate_der).map_err(|_| TransportError::Crypto)?;
        Ok(Self {
            ca_der: Vec::new(),
            certificate_der,
            leaf_digest,
            private_key_pkcs8,
        })
    }

    #[must_use]
    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }

    #[must_use]
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    /// Private transport key in PKCS#8 DER format.
    #[must_use]
    pub fn private_key_pkcs8(&self) -> Vec<u8> {
        self.private_key_pkcs8.clone()
    }

    #[must_use]
    pub fn leaf_digest(&self) -> [u8; 32] {
        self.leaf_digest
    }
}

pub struct PeerTrust {
    ca_der: Vec<u8>,
    leaf_digest: [u8; 32],
    server_name: Option<String>,
}

impl PeerTrust {
    pub fn new(
        ca_der: impl Into<Vec<u8>>,
        leaf_digest: [u8; 32],
        server_name: Option<&str>,
    ) -> Self {
        Self {
            ca_der: ca_der.into(),
            leaf_digest,
            server_name: server_name.map(str::to_string),
        }
    }
}

pub struct Channel {
    stream: TlsStream,
    peer_leaf_digest: Option<[u8; 32]>,
}

impl Channel {
    #[must_use]
    pub fn peer_leaf_digest(&self) -> Option<[u8; 32]> {
        self.peer_leaf_digest
    }
}

enum TlsStream {
    Client(ClientTlsStream<TcpStream>),
    Server(ServerTlsStream<TcpStream>),
}

struct VerifiedChannel {
    stream: TlsStream,
    peer_leaf_digest: Option<[u8; 32]>,
}

impl Channel {
    fn new(verified: VerifiedChannel) -> Self {
        Self {
            stream: verified.stream,
            peer_leaf_digest: verified.peer_leaf_digest,
        }
    }
}

impl AsyncRead for Channel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut().stream {
            TlsStream::Client(ref mut stream) => AsyncRead::poll_read(Pin::new(stream), cx, buf),
            TlsStream::Server(ref mut stream) => AsyncRead::poll_read(Pin::new(stream), cx, buf),
        }
    }
}

impl AsyncWrite for Channel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut().stream {
            TlsStream::Client(ref mut stream) => AsyncWrite::poll_write(Pin::new(stream), cx, buf),
            TlsStream::Server(ref mut stream) => AsyncWrite::poll_write(Pin::new(stream), cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut().stream {
            TlsStream::Client(ref mut stream) => AsyncWrite::poll_flush(Pin::new(stream), cx),
            TlsStream::Server(ref mut stream) => AsyncWrite::poll_flush(Pin::new(stream), cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut().stream {
            TlsStream::Client(ref mut stream) => AsyncWrite::poll_shutdown(Pin::new(stream), cx),
            TlsStream::Server(ref mut stream) => AsyncWrite::poll_shutdown(Pin::new(stream), cx),
        }
    }
}

#[must_use]
pub fn candidate_deadline(start: tokio::time::Instant) -> tokio::time::Instant {
    start + CANDIDATE_BUDGET
}

pub async fn dial(
    address: &str,
    trust: &PeerTrust,
    identity: &TransportIdentity,
    phase: Phase,
    deadline: tokio::time::Instant,
) -> Result<Channel> {
    let protocol = alpn(phase)?;
    let config = client_config(trust, identity, protocol)?;
    let server_name = trust.server_name.clone().ok_or(TransportError::Protocol)?;
    let server_name =
        ServerName::try_from(server_name).map_err(|_| TransportError::Verification)?;
    let connector = TlsConnector::from(Arc::new(config));
    let handshake = async {
        let addresses = tokio::net::lookup_host(address)
            .await
            .map_err(|_| TransportError::Dns)?
            .collect::<Vec<_>>();
        if addresses.is_empty() {
            return Err(TransportError::Dns);
        }
        let tcp = connect_tcp_nodelay_best_effort(addresses.as_slice())
            .await
            .map_err(|_| TransportError::Connect)?;
        let stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(classify_handshake)?;
        let peer_leaf_digest = verify_stream(stream.get_ref().1, trust, protocol, phase)?;
        Ok::<_, TransportError>(VerifiedChannel {
            stream: TlsStream::Client(stream),
            peer_leaf_digest,
        })
    };
    match tokio::time::timeout_at(deadline, handshake).await {
        Ok(Ok(verified)) => Ok(Channel::new(verified)),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(TransportError::Deadline),
    }
}

pub async fn accept(
    socket: TcpStream,
    trust: &PeerTrust,
    identity: &TransportIdentity,
    phase: Phase,
    deadline: tokio::time::Instant,
) -> Result<Channel> {
    let protocol = alpn(phase)?;
    let config = server_config(trust, identity, protocol, phase)?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    set_tcp_nodelay_best_effort(&socket);
    let handshake = async {
        let stream = acceptor.accept(socket).await.map_err(classify_handshake)?;
        let peer_leaf_digest = verify_stream(stream.get_ref().1, trust, protocol, phase)?;
        Ok::<_, TransportError>(VerifiedChannel {
            stream: TlsStream::Server(stream),
            peer_leaf_digest,
        })
    };
    match tokio::time::timeout_at(deadline, handshake).await {
        Ok(Ok(verified)) => Ok(Channel::new(verified)),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(TransportError::Deadline),
    }
}

/// Validate saved listener trust and the transport certificate/key pair before binding.
pub fn validate_listener(trust: &PeerTrust, identity: &TransportIdentity) -> Result<()> {
    let phase = Phase::Active;
    server_config(trust, identity, alpn(phase)?, phase)?;
    Ok(())
}

fn generate_with_validity(
    side: crate::wire::Side,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
) -> Result<TransportIdentity> {
    let ca_key = openshell_crypto::pki::generate_keypair().map_err(|_| TransportError::Identity)?;
    let mut ca_params =
        rcgen::CertificateParams::new(Vec::new()).map_err(|_| TransportError::Identity)?;
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, ca_name(side));
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    ca_params.not_before = not_before - time::Duration::days(1);
    ca_params.not_after = not_after + time::Duration::days(3650);
    let ca = openshell_crypto::pki::self_signed(ca_params, &ca_key)
        .map_err(|_| TransportError::Identity)?;

    let key = openshell_crypto::pki::generate_keypair().map_err(|_| TransportError::Identity)?;
    let mut leaf_params = rcgen::CertificateParams::new(vec![leaf_name(side).to_string()])
        .map_err(|_| TransportError::Identity)?;
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, leaf_name(side));
    leaf_params.not_before = not_before;
    leaf_params.not_after = not_after;
    leaf_params.extended_key_usages = vec![if side == crate::wire::Side::Laptop {
        rcgen::ExtendedKeyUsagePurpose::ServerAuth
    } else {
        rcgen::ExtendedKeyUsagePurpose::ClientAuth
    }];
    let leaf = openshell_crypto::pki::signed_by(leaf_params, &key, &ca, &ca_key)
        .map_err(|_| TransportError::Identity)?;
    let leaf_digest =
        openshell_crypto::sha256(leaf.der().as_ref()).map_err(|_| TransportError::Crypto)?;
    let private_key_pkcs8 = key.serialize_der().map_err(|_| TransportError::Identity)?;

    Ok(TransportIdentity {
        ca_der: ca.der().as_ref().to_vec(),
        certificate_der: leaf.der().as_ref().to_vec(),
        leaf_digest,
        private_key_pkcs8,
    })
}

fn ca_name(side: crate::wire::Side) -> String {
    format!("OpenShell Tether {side:?} Transport CA")
}

fn leaf_name(side: crate::wire::Side) -> &'static str {
    match side {
        crate::wire::Side::Laptop => LAPTOP_SERVER_NAME,
        crate::wire::Side::Gateway => "gateway.tether.invalid",
    }
}

fn alpn(phase: Phase) -> Result<&'static [u8]> {
    match phase {
        Phase::Inviting => Ok(b"openshell-tether-claim/1"),
        Phase::Claimed | Phase::Issued | Phase::Prepared | Phase::Committed | Phase::Published => {
            Ok(b"openshell-tether-resume/1")
        }
        Phase::Active => Ok(b"openshell-tether/1"),
        _ => Err(TransportError::Protocol),
    }
}

fn client_config(
    trust: &PeerTrust,
    identity: &TransportIdentity,
    protocol: &[u8],
) -> Result<rustls::ClientConfig> {
    let roots = root_store(trust)?;
    let key = PrivateKeyDer::try_from(identity.private_key_pkcs8.clone())
        .map_err(|_| TransportError::Identity)?;
    let mut config = openshell_crypto::tls::try_client_builder()
        .map_err(|_| TransportError::Tls)?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(identity.certificate_der.clone())],
            key,
        )
        .map_err(|_| TransportError::Tls)?;
    config.alpn_protocols = vec![protocol.to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

fn server_config(
    trust: &PeerTrust,
    identity: &TransportIdentity,
    protocol: &[u8],
    phase: Phase,
) -> Result<rustls::ServerConfig> {
    let key = PrivateKeyDer::try_from(identity.private_key_pkcs8.clone())
        .map_err(|_| TransportError::Identity)?;
    let builder = openshell_crypto::tls::try_server_builder().map_err(|_| TransportError::Tls)?;
    let builder = if phase == Phase::Inviting {
        builder.with_no_client_auth()
    } else {
        let roots = root_store(trust)?;
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            openshell_crypto::tls::configuration_provider(),
        )
        .build()
        .map_err(|_| TransportError::Tls)?;
        builder.with_client_cert_verifier(verifier)
    };
    let mut config = builder
        .with_single_cert(
            vec![CertificateDer::from(identity.certificate_der.clone())],
            key,
        )
        .map_err(|_| TransportError::Tls)?;
    config.alpn_protocols = vec![protocol.to_vec()];
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(config)
}

fn root_store(trust: &PeerTrust) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(trust.ca_der.clone()))
        .map_err(|_| TransportError::Verification)?;
    Ok(roots)
}

fn verify_stream(
    connection: &impl PeerConnection,
    trust: &PeerTrust,
    protocol: &[u8],
    phase: Phase,
) -> Result<Option<[u8; 32]>> {
    if phase == Phase::Inviting {
        return Ok(None);
    }
    let certificates = connection
        .tether_peer_certificates()
        .ok_or(TransportError::Verification)?;
    let leaf = certificates.first().ok_or(TransportError::Verification)?;
    let digest = openshell_crypto::sha256(leaf.as_ref()).map_err(|_| TransportError::Crypto)?;
    if digest != trust.leaf_digest || connection.tether_alpn_protocol() != Some(protocol) {
        return Err(TransportError::Verification);
    }
    Ok(Some(digest))
}

trait PeerConnection {
    fn tether_peer_certificates(&self) -> Option<&[CertificateDer<'static>]>;
    fn tether_alpn_protocol(&self) -> Option<&[u8]>;
}

impl PeerConnection for rustls::ClientConnection {
    fn tether_peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        self.peer_certificates()
    }
    fn tether_alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_protocol()
    }
}

impl PeerConnection for rustls::ServerConnection {
    fn tether_peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        self.peer_certificates()
    }
    fn tether_alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_protocol()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Side;

    fn trust(identity: &TransportIdentity, name: Option<&str>) -> PeerTrust {
        PeerTrust::new(identity.ca_der().to_vec(), identity.leaf_digest(), name)
    }

    async fn spawn_server(
        server_identity: TransportIdentity,
        client_trust: PeerTrust,
        phase: Phase,
    ) -> (String, tokio::task::JoinHandle<Result<Channel>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            accept(
                socket,
                &client_trust,
                &server_identity,
                phase,
                candidate_deadline(tokio::time::Instant::now()),
            )
            .await
        });
        (address, server)
    }

    async fn assert_rejected(
        server_identity: TransportIdentity,
        server_client_trust: PeerTrust,
        client_trust: PeerTrust,
        client_identity: TransportIdentity,
        client_phase: Phase,
    ) {
        let (address, server) =
            spawn_server(server_identity, server_client_trust, Phase::Active).await;
        let result = dial(
            &address,
            &client_trust,
            &client_identity,
            client_phase,
            candidate_deadline(tokio::time::Instant::now()),
        )
        .await;
        assert!(result.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn tether_peer_binding() {
        let laptop = TransportIdentity::generate(Side::Laptop).unwrap();
        let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
        let laptop_digest = laptop.leaf_digest();
        let gateway_digest = gateway.leaf_digest();
        assert_ne!(laptop.ca_der(), gateway.ca_der());
        assert_ne!(laptop_digest, gateway_digest);

        let (address, server) =
            spawn_server(laptop.clone(), trust(&gateway, None), Phase::Active).await;
        let start = tokio::time::Instant::now();
        let client = dial(
            &address,
            &trust(&laptop, Some(LAPTOP_SERVER_NAME)),
            &gateway,
            Phase::Active,
            candidate_deadline(start),
        )
        .await
        .unwrap();
        let server = server.await.unwrap().unwrap();
        assert_eq!(client.peer_leaf_digest(), Some(laptop_digest));
        assert_eq!(server.peer_leaf_digest(), Some(gateway_digest));

        // Exact leaf pin.
        let mut wrong_leaf = laptop_digest;
        wrong_leaf[0] ^= 1;
        assert_rejected(
            laptop.clone(),
            trust(&gateway, None),
            PeerTrust::new(
                laptop.ca_der().to_vec(),
                wrong_leaf,
                Some(LAPTOP_SERVER_NAME),
            ),
            gateway.clone(),
            Phase::Active,
        )
        .await;

        // Wrong trust anchor.
        let other_laptop = TransportIdentity::generate(Side::Laptop).unwrap();
        assert_rejected(
            laptop.clone(),
            trust(&gateway, None),
            PeerTrust::new(
                other_laptop.ca_der().to_vec(),
                laptop_digest,
                Some(LAPTOP_SERVER_NAME),
            ),
            gateway.clone(),
            Phase::Active,
        )
        .await;

        // Wrong pinned DNS name.
        assert_rejected(
            laptop.clone(),
            trust(&gateway, None),
            PeerTrust::new(
                laptop.ca_der().to_vec(),
                laptop_digest,
                Some("wrong.tether.invalid"),
            ),
            gateway.clone(),
            Phase::Active,
        )
        .await;

        // Wrong private key for the client certificate.
        let mut mismatched_laptop = laptop.clone();
        mismatched_laptop.private_key_pkcs8 = gateway.private_key_pkcs8.clone();
        assert_rejected(
            laptop.clone(),
            trust(&mismatched_laptop, None),
            trust(&laptop, Some(LAPTOP_SERVER_NAME)),
            mismatched_laptop,
            Phase::Active,
        )
        .await;

        // Expired server certificate.
        let expired = generate_with_validity(
            Side::Laptop,
            rcgen::date_time_ymd(2020, 1, 1),
            rcgen::date_time_ymd(2021, 1, 1),
        )
        .unwrap();
        assert_rejected(
            expired.clone(),
            trust(&gateway, None),
            trust(&expired, Some(LAPTOP_SERVER_NAME)),
            gateway.clone(),
            Phase::Active,
        )
        .await;

        // Phase/ALPN mismatch.
        assert_rejected(
            laptop.clone(),
            trust(&gateway, None),
            trust(&laptop, Some(LAPTOP_SERVER_NAME)),
            gateway.clone(),
            Phase::Inviting,
        )
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn tether_stalled_handshake() {
        let laptop = TransportIdentity::generate(Side::Laptop).unwrap();
        let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let held_socket = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
            socket
        });

        let start = tokio::time::Instant::now();
        let result = dial(
            &address,
            &trust(&laptop, Some(LAPTOP_SERVER_NAME)),
            &gateway,
            Phase::Active,
            candidate_deadline(start),
        )
        .await;
        assert!(matches!(result, Err(TransportError::Deadline)));
        assert!(start.elapsed() <= CANDIDATE_BUDGET);
        held_socket.abort();
    }
}
