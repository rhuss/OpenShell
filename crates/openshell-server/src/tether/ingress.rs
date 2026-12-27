// SPDX-License-Identifier: Apache-2.0

//! Inner mTLS admission for client streams carried by an outbound tether.

use crate::ConnectionSource;
use crate::ServerState;
use crate::auth::audit::{TetherEvent, tether_event};
use crate::auth::identity::Identity;
use crate::multiplex::{
    MultiplexService, PeerIdentityCheck, extract_peer_certificate_expiry,
    extract_peer_certificate_sha256, extract_peer_identity,
};
use openshell_core::{Error, Result};
use openshell_tether::FailureKind;
use openshell_tether::diagnostics::FailureLog;
use openshell_tether::session::ClientStream;
use openshell_tether::state::GrantRecord;
use openshell_tether::transport::CANDIDATE_BUDGET;
use openshell_tether::wire::{PairId, Phase};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

/// How long a successful evidence check is reused by the streams and
/// requests of one session.
const EVIDENCE_REUSE: Duration = Duration::from_secs(1);

/// Client slots of a session that streams without a finished inner TLS
/// handshake cannot hold against newer streams.
pub(super) const RESERVED_CLIENT_SLOTS: usize = 8;

/// Unfinished handshakes that are never dropped for a newer stream.
const KEPT_HANDSHAKES: usize = 8;

/// How long a stream stays open after its handshake failed, so that the TLS
/// alert reaches a client that does not close the connection itself.
const FAILED_HANDSHAKE_LINGER: Duration = Duration::from_secs(1);

/// The client streams of one session that have not finished the inner mTLS
/// handshake.
///
/// Any local process on the laptop can open a stream without a credential.
/// When fewer than [`RESERVED_CLIENT_SLOTS`] slots of the session are free, a new
/// stream therefore drops the oldest one here, unless there are no more than
/// [`KEPT_HANDSHAKES`]. While enough slots are free, nothing is dropped, so that
/// many authorized clients can connect at once. A stream leaves this list for
/// good once its client is authenticated.
#[derive(Default)]
pub(super) struct PendingHandshakes(Mutex<HandshakeQueue>);

#[derive(Default)]
struct HandshakeQueue {
    next_id: u64,
    /// Oldest first. Dropping a sender drops its stream.
    waiting: VecDeque<(u64, oneshot::Sender<()>)>,
}

impl PendingHandshakes {
    /// Add a new stream, which already holds one of the client slots and leaves
    /// `free_slots`. Also returns whether the oldest stream had to go.
    pub(super) fn admit(self: &Arc<Self>, free_slots: usize) -> (PendingHandshake, bool) {
        let mut queue = self.0.lock().unwrap();
        let dropped = queue.waiting.len() >= KEPT_HANDSHAKES && free_slots < RESERVED_CLIENT_SLOTS;
        if dropped {
            queue.waiting.pop_front();
        }
        let id = queue.next_id;
        queue.next_id += 1;
        let (keep, dropping) = oneshot::channel();
        queue.waiting.push_back((id, keep));
        let handshake = PendingHandshake {
            id,
            dropping,
            pending: self.clone(),
        };
        (handshake, dropped)
    }
}

/// One stream in [`PendingHandshakes`], until this is dropped.
pub(super) struct PendingHandshake {
    id: u64,
    dropping: oneshot::Receiver<()>,
    pending: Arc<PendingHandshakes>,
}

impl PendingHandshake {
    /// Wait until a newer stream takes this one's place.
    async fn superseded(&mut self) {
        let _ = (&mut self.dropping).await;
    }
}

impl Drop for PendingHandshake {
    fn drop(&mut self) {
        let mut queue = self.pending.0.lock().unwrap();
        queue.waiting.retain(|(id, _)| *id != self.id);
    }
}

/// The approved user's current evidence, checked for every stream and
/// request of one tether session.
///
/// A successful check is reused for [`EVIDENCE_REUSE`], so the session reads
/// the evidence and client CA files at most once per interval however many
/// streams and requests it carries. A failed check is never reused, so
/// restored evidence applies to the next request.
pub(super) struct EvidenceCheck {
    state: Arc<ServerState>,
    grant: Arc<GrantRecord>,
    accepted: tokio::sync::Mutex<Option<(Instant, Identity)>>,
}

impl EvidenceCheck {
    pub(super) fn new(state: Arc<ServerState>, grant: Arc<GrantRecord>) -> Self {
        Self {
            state,
            grant,
            accepted: tokio::sync::Mutex::new(None),
        }
    }

    async fn current(&self) -> Option<Identity> {
        if super::now_ms().ok()? >= self.grant.expires_at_ms {
            return None;
        }
        let mut accepted = self.accepted.lock().await;
        if let Some((checked, identity)) = accepted.as_ref()
            && checked.elapsed() < EVIDENCE_REUSE
        {
            return Some(identity.clone());
        }
        let state = self.state.clone();
        let grant = self.grant.clone();
        let identity = tokio::task::spawn_blocking(move || {
            super::identity::current_user(&state.config, &grant).ok()
        })
        .await
        .ok()
        .flatten();
        *accepted = identity.clone().map(|identity| (Instant::now(), identity));
        identity
    }
}

/// Serve one tether-carried client stream through mandatory inner mTLS.
///
/// The stream is accepted only when it presents the active dedicated leaf
/// within [`CANDIDATE_BUDGET`], then enters the ordinary gateway gRPC
/// authorization path with a tether audit source. The session worker cancels
/// every stream in a withdrawn pairing, including streams still completing
/// the handshake. A stream that did not finish it may also give way to a newer
/// one, see [`PendingHandshakes`].
pub(super) async fn serve_client(
    stream: ClientStream,
    state: Arc<ServerState>,
    grant: Arc<GrantRecord>,
    withdrawn: watch::Receiver<Option<PairId>>,
    evidence: Arc<EvidenceCheck>,
    client_failures: &Mutex<FailureLog>,
    mut handshake: PendingHandshake,
) -> Result<()> {
    if !matches!(grant.phase, Phase::Published | Phase::Active) {
        return Err(Error::execution("tether grant is not published"));
    }
    let gateway_tls = state
        .tls_acceptor
        .load_full()
        .ok_or_else(|| Error::config("tethering requires gateway TLS"))?;
    let acceptor = gateway_tls.tether_acceptor(&grant.public_client_issuer)?;
    let tls_stream = tokio::select! {
        biased;
        () = handshake.superseded() => {
            return Err(Error::tls("tether client gave way to newer TLS handshakes"));
        }
        accepted = accept_client_tls(&acceptor, stream, grant.pairing_id, client_failures) => {
            accepted?
        }
    };
    drop(handshake);

    let peer_identity = extract_peer_identity(&tls_stream)
        .ok_or_else(|| Error::execution("tether client did not present a certificate"))?;
    let certificate_expires_at_ms = extract_peer_certificate_expiry(&tls_stream)
        .ok_or_else(|| Error::execution("tether client certificate has no expiry"))?;
    let certificate_sha256 = extract_peer_certificate_sha256(&tls_stream)
        .map_err(|error| Error::config(format!("failed to fingerprint tether client: {error}")))?
        .ok_or_else(|| Error::execution("tether client certificate is missing"))?;
    let leaf = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .ok_or_else(|| Error::execution("tether client certificate is missing"))?
        .as_ref()
        .to_vec();
    if let Err(error) = validate_dedicated_leaf(
        &leaf,
        grant.as_ref(),
        certificate_expires_at_ms,
        super::now_ms()?,
    ) {
        log_rejected_certificate(grant.pairing_id, client_failures);
        return Err(error);
    }
    if peer_identity.subject != grant.subject {
        return Err(Error::execution(
            "tether client subject does not match the active grant",
        ));
    }

    let pair = grant.pairing_id;
    let check: PeerIdentityCheck = Arc::new(move || {
        let evidence = evidence.clone();
        let withdrawn = withdrawn.clone();
        Box::pin(async move {
            if *withdrawn.borrow() == Some(pair) {
                return None;
            }
            let identity = evidence.current().await?;
            (*withdrawn.borrow() != Some(pair)).then_some(identity)
        })
    });
    let validity_check = {
        let check = check.clone();
        // Every request checks the evidence itself. A new stream stays open
        // for one interval, so that a request on it is refused with a status
        // and an audit event instead of a dropped connection.
        async move {
            loop {
                tokio::time::sleep(EVIDENCE_REUSE).await;
                if check().await.is_none() {
                    break;
                }
            }
        }
    };
    let service = MultiplexService::new(state).into_tether_service(check);
    tokio::select! {
        biased;
        () = validity_check => Err(Error::execution("tether user evidence is no longer valid")),
        result = service.serve_with_certificate_expiry(
            tls_stream,
            None,
            Some(certificate_sha256),
            Some(certificate_expires_at_ms),
            ConnectionSource::Tether(pair),
        ) => result.map_err(|error| Error::execution(format!("tether client stream failed: {error}"))),
    }
}

/// Complete the inner TLS handshake of one client stream within
/// [`CANDIDATE_BUDGET`].
///
/// A local process can open the laptop endpoint and never send a
/// `ClientHello`. Dropping the stream on expiry resets it and frees its slot.
async fn accept_client_tls<S>(
    acceptor: &tokio_rustls::TlsAcceptor,
    stream: S,
    pair: PairId,
    client_failures: &Mutex<FailureLog>,
) -> Result<tokio_rustls::server::TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let handshake =
        tokio::time::timeout(CANDIDATE_BUDGET, acceptor.accept(stream).into_fallible()).await;
    match handshake {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err((error, mut stream))) => {
            if matches!(
                error
                    .get_ref()
                    .and_then(|error| error.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::NoCertificatesPresented | rustls::Error::InvalidCertificate(_))
            ) {
                log_rejected_certificate(pair, client_failures);
            }
            // The acceptor queued a TLS alert. A client that closes in time
            // ends the stream. Otherwise dropping it resets it, because the
            // laptop keeps a slot for a stream that only this side ended.
            let mut rest = tokio::io::sink();
            let closed = tokio::io::copy(&mut stream, &mut rest);
            if tokio::time::timeout(FAILED_HANDSHAKE_LINGER, closed)
                .await
                .is_ok()
            {
                let _ = stream.shutdown().await;
            }
            Err(Error::tls("tether client TLS handshake failed"))
        }
        Err(_) => Err(Error::tls("tether client TLS handshake timed out")),
    }
}

fn log_rejected_certificate(pair: PairId, failures: &Mutex<FailureLog>) {
    if failures
        .lock()
        .unwrap()
        .should_emit(FailureKind::PermissionDenied, Instant::now())
    {
        tether_event(pair, TetherEvent::ClientCertificateRejected);
    }
}

/// Validate the exact dedicated leaf against an active grant.
fn validate_dedicated_leaf(
    leaf_der: &[u8],
    grant: &GrantRecord,
    expires_at_ms: i64,
    now_ms: i64,
) -> Result<()> {
    let digest = openshell_crypto::sha256(leaf_der)
        .map_err(|_| Error::config("failed to fingerprint tether client certificate"))?;
    if digest != grant.issued_leaf_digest {
        return Err(Error::execution(
            "tether client certificate does not match the active grant",
        ));
    }
    openshell_crypto::pki::check_dedicated_client_leaf(leaf_der, &grant.subject).map_err(|_| {
        Error::execution("tether client certificate is not a dedicated client leaf for the grant")
    })?;
    let grant_expiry = grant.expires_at_ms.div_euclid(1000) * 1000;
    if expires_at_ms != grant_expiry || expires_at_ms <= now_ms {
        return Err(Error::execution(
            "tether client certificate is expired or does not match the active grant",
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::multiplex::{BoxBody, MultiplexedService, tether_request_allowed};
    use bytes::Bytes;
    use http::{HeaderMap, Request, Response};
    use http_body_util::Empty;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use openshell_tether::wire::PairId;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use x509_parser::prelude::{FromDer, X509Certificate};

    pub(in crate::tether) fn grant(
        leaf_digest: [u8; 32],
        subject: &str,
        expires_at_ms: i64,
    ) -> GrantRecord {
        GrantRecord {
            pairing_id: PairId([1; 16]),
            enrollment_id: [2; 32],
            generation: 3,
            phase: Phase::Published,
            addresses: vec!["192.0.2.10:18443".into()],
            laptop_transport_ca: vec![3],
            laptop_transport_leaf_digest: [4; 32],
            gateway_transport_identity: openshell_tether::state::StoredTransportIdentity {
                certificate_der: vec![5],
                private_key_pkcs8: vec![6],
            },
            subject: subject.into(),
            evidence_path: "/certs/alice.crt".into(),
            evidence_key_digest: None,
            public_client_issuer: vec![7],
            issued_leaf: vec![8],
            issued_leaf_digest: leaf_digest,
            expires_at_ms,
            server_ca: vec![9],
            commit_receipt: [10; 32],
        }
    }

    async fn tether_service_requests(
        path: &str,
        content_type: Option<&str>,
        authorization: bool,
        upgrade: bool,
    ) -> usize {
        let requests = Arc::new(AtomicUsize::new(0));
        let make_service = || {
            let requests = requests.clone();
            tower::service_fn(move |_request: Request<BoxBody>| {
                requests.fetch_add(1, Ordering::SeqCst);
                async move { Ok::<_, Infallible>(Response::new(tonic::body::Body::empty())) }
            })
        };
        let service =
            MultiplexedService::new(make_service(), make_service()).with_tether_restriction();
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_stream), service)
                .await
                .unwrap();
        });
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake::<_, Empty<Bytes>>(TokioIo::new(client_stream))
                .await
                .unwrap();
        tokio::spawn(connection);

        let mut builder = Request::builder().method(http::Method::POST).uri(path);
        if let Some(content_type) = content_type {
            builder = builder.header("content-type", content_type);
        }
        if authorization {
            builder = builder.header(http::header::AUTHORIZATION, "Bearer test");
        }
        if upgrade {
            builder = builder.header(http::header::UPGRADE, "websocket");
        }
        let request = builder.body(Empty::<Bytes>::new()).unwrap();
        let _ = sender.send_request(request).await.unwrap();
        requests.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn tether_ingress_scope() {
        assert_eq!(
            tether_service_requests(
                "/openshell.v1.OpenShell/ListSandboxes",
                Some("application/grpc"),
                false,
                false
            )
            .await,
            1
        );
        assert_eq!(
            tether_service_requests(
                "/openshell.v1.OpenShell/Health",
                Some("application/grpc"),
                false,
                false
            )
            .await,
            1
        );
        for (path, content_type, authorization, upgrade) in [
            (
                "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
                Some("application/grpc"),
                false,
                false,
            ),
            (
                "/openshell.v1.OpenShell/RelayStream",
                Some("application/grpc"),
                false,
                false,
            ),
            (
                "/unknown.Service/Method",
                Some("application/grpc"),
                false,
                false,
            ),
            ("/_ws_tunnel", Some("text/html"), false, false),
            (
                "/openshell.v1.OpenShell/ListSandboxes",
                Some("application/grpc"),
                true,
                false,
            ),
        ] {
            assert_eq!(
                tether_service_requests(path, content_type, authorization, upgrade).await,
                0,
                "unexpected service request for {path}"
            );
        }
        let mut upgrade_headers = HeaderMap::new();
        upgrade_headers.insert(http::header::UPGRADE, "websocket".parse().unwrap());
        assert!(!tether_request_allowed(
            "/openshell.v1.OpenShell/ListSandboxes",
            &upgrade_headers,
            true
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn tether_client_handshake_budget() {
        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use tokio::io::AsyncReadExt as _;

        let (_pki, config, _, ca_path, _) = super::super::identity::tests::fixture();
        let tls = config.tls.as_ref().unwrap();
        let gateway_tls = crate::TlsAcceptor::from_files(
            &tls.cert_path,
            &tls.key_path,
            tls.client_ca_path.as_deref(),
            tls.require_client_auth,
            None,
            None,
            Vec::new(),
        )
        .unwrap();
        let key = openshell_crypto::pki::generate_keypair().unwrap();
        let request = openshell_crypto::pki::create_request(&key).unwrap();
        let verified = openshell_crypto::pki::verify_request(&request).unwrap();
        let expires = super::super::now_ms().unwrap() + 3_600_000;
        let chain = openshell_crypto::pki::issue_client(&verified, "alice", expires).unwrap();
        let acceptor = gateway_tls.tether_acceptor(&chain.issuer_der).unwrap();
        let pair = PairId([1; 16]);
        let failures = Mutex::new(FailureLog::default());

        // A stream that never sends a ClientHello is dropped at the budget,
        // which ends the peer's side of the stream.
        let (mut idle, idle_server) = tokio::io::duplex(64 * 1024);
        let started = Instant::now();
        let mut byte = [0; 1];
        let (accepted, read) = tokio::join!(
            accept_client_tls(&acceptor, idle_server, pair, &failures),
            idle.read(&mut byte),
        );
        let elapsed = started.elapsed();
        let Err(error) = accepted else {
            panic!("an idle tether client stream completed its handshake");
        };
        assert!(error.to_string().contains("timed out"), "{error}");
        assert_eq!(read.unwrap(), 0);
        assert!(
            elapsed >= CANDIDATE_BUDGET && elapsed < CANDIDATE_BUDGET + Duration::from_millis(10),
            "{elapsed:?}"
        );

        // A fresh stream then completes the mutual handshake with the
        // dedicated leaf.
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file(&ca_path).unwrap())
            .unwrap();
        let client_tls = openshell_crypto::tls::client_builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![chain.leaf_der.clone().into()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der().unwrap())),
            )
            .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls));
        let (fresh, fresh_server) = tokio::io::duplex(64 * 1024);
        let (client, server) = tokio::join!(
            connector.connect(ServerName::try_from("127.0.0.1").unwrap(), fresh),
            accept_client_tls(&acceptor, fresh_server, pair, &failures),
        );
        client.unwrap();
        let server = server.unwrap();
        let presented = server.get_ref().1.peer_certificates().unwrap();
        assert_eq!(presented[0].as_ref(), chain.leaf_der.as_slice());
    }

    #[tokio::test]
    async fn tether_newer_handshakes_replace_only_unfinished_ones() {
        let superseded = async |handshake: &mut PendingHandshake| {
            tokio::time::timeout(Duration::ZERO, handshake.superseded())
                .await
                .is_ok()
        };
        let waiting_count = |pending: &PendingHandshakes| pending.0.lock().unwrap().waiting.len();
        let pending = Arc::new(PendingHandshakes::default());

        // Nothing is dropped while the reserve is free.
        let mut waiting: Vec<_> = (0..24)
            .map(|used| {
                let (handshake, dropped) = pending.admit(31 - used);
                assert!(!dropped);
                handshake
            })
            .collect();
        // A finished handshake is out of reach for later ones.
        drop(waiting.remove(0));
        // The next stream touches the reserve, and the oldest one goes.
        let (newest, dropped) = pending.admit(RESERVED_CLIENT_SLOTS - 1);
        assert!(dropped);
        waiting.push(newest);
        assert!(superseded(&mut waiting[0]).await);
        for handshake in &mut waiting[1..] {
            assert!(!superseded(handshake).await);
        }

        // Finished clients may use the reserve, and a few new ones as well.
        waiting.truncate(KEPT_HANDSHAKES);
        assert_eq!(waiting_count(&pending), KEPT_HANDSHAKES - 1);
        let (eighth, dropped) = pending.admit(0);
        assert!(!dropped);
        let (_ninth, dropped) = pending.admit(0);
        assert!(dropped);
        drop((waiting, eighth));
        assert_eq!(waiting_count(&pending), 1);
    }

    #[test]
    fn tether_dedicated_leaf_is_exact() {
        let key = openshell_crypto::pki::generate_keypair().unwrap();
        let request = openshell_crypto::pki::create_request(&key).unwrap();
        let verified = openshell_crypto::pki::verify_request(&request).unwrap();
        let now = super::super::now_ms().unwrap();
        // Exercise saved grants written before validity was stored at X.509 precision.
        let expires = now.div_euclid(1000) * 1000 + 86_400_500;
        let chain = openshell_crypto::pki::issue_client(&verified, "alice", expires).unwrap();
        let digest = openshell_crypto::sha256(&chain.leaf_der).unwrap();
        let active = grant(digest, "alice", expires);
        let (_, certificate) = X509Certificate::from_der(&chain.leaf_der).unwrap();
        let leaf_expiry = certificate.validity().not_after.timestamp() * 1000;

        validate_dedicated_leaf(&chain.leaf_der, &active, leaf_expiry, now).unwrap();
        assert!(validate_dedicated_leaf(&chain.issuer_der, &active, leaf_expiry, now).is_err());
        let wrong_subject = grant(digest, "bob", expires);
        assert!(
            validate_dedicated_leaf(&chain.leaf_der, &wrong_subject, leaf_expiry, now).is_err()
        );
        assert!(
            validate_dedicated_leaf(&chain.leaf_der, &active, leaf_expiry, leaf_expiry).is_err()
        );
    }
}
