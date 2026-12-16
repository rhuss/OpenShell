// SPDX-License-Identifier: Apache-2.0

//! Inner mTLS admission for client streams carried by an outbound tether.

use crate::ConnectionSource;
use crate::ServerState;
use crate::auth::audit::{TetherEvent, tether_event};
use crate::multiplex::{
    MultiplexService, extract_peer_certificate_expiry, extract_peer_certificate_sha256,
    extract_peer_identity,
};
use openshell_core::{Error, Result};
use openshell_tether::FailureKind;
use openshell_tether::diagnostics::FailureLog;
use openshell_tether::session::ClientStream;
use openshell_tether::state::GrantRecord;
use openshell_tether::wire::{Generation, PairId, Phase};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;
use tokio::sync::watch;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Serve one tether-carried client stream through mandatory inner mTLS.
///
/// The stream is accepted only when it presents the active dedicated leaf,
/// then enters the ordinary gateway gRPC authorization path with a tether
/// audit source. The session worker cancels every stream in a withdrawn
/// pairing, including streams still completing the handshake.
pub async fn serve_client(
    stream: ClientStream,
    state: Arc<ServerState>,
    grant: Arc<GrantRecord>,
    generation: Generation,
    withdrawn: watch::Receiver<Option<PairId>>,
    client_failures: &Mutex<FailureLog>,
) -> Result<()> {
    if generation != grant.generation || !matches!(grant.phase, Phase::Published | Phase::Active) {
        return Err(Error::execution("tether grant is stale or not published"));
    }
    let gateway_tls = state
        .tls_acceptor
        .load_full()
        .ok_or_else(|| Error::config("tethering requires gateway TLS"))?;
    let acceptor = gateway_tls.tether_acceptor(&grant.public_client_issuer)?;
    let tls_stream = match acceptor.accept(stream).into_fallible().await {
        Ok(stream) => stream,
        Err((error, mut stream)) => {
            if matches!(
                error
                    .get_ref()
                    .and_then(|error| error.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::NoCertificatesPresented | rustls::Error::InvalidCertificate(_))
            ) {
                log_rejected_certificate(grant.pairing_id, client_failures);
            }
            // End the H2 body after any TLS alert queued by the acceptor.
            let _ = stream.shutdown().await;
            return Err(Error::tls("tether client TLS handshake failed"));
        }
    };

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
        system_time_ms()?,
    ) {
        log_rejected_certificate(grant.pairing_id, client_failures);
        return Err(error);
    }
    if peer_identity.subject != grant.subject {
        return Err(Error::execution(
            "tether client subject does not match the active grant",
        ));
    }

    let check = Arc::new({
        let state = state.clone();
        let grant = grant.clone();
        move || {
            if *withdrawn.borrow() == Some(grant.pairing_id) {
                return None;
            }
            let identity = super::identity::current_user(&state.config, &grant).ok()?;
            (*withdrawn.borrow() != Some(grant.pairing_id)).then_some(identity)
        }
    });
    let validity_check = {
        let check = check.clone();
        async move {
            loop {
                let check = check.clone();
                if tokio::task::spawn_blocking(move || check())
                    .await
                    .ok()
                    .flatten()
                    .is_none()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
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
            ConnectionSource::Tether(grant.pairing_id),
        ) => result.map_err(|error| Error::execution(format!("tether client stream failed: {error}"))),
    }
}

fn log_rejected_certificate(pair: PairId, failures: &Mutex<FailureLog>) {
    if failures
        .lock()
        .unwrap()
        .should_emit(FailureKind::PermissionDenied, tokio::time::Instant::now())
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
    let (_, certificate) = X509Certificate::from_der(leaf_der)
        .map_err(|error| Error::config(format!("invalid tether client certificate: {error}")))?;
    let subject = certificate
        .subject()
        .iter_common_name()
        .next()
        .and_then(|value| value.as_str().ok())
        .unwrap_or_default();
    if subject != grant.subject {
        return Err(Error::execution(
            "tether client subject does not match the active grant",
        ));
    }
    let usage = certificate
        .key_usage()
        .map_err(|error| Error::config(format!("invalid tether client key usage: {error}")))?
        .ok_or_else(|| Error::execution("tether client certificate has no key usage"))?;
    if !usage.value.digital_signature() || usage.value.key_cert_sign() {
        return Err(Error::execution(
            "tether client certificate has forbidden key usage",
        ));
    }
    let extended_usage = certificate
        .extended_key_usage()
        .map_err(|error| Error::config(format!("invalid tether client usage: {error}")))?
        .ok_or_else(|| Error::execution("tether client certificate has no extended key usage"))?;
    if !extended_usage.value.client_auth
        || extended_usage.value.server_auth
        || extended_usage.value.any
    {
        return Err(Error::execution(
            "tether client certificate must be client-auth only",
        ));
    }
    let grant_expiry = grant.expires_at_ms.div_euclid(1000) * 1000;
    if expires_at_ms != grant_expiry || expires_at_ms <= now_ms {
        return Err(Error::execution(
            "tether client certificate is expired or does not match the active grant",
        ));
    }
    Ok(())
}

fn system_time_ms() -> Result<i64> {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::config("system time precedes the Unix epoch"))?
            .as_millis(),
    )
    .map_err(|_| Error::config("system time is out of range"))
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
            gateway_transport_identity: openshell_tether::state::TransportIdentity {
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

    #[test]
    fn tether_dedicated_leaf_is_exact() {
        let key = openshell_crypto::pki::generate_keypair().unwrap();
        let request = openshell_crypto::pki::create_request(&key).unwrap();
        let verified = openshell_crypto::pki::verify_request(&request).unwrap();
        let now = system_time_ms().unwrap();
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
