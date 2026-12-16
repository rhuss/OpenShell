// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::grpc::test_support::test_server_state;
use openshell_core::proto::{HealthRequest, open_shell_client::OpenShellClient};
use openshell_tether::control::request;
use openshell_tether::enrollment::{GrantPayload, claim, invite, verify_candidate};
use openshell_tether::session::SessionError;
use openshell_tether::state::TransportIdentity;
use openshell_tether::transport::{Channel, accept};
use openshell_tether::wire::PairId;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tokio::net::TcpListener;

fn owner_tempdir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(8), future)
        .await
        .expect("tether test timed out")
}

fn frame(operation: Operation) -> Frame {
    Frame {
        version: 1,
        operation,
        pair_id: None,
        enrollment_id: None,
        generation: None,
        receipt: None,
        status: None,
        data: None,
        failure: None,
        message: None,
    }
}

fn stored_identity(identity: &LiveTransportIdentity) -> TransportIdentity {
    TransportIdentity {
        certificate_der: identity.certificate_der().to_vec(),
        private_key_pkcs8: identity.private_key_pkcs8(),
    }
}

struct Laptop {
    listener: TcpListener,
    identity: LiveTransportIdentity,
    gateway: LiveTransportIdentity,
    grant: GrantRecord,
}

impl Laptop {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let identity = LiveTransportIdentity::generate(Side::Laptop).unwrap();
        let gateway = LiveTransportIdentity::generate(Side::Gateway).unwrap();
        let grant = GrantRecord {
            pairing_id: PairId([1; 16]),
            enrollment_id: [2; 32],
            generation: 1,
            phase: Phase::Committed,
            addresses: vec![listener.local_addr().unwrap().to_string()],
            laptop_transport_ca: identity.ca_der().to_vec(),
            laptop_transport_leaf_digest: identity.leaf_digest(),
            gateway_transport_identity: stored_identity(&gateway),
            subject: "alice".into(),
            evidence_path: "/certs/alice.crt".into(),
            evidence_key_digest: None,
            public_client_issuer: vec![7],
            issued_leaf: vec![8],
            issued_leaf_digest: openshell_crypto::sha256(&[8]).unwrap(),
            expires_at_ms: 4_000_000_000_000,
            server_ca: vec![10],
            commit_receipt: [11; 32],
        };
        Self {
            listener,
            identity,
            gateway,
            grant,
        }
    }

    async fn session(&self) -> Session {
        self.session_within(Duration::from_secs(8)).await
    }

    async fn session_within(&self, wait: Duration) -> Session {
        let (socket, _) = tokio::time::timeout(wait, self.listener.accept())
            .await
            .expect("gateway did not reconnect")
            .unwrap();
        let trust = PeerTrust::new(self.gateway.ca_der(), self.gateway.leaf_digest(), None);
        let channel = accept(
            socket,
            &trust,
            &self.identity,
            Phase::Active,
            candidate_deadline(tokio::time::Instant::now()),
        )
        .await
        .unwrap();
        Session::open(channel, Side::Laptop, self.grant.commit_receipt)
            .await
            .unwrap()
    }

    fn published(&self) -> Frame {
        Frame {
            pair_id: Some(self.grant.pairing_id),
            enrollment_id: Some(self.grant.enrollment_id),
            receipt: Some(self.grant.commit_receipt),
            data: Some(self.grant.issued_leaf.clone()),
            ..frame(Operation::Published)
        }
    }
}

async fn status(path: &Path) -> Frame {
    bounded(async {
        // The socket lives under an exclusive store lock. Wait for the worker
        // to bind it so this check cannot fall back to stopped-owner status.
        while !path.join("control.sock").exists() {
            tokio::task::yield_now().await;
        }
        request(path, frame(Operation::StatusRequest))
            .await
            .unwrap()
    })
    .await
}

async fn reject_early_client(peer: &Session, grant: &GrantRecord) {
    // Bypass the laptop's own client gate to exercise the gateway's wire gate.
    peer.enable_clients(grant.pairing_id, grant.commit_receipt)
        .unwrap();
    let mut client = peer.client().await.unwrap();
    let error = bounded(client.read(&mut [0])).await.unwrap_err();
    assert!(
        matches!(
            error
                .get_ref()
                .and_then(|error| error.downcast_ref::<SessionError>()),
            Some(SessionError::Protocol),
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn tether_pending_control() {
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    let mut store = Store::open(directory.path()).unwrap();
    store
        .commit(None, &Record::Grant(laptop.grant.clone()))
        .unwrap();
    let mut state = test_server_state().await;
    Arc::get_mut(&mut state).unwrap().config.tether_state_dir =
        Some(directory.path().to_path_buf());
    let (shutdown, shutdown_rx) = watch::channel(false);
    let worker = tokio::spawn(run_gateway(state, store, shutdown_rx));

    let published = laptop.published();
    for invalid in [
        Frame {
            receipt: None,
            ..published.clone()
        },
        Frame {
            receipt: Some([12; 32]),
            ..published.clone()
        },
        Frame {
            data: None,
            ..published.clone()
        },
    ] {
        let peer = laptop.session_within(Duration::from_secs(30)).await;
        reject_early_client(&peer, &laptop.grant).await;
        assert!(bounded(peer.control(invalid)).await.is_err());
        if let Ok(mut client) = bounded(peer.client()).await {
            assert!(bounded(client.read(&mut [0])).await.is_err());
        }
        let inspection = status(directory.path()).await;
        assert_eq!(inspection.generation, Some(laptop.grant.generation));
        assert_ne!(inspection.status.unwrap().state, Phase::Connected);
        peer.shutdown().await;
    }

    // A reconnect carrying the correct receipt activates once. Losing that
    // session still allows the same committed receipt on the next connection.
    for _ in 0..2 {
        let peer = laptop.session_within(Duration::from_secs(30)).await;
        let reply = bounded(peer.control(published.clone())).await.unwrap();
        assert_eq!(reply.operation, Operation::PublicationAcknowledged);
        assert_eq!(reply.receipt, published.receipt);
        assert_eq!(reply.generation, Some(laptop.grant.generation + 1));
        let duplicate = bounded(peer.control(published.clone())).await.unwrap();
        assert_eq!(duplicate.receipt, reply.receipt);
        assert_eq!(duplicate.generation, reply.generation);
        peer.shutdown().await;
    }

    // A pending withdrawal is delivered as the first exchange. Even the
    // previously accepted receipt must fail to open clients after it.
    let peer = laptop.session().await;
    let revoked = Frame {
        pair_id: Some(laptop.grant.pairing_id),
        enrollment_id: Some(laptop.grant.enrollment_id),
        receipt: Some([42; 32]),
        ..frame(Operation::Revoke)
    };
    let reply = bounded(peer.control(revoked.clone())).await.unwrap();
    assert_eq!(reply.operation, Operation::RevokeAcknowledged);
    reject_early_client(&peer, &laptop.grant).await;
    // Lose the receipt before the laptop confirms delivery.
    peer.shutdown().await;
    let pending = status(directory.path()).await;
    assert_eq!(pending.status.unwrap().state, Phase::RevocationPending);
    assert_eq!(pending.generation, Some(laptop.grant.generation + 2));
    shutdown.send(true).unwrap();
    bounded(worker).await.unwrap().unwrap();

    let mut state = test_server_state().await;
    Arc::get_mut(&mut state).unwrap().config.tether_state_dir =
        Some(directory.path().to_path_buf());
    let (shutdown, rx) = watch::channel(false);
    let worker = tokio::spawn(run_gateway(
        state,
        Store::open(directory.path()).unwrap(),
        rx,
    ));
    let peer = laptop.session().await;
    // A mistakenly replayed publication can only receive the withdrawal.
    let notice = bounded(peer.control(published)).await.unwrap();
    assert_eq!(notice.operation, Operation::Revoke);
    assert_eq!(notice.receipt, reply.receipt);
    reject_early_client(&peer, &laptop.grant).await;
    let confirmation = Frame {
        operation: Operation::RevokeAcknowledged,
        ..notice
    };
    let confirmed = bounded(peer.control(confirmation)).await.unwrap();
    assert_eq!(confirmed.receipt, reply.receipt);
    peer.shutdown().await;
    assert_eq!(
        status(directory.path()).await.status.unwrap().state,
        Phase::Revoked
    );

    shutdown.send(true).unwrap();
    bounded(worker).await.unwrap().unwrap();
}

#[tokio::test]
async fn tether_opt_in() {
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    let mut store = Store::open(directory.path()).unwrap();
    store
        .commit(None, &Record::Grant(laptop.grant.clone()))
        .unwrap();
    let state = test_server_state().await;
    let (_shutdown, shutdown_rx) = watch::channel(false);
    run_gateway(state.clone(), store, shutdown_rx.clone())
        .await
        .unwrap();

    assert!(!directory.path().join("control.sock").exists());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), laptop.listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn tether_route_change() {
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    let mut store = Store::open(directory.path()).unwrap();
    store
        .commit(None, &Record::Grant(laptop.grant.clone()))
        .unwrap();
    let mut state = test_server_state().await;
    let (shutdown, shutdown_rx) = watch::channel(false);
    let state_config = &mut Arc::get_mut(&mut state).unwrap().config;
    state_config.tether_state_dir = Some(directory.path().to_path_buf());
    state_config.bind_address = "127.0.0.1:0".parse().unwrap();
    let listener = crate::bind_gateway_listener(state_config.bind_address)
        .await
        .unwrap();
    assert_eq!(listener.address.ip(), state_config.bind_address.ip());
    let local_address = listener.address;
    let local_gateway = tokio::spawn(crate::serve_gateway_listener(
        listener,
        crate::MultiplexService::new(state.clone()),
        None,
        false,
        shutdown_rx.clone(),
    ));
    let mut local = OpenShellClient::connect(format!("http://{local_address}"))
        .await
        .unwrap();
    local.health(HealthRequest {}).await.unwrap();

    let worker = tokio::spawn(run_gateway(state, store, shutdown_rx));
    let peer = laptop.session().await;
    bounded(peer.control(laptop.published())).await.unwrap();

    let replacement = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addresses = vec![replacement.local_addr().unwrap().to_string()];
    let update = Frame {
        data: Some(
            serde_json::to_vec(&AddressUpdateRequest {
                addresses: addresses.clone(),
            })
            .unwrap(),
        ),
        ..frame(Operation::AddressUpdate)
    };
    let updated = bounded(request(directory.path(), update)).await.unwrap();
    assert_eq!(updated.status.unwrap().state, Phase::Published);
    assert_eq!(updated.generation, Some(laptop.grant.generation + 2));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), replacement.accept())
            .await
            .is_err()
    );

    peer.shutdown().await;
    // The replacement peer accepts TCP but never finishes TLS.
    let (unresponsive_peer, _) = bounded(replacement.accept()).await.unwrap();
    assert_eq!(
        status(directory.path()).await.generation,
        updated.generation
    );
    let mut new_local = OpenShellClient::connect(format!("http://{local_address}"))
        .await
        .unwrap();
    new_local.health(HealthRequest {}).await.unwrap();

    // Keep the first route unavailable for 15 minutes on the retry clock.
    // Continue checking the ordinary gateway endpoint throughout the outage.
    tokio::time::pause();
    let outage = tokio::time::Instant::now();
    let keep_clock_manual = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    for _ in 0..15 {
        for _ in 0..6 {
            tokio::time::advance(Duration::from_secs(10)).await;
        }
        let mut direct = OpenShellClient::connect(format!("http://{local_address}"))
            .await
            .unwrap();
        direct.health(HealthRequest {}).await.unwrap();
    }
    assert_eq!(outage.elapsed(), Duration::from_mins(15));
    keep_clock_manual.abort();
    tokio::time::resume();
    drop(unresponsive_peer);

    // The replacement should interrupt the current attempt or its wait.
    // The worker must also skip a TLS server presenting the wrong identity.
    let wrong = Laptop::new().await;
    let wrong_address = wrong.listener.local_addr().unwrap().to_string();
    let addresses = vec![
        wrong_address,
        laptop.listener.local_addr().unwrap().to_string(),
    ];
    let wrong_peer = tokio::spawn(async move {
        let (socket, _) = wrong.listener.accept().await.unwrap();
        let trust = PeerTrust::new(wrong.gateway.ca_der(), wrong.gateway.leaf_digest(), None);
        assert!(
            accept(
                socket,
                &trust,
                &wrong.identity,
                Phase::Active,
                candidate_deadline(tokio::time::Instant::now()),
            )
            .await
            .is_err()
        );
    });
    let update = Frame {
        data: Some(
            serde_json::to_vec(&AddressUpdateRequest {
                addresses: addresses.clone(),
            })
            .unwrap(),
        ),
        ..frame(Operation::AddressUpdate)
    };
    bounded(request(directory.path(), update)).await.unwrap();
    let peer = laptop.session().await;
    bounded(peer.control(laptop.published())).await.unwrap();
    bounded(wrong_peer).await.unwrap();
    peer.shutdown().await;

    shutdown.send(true).unwrap();
    bounded(worker).await.unwrap().unwrap();
    bounded(local_gateway).await.unwrap();
    let store = Store::open(directory.path()).unwrap();
    assert!(
        matches!(store.read().unwrap(), Some(Record::Grant(grant)) if grant.addresses == addresses)
    );
}

#[tokio::test]
async fn tether_owner_socket_waits_in_non_dialable_states() {
    let laptop = Laptop::new().await;
    let mut pending = laptop.grant.clone();
    pending.phase = Phase::Issued;
    for expected in [
        Phase::Disabled,
        Phase::Inviting,
        Phase::Issued,
        Phase::Revoked,
    ] {
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        match expected {
            Phase::Inviting => {
                invite(
                    &mut store,
                    &directory.path().join("invitation.json"),
                    [1; 32],
                )
                .unwrap();
            }
            Phase::Issued => {
                store.commit(None, &Record::Grant(pending.clone())).unwrap();
            }
            Phase::Revoked => {
                store.commit(None, &Record::Grant(pending.clone())).unwrap();
                let reply = revoke_stopped(&mut store, frame(Operation::Revoke)).unwrap();
                confirm(&mut store, &reply).unwrap();
            }
            _ => {}
        }
        let mut state = test_server_state().await;
        Arc::get_mut(&mut state).unwrap().config.tether_state_dir =
            Some(directory.path().to_path_buf());
        let (shutdown, rx) = watch::channel(false);
        let worker = tokio::spawn(run_gateway(state, store, rx));
        let expected = match expected {
            Phase::Inviting | Phase::Issued => Phase::Incomplete,
            state => state,
        };
        // A malformed local request must not bring down the socket.
        assert_eq!(
            status(directory.path()).await.status.unwrap().state,
            expected
        );
        drop(
            tokio::net::UnixStream::connect(directory.path().join("control.sock"))
                .await
                .unwrap(),
        );
        assert_eq!(
            status(directory.path()).await.status.unwrap().state,
            expected
        );
        shutdown.send(true).unwrap();
        bounded(worker).await.unwrap().unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), laptop.listener.accept())
            .await
            .is_err()
    );
}

async fn send_setup(channel: &mut Channel, record: &Frame) {
    channel
        .write_all(&openshell_tether::wire::encode(record).unwrap())
        .await
        .unwrap();
    channel.flush().await.unwrap();
}

#[tokio::test]
async fn tether_approval_dispatch() {
    use base64::Engine as _;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

    let gateway_dir = owner_tempdir();
    let laptop_dir = owner_tempdir();
    let (_pki, mut config, user_cert, server_ca, _) = identity::tests::fixture();
    config.tether_state_dir = Some(gateway_dir.path().to_path_buf());
    let tls = config.tls.as_ref().unwrap();
    let acceptor = crate::TlsAcceptor::from_files(
        &tls.cert_path,
        &tls.key_path,
        tls.client_ca_path.as_deref(),
        tls.require_client_auth,
        None,
        None,
        Vec::new(),
    )
    .unwrap();
    let mut state = test_server_state().await;
    Arc::get_mut(&mut state).unwrap().config = config;
    state.tls_acceptor.store(Some(Arc::new(acceptor)));
    let (shutdown, rx) = watch::channel(false);
    let worker = tokio::spawn(run_gateway(
        state.clone(),
        Store::open(gateway_dir.path()).unwrap(),
        rx,
    ));
    assert_eq!(
        status(gateway_dir.path()).await.status.unwrap().state,
        Phase::Disabled
    );

    let mut laptop_store = Store::open(laptop_dir.path()).unwrap();
    let client_key = openshell_crypto::pki::generate_keypair().unwrap();
    let digest = openshell_crypto::sha256(&client_key.public_key_der()).unwrap();
    let csr = openshell_crypto::pki::create_request(&client_key).unwrap();
    let invitation_path = laptop_dir.path().join("invitation.json");
    let invitation = invite(&mut laptop_store, &invitation_path, digest).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut approval = Frame {
        data: Some(
            serde_json::to_vec(&ApproveRequest {
                invitation: invitation_path,
                user_cert,
                server_ca,
                addresses: vec![listener.local_addr().unwrap().to_string()],
            })
            .unwrap(),
        ),
        ..frame(Operation::Approve)
    };

    let preview = Frame {
        operation: Operation::ApprovalPreview,
        ..approval.clone()
    };
    let preview = bounded(request(gateway_dir.path(), preview)).await.unwrap();
    assert_eq!(
        preview.operation,
        Operation::ApprovalPreview,
        "{:?}",
        preview.message
    );
    approval.receipt = preview.receipt;

    let laptop = async {
        let (socket, _) = listener.accept().await.unwrap();
        assert_eq!(
            status(gateway_dir.path()).await.status.unwrap().state,
            Phase::Disabled,
        );
        let deadline = candidate_deadline(tokio::time::Instant::now());
        let ignored_trust = PeerTrust::new(vec![1], [1; 32], None);
        let mut channel = accept(
            socket,
            &ignored_trust,
            &invitation.transport,
            Phase::Inviting,
            deadline,
        )
        .await
        .unwrap();
        let claim_frame = verify_candidate(&mut channel, Phase::Inviting, deadline)
            .await
            .unwrap();
        let claimed = claim(
            &mut laptop_store,
            &claim_frame,
            invitation.record.expires_at_ms - 1,
        )
        .unwrap();
        send_setup(
            &mut channel,
            &Frame {
                operation: Operation::ClaimAccepted,
                receipt: Some(claimed.gateway_transport_leaf_digest),
                data: None,
                ..claim_frame
            },
        )
        .await;
        drop(channel);

        let (socket, _) = listener.accept().await.unwrap();
        let trust = PeerTrust::new(
            claimed.gateway_transport_ca,
            claimed.gateway_transport_leaf_digest,
            None,
        );
        let mut channel = accept(
            socket,
            &trust,
            &invitation.transport,
            Phase::Claimed,
            deadline,
        )
        .await
        .unwrap();
        let enrollment = Frame {
            pair_id: Some(claimed.pairing_id),
            enrollment_id: Some(claimed.invitation_id),
            ..frame(Operation::CertificateRequest)
        };
        send_setup(
            &mut channel,
            &Frame {
                data: Some(csr),
                ..enrollment.clone()
            },
        )
        .await;
        let grant = verify_candidate(&mut channel, Phase::Claimed, deadline)
            .await
            .unwrap();
        assert_eq!(grant.operation, Operation::Grant);
        let payload: GrantPayload = serde_json::from_slice(grant.data.as_deref().unwrap()).unwrap();
        assert_eq!(payload.subject, "alice");
        let decode = |value: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(value)
                .unwrap()
        };
        let leaf = decode(&payload.issued_leaf);
        let receipt = grant.receipt;
        send_setup(
            &mut channel,
            &Frame {
                operation: Operation::Prepared,
                receipt,
                ..enrollment.clone()
            },
        )
        .await;
        let committed = verify_candidate(&mut channel, Phase::Claimed, deadline)
            .await
            .unwrap();
        assert_eq!(committed.operation, Operation::Committed);
        assert_eq!(committed.receipt, receipt);
        let publication = Frame {
            operation: Operation::Published,
            receipt,
            data: Some(leaf.clone()),
            ..enrollment
        };
        send_setup(&mut channel, &publication).await;
        let published = verify_candidate(&mut channel, Phase::Committed, deadline)
            .await
            .unwrap();
        assert_eq!(published.operation, Operation::PublicationAcknowledged);
        assert_eq!(published.receipt, receipt);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(decode(&payload.server_ca).into()).unwrap();
        let client_tls = openshell_crypto::tls::client_builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![leaf.into(), decode(&payload.public_client_issuer).into()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    client_key.serialize_der().unwrap(),
                )),
            )
            .unwrap();
        (trust, publication, client_tls)
    };

    let (approval, (trust, publication, client_tls)) = bounded(Box::pin(async {
        tokio::join!(request(gateway_dir.path(), approval), laptop)
    }))
    .await;
    let approval = approval.unwrap();
    assert_eq!(
        approval.operation,
        Operation::StatusResponse,
        "{:?}",
        approval.message
    );
    assert_eq!(approval.status.unwrap().state, Phase::Published);
    assert_eq!(
        status(gateway_dir.path()).await.generation,
        approval.generation
    );

    let (socket, _) = bounded(listener.accept()).await.unwrap();
    let channel = bounded(accept(
        socket,
        &trust,
        &invitation.transport,
        Phase::Active,
        candidate_deadline(tokio::time::Instant::now()),
    ))
    .await
    .unwrap();
    let peer = Session::open(channel, Side::Laptop, publication.receipt.unwrap())
        .await
        .unwrap();
    bounded(peer.control(publication)).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls));
    let connect_client = || async {
        connector
            .connect(
                ServerName::try_from("127.0.0.1").unwrap(),
                peer.client().await.unwrap(),
            )
            .await
            .unwrap()
    };
    // Both clients complete their independent inner handshakes while the
    // other is still open. Closing the peer must release both drain leases.
    let clients = bounded(async { tokio::join!(connect_client(), connect_client()) }).await;
    peer.shutdown().await;
    assert!(
        state
            .gateway_connections
            .drain(Duration::from_secs(2))
            .await
    );
    drop(clients);
    shutdown.send(true).unwrap();
    bounded(worker).await.unwrap().unwrap();
}
