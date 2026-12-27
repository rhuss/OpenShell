// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::grpc::test_support::test_server_state;
use openshell_core::proto::{HealthRequest, open_shell_client::OpenShellClient};
use openshell_tether::control::request;
use openshell_tether::enrollment::{GrantPayload, LocalEnrollment, claim, invite, read_reply};
use openshell_tether::retry::{HEALTHY_SESSION, MAX_SHORT_SESSION_DELAY, SHORT_SESSION_DELAY};
use openshell_tether::session::SessionError;
use openshell_tether::state::StoredTransportIdentity;
use openshell_tether::transport::{Channel, accept};
use openshell_tether::wire::PairId;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tokio::io::AsyncReadExt;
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

struct Laptop {
    listener: TcpListener,
    identity: TransportIdentity,
    gateway: TransportIdentity,
    grant: GrantRecord,
}

impl Laptop {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let identity = TransportIdentity::generate(Side::Laptop).unwrap();
        let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
        let grant = GrantRecord {
            pairing_id: PairId([1; 16]),
            enrollment_id: [2; 32],
            generation: 1,
            phase: Phase::Committed,
            addresses: vec![listener.local_addr().unwrap().to_string()],
            laptop_transport_ca: identity.ca_der().to_vec(),
            laptop_transport_leaf_digest: identity.leaf_digest(),
            gateway_transport_identity: StoredTransportIdentity::from(&gateway),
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
        let trust = PeerTrust::new(self.gateway.ca_der(), self.gateway.leaf_digest(), None);
        let channel = tokio::time::timeout(wait, async {
            loop {
                let (socket, _) = self.listener.accept().await.unwrap();
                // A worker stopped by an earlier case can leave a dial in the
                // backlog whose handshake never completes; skip it.
                if let Ok(channel) = accept(
                    socket,
                    Some(&trust),
                    &self.identity,
                    ChannelPurpose::Active,
                    candidate_deadline(Instant::now()),
                )
                .await
                {
                    break channel;
                }
            }
        })
        .await
        .expect("gateway did not reconnect");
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

/// A running gateway worker over the tether state in `path`.
struct Worker {
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Worker {
    async fn start(path: &Path) -> Self {
        let mut state = test_server_state().await;
        Arc::get_mut(&mut state).unwrap().config.tether_state_dir = Some(path.to_path_buf());
        let (shutdown, rx) = watch::channel(false);
        let task = spawn_gateway(&state, rx).await.unwrap().unwrap();
        wait_for_owner(path).await;
        Self { shutdown, task }
    }

    async fn stop(self) {
        self.shutdown.send(true).unwrap();
        bounded(self.task).await.unwrap();
    }
}

/// Wait until the worker owns the control socket, so requests reach it
/// instead of the stopped-owner fallback.
async fn wait_for_owner(path: &Path) {
    bounded(async {
        while !path.join("control.sock").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

fn commit_grant(path: &Path, grant: &GrantRecord) {
    Store::open(path)
        .unwrap()
        .commit(None, &Record::Grant(grant.clone()))
        .unwrap();
}

#[tokio::test]
async fn tether_pending_control() {
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &laptop.grant);

    // Each invalid publication is checked on a fresh worker, so the test does
    // not wait out the failure backoff between cases.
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
        let worker = Worker::start(directory.path()).await;
        let peer = laptop.session().await;
        reject_early_client(&peer, &laptop.grant).await;
        assert!(bounded(peer.control(invalid)).await.is_err());
        if let Ok(mut client) = bounded(peer.client()).await {
            assert!(bounded(client.read(&mut [0])).await.is_err());
        }
        let inspection = status(directory.path()).await;
        assert_eq!(inspection.generation, Some(laptop.grant.generation));
        assert_ne!(inspection.status.unwrap().state, Phase::Connected);
        peer.shutdown().await;
        worker.stop().await;
    }

    // A reconnect carrying the correct receipt activates once. Losing that
    // session still allows the same committed receipt on the next connection,
    // after the short wait for a session that ended before it proved healthy.
    let worker = Worker::start(directory.path()).await;
    let mut ended = None;
    for _ in 0..2 {
        let peer = laptop.session().await;
        if let Some(ended) = ended {
            assert!(Instant::now() - ended >= SHORT_SESSION_DELAY / 2);
        }
        let reply = bounded(peer.control(published.clone())).await.unwrap();
        assert_eq!(reply.operation, Operation::PublicationAcknowledged);
        assert_eq!(reply.receipt, published.receipt);
        assert_eq!(reply.generation, Some(laptop.grant.generation + 1));
        let duplicate = bounded(peer.control(published.clone())).await.unwrap();
        assert_eq!(duplicate.receipt, reply.receipt);
        assert_eq!(duplicate.generation, reply.generation);
        peer.shutdown().await;
        ended = Some(Instant::now());
    }
    worker.stop().await;

    // A pending withdrawal is delivered as the first exchange. Even the
    // previously accepted receipt must fail to open clients after it.
    let worker = Worker::start(directory.path()).await;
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
    worker.stop().await;

    let worker = Worker::start(directory.path()).await;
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
    worker.stop().await;
}

#[tokio::test]
async fn tether_opt_in() {
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &laptop.grant);
    let state = test_server_state().await;
    let (_shutdown, shutdown_rx) = watch::channel(false);
    assert!(spawn_gateway(&state, shutdown_rx).await.unwrap().is_none());

    assert!(!directory.path().join("control.sock").exists());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), laptop.listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn tether_control_socket_failure_stops_startup() {
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &laptop.grant);
    let socket = directory.path().join("control.sock");
    std::fs::write(&socket, "not a socket").unwrap();
    let mut state = test_server_state().await;
    Arc::get_mut(&mut state).unwrap().config.tether_state_dir =
        Some(directory.path().to_path_buf());
    let (_shutdown, rx) = watch::channel(false);
    let Err(error) = spawn_gateway(&state, rx).await else {
        panic!("the gateway started without its tether control socket");
    };
    assert!(error.to_string().contains("control"), "{error}");
    assert_eq!(std::fs::read_to_string(&socket).unwrap(), "not a socket");
    // The failed start releases the state directory.
    Store::open(directory.path()).unwrap();
}

#[tokio::test]
async fn tether_start_waits_for_a_brief_lock() {
    let directory = owner_tempdir();
    let mut state = test_server_state().await;
    Arc::get_mut(&mut state).unwrap().config.tether_state_dir =
        Some(directory.path().to_path_buf());
    // A status command holds the directory of a stopped gateway for a moment.
    let inspection = Store::open(directory.path()).unwrap();
    let released = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(inspection);
    });
    let (shutdown, rx) = watch::channel(false);
    let worker = spawn_gateway(&state, rx)
        .await
        .expect("a status command kept the gateway from starting")
        .unwrap();
    released.await.unwrap();
    shutdown.send(true).unwrap();
    bounded(worker).await.unwrap();

    // Another owner that stays is still an error.
    let _owner = Store::open(directory.path()).unwrap();
    let (_shutdown, rx) = watch::channel(false);
    let Err(error) = bounded(spawn_gateway(&state, rx)).await else {
        panic!("two owners share a state directory");
    };
    assert!(error.to_string().contains("already locked"), "{error}");
}

#[tokio::test]
async fn tether_route_change() {
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &laptop.grant);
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

    let worker = spawn_gateway(&state, shutdown_rx).await.unwrap().unwrap();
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
    let outage = Instant::now();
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
                Some(&trust),
                &wrong.identity,
                ChannelPurpose::Active,
                candidate_deadline(Instant::now()),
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
    bounded(worker).await.unwrap();
    bounded(local_gateway).await.unwrap();
    let store = Store::open(directory.path()).unwrap();
    assert!(
        matches!(store.read().unwrap(), Some(Record::Grant(grant)) if grant.addresses == addresses)
    );
}

#[tokio::test]
async fn tether_owner_change_restarts_the_schedule() {
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &laptop.grant);
    let worker = Worker::start(directory.path()).await;

    // The only route fails, so the worker waits at least five seconds.
    drop(bounded(laptop.listener.accept()).await.unwrap());
    wait_for_state(directory.path(), Phase::Retrying).await;

    // The owner confirms the same route. The worker tries it at once instead
    // of counting the failed attempt a second time.
    let update = Frame {
        data: Some(
            serde_json::to_vec(&AddressUpdateRequest {
                addresses: laptop.grant.addresses.clone(),
            })
            .unwrap(),
        ),
        ..frame(Operation::AddressUpdate)
    };
    let updated = bounded(request(directory.path(), update)).await.unwrap();
    assert_eq!(updated.operation, Operation::StatusResponse);
    drop(
        tokio::time::timeout(Duration::from_secs(2), laptop.listener.accept())
            .await
            .expect("the owner change did not end the retry wait")
            .unwrap(),
    );

    // The next failure waits on the first step of a new schedule.
    let wait = bounded(async {
        loop {
            let route = status(directory.path()).await.status.unwrap();
            let wait = route.next_attempt_at.unwrap() - now_ms().unwrap();
            // An attempt in progress has no wait left.
            if wait > 1_000 {
                break wait;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(wait <= 6_000, "{wait}");
    worker.stop().await;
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
        drop(store);
        let mut state = test_server_state().await;
        Arc::get_mut(&mut state).unwrap().config.tether_state_dir =
            Some(directory.path().to_path_buf());
        let (shutdown, rx) = watch::channel(false);
        let worker = spawn_gateway(&state, rx).await.unwrap().unwrap();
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
        bounded(worker).await.unwrap();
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

/// A gateway with ordinary mTLS users and tether state, ready to approve.
struct ApprovalGateway {
    directory: tempfile::TempDir,
    _pki: tempfile::TempDir,
    state: Arc<ServerState>,
    worker: Worker,
    user_cert: PathBuf,
    server_ca: PathBuf,
}

impl ApprovalGateway {
    async fn start() -> Self {
        Self::start_with(|_| None).await
    }

    /// Start with the grant that `saved` derives from the user approval.
    async fn start_with(saved: impl FnOnce(identity::Approval) -> Option<GrantRecord>) -> Self {
        Self::start_configured(saved, |_| {}).await
    }

    async fn start_configured(
        saved: impl FnOnce(identity::Approval) -> Option<GrantRecord>,
        configure: impl FnOnce(&mut openshell_core::Config),
    ) -> Self {
        let directory = owner_tempdir();
        let (pki, mut config, user_cert, server_ca, _) = identity::tests::fixture();
        config.tether_state_dir = Some(directory.path().to_path_buf());
        let approval = identity::approval(&config, &user_cert, &server_ca).unwrap();
        if let Some(grant) = saved(approval) {
            commit_grant(directory.path(), &grant);
        }
        configure(&mut config);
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
        let task = spawn_gateway(&state, rx).await.unwrap().unwrap();
        wait_for_owner(directory.path()).await;
        Self {
            directory,
            _pki: pki,
            state,
            worker: Worker { shutdown, task },
            user_cert,
            server_ca,
        }
    }

    fn path(&self) -> &Path {
        self.directory.path()
    }

    fn approval(&self, invitation: &Path, addresses: Vec<String>) -> Frame {
        Frame {
            data: Some(
                serde_json::to_vec(&ApproveRequest {
                    invitation: invitation.to_path_buf(),
                    user_cert: self.user_cert.clone(),
                    server_ca: self.server_ca.clone(),
                    addresses,
                })
                .unwrap(),
            ),
            ..frame(Operation::Approve)
        }
    }

    /// The receipt that confirms the preview of `approval`.
    async fn preview_receipt(&self, approval: &Frame) -> Option<[u8; 32]> {
        let preview = Frame {
            operation: Operation::ApprovalPreview,
            ..approval.clone()
        };
        let preview = bounded(request(self.path(), preview)).await.unwrap();
        assert_eq!(
            preview.operation,
            Operation::ApprovalPreview,
            "{:?}",
            preview.message
        );
        preview.receipt
    }
}

#[tokio::test]
async fn tether_approval_dispatch() {
    use base64::Engine as _;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

    let laptop_dir = owner_tempdir();
    let gateway = ApprovalGateway::start().await;
    let gateway_dir = &gateway.directory;
    let state = gateway.state.clone();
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
    let mut approval = gateway.approval(
        &invitation_path,
        vec![listener.local_addr().unwrap().to_string()],
    );
    approval.receipt = gateway.preview_receipt(&approval).await;

    let laptop = async {
        let (socket, _) = listener.accept().await.unwrap();
        assert_eq!(
            status(gateway_dir.path()).await.status.unwrap().state,
            Phase::Disabled,
        );
        let deadline = candidate_deadline(Instant::now());
        let mut channel = accept(
            socket,
            None,
            &invitation.transport,
            ChannelPurpose::Claim,
            deadline,
        )
        .await
        .unwrap();
        let claim_frame = read_reply(&mut channel, deadline).await.unwrap();
        let claimed = claim(
            &mut laptop_store,
            &claim_frame,
            invitation.record.expires_at_ms - 1,
            LocalEnrollment {
                profile_name: "tether-demo".into(),
                client_key_reference: laptop_dir.path().join("user-key.pem").display().to_string(),
                listen_address: listener.local_addr().unwrap().to_string(),
                allow_wildcard: false,
                local_address: "127.0.0.1:17671".into(),
                signing_request: csr.clone(),
                laptop_transport_identity: StoredTransportIdentity::from(&invitation.transport),
            },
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
            Some(&trust),
            &invitation.transport,
            ChannelPurpose::Resume,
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
        let grant = read_reply(&mut channel, deadline).await.unwrap();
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
        let committed = read_reply(&mut channel, deadline).await.unwrap();
        assert_eq!(committed.operation, Operation::Committed);
        assert_eq!(committed.receipt, receipt);
        let publication = Frame {
            operation: Operation::Published,
            receipt,
            data: Some(leaf.clone()),
            ..enrollment
        };
        send_setup(&mut channel, &publication).await;
        let published = read_reply(&mut channel, deadline).await.unwrap();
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
        Some(&trust),
        &invitation.transport,
        ChannelPurpose::Active,
        candidate_deadline(Instant::now()),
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
    // Every program on the laptop reconnects at once after a wake-up. All
    // streams are open before the first handshake starts, and all succeed.
    let mut streams = Vec::new();
    for _ in 0..12 {
        streams.push(bounded(peer.client()).await.unwrap());
    }
    let mut burst = Vec::new();
    for stream in streams {
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let client = bounded(connector.connect(name, stream)).await;
        burst.push(client.expect("an authorized client was dropped"));
    }
    drop(burst);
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
    gateway.worker.stop().await;
}

#[tokio::test]
async fn tether_resumed_approval_replaces_routes() {
    let laptop_dir = owner_tempdir();
    let mut laptop_store = Store::open(laptop_dir.path()).unwrap();
    let invitation_path = laptop_dir.path().join("invitation.json");
    let invitation = invite(&mut laptop_store, &invitation_path, [3; 32]).unwrap();
    let mut laptop = Laptop::new().await;
    laptop.identity = invitation.transport;
    // The laptop is no longer reachable where it enrolled.
    let obsolete = TcpListener::bind("127.0.0.1:0").await.unwrap();
    laptop.grant = GrantRecord {
        enrollment_id: invitation.record.invitation_id,
        phase: Phase::Published,
        addresses: vec![obsolete.local_addr().unwrap().to_string()],
        laptop_transport_ca: laptop.identity.ca_der().to_vec(),
        laptop_transport_leaf_digest: laptop.identity.leaf_digest(),
        ..laptop.grant.clone()
    };
    let gateway = ApprovalGateway::start_with(|approval| {
        laptop.grant.subject = approval.identity.subject;
        laptop.grant.evidence_path = approval.evidence_path.display().to_string();
        laptop.grant.evidence_key_digest = Some(approval.evidence_key_digest);
        Some(laptop.grant.clone())
    })
    .await;

    let addresses = vec![laptop.listener.local_addr().unwrap().to_string()];
    let mut approval = gateway.approval(&invitation_path, addresses.clone());
    approval.receipt = gateway.preview_receipt(&approval).await;
    let approved = bounded(request(gateway.path(), approval)).await.unwrap();
    assert_eq!(
        approved.operation,
        Operation::StatusResponse,
        "{:?}",
        approved.message
    );
    assert_eq!(approved.status.unwrap().state, Phase::Published);

    // The worker leaves the obsolete address and reaches the laptop.
    let peer = laptop.session().await;
    let reply = bounded(peer.control(laptop.published())).await.unwrap();
    assert_eq!(reply.operation, Operation::PublicationAcknowledged);
    assert_eq!(reply.generation, approved.generation);
    peer.shutdown().await;
    let directory = gateway.directory;
    gateway.worker.stop().await;
    assert!(matches!(
        Store::open(directory.path()).unwrap().read().unwrap(),
        Some(Record::Grant(saved)) if saved.addresses == addresses
    ));
}

fn laptop_revoke(grant: &GrantRecord) -> Frame {
    Frame {
        pair_id: Some(grant.pairing_id),
        enrollment_id: Some(grant.enrollment_id),
        receipt: Some([42; 32]),
        ..frame(Operation::Revoke)
    }
}

async fn wait_for_state(path: &Path, expected: Phase) -> Frame {
    bounded(async {
        loop {
            let inspection = status(path).await;
            if inspection.status.as_ref().unwrap().state == expected {
                return inspection;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
}

#[tokio::test]
async fn tether_failed_peer_withdrawal_is_delivered() {
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &laptop.grant);
    let worker = Worker::start(directory.path()).await;
    let revoke = laptop_revoke(&laptop.grant);

    // The gateway saves the laptop's withdrawal, then loses the laptop before
    // it proves delivery.
    let peer = laptop.session().await;
    let reply = bounded(peer.control(revoke.clone())).await.unwrap();
    assert_eq!(reply.operation, Operation::RevokeAcknowledged);
    peer.shutdown().await;

    // The worker delivers the saved withdrawal at once instead of redialing
    // the withdrawn grant.
    let peer = laptop.session().await;
    let notice = bounded(peer.control(revoke)).await.unwrap();
    assert_eq!(notice.operation, Operation::RevokeAcknowledged);
    let confirmation = Frame {
        operation: Operation::RevokeAcknowledged,
        ..notice
    };
    let confirmed = bounded(peer.control(confirmation)).await.unwrap();
    assert_eq!(confirmed.receipt, Some([42; 32]));
    peer.shutdown().await;
    wait_for_state(directory.path(), Phase::Revoked).await;
    worker.stop().await;
}

/// Relay the gateway's connections to `laptop`. While the returned switch is
/// on, what the gateway sends is lost on the way.
async fn lossy_route(laptop: &TcpListener) -> (String, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let target = laptop.local_addr().unwrap();
    let (lost, losing) = watch::channel(false);
    tokio::spawn(async move {
        while let Ok((gateway, _)) = listener.accept().await {
            let Ok(laptop) = openshell_core::net::connect_tcp_nodelay_best_effort(target).await
            else {
                continue;
            };
            let losing = losing.clone();
            tokio::spawn(async move {
                let (mut from_gateway, mut to_gateway) = gateway.into_split();
                let (mut from_laptop, mut to_laptop) = laptop.into_split();
                let outbound = async {
                    let mut buffer = [0; 4096];
                    while let Ok(length @ 1..) = from_gateway.read(&mut buffer).await {
                        if !*losing.borrow()
                            && to_laptop.write_all(&buffer[..length]).await.is_err()
                        {
                            break;
                        }
                    }
                };
                tokio::select! {
                    () = outbound => {}
                    _ = tokio::io::copy(&mut from_laptop, &mut to_gateway) => {}
                }
            });
        }
    });
    (address, lost)
}

#[tokio::test]
async fn tether_lost_final_withdrawal_reply_is_repeated() {
    let capture = openshell_ocsf::test_support::OcsfCapture::default();
    let _capture = capture.install();
    let mut laptop = Laptop::new().await;
    let (address, lost) = lossy_route(&laptop.listener).await;
    laptop.grant.addresses = vec![address];
    let directory = owner_tempdir();
    commit_grant(directory.path(), &laptop.grant);
    let mut worker = Worker::start(directory.path()).await;
    let revoke = laptop_revoke(&laptop.grant);

    // The laptop proves delivery, but the gateway's final reply is lost.
    let peer = laptop.session().await;
    let notice = bounded(peer.control(revoke.clone())).await.unwrap();
    assert_eq!(notice.operation, Operation::RevokeAcknowledged);
    lost.send_replace(true);
    let proof = Frame {
        operation: Operation::RevokeAcknowledged,
        ..notice
    };
    tokio::select! {
        reply = peer.control(proof.clone()) => panic!("the final reply arrived: {reply:?}"),
        _ = wait_for_state(directory.path(), Phase::Revoked) => {}
    }
    peer.shutdown().await;
    lost.send_replace(false);

    // The state file reads like a finished withdrawal, so that an older build
    // starts with it. What the retry needs is saved next to it.
    assert!(saved_json(directory.path(), "state.json")["record"]["control"].is_null());
    assert!(directory.path().join(DELIVERY_FILE).exists());

    // The laptop still waits for the reply, also after the gateway restarts.
    // Its next contact finishes the same withdrawal and nothing else.
    for restart in [false, true] {
        if restart {
            worker.stop().await;
            worker = Worker::start(directory.path()).await;
        }
        let peer = laptop.session().await;
        let notice = bounded(peer.control(revoke.clone())).await.unwrap();
        assert_eq!(notice.operation, Operation::RevokeAcknowledged);
        assert_eq!(notice.receipt, revoke.receipt);
        reject_early_client(&peer, &laptop.grant).await;
        assert_eq!(
            status(directory.path()).await.status.unwrap().state,
            Phase::Revoked
        );
        if restart {
            let reply = bounded(peer.control(proof.clone())).await.unwrap();
            assert_eq!(reply.operation, Operation::RevokeAcknowledged);
            assert_eq!(reply.receipt, revoke.receipt);
            // The gateway ends the session once it knows the reply arrived.
            bounded(peer.closed()).await;
        }
        peer.shutdown().await;
    }
    assert!(
        tokio::time::timeout(Duration::from_secs(1), laptop.listener.accept())
            .await
            .is_err(),
        "the gateway kept dialing after the final reply arrived"
    );
    worker.stop().await;
    // The gateway log shows the withdrawal and its delivery once each.
    let states: Vec<_> = capture
        .json_events()
        .iter()
        .filter_map(|event| event["state"].as_str().map(str::to_owned))
        .filter(|state| state.contains("revoked") || state.contains("withdrawal"))
        .collect();
    // Each gateway process reports its own retry once.
    assert_eq!(
        states,
        [
            "tether_revoked",
            "tether_withdrawal_confirmed",
            "tether_withdrawal_reply_retry_started",
            "tether_withdrawal_reply_retry_started",
            "tether_withdrawal_reply_retry_ended",
        ]
    );
    assert!(!directory.path().join(DELIVERY_FILE).exists());
    let Some(Record::Revocation(saved)) = Store::open(directory.path()).unwrap().read().unwrap()
    else {
        panic!("withdrawal record missing");
    };
    assert!(saved.control.is_none());
}

const DELIVERY_FILE: &str = "withdrawal-delivery.json";
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

fn saved_json(directory: &Path, name: &str) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(directory.join(name)).unwrap()).unwrap()
}

fn save_private(path: &Path, contents: &[u8]) {
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Save a withdrawal of `grant` that the laptop confirmed at
/// `confirmed_at_ms`, and whose final reply may have been lost. Returns the
/// contents of the delivery file.
fn save_unproven_delivery(
    directory: &Path,
    grant: &GrantRecord,
    confirmed_at_ms: i64,
) -> serde_json::Value {
    commit_grant(directory, grant);
    let mut store = Store::open(directory).unwrap();
    let revoked = revoke_stopped(&mut store, frame(Operation::Revoke)).unwrap();
    let pending = saved_json(directory, "state.json");
    confirm(&mut store, &revoked).unwrap();
    let record = &pending["record"];
    let delivery = serde_json::json!({
        "version": 1,
        "delivery": {
            "pairing_id": record["pairing_id"],
            "enrollment_id": record["enrollment_id"],
            "receipt": record["receipt"],
            "confirmed_at_ms": confirmed_at_ms,
            "control": record["control"],
        },
    });
    save_private(
        &directory.join(DELIVERY_FILE),
        delivery.to_string().as_bytes(),
    );
    delivery
}

/// Withdrawal events with the reason for the end of a retry.
fn withdrawal_events(capture: &openshell_ocsf::test_support::OcsfCapture) -> Vec<String> {
    capture
        .json_events()
        .iter()
        .filter_map(|event| {
            let state = event["state"]
                .as_str()
                .filter(|state| state.contains("withdrawal"))?;
            let reason = event["unmapped"]["reason"].as_str();
            Some(reason.map_or_else(|| state.to_owned(), |reason| format!("{state}: {reason}")))
        })
        .collect()
}

async fn wait_until_removed(path: &Path) {
    while path.exists() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn tether_final_reply_is_repeated_with_a_limit() {
    let capture = openshell_ocsf::test_support::OcsfCapture::default();
    let _capture = capture.install();
    let mut laptop = Laptop::new().await;
    let directory = owner_tempdir();
    let hour_ms = DAY_MS / 24;
    let confirmed_at_ms = now_ms().unwrap() - DAY_MS + hour_ms;
    save_unproven_delivery(directory.path(), &laptop.grant, confirmed_at_ms);
    let worker = Worker::start(directory.path()).await;

    // The gateway still dials, and its status names the end of the retry.
    drop(bounded(laptop.listener.accept()).await.unwrap());
    let retrying = status(directory.path()).await.status.unwrap();
    assert_eq!(retrying.state, Phase::Revoked);
    assert_eq!(retrying.expires_at, Some(confirmed_at_ms + DAY_MS));
    worker.stop().await;
    assert_eq!(
        withdrawal_events(&capture),
        ["tether_withdrawal_reply_retry_started"]
    );

    // The time ran out while the gateway was stopped. It does not dial again,
    // but it says that the retry is over.
    let directory = owner_tempdir();
    save_unproven_delivery(
        directory.path(),
        &laptop.grant,
        now_ms().unwrap() - DAY_MS - hour_ms,
    );
    laptop.listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker = Worker::start(directory.path()).await;
    bounded(wait_until_removed(&directory.path().join(DELIVERY_FILE))).await;
    let ended = status(directory.path()).await.status.unwrap();
    assert_eq!(ended.state, Phase::Revoked);
    assert_eq!(ended.expires_at, None);
    worker.stop().await;
    assert_eq!(
        withdrawal_events(&capture)[1..],
        ["tether_withdrawal_reply_retry_ended: time_limit"]
    );
}

#[tokio::test]
async fn tether_reply_retry_does_not_depend_on_the_clock() {
    let capture = openshell_ocsf::test_support::OcsfCapture::default();
    let _capture = capture.install();
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    // The clock was ten days ahead when the laptop confirmed.
    let confirmed_at_ms = now_ms().unwrap() + 10 * DAY_MS;
    let saved = save_unproven_delivery(directory.path(), &laptop.grant, confirmed_at_ms);
    // Refuse every attempt at once.
    drop(laptop.listener);
    let worker = Worker::start(directory.path()).await;
    let end = status(directory.path()).await.status.unwrap().expires_at;
    assert!(end.unwrap() <= now_ms().unwrap() + DAY_MS, "{end:?}");
    // The saved time stays, because the clock may be wrong now instead.
    assert_eq!(saved_json(directory.path(), DELIVERY_FILE), saved);

    // Only the timers move on. The wall clock never reaches the end.
    tokio::time::pause();
    let started = Instant::now();
    while directory.path().join(DELIVERY_FILE).exists() {
        assert!(
            started.elapsed() < Duration::from_hours(30),
            "the retry outlived its limit"
        );
        tokio::time::sleep(Duration::from_mins(1)).await;
    }
    let waited = started.elapsed();
    tokio::time::resume();
    assert!(
        waited >= Duration::from_hours(23) && waited <= Duration::from_hours(25),
        "{waited:?}"
    );
    worker.stop().await;
    assert_eq!(
        withdrawal_events(&capture),
        [
            "tether_withdrawal_reply_retry_started",
            "tether_withdrawal_reply_retry_ended: time_limit",
        ]
    );
}

#[tokio::test]
async fn tether_unsaved_confirmation_still_gets_its_reply() {
    if rustix::process::geteuid().is_root() {
        // Directory permissions do not bind root, so the save cannot fail.
        return;
    }
    let capture = openshell_ocsf::test_support::OcsfCapture::default();
    let _capture = capture.install();
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &laptop.grant);
    let worker = Worker::start(directory.path()).await;
    let mode = |mode| {
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let revoke = laptop_revoke(&laptop.grant);
    let peer = laptop.session().await;
    let notice = bounded(peer.control(revoke.clone())).await.unwrap();
    let proof = Frame {
        operation: Operation::RevokeAcknowledged,
        ..notice
    };

    // The laptop confirms while the gateway cannot save anything. The gateway
    // must not answer what it has not saved.
    mode(0o500);
    assert!(bounded(peer.control(proof.clone())).await.is_err());
    peer.shutdown().await;
    assert!(withdrawal_events(&capture).is_empty());
    mode(0o700);

    // It saves the confirmation later and still gives the final reply.
    let peer = laptop.session().await;
    let notice = bounded(peer.control(revoke)).await.unwrap();
    assert_eq!(notice.operation, Operation::RevokeAcknowledged);
    let reply = bounded(peer.control(proof)).await.unwrap();
    assert_eq!(reply.operation, Operation::RevokeAcknowledged);
    bounded(peer.closed()).await;
    peer.shutdown().await;
    bounded(wait_until_removed(&directory.path().join(DELIVERY_FILE))).await;
    worker.stop().await;
    assert_eq!(
        withdrawal_events(&capture),
        [
            "tether_withdrawal_confirmed",
            "tether_withdrawal_reply_retry_started",
            "tether_withdrawal_reply_retry_ended: delivered",
        ]
    );
}

#[tokio::test]
async fn tether_unusable_delivery_file_is_ignored() {
    let laptop = Laptop::new().await;
    let now = now_ms().unwrap();
    for case in [
        "missing",
        "corrupt",
        "shared",
        "directory",
        "foreign",
        "newer",
    ] {
        let directory = owner_tempdir();
        let path = directory.path().join(DELIVERY_FILE);
        let mut delivery = save_unproven_delivery(directory.path(), &laptop.grant, now);
        match case {
            "missing" => std::fs::remove_file(&path).unwrap(),
            "corrupt" => save_private(&path, b"{"),
            "shared" => {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            "directory" => {
                std::fs::remove_file(&path).unwrap();
                std::fs::create_dir(&path).unwrap();
            }
            "foreign" => {
                delivery["delivery"]["pairing_id"] =
                    serde_json::to_value(PairId([0xee; 16])).unwrap();
                save_private(&path, delivery.to_string().as_bytes());
            }
            _ => {
                delivery["version"] = 2.into();
                save_private(&path, delivery.to_string().as_bytes());
            }
        }
        let worker = Worker::start(directory.path()).await;
        assert_eq!(
            status(directory.path()).await.status.unwrap().state,
            Phase::Revoked,
            "{case}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), laptop.listener.accept())
                .await
                .is_err(),
            "{case}"
        );
        worker.stop().await;
        // Key material that nothing can use does not stay behind.
        assert!(case == "directory" || !path.exists(), "{case}");
    }
}

#[tokio::test]
async fn tether_older_confirmed_record_is_moved() {
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    // The previous build kept the control state in a confirmed record.
    commit_grant(directory.path(), &laptop.grant);
    revoke_stopped(
        &mut Store::open(directory.path()).unwrap(),
        frame(Operation::Revoke),
    )
    .unwrap();
    let mut state = saved_json(directory.path(), "state.json");
    state["record"]["status"] = "confirmed".into();
    save_private(
        &directory.path().join("state.json"),
        state.to_string().as_bytes(),
    );

    let worker = Worker::start(directory.path()).await;
    // It still finishes the exchange, from the new place.
    let peer = laptop.session().await;
    assert!(saved_json(directory.path(), "state.json")["record"]["control"].is_null());
    let revoke = Frame {
        receipt: status_receipt(&state),
        ..laptop_revoke(&laptop.grant)
    };
    let notice = bounded(peer.control(revoke.clone())).await.unwrap();
    assert_eq!(notice.operation, Operation::RevokeAcknowledged);
    let proof = Frame {
        operation: Operation::RevokeAcknowledged,
        ..notice
    };
    let reply = bounded(peer.control(proof)).await.unwrap();
    assert_eq!(reply.receipt, revoke.receipt);
    bounded(peer.closed()).await;
    peer.shutdown().await;
    bounded(async {
        while directory.path().join(DELIVERY_FILE).exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    worker.stop().await;
}

/// The receipt in the JSON form of a saved revocation.
fn status_receipt(state: &serde_json::Value) -> Option<[u8; 32]> {
    use base64::Engine as _;

    base64::engine::general_purpose::STANDARD
        .decode(state["record"]["receipt"].as_str()?)
        .ok()?
        .try_into()
        .ok()
}

#[tokio::test]
async fn tether_late_save_still_reaches_the_audit_log() {
    if rustix::process::geteuid().is_root() {
        // Directory permissions do not bind root, so the save cannot fail.
        return;
    }
    let capture = openshell_ocsf::test_support::OcsfCapture::default();
    let _capture = capture.install();
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &laptop.grant);
    let worker = Worker::start(directory.path()).await;
    let mode = |mode| {
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let revoked = || {
        capture
            .json_events()
            .iter()
            .filter(|event| event["state"] == "tether_revoked")
            .count()
    };

    // The decision takes effect at once but cannot be saved yet.
    let mut owner = tokio::net::UnixStream::connect(directory.path().join("control.sock"))
        .await
        .unwrap();
    mode(0o500);
    openshell_tether::wire::write_frame(&mut owner, &frame(Operation::Revoke))
        .await
        .unwrap();
    let reply = bounded(openshell_tether::wire::read_frame(&mut owner))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.operation, Operation::Error);
    assert_eq!(revoked(), 0);
    mode(0o700);
    wait_for_state(directory.path(), Phase::RevocationPending).await;
    bounded(async {
        while revoked() == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    worker.stop().await;
    assert_eq!(revoked(), 1);
}

#[tokio::test]
async fn tether_withdrawal_delivery_stops_at_expiry() {
    let laptop = Laptop::new().await;
    let mut grant = laptop.grant.clone();
    grant.expires_at_ms = now_ms().unwrap() + 2_000;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &grant);
    let worker = Worker::start(directory.path()).await;

    // The laptop accepts TCP but never completes a session.
    let revoked = bounded(request(directory.path(), frame(Operation::Revoke)))
        .await
        .unwrap();
    assert_eq!(revoked.operation, Operation::RevokeAcknowledged);
    let pending = status(directory.path()).await.status.unwrap();
    assert_eq!(pending.state, Phase::RevocationPending);
    assert_eq!(pending.expires_at, Some(grant.expires_at_ms));

    // Once the withdrawn credential expires, nothing remains to deliver.
    wait_for_state(directory.path(), Phase::Revoked).await;
    assert!(now_ms().unwrap() >= grant.expires_at_ms);
    while tokio::time::timeout(Duration::from_millis(100), laptop.listener.accept())
        .await
        .is_ok()
    {}
    assert!(
        tokio::time::timeout(Duration::from_secs(1), laptop.listener.accept())
            .await
            .is_err()
    );
    worker.stop().await;
    let Some(Record::Revocation(saved)) = Store::open(directory.path()).unwrap().read().unwrap()
    else {
        panic!("withdrawal record missing");
    };
    assert!(saved.control.is_none());
    assert_eq!(saved.receipt, revoked.receipt.unwrap());
}

#[tokio::test]
async fn tether_expired_grant_is_not_dialed() {
    let laptop = Laptop::new().await;
    let mut grant = laptop.grant.clone();
    grant.expires_at_ms = now_ms().unwrap() - 1_000;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &grant);
    let worker = Worker::start(directory.path()).await;

    let inspection = status(directory.path()).await.status.unwrap();
    assert_eq!(inspection.state, Phase::Expired);
    assert_eq!(inspection.last_error, Some(FailureKind::Expired));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), laptop.listener.accept())
            .await
            .is_err()
    );
    worker.stop().await;
}

#[tokio::test]
async fn tether_unreadable_state_refuses_only_new_clients() {
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &laptop.grant);
    let worker = Worker::start(directory.path()).await;
    let peer = laptop.session().await;
    bounded(peer.control(laptop.published())).await.unwrap();

    // The state cannot be read for a moment, as without free descriptors.
    let state = directory.path().join("state.json");
    let mode = |mode| {
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o644);
    let mut refused = peer.client().await.unwrap();
    assert!(!matches!(bounded(refused.read(&mut [0])).await, Ok(1)));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), peer.closed())
            .await
            .is_err(),
        "the session ended with its healthy clients"
    );
    mode(0o600);
    assert_eq!(
        status(directory.path()).await.status.unwrap().state,
        Phase::Connected
    );
    peer.shutdown().await;
    worker.stop().await;
}

#[tokio::test]
async fn tether_session_ends_at_grant_expiry() {
    let mut laptop = Laptop::new().await;
    laptop.grant.expires_at_ms = now_ms().unwrap() + 2_000;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &laptop.grant);
    let worker = Worker::start(directory.path()).await;

    let peer = laptop.session().await;
    let reply = bounded(peer.control(laptop.published())).await.unwrap();
    assert_eq!(reply.operation, Operation::PublicationAcknowledged);
    bounded(peer.closed()).await;
    assert!(now_ms().unwrap() >= laptop.grant.expires_at_ms);

    let inspection = status(directory.path()).await.status.unwrap();
    assert_eq!(inspection.state, Phase::Expired);
    assert_eq!(inspection.last_error, Some(FailureKind::Expired));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), laptop.listener.accept())
            .await
            .is_err()
    );
    worker.stop().await;
}

#[tokio::test]
async fn tether_approval_rejects_changed_and_concurrent_requests() {
    let laptop_dir = owner_tempdir();
    let gateway = ApprovalGateway::start().await;
    let mut laptop_store = Store::open(laptop_dir.path()).unwrap();
    let client_key = openshell_crypto::pki::generate_keypair().unwrap();
    let digest = openshell_crypto::sha256(&client_key.public_key_der()).unwrap();
    let invitation_path = laptop_dir.path().join("invitation.json");
    invite(&mut laptop_store, &invitation_path, digest).unwrap();
    let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = stalled.local_addr().unwrap().to_string();

    // A preview of one route list does not confirm another.
    let previewed = gateway.approval(&invitation_path, vec![address.clone()]);
    let receipt = gateway.preview_receipt(&previewed).await;
    let mut changed = gateway.approval(&invitation_path, vec!["192.0.2.30:443".into()]);
    changed.receipt = receipt;
    let rejected = bounded(request(gateway.path(), changed)).await.unwrap();
    assert_eq!(rejected.operation, Operation::Error);
    assert!(
        rejected
            .message
            .as_deref()
            .is_some_and(|message| message.contains("changed after preview"))
    );
    assert_eq!(
        status(gateway.path()).await.status.unwrap().state,
        Phase::Disabled
    );

    // A second approval is refused while the first one dials the laptop.
    let mut approval = previewed;
    approval.receipt = receipt;
    let first = {
        let path = gateway.path().to_path_buf();
        let approval = approval.clone();
        tokio::spawn(async move { request(&path, approval).await })
    };
    let (_socket, _) = bounded(stalled.accept()).await.unwrap();
    let second = bounded(request(gateway.path(), approval)).await.unwrap();
    assert_eq!(second.operation, Operation::Error);
    assert_eq!(second.failure, Some(FailureKind::ResourceExhausted));
    assert_eq!(
        status(gateway.path()).await.status.unwrap().state,
        Phase::Disabled
    );
    gateway.worker.stop().await;
    assert!(bounded(first).await.unwrap().is_err());
}

#[tokio::test]
async fn tether_approval_requires_mtls_users() {
    let oidc_only = |config: &mut openshell_core::Config| {
        config.mtls_auth.enabled = false;
        config.oidc = Some(openshell_core::OidcConfig {
            issuer: "https://issuer.example.com".into(),
            ca_bundle: None,
            dangerously_allow_insecure_http: false,
            jwks_allowed_origins: Vec::new(),
            audience: "openshell".into(),
            jwks_ttl_secs: 3600,
            roles_claim: "roles".into(),
            admin_role: "openshell-admin".into(),
            user_role: "openshell-user".into(),
            scopes_claim: String::new(),
        });
    };
    let unauthenticated = |config: &mut openshell_core::Config| {
        config.auth.allow_unauthenticated_users = true;
    };
    let modes: [fn(&mut openshell_core::Config); 2] = [oidc_only, unauthenticated];
    for configure in modes {
        let gateway = ApprovalGateway::start_configured(|_| None, configure).await;
        let laptop_dir = owner_tempdir();
        let invitation_path = laptop_dir.path().join("invitation.json");
        invite(
            &mut Store::open(laptop_dir.path()).unwrap(),
            &invitation_path,
            [3; 32],
        )
        .unwrap();
        let laptop = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addresses = vec![laptop.local_addr().unwrap().to_string()];
        for operation in [Operation::ApprovalPreview, Operation::Approve] {
            let refused = Frame {
                operation,
                receipt: Some([1; 32]),
                ..gateway.approval(&invitation_path, addresses.clone())
            };
            let reply = bounded(request(gateway.path(), refused)).await.unwrap();
            assert_eq!(reply.operation, Operation::Error);
            let message = reply.message.unwrap();
            assert!(message.contains("mTLS user authentication"), "{message}");
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), laptop.accept())
                .await
                .is_err()
        );
        let directory = gateway.directory;
        gateway.worker.stop().await;
        let store = Store::open(directory.path()).unwrap();
        assert!(store.read().unwrap().is_none());
        assert!(store.attempt().unwrap().is_none());
    }
}

#[tokio::test]
async fn tether_owner_commands_reject_stale_requests() {
    let laptop = Laptop::new().await;
    let directory = owner_tempdir();
    commit_grant(directory.path(), &laptop.grant);
    let worker = Worker::start(directory.path()).await;
    let pair = laptop.grant.pairing_id;
    let generation = laptop.grant.generation;
    let update = |pair_id, generation| Frame {
        pair_id: Some(pair_id),
        generation: Some(generation),
        data: Some(
            serde_json::to_vec(&AddressUpdateRequest {
                addresses: vec!["192.0.2.30:443".into()],
            })
            .unwrap(),
        ),
        ..frame(Operation::AddressUpdate)
    };
    let revoke = |pair_id, generation| Frame {
        pair_id: Some(pair_id),
        generation: Some(generation),
        ..frame(Operation::Revoke)
    };

    for stale in [
        update(pair, generation + 5),
        update(PairId([9; 16]), generation),
        revoke(pair, generation + 5),
        revoke(PairId([9; 16]), generation),
    ] {
        let reply = bounded(request(directory.path(), stale)).await.unwrap();
        assert_eq!(reply.operation, Operation::Error, "{reply:?}");
        let inspection = status(directory.path()).await;
        assert_eq!(inspection.generation, Some(generation));
        assert_ne!(inspection.status.unwrap().state, Phase::RevocationPending);
    }
    // The current generation still applies.
    let updated = bounded(request(directory.path(), update(pair, generation)))
        .await
        .unwrap();
    assert_eq!(updated.generation, Some(generation + 1));
    worker.stop().await;

    // No address update applies while a withdrawal is pending.
    let directory = owner_tempdir();
    let pending = GrantRecord {
        phase: Phase::RevocationPending,
        ..laptop.grant.clone()
    };
    commit_grant(directory.path(), &pending);
    let worker = Worker::start(directory.path()).await;
    let reply = bounded(request(directory.path(), update(pair, generation)))
        .await
        .unwrap();
    assert_eq!(reply.operation, Operation::Error);
    worker.stop().await;
    assert!(matches!(
        Store::open(directory.path()).unwrap().read().unwrap(),
        Some(Record::Grant(saved)) if saved.addresses == laptop.grant.addresses
    ));
}

#[tokio::test]
async fn tether_short_sessions_delay_redial() {
    let laptop = Laptop::new().await;
    let routes = Routes::parse(&laptop.grant.addresses).unwrap();
    let mut dialer = Dialer::new(laptop.grant, routes);
    assert_eq!(dialer.next().1, Duration::ZERO);

    // Consecutive short sessions wait longer each time, never past the cap
    // and never on the connection backoff schedule.
    let mut previous_cap = Duration::ZERO;
    for round in 0..8 {
        dialer.session_ended(Duration::from_secs(1));
        let (_, delay, route) = dialer.next();
        let nominal = (SHORT_SESSION_DELAY * 2_u32.pow(round)).min(MAX_SHORT_SESSION_DELAY);
        assert!(delay >= nominal / 2 && delay <= nominal, "{delay:?}");
        assert!(nominal >= previous_cap);
        previous_cap = nominal;
        assert_eq!(route.last_error, Some(FailureKind::Interrupted));
        assert!(route.next_attempt_at.is_some());
    }
    // An interrupted wait does not apply the delay twice.
    assert_eq!(dialer.next().1, Duration::ZERO);

    // A healthy session redials at once and restarts the schedule.
    dialer.session_ended(HEALTHY_SESSION);
    assert_eq!(dialer.next().1, Duration::ZERO);
    dialer.session_ended(Duration::ZERO);
    assert!(dialer.next().1 <= SHORT_SESSION_DELAY);
}
