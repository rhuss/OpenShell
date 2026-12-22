// SPDX-License-Identifier: Apache-2.0

#![cfg(all(unix, feature = "test-support"))]

use anyhow::{Context as _, Result, ensure};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use openshell_core::net::set_tcp_nodelay_best_effort;
use openshell_core::proto::{
    ListSandboxesRequest, Sandbox, SandboxPhase, TcpForwardFrame, TcpForwardInit, TcpRelayTarget,
    datamodel::v1::ObjectMeta, open_shell_client::OpenShellClient, relay_open, tcp_forward_frame,
    tcp_forward_init,
};
use openshell_core::{Config, OidcConfig, TlsConfig};
use openshell_crypto::pki::{self, Certificate, KeyPair};
use openshell_server::test_support::TetherGateway;
use openshell_tether::control::request;
use openshell_tether::session::Session;
use openshell_tether::state::{GrantRecord, Record, StoredTransportIdentity};
use openshell_tether::transport::{
    ChannelPurpose, PeerTrust, TransportIdentity, accept, candidate_deadline,
};
use openshell_tether::{Frame, Operation, PairId, Phase, Side, Store};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose,
};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Identity};

fn ordinary_certificates(dir: &Path) -> Result<(TlsConfig, Certificate, Certificate, KeyPair)> {
    let signer = pki::generate_keypair()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = pki::self_signed(ca_params, &signer)?;
    let server_key = pki::generate_keypair()?;
    let mut server_params = CertificateParams::new(vec!["127.0.0.1".into()])?;
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server = pki::signed_by(server_params, &server_key, &ca, &signer)?;
    let user_key = pki::generate_keypair()?;
    let mut user_params = CertificateParams::new(Vec::<String>::new())?;
    user_params
        .distinguished_name
        .push(DnType::CommonName, "alice");
    user_params
        .distinguished_name
        .push(DnType::OrganizationalUnitName, "openshell-user");
    user_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let user = pki::signed_by(user_params, &user_key, &ca, &signer)?;
    std::fs::write(dir.join("server.crt"), server.pem())?;
    std::fs::write(dir.join("server.key"), server_key.serialize_pem()?)?;
    std::fs::write(dir.join("ca.crt"), ca.pem())?;
    std::fs::write(dir.join("alice.crt"), user.pem())?;
    Ok((
        TlsConfig {
            cert_path: dir.join("server.crt"),
            key_path: dir.join("server.key"),
            client_ca_path: Some(dir.join("ca.crt")),
            require_client_auth: true,
            external_cert_path: None,
            external_key_path: None,
            external_server_names: Vec::new(),
        },
        ca,
        user,
        user_key,
    ))
}

fn client_endpoint(
    addr: SocketAddr,
    ca: &Certificate,
    certificate: String,
    key: &KeyPair,
) -> Result<Endpoint> {
    Ok(Endpoint::from_shared(format!("https://{addr}"))?
        .connect_timeout(Duration::from_secs(3))
        .tls_config(
            ClientTlsConfig::new()
                .ca_certificate(tonic::transport::Certificate::from_pem(ca.pem()))
                .identity(Identity::from_pem(certificate, key.serialize_pem()?)),
        )?)
}

fn list_request() -> ListSandboxesRequest {
    ListSandboxesRequest {
        workspace_scope: Some(openshell_core::proto::workspace_selector(
            "default".to_owned(),
        )),
        ..Default::default()
    }
}

async fn list_sandboxes(endpoint: &Endpoint) -> Result<()> {
    OpenShellClient::new(endpoint.connect().await?)
        .list_sandboxes(list_request())
        .await?;
    Ok(())
}

fn pem(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        BASE64_STANDARD.encode(der)
    )
}

async fn forward(
    client: &mut OpenShellClient<Channel>,
    target: tcp_forward_init::Target,
) -> Result<(
    mpsc::Sender<TcpForwardFrame>,
    tonic::Streaming<TcpForwardFrame>,
)> {
    let (send, receive) = mpsc::channel(2);
    send.send(TcpForwardFrame {
        payload: Some(tcp_forward_frame::Payload::Init(TcpForwardInit {
            sandbox: "demo".into(),
            workspace: "default".into(),
            service_id: "withdrawal-fixture".into(),
            authorization_token: String::new(),
            target: Some(target),
        })),
    })
    .await?;
    let response = client.forward_tcp(ReceiverStream::new(receive)).await?;
    Ok((send, response.into_inner()))
}

/// Send what the tether must not carry through the gateway's own admission:
/// plaintext browser traffic, and requests other than user gRPC calls.
async fn refuse_browser_traffic(local: SocketAddr, paired: &Endpoint) -> Result<()> {
    use tower::ServiceExt as _;

    let mut browser = openshell_core::net::connect_tcp_nodelay_best_effort(local).await?;
    browser
        .write_all(b"GET / HTTP/1.1\r\nHost: demo.openshell.localhost\r\n\r\n")
        .await?;
    let mut answer = Vec::new();
    // The gateway may reset the stream after its TLS alert.
    let _ = timeout(Duration::from_secs(5), browser.read_to_end(&mut answer)).await?;
    assert!(
        !answer.windows(5).any(|bytes| bytes == b"HTTP/"),
        "{answer:?}"
    );

    for (method, path, content_type) in [
        (http::Method::GET, "/", None),
        (http::Method::GET, "/_ws_tunnel", None),
        (
            http::Method::POST,
            "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
            Some("application/grpc"),
        ),
    ] {
        let mut request = http::Request::builder().method(method).uri(path);
        if let Some(content_type) = content_type {
            request = request.header(http::header::CONTENT_TYPE, content_type);
        }
        let response = paired
            .connect()
            .await?
            .oneshot(request.body(tonic::body::Body::empty())?)
            .await?;
        let refused = i32::from(tonic::Code::PermissionDenied).to_string();
        assert_eq!(
            response
                .headers()
                .get("grpc-status")
                .and_then(|status| status.to_str().ok()),
            Some(refused.as_str()),
            "{path}"
        );
    }
    Ok(())
}

async fn tcp_bridge(listener: TcpListener, session: Arc<Session>) -> Result<()> {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            socket = listener.accept() => {
                let (mut socket, _) = socket?;
                set_tcp_nodelay_best_effort(&socket);
                let session = session.clone();
                clients.spawn(async move {
                    if let Ok(mut stream) = session.client().await {
                        let _ = tokio::io::copy_bidirectional(&mut socket, &mut stream).await;
                    }
                });
            }
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
        }
    }
}

#[tokio::test]
async fn tether_revocation_deadline() -> Result<()> {
    Box::pin(exercise_pairing(false)).await
}

#[tokio::test]
async fn tether_live_membership_mtls() -> Result<()> {
    Box::pin(exercise_pairing(true)).await
}

async fn exercise_pairing(enforce_roles: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (tls, ca, user, user_key) = ordinary_certificates(dir.path())?;
    let gateway_state = dir.path().join("gateway");
    let mut config = Config::new(Some(tls));
    config.mtls_auth.enabled = true;
    if enforce_roles {
        config.oidc = Some(OidcConfig {
            issuer: "https://issuer.example.invalid".into(),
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
    }
    config.tether_state_dir = Some(gateway_state.clone());
    let network = TcpListener::bind("127.0.0.1:0").await?;
    let laptop = TransportIdentity::generate(Side::Laptop)?;
    let gateway_key = TransportIdentity::generate(Side::Gateway)?;
    let dedicated_key = pki::generate_keypair()?;
    let proof = pki::verify_request(&pki::create_request(&dedicated_key)?)?;
    let expires =
        i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 3600)? * 1000;
    let dedicated = pki::issue_client(&proof, "alice", expires)?;
    let dedicated_pem = format!("{}{}", pem(&dedicated.leaf_der), pem(&dedicated.issuer_der));
    let grant = GrantRecord {
        pairing_id: PairId([1; 16]),
        enrollment_id: [2; 32],
        generation: 1,
        phase: Phase::Committed,
        addresses: vec![network.local_addr()?.to_string()],
        laptop_transport_ca: laptop.ca_der().to_vec(),
        laptop_transport_leaf_digest: laptop.leaf_digest(),
        gateway_transport_identity: StoredTransportIdentity::from(&gateway_key),
        subject: "alice".into(),
        evidence_path: dir.path().join("alice.crt").to_string_lossy().into_owned(),
        evidence_key_digest: Some(openshell_crypto::sha256(&user_key.public_key_der())?),
        public_client_issuer: dedicated.issuer_der,
        issued_leaf_digest: openshell_crypto::sha256(&dedicated.leaf_der)?,
        issued_leaf: dedicated.leaf_der,
        expires_at_ms: expires,
        server_ca: ca.der().to_vec(),
        commit_receipt: [3; 32],
    };
    let mut store = Store::open(&gateway_state)?;
    store.commit(None, &Record::Grant(grant.clone()))?;
    drop(store);
    let mut sandbox = Sandbox {
        metadata: Some(ObjectMeta {
            id: "revocation-fixture".into(),
            name: "demo".into(),
            workspace: "default".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    sandbox.set_phase(SandboxPhase::Ready as i32);
    let mut gateway = TetherGateway::start(config, sandbox).await?;
    let (direct_addr, shutdown, direct_worker) = gateway.bind_direct().await?;
    let original = client_endpoint(direct_addr, &ca, user.pem(), &user_key)?;
    let direct_dedicated =
        client_endpoint(direct_addr, &ca, dedicated_pem.clone(), &dedicated_key)?;
    assert!(list_sandboxes(&direct_dedicated).await.is_err());
    let mut direct = OpenShellClient::new(original.connect().await?);
    let (socket, _) = timeout(Duration::from_secs(5), network.accept()).await??;
    let trust = PeerTrust::new(gateway_key.ca_der(), gateway_key.leaf_digest(), None);
    let channel = accept(
        socket,
        Some(&trust),
        &laptop,
        ChannelPurpose::Active,
        candidate_deadline(Instant::now()),
    )
    .await?;
    let session = Arc::new(Session::open(channel, Side::Laptop, grant.commit_receipt).await?);
    let publication = Frame {
        version: 1,
        operation: Operation::Published,
        pair_id: Some(grant.pairing_id),
        enrollment_id: Some(grant.enrollment_id),
        generation: None,
        receipt: Some(grant.commit_receipt),
        status: None,
        data: Some(grant.issued_leaf),
        failure: None,
        message: None,
    };
    let ack = timeout(Duration::from_secs(5), session.control(publication.clone())).await??;
    assert_eq!(ack.operation, Operation::PublicationAcknowledged);
    let local = TcpListener::bind("127.0.0.1:0").await?;
    let local_addr = local.local_addr()?;
    let paired = client_endpoint(local_addr, &ca, dedicated_pem, &dedicated_key)?;
    let bridge = tokio::spawn(tcp_bridge(local, session.clone()));
    let mut pair = OpenShellClient::new(paired.connect().await?);
    if enforce_roles {
        let mut decisions = Vec::new();
        for granted in [false, true, false] {
            gateway.set_workspace_user("alice", granted).await?;
            let (direct, paired) = tokio::join!(
                direct.list_sandboxes(list_request()),
                pair.list_sandboxes(list_request()),
            );
            let decision = |result: std::result::Result<_, tonic::Status>| match result {
                Ok(_) => true,
                Err(status) => {
                    assert_eq!(status.code(), tonic::Code::PermissionDenied);
                    false
                }
            };
            decisions.push([decision(direct), decision(paired)]);
        }
        assert_eq!(decisions, [[false, false], [true, true], [false, false]]);
        shutdown.send(true)?;
        direct_worker.await?;
        bridge.abort();
        return Ok(());
    }

    direct.list_sandboxes(list_request()).await?;
    pair.list_sandboxes(list_request()).await?;
    refuse_browser_traffic(local_addr, &paired).await?;
    let evidence = dir.path().join("alice.crt");
    let hidden_evidence = dir.path().join("alice.saved.crt");
    std::fs::rename(&evidence, &hidden_evidence)?;
    let invalidated = timeout(Duration::from_secs(3), async {
        loop {
            if pair.list_sandboxes(list_request()).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    // The next command learns that the gateway refused the user, which a
    // dropped connection would not tell apart from a lost tether.
    let refused = match paired.connect().await {
        Ok(channel) => OpenShellClient::new(channel)
            .list_sandboxes(list_request())
            .await
            .err()
            .map(|status| status.code()),
        Err(_) => None,
    };
    std::fs::rename(hidden_evidence, evidence)?;
    invalidated?;
    assert_eq!(refused, Some(tonic::Code::Unauthenticated));
    let mut pair = OpenShellClient::new(paired.connect().await?);
    pair.list_sandboxes(list_request()).await?;

    let (ssh, relay) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            forward(
                &mut pair,
                tcp_forward_init::Target::DirectSshSandboxId("revocation-fixture".into())
            ),
            gateway.next_relay(),
        )
    })
    .await?;
    let (ssh_tx, mut ssh_rx) = ssh?;
    let (ssh_relay, mut ssh_stream) = relay.context("missing SSH relay")?;
    assert!(matches!(ssh_relay.target, Some(relay_open::Target::Ssh(_))));
    ssh_stream.write_all(b"SSH-2.0-test\r\n").await?;
    assert!(ssh_rx.message().await?.is_some());

    let (forwarded, relay) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            forward(
                &mut pair,
                tcp_forward_init::Target::Tcp(TcpRelayTarget {
                    host: "127.0.0.1".into(),
                    port: 8000,
                })
            ),
            gateway.next_relay(),
        )
    })
    .await?;
    let (_forward_tx, _forward_rx) = forwarded?;
    let (forward_relay, mut forward_stream) = relay.context("missing TCP relay")?;
    assert!(matches!(
        forward_relay.target,
        Some(relay_open::Target::Tcp(_))
    ));
    let stalled =
        tokio::spawn(async move { forward_stream.write_all(&vec![0; 8 * 1024 * 1024]).await });
    let mut handshake = session.client().await?;

    let started = Instant::now();
    let revoked = request(
        &gateway_state,
        Frame {
            operation: Operation::Revoke,
            receipt: None,
            data: None,
            ..publication
        },
    )
    .await?;
    assert_eq!(revoked.operation, Operation::RevokeAcknowledged);
    let deadline = started + Duration::from_secs(5);
    let mut buffer = [0];
    let mut relay_buffer = [0];
    let (ssh_closed, ssh_relay_closed, forward_closed, handshake_closed) =
        timeout_at(deadline, async {
            tokio::join!(
                ssh_rx.message(),
                ssh_stream.read(&mut relay_buffer),
                stalled,
                handshake.read(&mut buffer)
            )
        })
        .await?;
    assert!(!matches!(ssh_closed, Ok(Some(_))));
    assert_eq!(ssh_relay_closed?, 0);
    assert!(forward_closed?.is_err());
    assert!(!handshake_closed.is_ok_and(|bytes| bytes > 0));
    let elapsed = started.elapsed();
    ensure!(
        elapsed <= Duration::from_secs(5),
        "withdrawal exceeded five seconds"
    );
    eprintln!("Gateway withdrawal closed active and pending client streams in {elapsed:?}");
    drop(ssh_tx);
    assert!(list_sandboxes(&paired).await.is_err());
    assert!(list_sandboxes(&direct_dedicated).await.is_err());
    list_sandboxes(&original).await?;
    shutdown.send(true)?;
    direct_worker.await?;
    bridge.abort();
    Ok(())
}
