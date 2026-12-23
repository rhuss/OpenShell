// SPDX-License-Identifier: Apache-2.0

// Each integration target selects a different subset of the shared fixture.
#![allow(dead_code)]

use anyhow::{Context as _, Result, ensure};
use openshell_core::net::connect_tcp_nodelay_best_effort;
use openshell_core::proto::{Sandbox, SandboxPhase, datamodel::v1::ObjectMeta, relay_open};
use openshell_core::{Config, TlsConfig};
use openshell_server::test_support::TetherGateway;
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{HashAlg, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

pub const GATEWAY: &str = "tether-demo";
pub const SUBJECT: &str = "tether-user";
pub const SERVICE_REPLY: &str = "tether-service";
const TEST_WAIT: Duration = Duration::from_secs(30);

pub struct Fixture {
    root: tempfile::TempDir,
    pub config: PathBuf,
    pub invitation: PathBuf,
    state: PathBuf,
    gateway_state: PathBuf,
    user_cert: PathBuf,
    server_ca: PathBuf,
    network: SocketAddr,
    local: SocketAddr,
    approved_address: SocketAddr,
    pub active_tethers: Arc<AtomicUsize>,
    closed_tethers: Arc<AtomicUsize>,
    pub fingerprint: String,
    listener: Option<Child>,
    gateway: JoinHandle<()>,
    gateway_config: Config,
    sandbox: Sandbox,
    tap_breaks: watch::Sender<()>,
    taps: JoinSet<()>,
}

impl Fixture {
    pub async fn new() -> Result<Self> {
        let root = tempfile::tempdir()?;
        let config = root.path().join("config");
        let state = root.path().join("lap");
        let gateway_state = root.path().join("gw");
        let invitation = root.path().join("invitation.json");
        let (tls, user_cert, server_ca) = tls_config(root.path())?;
        let mut gateway_config = Config::new(Some(tls));
        gateway_config.mtls_auth.enabled = true;
        gateway_config.tether_state_dir = Some(gateway_state.clone());

        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[21; 32]));
        let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let mut sandbox = Sandbox {
            metadata: Some(ObjectMeta {
                id: "sandbox-tether-demo".to_string(),
                name: "demo".to_string(),
                workspace: "default".to_string(),
                ..Default::default()
            }),
            host_key_fingerprint: fingerprint.clone(),
            ..Default::default()
        };
        sandbox.set_phase(SandboxPhase::Ready as i32);
        let fixture_gateway = Box::pin(TetherGateway::start(
            gateway_config.clone(),
            sandbox.clone(),
        ))
        .await?;
        let gateway = tokio::spawn(serve_sandbox(fixture_gateway, key));

        let (network, local) = free_pair().await?;
        let active_tethers = Arc::new(AtomicUsize::new(0));
        let closed_tethers = Arc::new(AtomicUsize::new(0));
        let tap_listener = TcpListener::bind("127.0.0.1:0").await?;
        let approved_address = tap_listener.local_addr()?;
        let (tap_breaks, tap_changes) = watch::channel(());
        let mut taps = JoinSet::new();
        taps.spawn(observe_connections(
            tap_listener,
            network,
            active_tethers.clone(),
            closed_tethers.clone(),
            tap_changes,
        ));

        Ok(Self {
            root,
            config,
            invitation,
            state,
            gateway_state,
            user_cert,
            server_ca,
            network,
            local,
            approved_address,
            active_tethers,
            closed_tethers,
            fingerprint,
            listener: None,
            gateway,
            gateway_config,
            sandbox,
            tap_breaks,
            taps,
        })
    }

    pub async fn paired() -> Result<Self> {
        let mut fixture = Box::pin(Self::new()).await?;
        fixture.begin_invite().await?;
        let output = fixture.approve("yes").await?;
        ensure!(
            output.status.success(),
            "approval failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        fixture.wait_authenticated().await?;
        Ok(fixture)
    }

    pub async fn wait_authenticated(&self) -> Result<()> {
        self.wait_authenticated_within(TEST_WAIT).await
    }

    pub async fn wait_authenticated_within(&self, wait: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let output = self.run(&["-g", GATEWAY, "whoami", "-o", "json"]).await?;
            let active = self.active_tethers.load(Ordering::SeqCst);
            let stdout = String::from_utf8_lossy(&output.stdout);
            if output.status.success() && stdout.contains(SUBJECT) && active == 1 {
                break;
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "tether never became ready (active transports: {active})\nwhoami stdout: {stdout}\nwhoami stderr: {}\nlistener: {}",
                String::from_utf8_lossy(&output.stderr),
                self.listener_log(),
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        Ok(())
    }

    pub async fn restart_without_profile_access(&mut self) -> Result<()> {
        self.stop_listener().await?;
        let moved = self.path().join("offline-profile");
        std::fs::rename(&self.config, &moved)?;
        self.start_listener().await?;
        self.wait_listener_connected().await?;
        std::fs::rename(moved, &self.config)?;
        self.wait_authenticated().await
    }

    pub async fn wait_listener_connected(&self) -> Result<()> {
        tokio::time::timeout(TEST_WAIT, async {
            while !self.listener_log().contains("Tether gateway connected.") {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .with_context(|| self.listener_log())
    }

    pub fn primary_route(&self) -> SocketAddr {
        self.approved_address
    }

    pub async fn alternate_route(&mut self) -> Result<SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        self.taps.spawn(observe_connections(
            listener,
            self.network,
            self.active_tethers.clone(),
            self.closed_tethers.clone(),
            self.tap_breaks.subscribe(),
        ));
        Ok(address)
    }

    pub async fn close_tethers(&self) -> Result<()> {
        let count = self.closed_tethers.load(Ordering::SeqCst);
        self.tap_breaks.send_replace(());
        tokio::time::timeout(TEST_WAIT, async {
            while self.closed_tethers.load(Ordering::SeqCst) == count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        Ok(())
    }

    pub async fn replace_routes(&self, routes: &[SocketAddr]) -> Result<()> {
        let mut command = self.cli();
        command
            .args(["tether", "addresses", "--state-dir"])
            .arg(&self.gateway_state);
        for route in routes {
            command.arg("--address").arg(route.to_string());
        }
        let output = tokio::time::timeout(TEST_WAIT, command.output()).await??;
        ensure!(
            output.status.success(),
            "address replacement failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    pub fn profile_snapshot(&self) -> Result<(Vec<u8>, [u8; 32])> {
        let profile = self.config.join("openshell/gateways").join(GATEWAY);
        Ok((
            std::fs::read(profile.join("metadata.json"))?,
            openshell_crypto::sha256(&std::fs::read(profile.join("mtls/tls.crt"))?)?,
        ))
    }

    pub fn saved_grant(&self) -> Result<openshell_tether::state::GrantRecord> {
        let store = openshell_tether::Store::open(&self.gateway_state)?;
        let Some(openshell_tether::Record::Grant(grant)) = store.read()? else {
            anyhow::bail!("missing completed gateway grant");
        };
        Ok(grant)
    }

    pub fn stage_committed_gateway(&mut self) -> Result<openshell_tether::state::GrantRecord> {
        use std::os::unix::fs::PermissionsExt;

        let mut grant = self.saved_grant()?;
        let staged = tempfile::Builder::new()
            .prefix("committed-")
            .tempdir_in(self.path())?;
        std::fs::set_permissions(staged.path(), std::fs::Permissions::from_mode(0o700))?;
        let staged = staged.keep();
        let mut store = openshell_tether::Store::open(&staged)?;
        grant.generation = 1;
        grant.phase = openshell_tether::wire::Phase::Committed;
        store.commit(None, &openshell_tether::Record::Grant(grant.clone()))?;
        self.gateway_state.clone_from(&staged);
        self.gateway_config.tether_state_dir = Some(staged);
        Ok(grant)
    }

    /// The laptop's published pairing.
    pub fn saved_listener(&self) -> Result<openshell_tether::state::ListenerStateRecord> {
        let Some(openshell_tether::Record::ListenerState(listener)) =
            openshell_tether::Store::open(&self.state)?.read()?
        else {
            anyhow::bail!("missing laptop listener state");
        };
        Ok(listener)
    }

    /// Replace the dedicated certificate in the stopped laptop's pairing.
    pub fn replace_listener_leaf(&mut self, published_leaf: Vec<u8>) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let listener = openshell_tether::state::ListenerStateRecord {
            generation: 1,
            published_leaf,
            ..self.saved_listener()?
        };
        let staged = self.path().join("lap-leaf");
        std::fs::create_dir(&staged)?;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o700))?;
        openshell_tether::Store::open(&staged)?
            .commit(None, &openshell_tether::Record::ListenerState(listener))?;
        self.state = staged;
        Ok(())
    }

    /// Replace the laptop's state with the enrollment in `phase` that it saved
    /// before publishing `listener`, as if enrollment stopped in between. Its
    /// new directory `name` also holds a staged user key.
    pub fn stage_laptop_enrollment(
        &mut self,
        listener: openshell_tether::state::ListenerStateRecord,
        name: &'static str,
        phase: openshell_tether::wire::Phase,
    ) -> Result<&'static str> {
        use openshell_tether::Record;
        use openshell_tether::state::{EnrollmentRecord, InvitationRecord};
        use std::os::unix::fs::PermissionsExt;

        let grant = self.saved_grant()?;
        let staged = self.path().join(name);
        std::fs::create_dir(&staged)?;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o700))?;
        let mut store = openshell_tether::Store::open(&staged)?;
        let generation = store.commit(
            None,
            &Record::Invitation(InvitationRecord {
                invitation_id: listener.enrollment_id,
                expires_at_ms: 1,
                secret_digest: [2; 32],
                laptop_transport_ca: grant.laptop_transport_ca.clone(),
                laptop_transport_leaf_digest: grant.laptop_transport_leaf_digest,
                user_key_digest: [7; 32],
            }),
        )?;
        store.commit(
            Some(generation),
            &Record::Enrollment(EnrollmentRecord {
                invitation_id: listener.enrollment_id,
                pairing_id: listener.pairing_id,
                expires_at_ms: 1,
                gateway_transport_leaf_digest: listener.gateway_transport_leaf_digest,
                gateway_transport_ca: listener.gateway_transport_ca,
                laptop_transport_identity: listener.laptop_transport_identity,
                profile_name: GATEWAY.into(),
                client_key_reference: staged.join("user-key.pem").display().to_string(),
                listen_address: listener.listen_address,
                allow_wildcard: listener.allow_wildcard,
                local_address: listener.local_address,
                signing_request: vec![1],
                issuance_receipt: [9; 32],
                public_client_issuer: grant.public_client_issuer,
                issued_leaf: grant.issued_leaf,
                issued_leaf_digest: grant.issued_leaf_digest,
                server_ca: grant.server_ca,
                subject: grant.subject,
                publication_phase: phase,
                credential_expires_at_ms: grant.expires_at_ms,
                commit_receipt: grant.commit_receipt,
            }),
        )?;
        std::fs::write(staged.join("user-key.pem"), "staged key")?;
        self.state = staged;
        Ok(name)
    }

    /// The laptop's saved withdrawal.
    pub fn saved_laptop_withdrawal(&self) -> Result<openshell_tether::state::RevocationRecord> {
        let store = openshell_tether::Store::open(&self.state)?;
        let Some(openshell_tether::Record::Revocation(revoked)) = store.read()? else {
            anyhow::bail!("missing laptop withdrawal");
        };
        Ok(revoked)
    }

    pub async fn interrupt_publication(&self, after_commit: bool) -> Result<()> {
        use openshell_tether::session::Session;
        use openshell_tether::transport::{
            ChannelPurpose, PeerTrust, TransportIdentity, candidate_deadline, dial,
        };
        use openshell_tether::wire::{Operation, Side};

        let grant = self.saved_grant()?;
        let identity = TransportIdentity::from_parts(
            grant.gateway_transport_identity.certificate_der,
            grant.gateway_transport_identity.private_key_pkcs8,
        )?;
        let trust = PeerTrust::new(
            grant.laptop_transport_ca,
            grant.laptop_transport_leaf_digest,
            Some("laptop.tether.invalid"),
        );
        let deadline = candidate_deadline(tokio::time::Instant::now());
        let channel = loop {
            match dial(
                &self.network.to_string(),
                &trust,
                &identity,
                ChannelPurpose::Active,
                deadline,
            )
            .await
            {
                Ok(channel) => break channel,
                Err(error) if tokio::time::Instant::now() >= deadline => return Err(error.into()),
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        };
        let mut gateway = Session::open(channel, Side::Gateway, grant.commit_receipt).await?;
        let mut control = tokio::time::timeout_at(deadline, gateway.next()).await??;
        if after_commit {
            let mut bytes = vec![0; 4];
            control.read_exact(&mut bytes).await?;
            let length = u32::from_be_bytes(bytes[..4].try_into()?) as usize;
            ensure!(length <= openshell_tether::wire::MAX_RECORD_BYTES);
            bytes.resize(4 + length, 0);
            control.read_exact(&mut bytes[4..]).await?;
            let publication = openshell_tether::decode(&bytes)?;
            assert_eq!(publication.operation, Operation::Published);
            let mut store = openshell_tether::Store::open(&self.gateway_state)?;
            TetherGateway::confirm_publication(&mut store, &publication)?;
        }
        gateway.shutdown().await;
        Ok(())
    }

    pub async fn stop_listener(&mut self) -> Result<()> {
        use nix::sys::signal::{Signal, kill};
        use nix::unistd::Pid;

        if let Some(mut listener) = self.listener.take() {
            if let Some(pid) = listener.id() {
                let pid = i32::try_from(pid)?;
                if listener.try_wait()?.is_none() {
                    kill(Pid::from_raw(pid), Signal::SIGTERM)?;
                }
            }
            ensure!(
                tokio::time::timeout(TEST_WAIT, listener.wait())
                    .await??
                    .success(),
                "listener did not stop cleanly"
            );
        }
        Ok(())
    }

    /// Wait until a waiting `tether invite` ends, and return its exit code.
    pub async fn wait_invite_exit(&mut self) -> Result<Option<i32>> {
        let mut invite = self.listener.take().context("no running invitation")?;
        Ok(tokio::time::timeout(TEST_WAIT, invite.wait())
            .await??
            .code())
    }

    /// Wait until the listener stops on its own.
    pub async fn wait_listener_exit(&mut self) -> Result<()> {
        let mut listener = self.listener.take().context("no running listener")?;
        let status = tokio::time::timeout(TEST_WAIT, listener.wait()).await??;
        ensure!(status.success(), "listener failed: {}", self.listener_log());
        Ok(())
    }

    pub async fn start_listener(&mut self) -> Result<()> {
        let log = std::fs::File::create(self.path().join("listener.log"))?;
        self.listener = Some(
            self.cli()
                .env("HOME", self.path().join("listener-home"))
                .env("XDG_CONFIG_HOME", self.path().join("listener-config"))
                .args(["tether", "listen", "--state-dir"])
                .arg(&self.state)
                .stdin(Stdio::null())
                .stderr(log)
                .stdout(Stdio::null())
                .spawn()?,
        );
        self.wait_for_file(&self.state.join("control.sock")).await
    }

    pub async fn stop_gateway(&mut self) -> Result<()> {
        self.gateway.abort();
        let _ = (&mut self.gateway).await;
        tokio::time::timeout(TEST_WAIT, async {
            while openshell_tether::Store::open(&self.gateway_state).is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        Ok(())
    }

    pub async fn start_gateway(&mut self) -> Result<()> {
        let gateway =
            TetherGateway::start(self.gateway_config.clone(), self.sandbox.clone()).await?;
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[21; 32]));
        self.gateway = tokio::spawn(serve_sandbox(gateway, key));
        self.wait_for_file(&self.gateway_state.join("control.sock"))
            .await
    }

    pub fn local_address(&self) -> SocketAddr {
        self.local
    }

    pub async fn saved_laptop_pair(&self) -> Result<openshell_tether::PairId> {
        use openshell_tether::wire::{Frame, Operation};
        let reply = openshell_tether::control::request(
            &self.state,
            Frame {
                version: 1,
                operation: Operation::StatusRequest,
                pair_id: None,
                enrollment_id: None,
                generation: None,
                receipt: None,
                status: None,
                data: None,
                failure: None,
                message: None,
            },
        )
        .await?;
        reply.pair_id.context("missing saved laptop pairing")
    }

    /// Answer the laptop's withdrawal as a gateway that stops early.
    ///
    /// The gateway always saves the withdrawal. With `after_proof` it also
    /// confirms it to the laptop and saves the laptop's proof of delivery, but
    /// stops before its final reply. Otherwise it stops before confirming.
    pub async fn interrupt_gateway_withdrawal(&self, after_proof: bool) -> Result<()> {
        use openshell_tether::revocation::{record_confirmation, withdraw_with_receipt};
        use openshell_tether::session::Session;
        use openshell_tether::transport::{
            ChannelPurpose, PeerTrust, TransportIdentity, candidate_deadline, dial,
        };
        use openshell_tether::wire::{Operation, Side};
        use openshell_tether::{Record, Store};

        let mut store = Store::open(&self.gateway_state)?;
        let Some(Record::Grant(grant)) = store.read()? else {
            anyhow::bail!("missing gateway grant before withdrawal");
        };
        let identity = TransportIdentity::from_parts(
            grant.gateway_transport_identity.certificate_der,
            grant.gateway_transport_identity.private_key_pkcs8,
        )?;
        let trust = PeerTrust::new(
            grant.laptop_transport_ca,
            grant.laptop_transport_leaf_digest,
            Some("laptop.tether.invalid"),
        );
        let deadline = candidate_deadline(tokio::time::Instant::now());
        // The listener binds its port after its control socket.
        let channel = loop {
            match dial(
                &self.network.to_string(),
                &trust,
                &identity,
                ChannelPurpose::Active,
                deadline,
            )
            .await
            {
                Ok(channel) => break channel,
                Err(error) if tokio::time::Instant::now() >= deadline => return Err(error.into()),
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        };
        let mut gateway = Session::open(channel, Side::Gateway, grant.commit_receipt).await?;
        let mut control = tokio::time::timeout_at(deadline, gateway.next()).await??;
        let withdrawal = openshell_tether::wire::read_frame(&mut control)
            .await?
            .context("missing laptop withdrawal")?;
        assert_eq!(withdrawal.operation, Operation::Revoke);
        assert_eq!(withdrawal.pair_id, Some(grant.pairing_id));
        let revoked = withdraw_with_receipt(
            &mut store,
            grant.pairing_id,
            grant.generation,
            withdrawal.receipt,
        )?;
        if after_proof {
            let reply = revoked.frame(Operation::RevokeAcknowledged);
            openshell_tether::wire::write_frame(&mut control, &reply).await?;
            control.shutdown().await?;
            let mut control = tokio::time::timeout_at(deadline, gateway.next()).await??;
            let proof = openshell_tether::wire::read_frame(&mut control)
                .await?
                .context("missing laptop delivery proof")?;
            record_confirmation(&mut store, &proof)?;
        }
        // Drop the transport after durable gateway invalidation, before the
        // laptop receives the next reply.
        gateway.shutdown().await;
        Ok(())
    }

    pub async fn wait_gateway_withdrawal_delivery(&self) -> Result<()> {
        use openshell_tether::wire::{Frame, Operation, RevocationStatus};
        tokio::time::timeout(TEST_WAIT, async {
            loop {
                let reply = openshell_tether::control::request(
                    &self.gateway_state,
                    Frame {
                        version: 1,
                        operation: Operation::StatusRequest,
                        pair_id: None,
                        enrollment_id: None,
                        generation: None,
                        receipt: None,
                        status: None,
                        data: None,
                        failure: None,
                        message: None,
                    },
                )
                .await?;
                // The expiry stays while the gateway still dials the laptop to
                // finish the exchange.
                if reply.status.is_some_and(|status| {
                    status.revocation == RevocationStatus::Confirmed && status.expires_at.is_none()
                }) {
                    break Ok::<_, anyhow::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?
    }

    pub fn path(&self) -> &Path {
        self.root.path()
    }

    pub fn program(&self, executable: &str) -> Command {
        let mut command = Command::new(executable);
        command
            .env_clear()
            .env(
                "PATH",
                std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
            )
            .env("HOME", self.path())
            .env("XDG_CONFIG_HOME", &self.config)
            .env("OPENSHELL_SYSTEM_GATEWAY_DIR", self.path().join("system"))
            .env("OPENSHELL_COLOR", "never")
            .kill_on_drop(true);
        command
    }

    pub fn cli(&self) -> Command {
        self.program(env!("CARGO_BIN_EXE_openshell"))
    }

    pub async fn run(&self, args: &[&str]) -> Result<Output> {
        Ok(tokio::time::timeout(TEST_WAIT, self.cli().args(args).output()).await??)
    }

    pub async fn begin_invite(&mut self) -> Result<()> {
        self.wait_for_file(&self.gateway_state.join("control.sock"))
            .await?;
        let log = std::fs::File::create(self.path().join("listener.log"))?;
        self.listener = Some(
            self.cli()
                .args(["tether", "invite", "--name", GATEWAY, "--state-dir"])
                .arg(&self.state)
                .args([
                    "--listen",
                    &self.network.to_string(),
                    "--local",
                    &self.local.to_string(),
                    "--out",
                ])
                .arg(&self.invitation)
                .stderr(log)
                .stdout(Stdio::null())
                .spawn()?,
        );
        self.wait_for_file(&self.invitation)
            .await
            .with_context(|| self.listener_log())
    }

    pub async fn approve(&self, answer: &str) -> Result<Output> {
        let mut child = self
            .cli()
            .args(["tether", "approve", "--state-dir"])
            .arg(&self.gateway_state)
            .arg("--invitation")
            .arg(&self.invitation)
            .arg("--user-cert")
            .arg(&self.user_cert)
            .arg("--server-ca")
            .arg(&self.server_ca)
            .arg("--address")
            .arg(self.approved_address.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().context("approval stdin")?;
        stdin.write_all(format!("{answer}\n").as_bytes()).await?;
        stdin.shutdown().await?;
        Ok(tokio::time::timeout(TEST_WAIT, child.wait_with_output()).await??)
    }

    async fn wait_for_file(&self, path: &Path) -> Result<()> {
        tokio::time::timeout(TEST_WAIT, async {
            while !path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .with_context(|| format!("waiting for {}", path.display()))
    }

    pub fn listener_log(&self) -> String {
        std::fs::read_to_string(self.path().join("listener.log")).unwrap_or_default()
    }

    pub fn profile_count(&self) -> usize {
        std::fs::read_dir(self.config.join("openshell/gateways"))
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|entry| entry.path().join("metadata.json").is_file())
                    .count()
            })
            .unwrap_or_default()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.gateway.abort();
        if let Some(mut listener) = self.listener.take() {
            let _ = listener.start_kill();
        }
    }
}

pub async fn free_pair() -> Result<(SocketAddr, SocketAddr)> {
    let a = TcpListener::bind("127.0.0.1:0").await?;
    let b = TcpListener::bind("127.0.0.1:0").await?;
    Ok((a.local_addr()?, b.local_addr()?))
}

fn tls_config(root: &Path) -> Result<(TlsConfig, PathBuf, PathBuf)> {
    let (ca, ca_key) = crate::helpers::build_ca();
    let user_key = openshell_crypto::pki::generate_keypair()?;
    let mut user = CertificateParams::new(Vec::<String>::new())?;
    user.distinguished_name.push(DnType::CommonName, SUBJECT);
    user.distinguished_name
        .push(DnType::OrganizationalUnitName, "openshell-user");
    user.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let user_cert = root.join("user.crt");
    std::fs::write(
        &user_cert,
        openshell_crypto::pki::signed_by(user, &user_key, &ca, &ca_key)?.pem(),
    )?;

    let server_key = openshell_crypto::pki::generate_keypair()?;
    let mut server = CertificateParams::new(vec!["127.0.0.1".into()])?;
    server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert_path = root.join("server.crt");
    let key_path = root.join("server.key");
    let server_ca = root.join("ca.crt");
    std::fs::write(
        &cert_path,
        openshell_crypto::pki::signed_by(server, &server_key, &ca, &ca_key)?.pem(),
    )?;
    std::fs::write(&key_path, server_key.serialize_pem()?)?;
    std::fs::write(&server_ca, ca.pem())?;
    Ok((
        TlsConfig {
            cert_path,
            key_path,
            client_ca_path: Some(server_ca.clone()),
            require_client_auth: true,
            external_cert_path: None,
            external_key_path: None,
            external_server_names: Vec::new(),
        },
        user_cert,
        server_ca,
    ))
}

struct TransportCount {
    active: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
}

impl Drop for TransportCount {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
        self.closed.fetch_add(1, Ordering::SeqCst);
    }
}

async fn observe_connections(
    listener: TcpListener,
    destination: SocketAddr,
    count: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
    mut breaks: watch::Receiver<()>,
) {
    let mut transports = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            result = breaks.changed() => {
                if result.is_err() { break; }
                transports.shutdown().await;
            }
            Some(_) = transports.join_next(), if !transports.is_empty() => {}
            socket = listener.accept() => {
                let Ok((mut socket, _)) = socket else { break; };
                openshell_core::net::set_tcp_nodelay_best_effort(&socket);
                let count = count.clone();
                let closed = closed.clone();
                transports.spawn(async move {
                    let Ok(mut laptop) = connect_tcp_nodelay_best_effort(destination).await else { return; };
                    count.fetch_add(1, Ordering::SeqCst);
                    let _count = TransportCount { active: count, closed };
                    let _ = tokio::io::copy_bidirectional(&mut socket, &mut laptop).await;
                });
            }
        }
    }
}

async fn serve_sandbox(mut gateway: TetherGateway, key: PrivateKey) {
    let config = Arc::new(russh::server::Config {
        keys: vec![key],
        ..Default::default()
    });
    let mut relays = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = relays.join_next(), if !relays.is_empty() => {}
            relay = gateway.next_relay() => {
                let Some((request, stream)) = relay else { break; };
                match request.target {
                    Some(relay_open::Target::Tcp(target)) if target.port == 8000 => {
                        relays.spawn(serve_http(stream));
                    }
                    Some(relay_open::Target::Ssh(_)) | None => {
                        let config = config.clone();
                        relays.spawn(async move {
                            if let Ok(ssh) = russh::server::run_stream(config, stream, Shell).await {
                                let _ = ssh.await;
                            }
                        });
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn serve_http(mut stream: DuplexStream) {
    let mut request = Vec::new();
    let mut byte = [0];
    while request.len() < 4096 {
        if !matches!(stream.read(&mut byte).await, Ok(1)) {
            return;
        }
        request.push(byte[0]);
        if request.ends_with(b"\r\n\r\n") {
            let response = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{SERVICE_REPLY}",
                SERVICE_REPLY.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
            return;
        }
    }
}

struct Shell;

impl russh::server::Handler for Shell {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.exit_status_request(channel, 0)?;
        session.close(channel)
    }
}
