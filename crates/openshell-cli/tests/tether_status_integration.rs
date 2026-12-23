// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

#[path = "tether/fixture.rs"]
mod fixture;
mod helpers;

use anyhow::{Context as _, Result, ensure};
use fixture::{Fixture, GATEWAY, free_pair};
use serde_json::Value;
use std::net::SocketAddr;
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::time::{Instant, sleep};
use tracing_subscriber::{Layer, layer::SubscriberExt};

#[derive(Clone, Default)]
struct GatewayAudit(Arc<Mutex<Vec<Value>>>);

impl<S: tracing::Subscriber> Layer<S> for GatewayAudit {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() == "ocsf"
            && let Some(record) =
                openshell_server::test_support::TetherGateway::current_audit_event()
        {
            self.0.lock().unwrap().push(record);
        }
    }
}

async fn inspect(fixture: &Fixture, side: &str, json: bool) -> Result<String> {
    let path = fixture.path().join(side);
    let mut args = vec![
        "tether",
        "status",
        "--state-dir",
        path.to_str().context("state path")?,
    ];
    if json {
        args.extend(["-o", "json"]);
    }
    let output = fixture.run(&args).await?;
    ensure!(
        output.status.success(),
        "inspection failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    Ok(String::from_utf8(output.stdout)?)
}

async fn wait_state(fixture: &Fixture, side: &str, state: &str) -> Result<Value> {
    wait_observation(fixture, side, |json| json["state"] == state).await
}

async fn wait_observation(
    fixture: &Fixture,
    side: &str,
    matches: impl Fn(&Value) -> bool,
) -> Result<Value> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let json: Value = serde_json::from_str(&inspect(fixture, side, true).await?)?;
        if matches(&json) {
            return Ok(json);
        }
        ensure!(
            Instant::now() < deadline,
            "unexpected tether observation: {json}"
        );
        sleep(Duration::from_millis(20)).await;
    }
}

fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[tokio::test]
async fn tether_status_contract() -> Result<()> {
    let mut fixture = Fixture::paired().await?;
    let connected = wait_state(&fixture, "lap", "connected").await?;
    let mut keys: Vec<_> = connected
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "active_streams",
            "expires_at",
            "last_connected_at",
            "last_error",
            "local_endpoint",
            "next_attempt_at",
            "pairing_id",
            "peer_fingerprint",
            "revocation",
            "selected_address",
            "side",
            "state",
            "subject",
        ]
    );
    assert_eq!(connected["side"], "laptop");
    // The fingerprint reads the same as in the enrollment prompts.
    let peer = connected["peer_fingerprint"].as_str().unwrap();
    assert_eq!(peer.len(), 64);
    assert!(
        peer.bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert!(connected["active_streams"].is_u64());
    assert!(
        connected["last_connected_at"]
            .as_str()
            .unwrap()
            .ends_with('Z')
    );
    assert!(connected["selected_address"].is_null());
    assert!(connected["subject"].is_null());
    assert_eq!(
        connected["local_endpoint"],
        format!("https://{}", fixture.local_address())
    );
    let gateway = wait_state(&fixture, "gw", "connected").await?;
    assert_eq!(gateway["side"], "gateway");
    assert_eq!(
        gateway["selected_address"],
        fixture.primary_route().to_string()
    );

    // A running listener whose gateway is gone reports that it is waiting.
    fixture.stop_gateway().await?;
    let waiting = wait_observation(&fixture, "lap", |json| {
        json["state"] == "waiting" && json["last_error"] == "interrupted"
    })
    .await?;
    assert_eq!(waiting["active_streams"], 0);
    assert!(waiting["last_connected_at"].is_string());
    assert!(
        inspect(&fixture, "lap", false)
            .await?
            .contains("Check the approved route and gateway service.")
    );

    fixture.stop_listener().await?;
    let stopped = wait_state(&fixture, "lap", "stopped").await?;
    assert!(stopped["active_streams"].is_null());
    assert!(stopped["last_connected_at"].is_null());
    assert!(
        inspect(&fixture, "lap", false)
            .await?
            .contains("tether listen")
    );

    let revoked = revoke_laptop(&fixture).await?;
    assert_eq!(revoked.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&revoked.stderr).contains("pending gateway confirmation"));
    let pending = wait_state(&fixture, "lap", "revocation_pending").await?;
    assert_eq!(pending["revocation"], "pending");
    Ok(())
}

/// Run `tether revoke` for the laptop and confirm its prompt.
async fn revoke_laptop(fixture: &Fixture) -> Result<Output> {
    let mut revoke = fixture
        .cli()
        .args(["tether", "revoke", "--state-dir"])
        .arg(fixture.path().join("lap"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    revoke
        .stdin
        .take()
        .context("missing confirmation input")?
        .write_all(b"yes\n")
        .await?;
    Ok(tokio::time::timeout(Duration::from_secs(8), revoke.wait_with_output()).await??)
}

#[tokio::test]
async fn tether_invite_answers_its_owner() -> Result<()> {
    let mut fixture = Fixture::new().await?;
    fixture.begin_invite().await?;
    let waiting = wait_state(&fixture, "lap", "incomplete").await?;
    assert_eq!(waiting["side"], "laptop");
    assert_eq!(waiting["active_streams"], 0);
    assert!(waiting["pairing_id"].is_null());

    // A declined approval leaves the laptop without credentials and its
    // enrollment incomplete.
    assert!(!fixture.approve("no").await?.status.success());
    wait_state(&fixture, "lap", "incomplete").await?;
    let table = inspect(&fixture, "lap", false).await?;
    assert!(table.contains("openshell tether approve"), "{table}");
    assert_eq!(fixture.profile_count(), 0);

    // Revoking ends the attempt for good and frees everything it held.
    let revoked = revoke_laptop(&fixture).await?;
    assert_eq!(revoked.status.code(), Some(0), "{}", output_text(&revoked));
    assert!(output_text(&revoked).contains("Tether invitation revoked."));
    assert_eq!(fixture.wait_invite_exit().await?, Some(1));
    // Nothing is left to revoke, which reads like a wrong directory.
    let again = revoke_laptop(&fixture).await?;
    assert_eq!(again.status.code(), Some(1));
    assert!(output_text(&again).contains("no saved tether pairing"));
    let log = fixture.listener_log();
    assert!(log.contains("revoked"), "{log}");
    assert!(!fixture.path().join("lap/user-key.pem").exists());
    TcpListener::bind(fixture.local_address()).await?;
    let late = fixture.approve("yes").await?;
    assert!(!late.status.success());
    assert_eq!(fixture.profile_count(), 0);

    // A fresh invitation works at once. Its owner can ask for the status at
    // any moment, also while the listener takes over.
    std::fs::remove_file(&fixture.invitation)?;
    fixture.begin_invite().await?;
    let polling = async {
        let mut states = Vec::new();
        loop {
            let observed: Value = serde_json::from_str(&inspect(&fixture, "lap", true).await?)?;
            let state = observed["state"].as_str().context("state")?.to_owned();
            if states.last() != Some(&state) {
                states.push(state.clone());
            }
            if state == "connected" {
                break Ok::<_, anyhow::Error>(states);
            }
        }
    };
    let (states, approved) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(20), polling),
        fixture.approve("yes")
    );
    assert!(approved?.status.success());
    let states = states.with_context(|| fixture.listener_log())??;
    assert_eq!(states[0], "incomplete");
    fixture.wait_authenticated().await?;
    Ok(())
}

#[tokio::test]
async fn tether_startup_faults_name_the_cause() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let mut fixture = Fixture::paired().await?;
    let listen = async |fixture: &Fixture, name: &str| -> Result<String> {
        let state = fixture.path().join(name);
        let output = fixture
            .run(&["tether", "listen", "--state-dir", state.to_str().unwrap()])
            .await?;
        assert!(!output.status.success(), "{name} started a listener");
        Ok(String::from_utf8(output.stderr)?)
    };

    // A second listener fails, and the first keeps serving.
    let error = listen(&fixture, "lap").await?;
    assert!(error.contains("already locked"), "{error}");
    fixture.wait_authenticated().await?;

    for (name, mode, state, cause) in [
        ("unpaired", 0o700, None, "run tether invite first"),
        ("shared", 0o755, None, "invalid permissions"),
        ("damaged", 0o700, Some("{"), "malformed"),
    ] {
        let directory = fixture.path().join(name);
        std::fs::create_dir(&directory)?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode))?;
        if let Some(contents) = state {
            let path = directory.join("state.json");
            std::fs::write(&path, contents)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        let error = listen(&fixture, name).await?;
        assert!(error.contains(cause), "{name}: {error}");
    }

    let saved = {
        fixture.stop_listener().await?;
        fixture.saved_listener()?
    };
    let _occupied = TcpListener::bind(&saved.listen_address).await?;
    let error = listen(&fixture, "lap").await?;
    assert!(error.contains("tether network listener"), "{error}");
    // The failed start released the local port.
    TcpListener::bind(&saved.local_address).await?;
    Ok(())
}

/// Require a UTC time in front of every line and return the messages.
fn log_messages(log: &str) -> Vec<&str> {
    log.lines()
        .map(|line| {
            let (time, message) = line.split_once(' ').unwrap_or((line, ""));
            assert_eq!(time.len(), "2026-01-01T00:00:00Z".len(), "{line:?}");
            assert!(time.ends_with('Z'), "{line:?}");
            time.parse::<jiff::Timestamp>().unwrap();
            message
        })
        .collect()
}

#[tokio::test]
async fn tether_listener_log_carries_the_time() -> Result<()> {
    let mut fixture = Fixture::paired().await?;
    fixture.stop_listener().await?;
    fixture.start_listener().await?;
    fixture.wait_listener_connected().await?;
    let log = fixture.listener_log();
    assert_eq!(
        log_messages(&log),
        [
            "Tether listener waiting for gateway.",
            "Tether gateway connected.",
        ]
    );

    // A failed start is a log line as well.
    let state = fixture.path().join("lap");
    let failed = fixture
        .run(&["tether", "listen", "--state-dir", state.to_str().unwrap()])
        .await?;
    assert_eq!(failed.status.code(), Some(1));
    let error = String::from_utf8(failed.stderr)?;
    assert_eq!(log_messages(&error).len(), 1, "{error}");
    assert!(error.contains("already locked"), "{error}");

    // The gateway never dials an expired pairing, so the listener says why it
    // keeps waiting.
    fixture.stop_gateway().await?;
    fixture.stop_listener().await?;
    let key = openshell_crypto::pki::generate_keypair()?;
    let mut expired = rcgen::CertificateParams::new(Vec::<String>::new())?;
    expired.not_before = rcgen::date_time_ymd(2020, 1, 1);
    expired.not_after = rcgen::date_time_ymd(2021, 1, 1);
    let expired = openshell_crypto::pki::self_signed(expired, &key)?;
    fixture.replace_listener_leaf(expired.der().to_vec())?;
    fixture.start_listener().await?;
    let reports = |fixture: &Fixture| {
        log_messages(&fixture.listener_log())
            .iter()
            .filter(|message| message.contains("credential expired"))
            .count()
    };
    let deadline = Instant::now() + Duration::from_secs(8);
    while reports(&fixture) == 0 {
        ensure!(Instant::now() < deadline, "{}", fixture.listener_log());
        sleep(Duration::from_millis(20)).await;
    }
    sleep(Duration::from_millis(300)).await;
    assert_eq!(reports(&fixture), 1);
    fixture.stop_listener().await
}

#[tokio::test]
async fn tether_listener_log_names_no_key_path() -> Result<()> {
    let mut fixture = Fixture::paired().await?;
    fixture.stop_listener().await?;
    let state = fixture.path().join("lap");
    let root = fixture.path().to_str().context("fixture path")?.to_owned();

    // A key that belongs to someone else, and a leftover that is in the way.
    std::fs::write(state.join("user-key.pem"), "someone else's key")?;
    fixture.start_listener().await?;
    fixture.wait_listener_connected().await?;
    let warned = fixture.listener_log();
    fixture.stop_listener().await?;
    std::fs::remove_file(state.join("user-key.pem"))?;
    std::fs::create_dir(state.join(".user-key.pem.tmp"))?;
    let failed = fixture
        .run(&["tether", "listen", "--state-dir", state.to_str().unwrap()])
        .await?;
    assert_eq!(failed.status.code(), Some(1));
    let failed = String::from_utf8(failed.stderr)?;
    for (log, name) in [(warned, "user-key.pem"), (failed, ".user-key.pem.tmp")] {
        assert!(log.contains(name), "{log}");
        assert!(!log.contains(&root), "{log}");
    }
    Ok(())
}

#[tokio::test]
async fn tether_diagnosis() -> Result<()> {
    let gateway_audit = GatewayAudit::default();
    tracing::subscriber::set_global_default(
        tracing_subscriber::registry().with(gateway_audit.clone()),
    )
    .context("install gateway audit capture")?;
    let mut fixture = Fixture::paired().await?;
    let pair = serde_json::to_value(fixture.saved_laptop_pair().await?)?;
    let invitation: Value = serde_json::from_slice(&std::fs::read(&fixture.invitation)?)?;
    let secret = invitation["secret"]
        .as_str()
        .context("invitation secret")?
        .to_owned();
    // The first entry is the output of the invitation command.
    let mut captured = vec![fixture.listener_log()];
    assert!(captured[0].contains("Tether invitation written"));
    let mut correct_diagnoses = 0;

    fixture.stop_listener().await?;
    let occupied = TcpListener::bind(fixture.local_address()).await?;
    let startup = fixture
        .run(&[
            "tether",
            "listen",
            "--state-dir",
            fixture.path().join("lap").to_str().unwrap(),
        ])
        .await?;
    assert!(!startup.status.success());
    assert!(startup.stdout.is_empty());
    let stderr = String::from_utf8(startup.stderr)?;
    correct_diagnoses += usize::from(
        stderr.contains("local endpoint")
            && stderr
                .to_ascii_lowercase()
                .contains("address already in use"),
    );
    captured.push(stderr);
    drop(occupied);

    fixture.start_listener().await?;
    fixture.wait_authenticated().await?;
    let (unavailable, _) = free_pair().await?;
    fixture.replace_routes(&[unavailable]).await?;
    fixture.close_tethers().await?;
    let retry = wait_observation(&fixture, "gw", |value| {
        value["state"] == "retrying" && value["last_error"] == "connect"
    })
    .await?;
    correct_diagnoses +=
        usize::from(retry["last_error"] == "connect" && retry["next_attempt_at"].is_string());
    captured.push(inspect(&fixture, "gw", false).await?);
    captured.push(retry.to_string());

    let wrong = TcpListener::bind("127.0.0.1:0").await?;
    let wrong_address = wrong.local_addr()?;
    let mut workers = tokio::task::JoinSet::new();
    workers.spawn(serve_wrong_peer(wrong));
    fixture.replace_routes(&[wrong_address]).await?;
    let failed = wait_state(&fixture, "gw", "verification_failed").await?;
    correct_diagnoses += usize::from(
        failed["last_error"] == "peer_verification"
            && failed["selected_address"] == wrong_address.to_string(),
    );
    captured.push(failed.to_string());
    captured.push(inspect(&fixture, "gw", false).await?);

    fixture.replace_routes(&[fixture.primary_route()]).await?;
    fixture.wait_authenticated().await?;
    let mtls = fixture
        .config
        .join("openshell/gateways")
        .join(GATEWAY)
        .join("mtls");
    let user_key = mtls.join("tls.key");
    let user_cert = mtls.join("tls.crt");
    let paired_key = std::fs::read(&user_key)?;
    let paired_cert = std::fs::read(&user_cert)?;
    let unknown_key = openshell_crypto::pki::generate_keypair()?;
    let mut unknown = rcgen::CertificateParams::new(Vec::<String>::new())?;
    unknown.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    std::fs::write(
        &user_cert,
        openshell_crypto::pki::self_signed(unknown, &unknown_key)?.pem(),
    )?;
    std::fs::write(&user_key, unknown_key.serialize_pem()?)?;
    let user = fixture
        .run(&["-g", GATEWAY, "status", "-o", "json"])
        .await?;
    let protected = fixture
        .run(&["-g", GATEWAY, "whoami", "-o", "json"])
        .await?;
    let transport = wait_state(&fixture, "lap", "connected").await?;
    let gateway_logs = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let logs = {
                let events = gateway_audit.0.lock().unwrap();
                serde_json::to_string(
                    &events.iter().filter(|event| event["unmapped"]["pairing_id"] == pair).collect::<Vec<_>>(),
                )?
            };
            if logs.contains("tether_client_certificate_rejected") {
                break Ok::<_, serde_json::Error>(logs);
            }
            sleep(Duration::from_millis(10)).await;
        }
    }).await.with_context(|| format!(
        "gateway did not record certificate rejection. User status {}. Protected request {}. Audit {:?}",
        output_text(&user), output_text(&protected), gateway_audit.0.lock().unwrap()
    ))??;
    assert!(gateway_logs.contains("peer_verification") && gateway_logs.contains("next_attempt_at"));
    let user_json: Value = serde_json::from_slice(&user.stdout)
        .with_context(|| format!("user gateway status: {}", output_text(&user)))?;
    assert_eq!(user_json["authentication"]["status"], "failed");
    correct_diagnoses += usize::from(!protected.status.success());
    assert_eq!(transport["state"], "connected");
    captured.extend([
        output_text(&user),
        output_text(&protected),
        transport.to_string(),
        fixture.listener_log(),
        gateway_logs,
    ]);
    std::fs::write(user_key, paired_key)?;
    std::fs::write(user_cert, paired_cert)?;
    fixture.wait_authenticated().await?;

    assert_eq!(correct_diagnoses, 4, "{captured:?}");
    let markers = [
        &secret[..],
        "BEGIN PRIVATE KEY",
        "BEGIN CERTIFICATE",
        "client_key_reference",
        "signing_request",
    ];
    let secret_matches_in_output = captured
        .iter()
        .flat_map(|output| {
            markers
                .iter()
                .filter(move |marker| output.contains(**marker))
        })
        .count();
    assert_eq!(secret_matches_in_output, 0);
    Ok(())
}

async fn serve_wrong_peer(listener: TcpListener) {
    use openshell_tether::Side;
    use openshell_tether::transport::{
        ChannelPurpose, PeerTrust, TransportIdentity, accept, candidate_deadline,
    };

    let wrong = TransportIdentity::generate(Side::Laptop).unwrap();
    let unrelated = TransportIdentity::generate(Side::Gateway).unwrap();
    let trust = PeerTrust::new(unrelated.ca_der(), unrelated.leaf_digest(), None);
    while let Ok((socket, _)) = listener.accept().await {
        let _ = accept(
            socket,
            Some(&trust),
            &wrong,
            ChannelPurpose::Active,
            candidate_deadline(Instant::now()),
        )
        .await;
    }
}

#[tokio::test]
async fn tether_status_during_backoff() -> Result<()> {
    let fixture = Fixture::paired().await?;
    let (unavailable, _) = free_pair().await?;
    fixture.replace_routes(&[unavailable]).await?;
    fixture.close_tethers().await?;
    let first = wait_observation(&fixture, "gw", |value| {
        value["state"] == "retrying" && value["last_error"] == "connect"
    })
    .await?;
    let address: SocketAddr = first["selected_address"].as_str().unwrap().parse()?;
    let next = first["next_attempt_at"].as_str().unwrap();
    // Start observing the previously unavailable route after the first failed dial.
    let probe = TcpListener::bind(address).await?.into_std()?;
    tokio::time::pause();
    let mut clock_driver = tokio::task::JoinSet::new();
    clock_driver.spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let clock = Instant::now();
    for _ in 0..3 {
        let human = inspect(&fixture, "gw", false).await?;
        assert!(
            human.contains(&address.to_string())
                && human.contains("connect")
                && human.contains(next)
        );
        let current: Value = serde_json::from_str(&inspect(&fixture, "gw", true).await?)?;
        for key in ["selected_address", "last_error", "next_attempt_at"] {
            assert_eq!(current[key], first[key], "{key}");
        }
    }
    assert_eq!(Instant::now(), clock);
    assert_eq!(
        probe.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    Ok(())
}
