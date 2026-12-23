// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

#[path = "tether/fixture.rs"]
mod fixture;
mod helpers;

use anyhow::{Context as _, Result, ensure};
use fixture::{Fixture, GATEWAY, SERVICE_REPLY, SUBJECT, free_pair};
use openshell_core::net::connect_tcp_nodelay_best_effort;
use std::process::{Output, Stdio};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

fn successful(output: Output) -> Result<String> {
    ensure!(
        output.status.success(),
        "CLI command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

#[tokio::test]
async fn tether_clean_home() -> Result<()> {
    let mut fixture = Fixture::new().await?;
    assert_eq!(fixture.profile_count(), 0);
    let status = successful(fixture.run(&["status", "-o", "json"]).await?)?;
    assert!(status.contains("not_configured"));
    let bad = fixture
        .run(&[
            "tether",
            "invite",
            "--resume",
            "--name",
            GATEWAY,
            "--state-dir",
            "/invalid",
        ])
        .await?;
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("cannot be used with"));
    let missing = fixture
        .run(&["tether", "invite", "--state-dir", "/invalid"])
        .await?;
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--listen"));

    let (listen, local) = free_pair().await?;
    std::fs::write(&fixture.invitation, b"existing file")?;
    let collision = fixture
        .cli()
        .args(["tether", "invite", "--name", GATEWAY, "--state-dir"])
        .arg(fixture.path().join("lap"))
        .args([
            "--listen",
            &listen.to_string(),
            "--local",
            &local.to_string(),
            "--out",
        ])
        .arg(&fixture.invitation)
        .output()
        .await?;
    assert!(!collision.status.success());
    assert_eq!(std::fs::read(&fixture.invitation)?, b"existing file");
    std::fs::remove_file(&fixture.invitation)?;

    fixture.begin_invite().await?;
    let declined = fixture.approve("no").await?;
    assert!(!declined.status.success());
    let displayed = String::from_utf8(declined.stderr)?;
    assert!(displayed.contains(SUBJECT));
    assert!(displayed.contains("Scope:"));
    // The laptop shows the fingerprint the gateway owner is asked to confirm.
    // The invitation file appears before the line is printed, so wait for it.
    let laptop_fingerprint = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(found) = fixture
                .listener_log()
                .lines()
                .find_map(|line| line.strip_prefix("Laptop SHA-256 fingerprint: "))
            {
                return found.to_owned();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .with_context(|| {
        format!(
            "invite did not show its fingerprint: {}",
            fixture.listener_log()
        )
    })?;
    assert_eq!(laptop_fingerprint.len(), 64);
    assert!(displayed.contains(&format!("Laptop SHA-256 fingerprint: {laptop_fingerprint}")));
    assert!(displayed.contains("tether approval declined"));
    assert_eq!(fixture.active_tethers.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.profile_count(), 0);
    let invitation: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&fixture.invitation)?)?;
    let secret = invitation["secret"].as_str().context("invitation secret")?;
    assert!(!displayed.contains(secret));
    assert!(!displayed.contains("BEGIN CERTIFICATE"));
    assert!(!String::from_utf8_lossy(&declined.stdout).contains(secret));
    Ok(())
}

/// Local programs without a credential can open the laptop's client port. They
/// must neither lock out an authorized client nor end an open session.
#[tokio::test]
async fn tether_unfinished_clients_do_not_block_users() -> Result<()> {
    let fixture = Fixture::paired().await?;
    let config = successful(
        fixture
            .run(&["-g", GATEWAY, "sandbox", "ssh-config", "demo"])
            .await?,
    )?;
    let ssh_config = fixture.path().join("sandbox-ssh.conf");
    std::fs::write(&ssh_config, config)?;
    let mut ssh = fixture
        .program("ssh")
        .arg("-F")
        .arg(&ssh_config)
        .args(["-T", "-o", "BatchMode=yes", "openshell-demo.default"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = ssh.stdin.take().context("SSH stdin")?;
    let mut output = BufReader::new(ssh.stdout.take().context("SSH stdout")?);
    let mut echo = async |line: &str| -> Result<()> {
        input.write_all(line.as_bytes()).await?;
        let mut reply = String::new();
        tokio::time::timeout(Duration::from_secs(15), output.read_line(&mut reply)).await??;
        ensure!(reply == line, "{reply:?}");
        Ok(())
    };
    echo("before\n").await?;

    // Neither kind of client ever closes its connection.
    for greeting in [&b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"[..], b""] {
        let mut strangers = Vec::new();
        for _ in 0..40 {
            let mut socket = connect_tcp_nodelay_best_effort(fixture.local_address()).await?;
            socket.write_all(greeting).await?;
            strangers.push(socket);
        }
        // Well inside the time after which the gateway gives up a handshake.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let reply = fixture
                .run(&["-g", GATEWAY, "whoami", "-o", "json"])
                .await?;
            if reply.status.success() {
                break;
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "clients that sent {greeting:?} locked the user out: {}",
                String::from_utf8_lossy(&reply.stderr)
            );
        }
        echo("still-open\n").await?;
        drop(strangers);
    }
    assert_eq!(fixture.active_tethers.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn tether_concurrent_clients() -> Result<()> {
    if let Ok(filter) = tracing_subscriber::EnvFilter::try_from_default_env() {
        let _ = tracing_subscriber::fmt()
            .with_test_writer()
            .with_env_filter(filter)
            .try_init();
    }
    let mut fixture = Fixture::paired().await?;
    fixture.restart_without_profile_access().await?;
    assert_eq!(fixture.profile_count(), 1);
    assert_eq!(fixture.active_tethers.load(Ordering::SeqCst), 1);
    let status: serde_json::Value = serde_json::from_str(&successful(
        fixture
            .run(&["-g", GATEWAY, "status", "-o", "json"])
            .await?,
    )?)?;
    assert_eq!(status["status"], "connected");
    assert_eq!(status["authentication"]["status"], "authenticated");
    let identity: serde_json::Value = serde_json::from_str(&successful(
        fixture
            .run(&["-g", GATEWAY, "whoami", "-o", "json"])
            .await?,
    )?)?;
    assert_eq!(identity["subject"], SUBJECT);
    let config = successful(
        fixture
            .run(&["-g", GATEWAY, "sandbox", "ssh-config", "demo"])
            .await?,
    )?;
    assert!(config.contains("StrictHostKeyChecking yes"));
    let ssh_config = fixture.path().join("sandbox-ssh.conf");
    std::fs::write(&ssh_config, config)?;

    let mut ssh = fixture
        .program("ssh")
        .arg("-F")
        .arg(&ssh_config)
        .args(["-T", "-o", "BatchMode=yes", "openshell-demo.default"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(fixture.path().join("ssh.log"))?)
        .spawn()?;
    let mut input = ssh.stdin.take().context("SSH stdin")?;
    let mut output = BufReader::new(ssh.stdout.take().context("SSH stdout")?);
    let mut reply = String::new();
    input.write_all(b"first\n").await?;
    tokio::time::timeout(Duration::from_secs(15), output.read_line(&mut reply))
        .await
        .with_context(|| {
            std::fs::read_to_string(fixture.path().join("ssh.log")).unwrap_or_default()
        })??;
    assert_eq!(reply, "first\n");

    let (forward_addr, _) = free_pair().await?;
    let _forward = fixture
        .cli()
        .args([
            "-g",
            GATEWAY,
            "forward",
            "service",
            "demo",
            "--target-port",
            "8000",
            "--local",
        ])
        .arg(forward_addr.to_string())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(fixture.path().join("forward.log"))?)
        .spawn()?;
    let receive_service = async {
        let mut stream = loop {
            if let Ok(stream) = connect_tcp_nodelay_best_effort(forward_addr).await {
                break stream;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut response = String::new();
        stream.read_to_string(&mut response).await?;
        Ok::<_, anyhow::Error>(response)
    };
    let (listing, response) = tokio::join!(
        fixture.run(&["-g", GATEWAY, "sandbox", "list", "-o", "json"]),
        tokio::time::timeout(Duration::from_secs(15), receive_service),
    );
    let listing: serde_json::Value = serde_json::from_str(&successful(listing?)?)?;
    assert_eq!(listing["sandboxes"][0]["name"], "demo");
    let response = response.with_context(|| {
        std::fs::read_to_string(fixture.path().join("forward.log")).unwrap_or_default()
    })??;
    assert!(response.starts_with("HTTP/1.1 200") && response.ends_with(SERVICE_REPLY));

    reply.clear();
    input.write_all(b"still-open\n").await?;
    tokio::time::timeout(Duration::from_secs(5), output.read_line(&mut reply)).await??;
    assert_eq!(reply, "still-open\n");
    let pin = fixture
        .config
        .join("openshell/known_hosts")
        .join(GATEWAY)
        .join("openshell-demo.default");
    let pin = std::fs::read_to_string(pin)?;
    let encoded = pin
        .lines()
        .find(|line| line.starts_with("openshell-demo.default "))
        .context("pinned sandbox host key")?;
    let public = russh::keys::PublicKey::from_openssh(
        encoded.split_once(' ').context("known_hosts separator")?.1,
    )?;
    assert_eq!(
        public.fingerprint(russh::keys::HashAlg::Sha256).to_string(),
        fixture.fingerprint
    );
    assert_eq!(fixture.active_tethers.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.profile_count(), 1);
    Ok(())
}
