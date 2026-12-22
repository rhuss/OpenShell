// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

#[path = "tether/fixture.rs"]
mod fixture;
mod helpers;

use anyhow::{Context as _, Result, ensure};
use fixture::{Fixture, GATEWAY};
use openshell_core::net::connect_tcp_nodelay_best_effort;
use openshell_tether::wire::Phase;
use std::process::{Output, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

async fn revoke(fixture: &Fixture, directory: &str) -> Result<Output> {
    let mut command = fixture
        .cli()
        .args(["tether", "revoke", "--state-dir"])
        .arg(fixture.path().join(directory))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = command.stdin.take().context("missing confirmation input")?;
    input.write_all(b"yes\n").await?;
    input.shutdown().await?;
    Ok(tokio::time::timeout(Duration::from_secs(8), command.wait_with_output()).await??)
}

#[tokio::test]
async fn tether_gateway_withdrawal_while_listener_stopped() -> Result<()> {
    let mut fixture = Fixture::paired().await?;
    fixture.stop_listener().await?;
    let reply = revoke(&fixture, "gw").await?;
    assert!(
        reply.status.success(),
        "{}",
        String::from_utf8_lossy(&reply.stderr)
    );

    fixture.stop_gateway().await?;
    fixture.start_listener().await?;
    fixture.start_gateway().await?;
    fixture.wait_gateway_withdrawal_delivery().await?;
    let reply = revoke(&fixture, "lap").await?;
    assert!(
        reply.status.success(),
        "{}",
        String::from_utf8_lossy(&reply.stderr)
    );
    let blocked = fixture
        .run(&["-g", GATEWAY, "whoami", "-o", "json"])
        .await?;
    assert!(!blocked.status.success());
    fixture.stop_listener().await
}

#[tokio::test]
async fn tether_unpublished_enrollment_withdrawal() -> Result<()> {
    // Enrollment stopped after the gateway committed and before the laptop
    // published. The laptop owner revokes, and the listener delivers the
    // withdrawal when the gateway dials its committed grant.
    let mut fixture = Fixture::paired().await?;
    fixture.stop_listener().await?;
    fixture.stop_gateway().await?;
    fixture.stage_committed_gateway()?;

    // A laptop that never saw the commitment owes no delivery, but its owner
    // learns that the gateway may hold one.
    let key = |fixture: &Fixture, laptop| fixture.path().join(laptop).join("user-key.pem");
    let published = fixture.saved_listener()?;
    let laptop = fixture.stage_laptop_enrollment(published.clone(), "lap-issued", Phase::Issued)?;
    assert!(key(&fixture, laptop).exists());
    let reply = revoke(&fixture, laptop).await?;
    let message = String::from_utf8_lossy(&reply.stderr);
    assert!(reply.status.success(), "{message}");
    assert!(message.contains("may already have committed"), "{message}");
    assert!(!key(&fixture, laptop).exists());

    let laptop = fixture.stage_laptop_enrollment(published, "lap-committed", Phase::Committed)?;
    assert!(key(&fixture, laptop).exists());
    let reply = revoke(&fixture, laptop).await?;
    assert!(!reply.status.success());
    let message = String::from_utf8_lossy(&reply.stderr);
    assert!(
        message.contains("Withdrawal pending gateway confirmation"),
        "{message}"
    );
    assert!(!key(&fixture, laptop).exists());

    fixture.start_listener().await?;
    fixture.start_gateway().await?;
    fixture.wait_gateway_withdrawal_delivery().await?;
    fixture.stop_listener().await?;
    let revoked = fixture.saved_laptop_withdrawal()?;
    assert_eq!(
        revoked.status,
        openshell_tether::wire::RevocationStatus::Confirmed
    );
    assert!(revoked.control.is_none());
    Ok(())
}

#[tokio::test]
async fn tether_laptop_withdrawal_closes_live_endpoint() -> Result<()> {
    let fixture = Fixture::paired().await?;
    let local_address = fixture.local_address();
    let mut client = connect_tcp_nodelay_best_effort(local_address).await?;
    let mut buffer = [0];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), client.read(&mut buffer))
            .await
            .is_err(),
        "the live client must remain open until the withdrawal"
    );

    let decision = tokio::time::Instant::now();
    let reply = revoke(&fixture, "lap").await?;
    assert!(!reply.status.success());
    assert!(String::from_utf8_lossy(&reply.stderr).contains("pending gateway confirmation"));
    assert_eq!(
        tokio::time::timeout_at(decision + Duration::from_secs(5), client.read(&mut buffer))
            .await??,
        0
    );
    assert!(
        connect_tcp_nodelay_best_effort(local_address)
            .await
            .is_err()
    );
    fixture.wait_gateway_withdrawal_delivery().await?;
    let retry = revoke(&fixture, "lap").await?;
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    Ok(())
}

#[tokio::test]
async fn tether_lost_final_withdrawal_reply() -> Result<()> {
    let mut fixture = Fixture::paired().await?;
    fixture.stop_gateway().await?;
    let reply = revoke(&fixture, "lap").await?;
    assert!(!reply.status.success());

    // Both sides saved the confirmation, but the laptop still waits for the
    // gateway's final reply and must not lose the way to receive it.
    fixture.interrupt_gateway_withdrawal(true).await?;
    fixture.stop_listener().await?;
    let waiting = fixture.saved_laptop_withdrawal()?;
    assert_eq!(
        waiting.status,
        openshell_tether::wire::RevocationStatus::Confirmed
    );
    assert!(waiting.control.is_some());

    // The next contact finishes the exchange and the listener stops.
    fixture.start_listener().await?;
    fixture.start_gateway().await?;
    fixture.wait_listener_exit().await?;
    // The service log says why the listener stopped.
    let log = fixture.listener_log();
    assert!(log.contains("Tether pairing revoked."), "{log}");
    assert!(fixture.saved_laptop_withdrawal()?.control.is_none());
    fixture.wait_gateway_withdrawal_delivery().await?;
    Ok(())
}

#[tokio::test]
async fn tether_withdrawal_without_profile() -> Result<()> {
    let mut fixture = Fixture::paired().await?;
    let old_pair = fixture.saved_laptop_pair().await?;
    let mut client = connect_tcp_nodelay_best_effort(fixture.local_address()).await?;
    let profile = fixture.config.join("openshell/gateways").join(GATEWAY);
    std::fs::remove_dir_all(&profile)?;
    fixture.stop_gateway().await?;

    let started = tokio::time::Instant::now();
    let reply = revoke(&fixture, "lap").await?;
    assert!(!reply.status.success());
    assert!(String::from_utf8_lossy(&reply.stderr).contains("pending gateway confirmation"));
    assert_eq!(
        tokio::time::timeout_at(started + Duration::from_secs(5), client.read(&mut [0])).await??,
        0
    );
    let retry = revoke(&fixture, "lap").await?;
    assert!(!retry.status.success());
    assert!(String::from_utf8_lossy(&retry.stderr).contains("pending gateway confirmation"));

    fixture.stop_listener().await?;
    fixture.start_listener().await?;
    fixture.interrupt_gateway_withdrawal(false).await?;
    let retry = revoke(&fixture, "lap").await?;
    assert!(!retry.status.success());
    assert!(String::from_utf8_lossy(&retry.stderr).contains("pending gateway confirmation"));

    fixture.stop_listener().await?;
    fixture.start_listener().await?;
    fixture.start_gateway().await?;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let reply = revoke(&fixture, "lap").await?;
            if reply.status.success() {
                break Ok::<_, anyhow::Error>(());
            }
            ensure!(
                String::from_utf8_lossy(&reply.stderr).contains("pending gateway confirmation"),
                "{}",
                String::from_utf8_lossy(&reply.stderr)
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    assert!(!profile.exists());
    fixture.stop_listener().await?;
    fixture.wait_gateway_withdrawal_delivery().await?;

    // A fresh invitation can reuse the owner directories. Its new credential
    // and transport identity cannot reactivate the old pairing.
    std::fs::remove_file(&fixture.invitation)?;
    fixture.begin_invite().await?;
    let reply = fixture.approve("yes").await?;
    assert!(
        reply.status.success(),
        "{}",
        String::from_utf8_lossy(&reply.stderr)
    );
    fixture.wait_authenticated().await?;
    let new_pair = fixture.saved_laptop_pair().await?;
    assert_ne!(old_pair, new_pair);
    Ok(())
}
