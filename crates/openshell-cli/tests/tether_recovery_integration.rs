// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

#[path = "tether/fixture.rs"]
mod fixture;
mod helpers;

use anyhow::{Context as _, Result, ensure};
use fixture::{Fixture, GATEWAY, SUBJECT};
use openshell_core::net::connect_tcp_nodelay_best_effort;
use openshell_tether::transport::CANDIDATE_BUDGET;
use openshell_tether::wire::Phase;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::time::{Instant, timeout};

#[tokio::test]
async fn tether_supervised_restart() -> Result<()> {
    let mut fixture = Fixture::paired().await?;
    let profile = fixture.profile_snapshot()?;
    fixture.stop_gateway().await?;
    fixture.stop_listener().await?;
    let hidden_profile = fixture.path().join("hidden-profile");
    std::fs::rename(&fixture.config, &hidden_profile)?;
    fixture.start_listener().await?;
    timeout(Duration::from_secs(5), async {
        let mut client = loop {
            if let Ok(client) = connect_tcp_nodelay_best_effort(fixture.local_address()).await {
                break client;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(client.read(&mut [0]).await?, 0);
        Ok::<_, std::io::Error>(())
    })
    .await??;
    fixture.stop_listener().await?;
    let probe = tokio::net::TcpListener::bind(fixture.local_address()).await?;
    drop(probe);

    fixture.start_listener().await?;
    fixture.start_gateway().await?;
    fixture.wait_listener_connected().await?;
    std::fs::rename(hidden_profile, &fixture.config)?;
    fixture.wait_authenticated().await?;
    assert_eq!(fixture.profile_count(), 1);
    assert_eq!(fixture.profile_snapshot()?, profile);
    Ok(())
}

#[tokio::test]
async fn tether_lost_publication_ack() -> Result<()> {
    let mut fixture = Fixture::paired().await?;
    let profile = fixture.profile_snapshot()?;
    let pair = fixture.saved_laptop_pair().await?;
    fixture.stop_gateway().await?;
    for lost_ack in [false, true] {
        fixture.stop_listener().await?;
        let original = fixture.stage_committed_gateway()?;
        let hidden_profile = fixture.path().join("hidden-profile");
        std::fs::rename(&fixture.config, &hidden_profile)?;
        fixture.start_listener().await?;
        fixture.interrupt_publication(lost_ack).await?;
        let saved = fixture.saved_grant()?;
        assert_eq!(
            saved.phase,
            if lost_ack {
                Phase::Published
            } else {
                Phase::Committed
            }
        );
        assert_eq!(saved.issued_leaf_digest, original.issued_leaf_digest);
        timeout(Duration::from_secs(5), async {
            let mut client = connect_tcp_nodelay_best_effort(fixture.local_address()).await?;
            assert_eq!(client.read(&mut [0]).await?, 0);
            Ok::<_, std::io::Error>(())
        })
        .await??;

        fixture.stop_listener().await?;
        fixture.start_listener().await?;
        fixture.start_gateway().await?;
        fixture.wait_listener_connected().await?;
        std::fs::rename(hidden_profile, &fixture.config)?;
        fixture.wait_authenticated().await?;
        assert_eq!(fixture.saved_laptop_pair().await?, pair);
        assert_eq!(fixture.profile_count(), 1);
        assert_eq!(fixture.profile_snapshot()?, profile);
        fixture.stop_gateway().await?;
        let recovered = fixture.saved_grant()?;
        assert_eq!(recovered.phase, Phase::Published);
        assert_eq!(recovered.generation, original.generation + 1);
        assert_eq!(recovered.commit_receipt, original.commit_receipt);
        assert_eq!(recovered.issued_leaf_digest, original.issued_leaf_digest);
    }
    Ok(())
}

/// The messages of the listener log. Its lines are in the order of their times.
fn ordered_messages(log: &str) -> Vec<&str> {
    let lines: Vec<_> = log
        .lines()
        .map(|line| line.split_once(' ').unwrap_or((line, "")))
        .collect();
    assert!(lines.windows(2).all(|pair| pair[0].0 <= pair[1].0), "{log}");
    lines.into_iter().map(|(_, message)| message).collect()
}

/// A flapping connection must not leave an outdated state at the end of the log,
/// neither in a running listener nor in one that stops.
#[tokio::test]
async fn tether_listener_log_ends_with_the_real_state() -> Result<()> {
    let mut fixture = Fixture::paired().await?;
    for stop in [true, false] {
        fixture.stop_listener().await?;
        fixture.start_listener().await?;
        fixture.wait_authenticated().await?;
        fixture.close_tethers().await?;
        fixture.wait_authenticated().await?;
        let flapped = Instant::now();
        if stop {
            fixture.stop_listener().await?;
        }
        loop {
            let log = fixture.listener_log();
            let messages = ordered_messages(&log);
            if messages
                .last()
                .is_some_and(|last| last.starts_with("Tether gateway connected. (repeats: "))
            {
                break;
            }
            ensure!(
                !stop && flapped.elapsed() < Duration::from_secs(33),
                "{log}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    Ok(())
}

async fn fresh_ssh(fixture: &Fixture) -> Result<()> {
    let ssh_config = fixture
        .run(&["-g", GATEWAY, "sandbox", "ssh-config", "demo"])
        .await?;
    ensure!(
        ssh_config.status.success(),
        "ssh-config: {}",
        String::from_utf8_lossy(&ssh_config.stderr)
    );
    let path = fixture.path().join("recovery.ssh.conf");
    std::fs::write(&path, ssh_config.stdout)?;
    let mut child = fixture
        .program("ssh")
        .arg("-F")
        .arg(path)
        .args(["-T", "-o", "BatchMode=yes", "openshell-demo.default"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().context("missing SSH input")?;
    input.write_all(b"recovered\n").await?;
    let mut output = BufReader::new(child.stdout.take().context("missing SSH output")?);
    let mut line = String::new();
    timeout(Duration::from_secs(10), output.read_line(&mut line)).await??;
    assert_eq!(line, "recovered\n");
    drop(input);
    let status = timeout(Duration::from_secs(10), child.wait()).await??;
    ensure!(status.success(), "SSH ended with {status}");
    Ok(())
}

#[tokio::test]
async fn tether_recovery_trials() -> Result<()> {
    let mut fixture = Fixture::paired().await?;
    let profile = fixture.profile_snapshot()?;
    let mut closures_within_30 = 0;
    let mut longest_closure = Duration::ZERO;
    let mut longest_disruption = Duration::ZERO;
    let alternate = fixture.alternate_route().await?;
    for _ in 0..20 {
        let start = Instant::now();
        fixture.close_tethers().await?;
        fixture
            .wait_authenticated_within(Duration::from_secs(150))
            .await?;
        let elapsed = start.elapsed();
        closures_within_30 += usize::from(elapsed <= Duration::from_secs(30));
        longest_closure = longest_closure.max(elapsed);
        fresh_ssh(&fixture).await?;
    }

    for _ in 0..5 {
        fixture.stop_gateway().await?;
        fixture.start_gateway().await?;
        let start = Instant::now();
        fixture
            .wait_authenticated_within(Duration::from_secs(150))
            .await?;
        longest_disruption = longest_disruption.max(start.elapsed());
        fresh_ssh(&fixture).await?;

        fixture.stop_listener().await?;
        fixture.start_listener().await?;
        let start = Instant::now();
        fixture
            .wait_authenticated_within(Duration::from_secs(150))
            .await?;
        longest_disruption = longest_disruption.max(start.elapsed());
        fresh_ssh(&fixture).await?;
    }

    // Each simulated address change lists an unavailable route first. A
    // refused route fails at once; the stalled route holds every connection
    // and costs one candidate budget before the gateway tries the next.
    let refused = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await?
        .local_addr()?;
    let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let stalled_route = stalled.local_addr()?;
    let mut held = tokio::task::JoinSet::new();
    held.spawn(async move {
        // Accepted sockets stay open, so every connection to this route stalls.
        let mut sockets = Vec::new();
        while let Ok((socket, _)) = stalled.accept().await {
            sockets.push(socket);
        }
        drop(sockets);
    });
    let primary = fixture.primary_route();
    let mut current = primary;
    let mut stalled_disruption = Duration::ZERO;
    for cycle in 0..5 {
        let replacement = if current == primary {
            alternate
        } else {
            primary
        };
        let unavailable = if cycle == 0 { stalled_route } else { refused };
        fixture.replace_routes(&[unavailable, replacement]).await?;
        let start = Instant::now();
        fixture.close_tethers().await?;
        fixture
            .wait_authenticated_within(Duration::from_secs(150))
            .await?;
        let elapsed = start.elapsed();
        if cycle == 0 {
            stalled_disruption = elapsed;
        }
        longest_disruption = longest_disruption.max(elapsed);
        current = replacement;
        fresh_ssh(&fixture).await?;
    }
    held.shutdown().await;

    let whoami = fixture
        .run(&["-g", GATEWAY, "whoami", "-o", "json"])
        .await?;
    ensure!(whoami.status.success() && String::from_utf8_lossy(&whoami.stdout).contains(SUBJECT));
    assert_eq!(fixture.profile_snapshot()?, profile);
    eprintln!(
        "Loopback trials: {closures_within_30}/20 forced closures within 30s (max {longest_closure:?}), 15 restarts and simulated route changes within 150s (max {longest_disruption:?}, stalled route {stalled_disruption:?})."
    );
    assert!(closures_within_30 >= 19);
    // The stalled route was dialed first and released after one budget.
    assert!(
        stalled_disruption >= CANDIDATE_BUDGET,
        "{stalled_disruption:?}"
    );
    assert!(
        stalled_disruption < CANDIDATE_BUDGET * 2,
        "{stalled_disruption:?}"
    );
    Ok(())
}
