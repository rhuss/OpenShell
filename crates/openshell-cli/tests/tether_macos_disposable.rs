// SPDX-License-Identifier: Apache-2.0

#![cfg(target_os = "macos")]

#[path = "tether/fixture.rs"]
mod fixture;
mod helpers;

use anyhow::{Context as _, Result, ensure};
use fixture::Fixture;
use shell_words::join as shell_join;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;
use std::process::{Command as StdCommand, Output, Stdio};
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;
use tokio::process::Command;
use tokio::time::{Instant, sleep, timeout};

const ROOT: &str = "/private/var/openshell-tether-acceptance";
const PLIST: &str = "/Library/LaunchDaemons/ai.openshell.acceptance.tether.plist";
const LABEL: &str = "ai.openshell.acceptance.tether";
const PORT: u16 = 18443;

/// The disposable Tart guest named by `TETHER_TRIAL_VM`. Every guest
/// operation resolves it here, so a guest without the disposable prefix is
/// never modified.
fn trial_vm() -> Result<String> {
    let vm = std::env::var("TETHER_TRIAL_VM")?;
    ensure!(
        vm.starts_with("openshell-tether-acceptance-"),
        "the test needs its own disposable Tart guest"
    );
    Ok(vm)
}

fn guest_address() -> Result<String> {
    let vm = trial_vm()?;
    let output = StdCommand::new("tart").args(["ip", &vm]).output()?;
    ensure!(
        output.status.success(),
        "failed to read the Tart guest address: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let address = String::from_utf8_lossy(&output.stdout).trim().to_string();
    ensure!(!address.is_empty(), "Tart returned an empty guest address");
    Ok(address)
}

fn guest(args: &[&str]) -> Result<Command> {
    let source =
        PathBuf::from(std::env::var_os("TETHER_TRIAL_DIR").expect("disposable trial directory"));
    let address = guest_address()?;
    let remote = shell_join(args);
    let mut command = Command::new("/usr/bin/ssh");
    command
        .arg("-i")
        .arg(source.join("id_ed25519"))
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
        ])
        .arg(format!(
            "UserKnownHostsFile={}",
            source.join("known_hosts").display()
        ))
        .arg("-o")
        .arg("HostKeyAlias=tether-guest")
        .args(["-o", "ConnectTimeout=3"])
        .arg(format!("admin@{address}"))
        .arg(remote)
        .kill_on_drop(true);
    Ok(command)
}

async fn remote(args: &[&str]) -> Result<Output> {
    Ok(timeout(Duration::from_secs(20), guest(args)?.output()).await??)
}

async fn shell(code: &str) -> Result<String> {
    let output = remote(&["/bin/sh", "-ec", code]).await?;
    ensure!(
        output.status.success(),
        "guest operation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

async fn sync_guest_clock() -> Result<()> {
    let timestamp = StdCommand::new("date")
        .args(["-u", "+%m%d%H%M%Y.%S"])
        .output()?;
    ensure!(
        timestamp.status.success(),
        "failed to read the host clock: {}",
        String::from_utf8_lossy(&timestamp.stderr)
    );
    let timestamp = String::from_utf8_lossy(&timestamp.stdout)
        .trim()
        .to_string();
    shell(&format!("sudo -n date -u {timestamp}")).await?;
    Ok(())
}

/// Reboot the guest and wait until its next boot session accepts SSH.
async fn reboot_guest() -> Result<()> {
    const BOOT_SESSION: &str = "sysctl -n kern.bootsessionuuid";
    let before = shell(BOOT_SESSION).await?;
    // The connection can close before the command reports its status.
    let _ = remote(&["sudo", "-n", "/sbin/shutdown", "-r", "now"]).await;
    timeout(Duration::from_mins(4), async {
        loop {
            if let Ok(session) = shell(BOOT_SESSION).await
                && session != before
            {
                return;
            }
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .context("the guest did not reboot")?;
    sync_guest_clock().await
}

async fn reconnect(deadline: Duration) -> Result<()> {
    timeout(deadline, async {
        loop {
            let code = format!(
                "export XDG_CONFIG_HOME=$HOME/tether-acceptance/config; {ROOT}/openshell -g tether-macos whoami -o json"
            );
            if let Ok(output) = remote(&["/bin/sh", "-ec", &code]).await
                && output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains(fixture::SUBJECT)
            {
                return;
            }
            sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .context("the guest did not authenticate through the saved profile")?;
    Ok(())
}

/// A shell command that succeeds once `ssh` completes an exchange with the
/// sandbox within `seconds`.
///
/// The sandbox shell returns its input. The pipes have no terminal that could
/// echo it locally, so the reply comes from the sandbox.
fn ssh_exchange(ssh: &str, seconds: u32) -> String {
    format!(
        r#"reply=$(printf 'recovered\n' | /usr/bin/perl -e 'alarm shift; exec @ARGV or die' {seconds} {ssh}) && test "$reply" = recovered"#
    )
}

#[tokio::test]
async fn tether_ssh_check_needs_a_sandbox_reply() -> Result<()> {
    for (child, answers) in [
        // Returns what it receives, like the sandbox shell of the trial.
        ("/bin/cat", true),
        ("/bin/sleep 30", false),
        ("/usr/bin/true", false),
        ("/bin/echo other", false),
        ("/bin/sh -c 'cat; exit 3'", false),
    ] {
        let status = timeout(
            Duration::from_secs(20),
            Command::new("/bin/sh")
                .args(["-ec", &ssh_exchange(child, 2)])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await??;
        assert_eq!(status.success(), answers, "{child}");
    }
    Ok(())
}

async fn fresh_guest_ssh() -> Result<()> {
    let exchange = ssh_exchange(
        "/usr/bin/ssh -F ssh.conf -T -o BatchMode=yes openshell-demo.default",
        12,
    );
    shell(&format!(
        r#"
        cd "$HOME/tether-acceptance"
        export XDG_CONFIG_HOME="$PWD/config"
        PATH="{ROOT}:$PATH"
        {ROOT}/openshell -g tether-macos sandbox ssh-config demo > ssh.conf
        {exchange}
    "#
    ))
    .await?;
    Ok(())
}

#[ignore = "requires a disposable host-only macOS Tart guest"]
#[tokio::test]
async fn disposable_prelogin_trial() -> Result<()> {
    let vm = trial_vm()?;
    let mut fixture = Fixture::new().await?;
    sync_guest_clock().await?;
    let work = fixture.path();
    let invitation = work.join("macos.invitation");
    let gateway_state = work.join("gw");
    let provision = format!(
        "cd $HOME/tether-acceptance; export XDG_CONFIG_HOME=$PWD/config; echo $$ > invite.pid; exec {ROOT}/openshell tether invite --name tether-macos --state-dir $PWD/state --listen 0.0.0.0:{PORT} --allow-wildcard --local 127.0.0.1:17671 --out $PWD/invite.json"
    );
    let mut enrollment = guest(&["/bin/sh", "-ec", &provision])?
        .stderr(Stdio::piped())
        .spawn()?;
    let invite_bytes = timeout(Duration::from_secs(20), async {
        loop {
            let invite = remote(&["cat", "/Users/admin/tether-acceptance/invite.json"]).await?;
            if invite.status.success() {
                break Ok::<_, anyhow::Error>(invite.stdout);
            }
            if let Some(status) = enrollment.try_wait()? {
                anyhow::bail!("guest enrollment stopped: {status}");
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await??;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&invitation)?
        .write_all(&invite_bytes)?;

    let mut approval = fixture
        .cli()
        .args(["tether", "approve", "--state-dir"])
        .arg(&gateway_state)
        .arg("--invitation")
        .arg(&invitation)
        .arg("--user-cert")
        .arg(work.join("user.crt"))
        .arg("--server-ca")
        .arg(work.join("ca.crt"))
        .arg("--address")
        .arg(format!("{}:{PORT}", guest_address()?))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    approval
        .stdin
        .take()
        .context("approval input")?
        .write_all(b"yes\n")
        .await?;
    let result = timeout(Duration::from_secs(25), approval.wait_with_output()).await??;
    ensure!(
        result.status.success(),
        "approval failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    reconnect(Duration::from_secs(30)).await?;

    shell(&format!(r#"
        cd "$HOME/tether-acceptance"
        kill -TERM "$(cat invite.pid)"
        while kill -0 "$(cat invite.pid)" 2>/dev/null; do sleep .1; done
        sudo -n mv state {ROOT}/state
        sudo -n chown -R daemon:daemon {ROOT}/state
        sudo -n tee {PLIST} >/dev/null <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{LABEL}</string>
<key>ProgramArguments</key><array><string>{ROOT}/openshell</string><string>tether</string><string>listen</string><string>--state-dir</string><string>{ROOT}/state</string></array>
<key>UserName</key><string>daemon</string>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>StandardErrorPath</key><string>/private/var/log/openshell-tether-acceptance.log</string>
</dict></plist>
PLIST
        sudo -n chmod 644 {PLIST}
        sudo -n touch /private/var/log/openshell-tether-acceptance.log
        sudo -n chown daemon:daemon /private/var/log/openshell-tether-acceptance.log
        sudo -n chmod 600 /private/var/log/openshell-tether-acceptance.log
        sudo -n defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser || true
        if test -f /etc/kcpassword; then sudo -n mv /etc/kcpassword /etc/kcpassword.openshell-test-disabled; fi
        shasum -a 256 config/openshell/gateways/tether-macos/metadata.json config/openshell/gateways/tether-macos/mtls/tls.crt > before.sha
    "#)).await?;
    let _ = enrollment.wait().await;
    let began = Instant::now();
    reboot_guest().await?;
    let ready = Instant::now();
    reconnect(Duration::from_secs(150)).await?;
    let recovered = ready.elapsed();
    let status = shell(&format!("sudo -n -u daemon {ROOT}/openshell tether status --state-dir {ROOT}/state -o json; stat -f '%Su' /dev/console")).await?;
    ensure!(
        status.contains("\"connected\"") && status.ends_with("root\n"),
        "listener did not connect pre-login: {status}"
    );
    fresh_guest_ssh().await?;
    eprintln!(
        "macOS guest pre-login LaunchDaemon authenticated {:.3}s after the rebooted guest accepted SSH, {:.3}s including reboot and fresh SSH",
        recovered.as_secs_f64(),
        began.elapsed().as_secs_f64()
    );
    shell("cd $HOME/tether-acceptance; shasum -a 256 -c before.sha").await?;
    let current_address = guest_address()?;
    let Some((prefix, _)) = current_address.rsplit_once('.') else {
        anyhow::bail!("invalid guest address {current_address}");
    };
    let mut previous = format!("{prefix}.20");
    shell(&format!(
        "sudo -n ifconfig en0 alias {previous} netmask 255.255.255.0"
    ))
    .await?;
    replace_route(&fixture, &gateway_state, &previous).await?;
    fixture.stop_gateway().await?;
    fixture.start_gateway().await?;
    wait_route(&fixture, &gateway_state, &previous).await?;
    let mut runner: Option<tokio::process::Child> = None;
    for _ in 0..5 {
        let suspend = timeout(
            Duration::from_secs(75),
            Command::new("tart").args(["suspend", &vm]).output(),
        )
        .await??;
        ensure!(
            suspend.status.success(),
            "guest suspension failed: {}",
            String::from_utf8_lossy(&suspend.stderr)
        );
        if let Some(child) = &mut runner {
            timeout(Duration::from_secs(15), child.wait()).await??;
        }
        sleep(Duration::from_secs(1)).await;
        runner = Some(
            Command::new("tart")
                .args([
                    "run",
                    "--net-host",
                    "--no-graphics",
                    "--no-audio",
                    "--no-usb-accessories",
                    "--no-clipboard",
                    "--suspendable",
                    &vm,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()?,
        );
        let console = timeout(Duration::from_mins(4), async {
            loop {
                let Ok(current_address) = guest_address() else {
                    sleep(Duration::from_millis(250)).await;
                    continue;
                };
                let Some((prefix, _)) = current_address.rsplit_once('.') else {
                    anyhow::bail!("invalid guest address {current_address}");
                };
                let next = if previous.ends_with(".20") {
                    format!("{prefix}.21")
                } else {
                    format!("{prefix}.20")
                };
                // Add the interface alias once the resumed guest can receive SSH.
                let code = format!("sudo -n ifconfig en0 alias {next} netmask 255.255.255.0; sudo -n ifconfig en0 -alias {previous}; stat -f '%Su' /dev/console");
                if let Ok(result) = shell(&code).await {
                    break Ok((result, next));
                }
                sleep(Duration::from_millis(250)).await;
            }
        }).await.context("the suspended guest did not resume")?;
        let (console, next) = console?;
        assert_eq!(console.trim(), "root");
        let start = Instant::now();
        replace_route(&fixture, &gateway_state, &next).await?;
        wait_route(&fixture, &gateway_state, &next).await?;
        reconnect(Duration::from_secs(5)).await?;
        let elapsed = start.elapsed();
        ensure!(
            elapsed <= Duration::from_secs(150),
            "recovery took {elapsed:?}"
        );
        fresh_guest_ssh().await?;
        eprintln!(
            "macOS guest suspend and address change authenticated in {:.3}s with fresh SSH",
            elapsed.as_secs_f64()
        );
        previous = next;
    }
    shell("cd $HOME/tether-acceptance; shasum -a 256 -c before.sha").await?;
    shell(&format!("sudo -n launchctl bootout system/{LABEL}")).await?;
    Ok(())
}

async fn replace_route(fixture: &Fixture, state: &std::path::Path, address: &str) -> Result<()> {
    let output = fixture
        .cli()
        .args(["tether", "addresses", "--state-dir"])
        .arg(state)
        .arg("--address")
        .arg(format!("{address}:{PORT}"))
        .output()
        .await?;
    ensure!(
        output.status.success(),
        "replace VM address: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

async fn wait_route(fixture: &Fixture, state: &std::path::Path, address: &str) -> Result<()> {
    let requested = format!("{address}:{PORT}");
    timeout(Duration::from_secs(145), async {
        loop {
            let output = fixture
                .cli()
                .args(["tether", "status", "--state-dir"])
                .arg(state)
                .args(["-o", "json"])
                .output()
                .await?;
            if output.status.success() {
                let status: serde_json::Value = serde_json::from_slice(&output.stdout)?;
                if status["state"] == "connected" && status["selected_address"] == requested {
                    break Ok::<_, anyhow::Error>(());
                }
            }
            sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .context("the gateway never connected on the replacement route")??;
    Ok(())
}
