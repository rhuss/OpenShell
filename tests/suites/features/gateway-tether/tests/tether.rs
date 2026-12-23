// SPDX-License-Identifier: Apache-2.0

//! A named laptop profile backed by the outbound tether of the binaries installer.

use std::net::SocketAddr;
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use testkit::{Cli, Context, Poll, Result, ResultExt as _, poll_until, required_env};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;

fn main() -> std::process::ExitCode {
    testkit::main()
}

const WAIT: Duration = Duration::from_secs(30);
const SERVICE_PORT: &str = "8000";
const SERVICE_BODY: &str = "openshell-tether-forward";
const SERVER: &str = r#"
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"openshell-tether-forward"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
"#;

/// Keep a sandbox SSH session usable while a newly paired laptop lists
/// sandboxes and forwards a service through its saved gateway profile.
#[testkit::test]
async fn tether_named_gateway(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    cx.expect_compute_driver("docker").await?;
    let gateway_state = required_env(
        "OPENSHELL_TEST_TETHER_GATEWAY_STATE",
        "the gateway-tether environment with the binaries installer",
    )?;
    let gateway = cx.cli_handle();
    let direct = gateway.gateway();
    let credentials = direct
        .mtls_dir()
        .ok_or_else(|| testkit::Error::msg("the installed gateway must use mTLS"))?;
    let original_listeners = gateway_listeners().await?;
    let original = inspect(&gateway, &gateway_state).await?;
    testkit::ensure!(
        original["pairing_id"].is_null(),
        "expected an unused gateway tether"
    );

    let sandbox = cx
        .sandbox("tthr")
        .image(testkit::python_image())
        .command(["python3", "-c", SERVER])
        .create_ready()
        .await?;
    // Register rollback after the sandbox hook, so withdrawal runs before
    // deleting the sandbox if a check fails after the gateway commits.
    let cleanup_cli = gateway.clone();
    let cleanup_state = gateway_state.clone();
    cx.on_cleanup("withdraw the test tether", move || async move {
        let saved = inspect(&cleanup_cli, &cleanup_state).await?;
        if !saved["pairing_id"].is_null() && saved["revocation"] == "none" {
            revoke(&cleanup_cli, &cleanup_state).await?;
        }
        Ok(())
    });

    let laptop =
        tempfile::tempdir().context("create isolated laptop profile and listener state")?;
    let config = laptop.path().join("config");
    let listener_dir = laptop.path().join("listener");
    let invitation = laptop.path().join("invite.json");
    let client = gateway
        .clone()
        .with_env("XDG_CONFIG_HOME", &config)
        .with_env("OPENSHELL_SYSTEM_GATEWAY_DIR", laptop.path().join("system"));
    let name = format!("tether-{}", cx.run_id());
    let (listen, local) = available_ports().await?;
    let listen_address = listen.to_string();
    let local_address = local.to_string();
    let listener_state = listener_dir.to_string_lossy();
    let invitation_path = invitation.to_string_lossy();

    let mut listener = client.spawn([
        "tether",
        "invite",
        "--name",
        &name,
        "--state-dir",
        &listener_state,
        "--listen",
        &listen_address,
        "--local",
        &local_address,
        "--out",
        &invitation_path,
    ])?;
    listener
        .stderr_until(WAIT, |line| line.starts_with("Tether invitation written"))
        .await?;

    let user_cert = credentials.join("tls.crt");
    let server_ca = credentials.join("ca.crt");
    let mut approval = gateway.spawn([
        "tether",
        "approve",
        "--state-dir",
        &gateway_state,
        "--invitation",
        &invitation_path,
        "--user-cert",
        &user_cert.to_string_lossy(),
        "--server-ca",
        &server_ca.to_string_lossy(),
        "--address",
        &listen_address,
    ])?;
    approval
        .stderr_until(WAIT, |line| line.contains("Approved destinations"))
        .await?;
    approval
        .write_stdin(b"yes\n")
        .await
        .context("confirm test enrollment")?;
    approval.output(WAIT).await?.success()?;
    listener
        .stderr_until(WAIT, |line| {
            // The listener writes the UTC time in front of each line.
            line.ends_with(" Tether gateway connected.")
        })
        .await?;

    let ssh_config = client
        .run(["-g", &name, "sandbox", "ssh-config", sandbox.name()])
        .await?
        .success()?
        .stdout;
    let alias = ssh_config
        .lines()
        .find_map(|line| line.strip_prefix("Host "))
        .ok_or_else(|| testkit::Error::msg("sandbox SSH configuration has no Host entry"))?;
    let ssh_file = laptop.path().join("ssh.conf");
    std::fs::write(&ssh_file, &ssh_config).context("save sandbox SSH configuration")?;

    let mut ssh = Command::new("ssh");
    client.apply_env(&mut ssh);
    let mut ssh = ssh
        .env_remove("OPENSHELL_GATEWAY_ENDPOINT")
        .env("OPENSHELL_GATEWAY", &name)
        .arg("-F")
        .arg(&ssh_file)
        .args([
            "-T",
            "-o",
            "BatchMode=yes",
            alias,
            "printf 'ready\\n'; read line; printf '%s\\n' \"$line\"",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("open sandbox SSH over the named tether profile")?;
    let mut ssh_output = BufReader::new(ssh.stdout.take().expect("SSH stdout is piped"));
    expect_line(&mut ssh_output, "ready\n").await?;

    let forwarding = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let forward = client.spawn([
        "-g",
        &name,
        "forward",
        "service",
        sandbox.name(),
        "--target-port",
        SERVICE_PORT,
        "--local",
        &forwarding.to_string(),
    ])?;
    let status_check = async {
        let result: Value = client
            .run(["-g", &name, "status", "-o", "json"])
            .await?
            .success()?
            .json()?;
        testkit::ensure!(
            result["authentication"]["status"] == "authenticated",
            "unexpected authentication status {result}"
        );
        let listed = client
            .run(["-g", &name, "sandbox", "list", "-o", "json"])
            .await?
            .success()?;
        testkit::ensure!(
            listed.stdout.contains(sandbox.name()),
            "the paired user could not list the ready sandbox"
        );
        Ok::<(), testkit::Error>(())
    };
    tokio::try_join!(status_check, expect_forward(forwarding))?;
    ssh.stdin
        .as_mut()
        .expect("SSH stdin is piped")
        .write_all(b"still-connected\n")
        .await?;
    expect_line(&mut ssh_output, "still-connected\n").await?;
    testkit::ensure!(
        tokio::time::timeout(WAIT, ssh.wait())
            .await
            .map_err(|_| testkit::Error::msg("SSH did not exit"))??
            .success(),
        "SSH failed after forwarded traffic"
    );
    testkit::ensure!(
        gateway_listeners().await? == original_listeners,
        "tethering changed the gateway's inbound listen scope"
    );

    drop(forward);
    revoke(&gateway, &gateway_state).await?;
    testkit::ensure!(
        listener.wait(WAIT).await? == 0,
        "listener did not confirm withdrawal and stop"
    );
    TcpListener::bind(local)
        .await
        .context("reuse the laptop client port after withdrawal")?;
    TcpListener::bind(listen)
        .await
        .context("reuse the laptop listener port after withdrawal")?;
    sandbox.delete().await?;
    Ok(())
}

async fn inspect(cli: &Cli, state: &str) -> Result<Value> {
    cli.run(["tether", "status", "--state-dir", state, "-o", "json"])
        .await?
        .success()?
        .json()
}

async fn revoke(cli: &Cli, state: &str) -> Result {
    let mut revoke = cli.spawn(["tether", "revoke", "--state-dir", state])?;
    revoke
        .write_stdin(b"yes\n")
        .await
        .context("confirm withdrawal of the test pairing")?;
    revoke.output(WAIT).await?.success()?;
    Ok(())
}

async fn gateway_listeners() -> Result<Vec<String>> {
    let result = Command::new("ss")
        .args(["-H", "-ltn", "sport = :17670"])
        .output()
        .await
        .context("inspect the installed gateway's listening sockets")?;
    testkit::ensure!(
        result.status.success(),
        "ss could not inspect the gateway port"
    );
    let listeners: Vec<_> = String::from_utf8_lossy(&result.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().nth(3).map(str::to_owned))
        .collect();
    testkit::ensure!(
        listeners == ["127.0.0.1:17670"],
        "unexpected gateway listening scope {listeners:?}"
    );
    Ok(listeners)
}

async fn available_ports() -> Result<(SocketAddr, SocketAddr)> {
    let network = TcpListener::bind("127.0.0.1:0").await?;
    let local = TcpListener::bind("127.0.0.1:0").await?;
    Ok((network.local_addr()?, local.local_addr()?))
}

async fn expect_line(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    expected: &str,
) -> Result {
    let mut line = String::new();
    tokio::time::timeout(WAIT, reader.read_line(&mut line))
        .await
        .map_err(|_| testkit::Error::msg("timed out waiting for sandbox SSH output"))??;
    testkit::ensure!(
        line == expected,
        "SSH returned {line:?}, expected {expected:?}"
    );
    Ok(())
}

async fn expect_forward(address: SocketAddr) -> Result {
    poll_until(
        "sandbox HTTP service through the tether",
        WAIT,
        Duration::from_millis(100),
        || async {
            let result = tokio::time::timeout(Duration::from_secs(2), async {
                let mut socket =
                    openshell_core::net::connect_tcp_nodelay_best_effort(address).await?;
                socket
                    .write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                    .await?;
                let mut data = String::new();
                socket.read_to_string(&mut data).await?;
                Ok::<_, std::io::Error>(data)
            })
            .await;
            match result {
                Ok(Ok(response)) if response.ends_with(SERVICE_BODY) => Ok(Poll::Ready(())),
                Ok(Ok(response)) => Ok(Poll::Pending(format!("forward returned {response:?}"))),
                Ok(Err(error)) => Ok(Poll::Pending(error.to_string())),
                Err(error) => Ok(Poll::Pending(error.to_string())),
            }
        },
    )
    .await
}
