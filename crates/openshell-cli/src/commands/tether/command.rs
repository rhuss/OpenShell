// SPDX-License-Identifier: Apache-2.0

use std::io::{self, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::prelude::{BASE64_STANDARD, Engine as _};
use clap::{Args, Subcommand};
use miette::{IntoDiagnostic, Result, WrapErr, miette};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use openshell_tether::control::{AddressUpdateRequest, ApprovalPreview, ApproveRequest, request};
use openshell_tether::routes::Routes;
use openshell_tether::store::{Store, StoreError};
use openshell_tether::wire::{Frame, Operation, Phase, RevocationStatus, Side};
use tokio::signal::unix::{SignalKind, signal};

use super::enroll::{FreshInvite, InviteMode, enroll_laptop};
use super::listener::run_listener;
use super::log::report;
use super::staging::discard_revoked;
use super::status::{self, TetherStatusOutput, fingerprint};

#[derive(Debug, Subcommand)]
pub enum TetherCommand {
    /// Create an invitation or resume a saved enrollment, then run the listener.
    Invite(InviteArgs),
    /// Review and approve a laptop invitation as the gateway owner.
    Approve(ApproveArgs),
    /// Replace the gateway's ordered tether destinations.
    Addresses {
        /// Absolute path to the gateway owner's tether state directory.
        #[arg(long, value_name = "DIR")]
        state_dir: PathBuf,
        /// Approved destination. Repeat in dial order for multiple addresses.
        #[arg(long = "address", required = true, value_name = "HOST:PORT")]
        addresses: Vec<String>,
    },
    /// Inspect local tether readiness and pairing state.
    Status {
        /// Absolute path to the saved gateway or laptop pairing directory.
        #[arg(long, value_name = "DIR")]
        state_dir: PathBuf,
        #[arg(short = 'o', long, value_enum, default_value_t)]
        output: TetherStatusOutput,
    },
    /// Revoke the saved pairing and its dedicated gateway credential, or end an
    /// enrollment that still waits for the gateway.
    ///
    /// Exits with 0 when the withdrawal is complete, and with 3 when local
    /// access is closed but the gateway may still hold the pairing.
    Revoke {
        /// Absolute path to the saved gateway or laptop pairing directory.
        #[arg(long, value_name = "DIR")]
        state_dir: PathBuf,
    },
    /// Run the foreground listener using its saved pairing.
    Listen {
        /// Absolute path to the saved laptop pairing directory.
        #[arg(long, value_name = "DIR")]
        state_dir: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct InviteArgs {
    /// Absolute path to the private laptop pairing directory.
    #[arg(long, value_name = "DIR")]
    state_dir: PathBuf,
    /// Name of the local gateway profile to create.
    #[arg(long, required_unless_present = "resume", conflicts_with = "resume")]
    name: Option<String>,
    /// Network address the gateway will dial.
    #[arg(
        long,
        required_unless_present = "resume",
        conflicts_with = "resume",
        value_name = "IP:PORT"
    )]
    listen: Option<String>,
    /// Local address that accepts client connections.
    #[arg(
        long,
        required_unless_present = "resume",
        conflicts_with = "resume",
        value_name = "127.0.0.1:PORT"
    )]
    local: Option<String>,
    /// Absolute path to a new invitation file.
    #[arg(
        long,
        required_unless_present = "resume",
        conflicts_with = "resume",
        value_name = "FILE"
    )]
    out: Option<PathBuf>,
    /// Resume the enrollment saved in the pairing directory.
    #[arg(long)]
    resume: bool,
    /// Allow an explicit wildcard network bind.
    #[arg(long, requires = "listen", conflicts_with = "resume")]
    allow_wildcard: bool,
}

#[derive(Debug, Args)]
pub struct ApproveArgs {
    /// Absolute path to the gateway owner's tether state directory.
    #[arg(long, value_name = "DIR")]
    state_dir: PathBuf,
    /// Invitation exported by the laptop.
    #[arg(long)]
    invitation: PathBuf,
    /// Existing user's public mTLS certificate.
    #[arg(long)]
    user_cert: PathBuf,
    /// Public CA that signs the gateway's server certificate. The laptop
    /// profile trusts only the first certificate in the file.
    #[arg(long)]
    server_ca: PathBuf,
    /// Approved destination. Repeat in dial order for multiple addresses.
    #[arg(long = "address", required = true, value_name = "HOST:PORT")]
    addresses: Vec<String>,
}

/// Exit code of a revoke that closed local access while the gateway may still
/// hold the pairing. Failures exit with 1 and invalid command lines with 2.
const GATEWAY_UNCONFIRMED: i32 = 3;

/// Run a tether command and return the exit code of the process.
pub async fn run_tether(command: TetherCommand) -> Result<i32> {
    let done = match command {
        TetherCommand::Revoke { state_dir } => return revoke(&state_dir).await,
        TetherCommand::Invite(input) => invite(input).await,
        TetherCommand::Approve(input) => approve(input).await,
        TetherCommand::Addresses {
            state_dir,
            addresses,
        } => replace_addresses(&state_dir, &addresses).await,
        TetherCommand::Status { state_dir, output } => {
            let frame = status::inspect(&state_dir).await?;
            println!("{}", status::render(&frame, output)?);
            Ok(())
        }
        TetherCommand::Listen { state_dir } => return Ok(listen(&state_dir).await),
    };
    done.map(|()| 0)
}

/// Run the listener. Its errors go to its log like everything else it writes.
async fn listen(directory: &Path) -> i32 {
    let result = async { Box::pin(run_listener(open_store(directory).await?)).await };
    let Err(error) = result.await else {
        return 0;
    };
    let causes: Vec<_> = error.chain().map(ToString::to_string).collect();
    report(&format!("Tether listener failed: {}", causes.join(": ")));
    1
}

async fn replace_addresses(directory: &Path, addresses: &[String]) -> Result<()> {
    let addresses = Routes::parse(addresses).into_diagnostic()?.into_inner();
    let command = Frame {
        version: 1,
        operation: Operation::AddressUpdate,
        pair_id: None,
        enrollment_id: None,
        generation: None,
        receipt: None,
        status: None,
        data: Some(serde_json::to_vec(&AddressUpdateRequest { addresses }).into_diagnostic()?),
        failure: None,
        message: None,
    };
    let reply = owner_request(directory, command).await?;
    if reply.operation != Operation::StatusResponse || reply.pair_id.is_none() {
        return Err(miette!(
            "gateway did not confirm tether address replacement"
        ));
    }
    println!("Tether addresses updated.");
    Ok(())
}

/// Time for which a new owner waits for the state directory. A command such
/// as `tether status` holds it briefly while no owner runs.
const STORE_WAIT: Duration = Duration::from_secs(1);

async fn open_store(path: &Path) -> Result<Store> {
    let deadline = Instant::now() + STORE_WAIT;
    loop {
        match Store::open(path) {
            Err(StoreError::AlreadyLocked) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            result => {
                return result
                    .into_diagnostic()
                    .wrap_err("failed to open tether state directory");
            }
        }
    }
}

async fn invite(input: InviteArgs) -> Result<()> {
    let state_dir = input.state_dir;
    let (mode, name) = if input.resume {
        (
            InviteMode::Resume {
                state_dir: state_dir.clone(),
            },
            None,
        )
    } else {
        let (Some(name), Some(listen_address), Some(local_address), Some(invitation_path)) =
            (input.name, input.listen, input.local, input.out)
        else {
            return Err(miette!(
                "fresh tether enrollment requires --name, --listen, --local and --out"
            ));
        };
        if !invitation_path.is_absolute() {
            return Err(miette!("--out requires an absolute path"));
        }
        let fresh = FreshInvite {
            state_dir: state_dir.clone(),
            name: name.clone(),
            listen_address,
            allow_wildcard: input.allow_wildcard,
            local_address,
            invitation_path,
        };
        (InviteMode::Fresh(fresh), Some(name))
    };

    let store = open_store(&state_dir).await?;
    // Stopping enrollment drops its partial state: an unclaimed staging key,
    // a staged profile and the profile name reservation.
    let mut interrupt = signal(SignalKind::interrupt()).into_diagnostic()?;
    let mut terminate = signal(SignalKind::terminate()).into_diagnostic()?;
    let saved = tokio::select! {
        saved = enroll_laptop(store, mode) => saved?,
        _ = interrupt.recv() => return Err(miette!("tether enrollment interrupted")),
        _ = terminate.recv() => return Err(miette!("tether enrollment interrupted")),
    };
    if let Some(name) = name {
        eprintln!(
            "Gateway profile '{name}' is ready at https://{}.",
            saved.local_address
        );
    }

    // Enrollment released its state, socket and ports. Drop the credentials
    // before replacing the process.
    drop(saved);
    let executable = std::env::current_exe().into_diagnostic()?;
    Err(std::process::Command::new(executable)
        .args(["tether", "listen", "--state-dir"])
        .arg(&state_dir)
        .exec())
    .into_diagnostic()
    .wrap_err("failed to start the tether listener; run openshell tether listen with the same state directory")
}

async fn approve(input: ApproveArgs) -> Result<()> {
    let mut command = Frame {
        version: 1,
        operation: Operation::ApprovalPreview,
        pair_id: None,
        enrollment_id: None,
        generation: None,
        receipt: None,
        status: None,
        data: Some(
            serde_json::to_vec(&ApproveRequest {
                invitation: input.invitation,
                user_cert: input.user_cert,
                server_ca: input.server_ca,
                addresses: input.addresses,
            })
            .into_diagnostic()?,
        ),
        failure: None,
        message: None,
    };
    let reply = owner_request(&input.state_dir, command.clone()).await?;
    if reply.operation != Operation::ApprovalPreview {
        return Err(miette!("invalid tether approval preview response"));
    }
    let proof = reply
        .receipt
        .ok_or_else(|| miette!("tether approval preview lacks confirmation"))?;
    let preview: ApprovalPreview =
        serde_json::from_slice(reply.data.as_deref().unwrap_or_default())
            .into_diagnostic()
            .wrap_err("invalid tether approval preview")?;
    let expires =
        jiff::Timestamp::from_millisecond(preview.source_expires_at_ms).into_diagnostic()?;
    eprintln!(
        "User: {}\nScope: {}\nUser certificate expires: {}\nDedicated credential lifetime: at most 90 days\nLaptop SHA-256 fingerprint: {}\nApproved destinations:",
        preview.subject, preview.effective_scope, expires, preview.laptop_fingerprint,
    );
    for address in preview.addresses {
        eprintln!("  {address}");
    }
    eprint!("Approve tether enrollment? [y/N] ");
    io::stderr().flush().into_diagnostic()?;
    if !tokio::task::spawn_blocking(read_confirmation)
        .await
        .into_diagnostic()??
    {
        return Err(miette!("tether approval declined"));
    }

    command.operation = Operation::Approve;
    command.receipt = Some(proof);
    let reply = owner_request(&input.state_dir, command).await?;
    match reply.status.map(|status| status.state) {
        Some(Phase::Published | Phase::Active) => {
            println!("Tether enrollment approved and published.");
        }
        Some(Phase::Committed) => {
            println!("Tether enrollment approved. Waiting for laptop publication.");
        }
        _ => return Err(miette!("gateway did not confirm tether enrollment")),
    }
    Ok(())
}

/// Withdraw the pairing and return the exit code for its outcome.
async fn revoke(directory: &Path) -> Result<i32> {
    let response = revoke_local(directory).await?;
    let status = response
        .status
        .ok_or_else(|| miette!("missing tether withdrawal status"))?;
    match (status.side, status.revocation) {
        (Side::Laptop, RevocationStatus::Pending) => {
            let expiry = status
                .expires_at
                .and_then(|expiry| jiff::Timestamp::from_millisecond(expiry).ok())
                .map_or_else(
                    || "the withdrawn credential expires".to_owned(),
                    |expiry| expiry.to_string(),
                );
            eprintln!(
                "Local tether access closed. Withdrawal pending gateway confirmation, so the gateway may still hold the pairing. Keep openshell tether listen --state-dir DIR running until the gateway reconnects. After {expiry}, openshell tether invite can enroll again."
            );
            Ok(GATEWAY_UNCONFIRMED)
        }
        (_, RevocationStatus::Pending | RevocationStatus::Confirmed) => {
            if let Some(message) = response.message {
                eprintln!("Local tether access closed. {message}");
                return Ok(GATEWAY_UNCONFIRMED);
            }
            if response.pair_id.is_some() {
                println!("Tether pairing revoked.");
            } else {
                println!("Tether invitation revoked.");
            }
            Ok(0)
        }
        _ => Err(miette!("tether owner did not confirm withdrawal")),
    }
}

async fn revoke_local(directory: &Path) -> Result<Frame> {
    let query = Frame {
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
    };
    let preview = owner_request(directory, query.clone()).await?;
    let status = preview
        .status
        .ok_or_else(|| miette!("missing tether pairing status"))?;
    // An unclaimed invitation has no pairing yet and is named by itself.
    let (label, id, target) = match (preview.pair_id, preview.enrollment_id) {
        (Some(pair), _) => (
            "Pairing",
            BASE64_STANDARD.encode(pair.0),
            Frame {
                pair_id: Some(pair),
                ..query
            },
        ),
        (None, Some(invitation)) => (
            "Invitation",
            BASE64_STANDARD.encode(invitation),
            Frame {
                enrollment_id: Some(invitation),
                ..query
            },
        ),
        (None, None) => return Err(miette!("no saved tether pairing to revoke")),
    };
    if status.revocation == RevocationStatus::None {
        eprintln!("{label} {id}");
        if let Some(peer) = status.peer_fingerprint {
            eprintln!("Peer SHA-256 fingerprint {}", fingerprint(&peer));
        }
        eprint!("Revoke this tether {}? [y/N] ", label.to_lowercase());
        io::stderr().flush().into_diagnostic()?;
        if !tokio::task::spawn_blocking(read_confirmation)
            .await
            .into_diagnostic()??
        {
            return Err(miette!("tether revocation declined"));
        }
        discard_revoked(directory)?;
    }
    let response = owner_request(
        directory,
        Frame {
            operation: Operation::Revoke,
            ..target.clone()
        },
    )
    .await?;
    // A gateway may have claimed the invitation while the owner confirmed.
    if response.operation != Operation::RevokeAcknowledged
        || (target.pair_id.is_some() && response.pair_id != target.pair_id)
        || (target.enrollment_id.is_some() && response.enrollment_id != target.enrollment_id)
    {
        return Err(miette!("invalid tether withdrawal response"));
    }
    Ok(response)
}

pub(super) async fn owner_request(directory: &Path, command: Frame) -> Result<Frame> {
    let reply = tokio::time::timeout(Duration::from_mins(3), request(directory, command))
        .await
        .into_diagnostic()
        .wrap_err("tether owner request timed out")?
        .into_diagnostic()
        .wrap_err("failed to contact the tether owner")?;
    if reply.operation == Operation::Error {
        return Err(miette!(
            "{}",
            reply
                .message
                .as_deref()
                .unwrap_or("tether owner rejected the request")
        ));
    }
    Ok(reply)
}

fn read_confirmation() -> Result<bool> {
    confirmation_from(io::stdin().as_fd())
}

/// Read one complete line, or everything before the end of input.
fn confirmation_from(input: BorrowedFd<'_>) -> Result<bool> {
    const MAX_ANSWER_BYTES: usize = 32;
    let mut fds = [PollFd::new(input, PollFlags::POLLIN)];
    let deadline = Instant::now() + Duration::from_mins(1);
    let mut answer = Vec::new();
    loop {
        let timeout = PollTimeout::try_from(deadline.saturating_duration_since(Instant::now()))
            .into_diagnostic()?;
        if poll(&mut fds, timeout).into_diagnostic()? == 0 {
            return Err(miette!("tether confirmation timed out"));
        }
        let mut byte = [0];
        if nix::unistd::read(input.as_raw_fd(), &mut byte).into_diagnostic()? == 0
            || byte == [b'\n']
        {
            break;
        }
        if answer.len() == MAX_ANSWER_BYTES {
            return Err(miette!(
                "tether confirmation is too long; answer y or yes to confirm"
            ));
        }
        answer.push(byte[0]);
    }
    let answer = String::from_utf8_lossy(&answer);
    Ok(answer.trim().eq_ignore_ascii_case("y") || answer.trim().eq_ignore_ascii_case("yes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answer the prompt with `input` and then the end of input.
    fn confirm_with(input: &str) -> Result<bool> {
        let (reader, writer) = io::pipe().unwrap();
        (&writer).write_all(input.as_bytes()).unwrap();
        drop(writer);
        confirmation_from(reader.as_fd())
    }

    #[tokio::test]
    async fn tether_revoke_creates_no_directory() {
        let parent = tempfile::tempdir().unwrap();
        let missing = parent.path().join("mistyped");
        assert!(revoke(&missing).await.is_err());
        assert!(!missing.exists());
    }

    #[test]
    fn tether_confirmation_needs_a_complete_answer() {
        for accepted in ["y\n", "yes\n", " YES \r\n", "y", "yes"] {
            assert!(confirm_with(accepted).unwrap(), "{accepted:?}");
        }
        for declined in ["", "\n", "n\n", "no", "yes please\n", "\nyes\n"] {
            assert!(!confirm_with(declined).unwrap(), "{declined:?}");
        }
        // The answer continues past the limit, so its start decides nothing.
        let padding = " ".repeat(40);
        for oversized in [
            format!("yes{padding}but not this one\n"),
            format!("yes{padding}"),
            format!("no{padding}\n"),
        ] {
            let error = confirm_with(&oversized).unwrap_err();
            assert!(error.to_string().contains("too long"), "{error}");
        }
    }
}
