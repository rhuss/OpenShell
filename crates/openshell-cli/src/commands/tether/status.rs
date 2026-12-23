// SPDX-License-Identifier: Apache-2.0

//! Local tether diagnostics for the service owner.

use std::{path::Path, sync::Mutex, time::Duration};

use base64::prelude::{BASE64_STANDARD, Engine as _};
use clap::ValueEnum;
use miette::{IntoDiagnostic, Result, WrapErr, miette};
use openshell_tether::control::inspect_response;
use openshell_tether::diagnostics::{FailureLog, utc_now_ms};
use openshell_tether::session::{MAX_CLIENT_STREAMS, SessionObservation};
use openshell_tether::state::Record;
use openshell_tether::{FailureKind, Frame, Operation, PairId, Phase};
use serde_json::Value;
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub enum TetherStatusOutput {
    #[default]
    Table,
    Json,
}

pub(super) async fn inspect(dir: &Path) -> Result<Frame> {
    let command = Frame {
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
    let reply = tokio::time::timeout(
        Duration::from_secs(3),
        super::command::owner_request(dir, command),
    )
    .await
    .into_diagnostic()
    .wrap_err("tether status request timed out")??;
    if reply.operation != Operation::StatusResponse || reply.status.is_none() {
        return Err(miette!("invalid tether status response"));
    }
    Ok(reply)
}

/// Format a transport leaf digest the way every tether prompt shows it.
pub(super) fn fingerprint(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;

    digest
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

pub(super) fn render(frame: &Frame, output: TetherStatusOutput) -> Result<String> {
    let status = frame
        .status
        .as_ref()
        .ok_or_else(|| miette!("tether status is missing"))?;
    let mut fields = serde_json::to_value(status).into_diagnostic()?;
    for (field, stamp) in [
        ("expires_at", status.expires_at),
        ("last_connected_at", status.last_connected_at),
        ("next_attempt_at", status.next_attempt_at),
    ] {
        if let Some(stamp) = stamp {
            let time = jiff::Timestamp::from_millisecond(stamp).into_diagnostic()?;
            fields[field] = Value::String(time.to_string());
        }
    }
    if let Some(peer) = &status.peer_fingerprint {
        fields["peer_fingerprint"] = Value::String(fingerprint(peer));
    }
    if matches!(output, TetherStatusOutput::Json) {
        return serde_json::to_string_pretty(&fields).into_diagnostic();
    }

    let mut lines = vec![format!(
        "Tether {}  {}",
        fields["side"].as_str().unwrap_or_default(),
        fields["state"].as_str().unwrap_or_default(),
    )];
    for (field, label) in [
        ("pairing_id", "Pairing"),
        ("peer_fingerprint", "Peer SHA-256 fingerprint"),
        ("subject", "Subject"),
        ("expires_at", "Expires at"),
        ("local_endpoint", "Local endpoint"),
        ("selected_address", "Selected address"),
        ("active_streams", "Active streams"),
        ("last_connected_at", "Last connected at"),
        ("last_error", "Last error"),
        ("next_attempt_at", "Next attempt at"),
        ("revocation", "Revocation"),
    ] {
        match &fields[field] {
            Value::String(value) => lines.push(format!("{label}  {value}")),
            Value::Number(value) => lines.push(format!("{label}  {value}")),
            _ => {}
        }
    }
    if status.state == Phase::Incomplete
        && let Some(id) = frame.enrollment_id
    {
        lines.push(format!("Enrollment  {}", BASE64_STANDARD.encode(id)));
    }
    if let Some(message) = &frame.message {
        lines.push(message.clone());
        return Ok(lines.join("\n"));
    }
    lines.push(
        match status.state {
            Phase::Stopped if status.side == openshell_tether::Side::Laptop => {
                "Start the saved listener with openshell tether listen --state-dir DIR."
            }
            Phase::Stopped => "Start the gateway service with its saved tether state.",
            Phase::Waiting if status.last_error == Some(FailureKind::AddressUnavailable) => {
                "Check that the configured network address is assigned to this laptop."
            }
            Phase::Waiting => "Check the approved route and gateway service.",
            Phase::Retrying => "Check connectivity to the approved laptop destinations.",
            Phase::VerificationFailed => "Check the approved addresses and paired peer identity.",
            Phase::Incomplete
                if status.side == openshell_tether::Side::Laptop
                    && status.active_streams.is_some() =>
            {
                "openshell tether invite is waiting. Run openshell tether approve on the gateway host."
            }
            Phase::Incomplete
                if status.side == openshell_tether::Side::Laptop && status.pairing_id.is_none() =>
            {
                "No gateway claimed the invitation. Run openshell tether invite again with a new --out file."
            }
            Phase::Incomplete if status.side == openshell_tether::Side::Laptop => {
                "Resume with openshell tether invite --resume --state-dir DIR."
            }
            Phase::Incomplete => "Finish publication from the laptop enrollment session.",
            Phase::Expired if status.pairing_id.is_some() => {
                "Revoke the expired pairing with openshell tether revoke --state-dir DIR, then enroll again."
            }
            Phase::Expired | Phase::Revoked => "Enroll again to establish a new pairing.",
            Phase::RevocationPending if status.side == openshell_tether::Side::Laptop => {
                "Keep openshell tether listen --state-dir DIR running until the gateway confirms. After the expiry time, openshell tether invite can enroll again."
            }
            Phase::RevocationPending => {
                "The gateway retries delivery until the laptop confirms or the expiry time passes."
            }
            Phase::Connected => {
                "Check user authentication separately with openshell -g NAME status."
            }
            _ => "Check the tether configuration and local service.",
        }
        .into(),
    );
    Ok(lines.join("\n"))
}

#[derive(Default)]
pub(super) struct ListenerDiagnostics {
    observed: Mutex<ListenerObservation>,
}

#[derive(Default)]
struct ListenerObservation {
    live: Option<SessionObservation>,
    last_connected_at: Option<i64>,
    last_error: Option<FailureKind>,
    failures: FailureLog,
}

impl ListenerDiagnostics {
    pub fn network_ready(&self) {
        let mut observed = self.observed.lock().unwrap();
        if observed.last_error == Some(FailureKind::AddressUnavailable) {
            observed.last_error = None;
        }
    }

    pub fn connected(&self, live: SessionObservation) {
        let mut observed = self.observed.lock().unwrap();
        observed.live = Some(live);
        observed.last_connected_at = utc_now_ms();
        observed.last_error = None;
    }

    pub fn failed(&self, pair: Option<PairId>, failure: FailureKind) {
        let mut observed = self.observed.lock().unwrap();
        observed.live = None;
        observed.last_error = Some(failure);
        if observed.failures.should_emit(failure, Instant::now()) {
            let pair = pair.map_or_else(|| "unknown".into(), |pair| BASE64_STANDARD.encode(pair.0));
            eprintln!("Tether listener failure {failure} for pairing {pair}.");
        }
    }

    /// Report a local client that was closed because the session carries as
    /// many streams as it can.
    pub fn client_refused(&self) {
        let mut observed = self.observed.lock().unwrap();
        if observed
            .failures
            .should_emit(FailureKind::ResourceExhausted, Instant::now())
        {
            eprintln!(
                "Tether listener refused a local client: all {MAX_CLIENT_STREAMS} streams are in use."
            );
        }
    }

    /// Report a withdrawal that could not be saved. The listener retries it
    /// every second.
    pub fn withdrawal_not_saved(&self, error: &impl std::fmt::Display) {
        let mut observed = self.observed.lock().unwrap();
        if observed
            .failures
            .should_emit(FailureKind::Internal, Instant::now())
        {
            eprintln!("Tether listener failed to save the withdrawal: {error}. Retrying.");
        }
    }

    pub fn response(&self, command: &Frame, record: Option<&Record>) -> Frame {
        let mut response = inspect_response(command, record);
        let status = response
            .status
            .as_mut()
            .expect("status response includes status");
        if status.state == Phase::Incomplete {
            // Only a running enrollment asks, and it has no clients yet.
            status.active_streams = Some(0);
        }
        if status.state != Phase::Stopped || !matches!(record, Some(Record::ListenerState(_))) {
            return response;
        }
        let observed = self.observed.lock().unwrap();
        let streams = observed
            .live
            .as_ref()
            .and_then(SessionObservation::active_streams);
        status.active_streams = streams.or(Some(0));
        status.last_connected_at = observed.last_connected_at;
        status.last_error = observed.last_error;
        status.state = match (streams, observed.last_error) {
            (Some(_), _) => Phase::Connected,
            (_, Some(FailureKind::Expired)) => Phase::Expired,
            (_, Some(failure)) if failure.verification_failed() => Phase::VerificationFailed,
            _ => Phase::Waiting,
        };
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_tether::Status;
    use openshell_tether::wire::RevocationStatus;

    #[test]
    fn tether_unclaimed_invitation_is_not_resumable() {
        let query = Frame {
            operation: Operation::StatusRequest,
            status: None,
            ..stopped_laptop([0xab; 32])
        };
        let invitation = Record::Invitation(openshell_tether::state::InvitationRecord {
            invitation_id: [1; 32],
            expires_at_ms: 4_000_000_000_000,
            secret_digest: [2; 32],
            laptop_transport_ca: vec![3],
            laptop_transport_leaf_digest: [4; 32],
            user_key_digest: [5; 32],
        });
        let frame = inspect_response(&query, Some(&invitation));
        let table = render(&frame, TetherStatusOutput::Table).unwrap();
        assert!(table.contains("incomplete"), "{table}");
        assert!(!table.contains("--resume"), "{table}");
    }

    #[test]
    fn tether_fingerprint_is_hex_in_every_output() {
        let digest = [0xab; 32];
        let frame = stopped_laptop(digest);
        let json: Value =
            serde_json::from_str(&render(&frame, TetherStatusOutput::Json).unwrap()).unwrap();
        assert_eq!(json["peer_fingerprint"], fingerprint(&digest));
        assert!(
            render(&frame, TetherStatusOutput::Table)
                .unwrap()
                .contains(&format!(
                    "Peer SHA-256 fingerprint  {}",
                    fingerprint(&digest)
                ))
        );
    }

    fn stopped_laptop(digest: [u8; 32]) -> Frame {
        Frame {
            version: 1,
            operation: Operation::StatusResponse,
            pair_id: None,
            enrollment_id: None,
            generation: None,
            receipt: None,
            status: Some(Status {
                side: openshell_tether::Side::Laptop,
                state: Phase::Stopped,
                pairing_id: None,
                peer_fingerprint: Some(digest),
                subject: None,
                expires_at: None,
                local_endpoint: None,
                selected_address: None,
                active_streams: None,
                last_connected_at: None,
                last_error: None,
                next_attempt_at: None,
                revocation: RevocationStatus::None,
            }),
            data: None,
            failure: None,
            message: None,
        }
    }
}
