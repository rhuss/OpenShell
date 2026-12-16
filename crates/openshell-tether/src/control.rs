// SPDX-License-Identifier: Apache-2.0

//! Owner-only local control channel for tether state.

use serde::{Deserialize, Serialize};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::revocation::{RevocationError, withdraw};
use crate::state::Record;
use crate::store::Store;
use crate::wire::{
    FailureKind, Frame, MAX_RECORD_BYTES, Operation, Phase, RevocationStatus, Side, Status,
};
use openshell_crypto::pki::certificate_expiry_ms;

const CONTROL_SOCKET: &str = "control.sock";

type Result<T, E = ControlError> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("tether control socket is already bound")]
    AlreadyBound,
    #[error("tether control operation is forbidden")]
    Forbidden,
    #[error("tether control requires a live owner")]
    LiveOwnerRequired,
    #[error("tether control request is invalid")]
    Protocol,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    #[error(transparent)]
    Revocation(#[from] RevocationError),
    #[error(transparent)]
    Wire(#[from] crate::wire::WireError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerIdentity {
    uid: u32,
}

impl PeerIdentity {
    #[must_use]
    pub fn is_owner(self) -> bool {
        self.uid == rustix::process::geteuid().as_raw()
    }
}

pub struct Control {
    listener: UnixListener,
    path: PathBuf,
}

pub struct ControlRequest {
    pub frame: Frame,
    pub peer: PeerIdentity,
    pub reply: tokio::sync::oneshot::Sender<Frame>,
}

/// JSON payload carried in the owner-only approval frame.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveRequest {
    pub invitation: PathBuf,
    pub user_cert: PathBuf,
    pub server_ca: PathBuf,
    pub addresses: Vec<String>,
}

/// Public information the administrator reviews before approving enrollment.
#[derive(Serialize, Deserialize)]
pub struct ApprovalPreview {
    pub subject: String,
    pub effective_scope: String,
    pub source_expires_at_ms: i64,
    pub laptop_fingerprint: String,
    pub addresses: Vec<String>,
}

/// JSON payload carried in the owner-only route replacement frame.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressUpdateRequest {
    pub addresses: Vec<String>,
}

impl Control {
    pub fn bind(store: &Store) -> Result<Self> {
        let path = store.directory().join(CONTROL_SOCKET);
        prepare_socket(&path)?;
        let listener = UnixListener::bind(&path)?;
        if let Err(error) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        {
            cleanup_owned_socket(&path);
            return Err(error.into());
        }
        Ok(Self { listener, path })
    }

    pub async fn next(&mut self) -> Result<ControlRequest> {
        let (mut stream, _) = self.listener.accept().await?;
        let peer = peer_identity(&stream)?;
        let frame = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut stream))
            .await
            .map_err(|_| ControlError::Protocol)??;
        let (reply, receiver) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok(response) = receiver.await {
                let _ = write_frame(&mut stream, &response).await;
            }
        });
        Ok(ControlRequest { frame, peer, reply })
    }
}

pub async fn request(directory: &Path, command: Frame) -> Result<Frame> {
    if command.version != 1 {
        return Err(ControlError::Protocol);
    }
    let idempotent = command.operation == Operation::StatusRequest
        || (command.operation == Operation::Revoke && command.pair_id.is_some());
    let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
    loop {
        let response = request_once(directory, &command).await;
        let owner_transition = match &response {
            Err(ControlError::Store(crate::store::StoreError::AlreadyLocked)) => true,
            Err(ControlError::Io(error)) => matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::UnexpectedEof
            ),
            _ => false,
        };
        if !idempotent || !owner_transition || tokio::time::Instant::now() >= deadline {
            return response;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn request_once(directory: &Path, command: &Frame) -> Result<Frame> {
    Store::validate_existing_directory(directory)?;
    let socket_path = directory.join(CONTROL_SOCKET);
    if socket_path.exists() {
        validate_control_socket(&socket_path)?;
        if let Ok(mut stream) = UnixStream::connect(&socket_path).await {
            let peer = peer_identity(&stream)?;
            if !peer.is_owner() {
                return Err(ControlError::Forbidden);
            }
            write_frame(&mut stream, command).await?;
            let response = read_frame(&mut stream).await?;
            if response.version != 1 {
                return Err(ControlError::Protocol);
            }
            return Ok(response);
        }
        let mut store = Store::open(directory)?;
        cleanup_owned_socket(&socket_path);
        return handle_stopped(&mut store, command.clone());
    }
    if requires_live_owner(command.operation) {
        return Err(ControlError::LiveOwnerRequired);
    }
    let mut store = Store::open(directory)?;
    handle_stopped(&mut store, command.clone())
}

impl Drop for Control {
    fn drop(&mut self) {
        cleanup_owned_socket(&self.path);
    }
}

fn prepare_socket(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            validate_control_socket(path)?;
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(ControlError::AlreadyBound);
            }
            std::fs::remove_file(path)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn validate_control_socket(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.permissions().mode() & 0o777 != 0o600
    {
        return Err(ControlError::Forbidden);
    }
    Ok(())
}

fn cleanup_owned_socket(path: &Path) {
    let owned = std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.file_type().is_socket() && metadata.uid() == rustix::process::geteuid().as_raw()
    });
    if owned {
        let _ = std::fs::remove_file(path);
    }
}

fn peer_identity(stream: &UnixStream) -> Result<PeerIdentity> {
    let credential = stream.peer_cred()?;
    Ok(PeerIdentity {
        uid: credential.uid(),
    })
}

fn requires_live_owner(operation: Operation) -> bool {
    matches!(
        operation,
        Operation::ApprovalPreview | Operation::Approve | Operation::AddressUpdate
    )
}

fn handle_stopped(store: &mut Store, command: Frame) -> Result<Frame> {
    match command.operation {
        Operation::StatusRequest => {
            let record = store.read()?;
            Ok(inspect_response(&command, record.as_ref()))
        }
        Operation::Revoke => revoke_stopped(store, command),
        _ => Err(ControlError::Protocol),
    }
}

/// Report durable state when there is no live observation.
pub fn inspect_response(command: &Frame, record: Option<&Record>) -> Frame {
    let mut frame = status_response(command, record);
    let status = frame
        .status
        .as_mut()
        .expect("status response includes status");
    match record {
        Some(Record::Invitation(invitation)) => {
            frame.enrollment_id = Some(invitation.invitation_id);
            status.side = Side::Laptop;
            status.state = Phase::Incomplete;
            status.expires_at = Some(invitation.expires_at_ms);
        }
        Some(Record::Enrollment(enrollment)) => {
            frame.enrollment_id = Some(enrollment.invitation_id);
            status.side = Side::Laptop;
            status.state = Phase::Incomplete;
            status.peer_fingerprint = Some(enrollment.gateway_transport_leaf_digest);
            status.expires_at = Some(match enrollment.publication_phase {
                Phase::Committed | Phase::Published | Phase::Active => {
                    enrollment.credential_expires_at_ms
                }
                _ => enrollment.expires_at_ms,
            });
        }
        Some(Record::Grant(grant)) => {
            frame.enrollment_id = Some(grant.enrollment_id);
            status.expires_at = Some(
                certificate_expiry_ms(&grant.gateway_transport_identity.certificate_der)
                    .map_or(grant.expires_at_ms, |expiry| {
                        expiry.min(grant.expires_at_ms)
                    }),
            );
            status.state = match grant.phase {
                Phase::Published | Phase::Active => Phase::Stopped,
                Phase::RevocationPending => {
                    status.revocation = RevocationStatus::Pending;
                    Phase::RevocationPending
                }
                _ => Phase::Incomplete,
            };
        }
        Some(Record::ListenerState(listener)) => {
            status.local_endpoint = Some(format!("https://{}", listener.local_address));
            status.expires_at = [
                listener
                    .laptop_transport_identity
                    .certificate_der
                    .as_slice(),
                listener.published_leaf.as_slice(),
            ]
            .into_iter()
            .filter_map(certificate_expiry_ms)
            .min();
            status.state = if listener.revocation_receipt.is_some() {
                Phase::Revoked
            } else {
                Phase::Stopped
            };
        }
        Some(Record::Registration(registration)) => {
            status.side = Side::Laptop;
            status.state = Phase::Stopped;
            status.pairing_id = Some(registration.pairing_id);
            status.local_endpoint = Some(registration.endpoint.clone());
        }
        _ => {}
    }
    if matches!(status.state, Phase::Stopped | Phase::Incomplete)
        && status
            .expires_at
            .zip(crate::diagnostics::utc_now_ms())
            .is_some_and(|(expiry, now)| expiry <= now)
    {
        status.state = Phase::Expired;
        status.last_error = Some(FailureKind::Expired);
    }
    frame
}

pub fn status_response(command: &Frame, record: Option<&Record>) -> Frame {
    let (state, pairing_id, generation, revocation) = match record {
        None => (Phase::Disabled, None, None, RevocationStatus::None),
        Some(Record::Invitation(_)) => (Phase::Inviting, None, None, RevocationStatus::None),
        Some(Record::Enrollment(record)) => (
            record.publication_phase,
            Some(record.pairing_id),
            None,
            RevocationStatus::None,
        ),
        Some(Record::Grant(record)) => (
            record.phase,
            Some(record.pairing_id),
            Some(record.generation),
            RevocationStatus::None,
        ),
        Some(Record::ListenerState(record)) => (
            record.phase,
            Some(record.pairing_id),
            Some(record.generation),
            if record.revocation_receipt.is_some() {
                RevocationStatus::Confirmed
            } else {
                RevocationStatus::None
            },
        ),
        Some(Record::Registration(_)) => (Phase::Published, None, None, RevocationStatus::None),
        Some(Record::Revocation(record)) => (
            match record.status {
                RevocationStatus::Pending => Phase::RevocationPending,
                RevocationStatus::Confirmed => Phase::Revoked,
                RevocationStatus::None => Phase::Disabled,
            },
            Some(record.pairing_id),
            Some(record.generation),
            record.status,
        ),
    };
    let (side, peer_fingerprint, subject, local_endpoint) = match record {
        Some(Record::Grant(grant)) => (
            Side::Gateway,
            Some(grant.laptop_transport_leaf_digest),
            Some(grant.subject.clone()),
            None,
        ),
        Some(Record::ListenerState(listener)) => (
            Side::Laptop,
            Some(listener.gateway_transport_leaf_digest),
            None,
            Some(listener.local_address.clone()),
        ),
        Some(Record::Revocation(revoked)) => (
            revoked.side.unwrap_or(Side::Gateway),
            revoked
                .control
                .as_ref()
                .map(|control| control.peer_leaf_digest),
            None,
            None,
        ),
        _ => (Side::Gateway, None, None, None),
    };
    let status = Status {
        side,
        state,
        pairing_id,
        peer_fingerprint,
        subject,
        expires_at: None,
        local_endpoint,
        selected_address: None,
        active_streams: None,
        last_connected_at: None,
        last_error: None,
        next_attempt_at: None,
        revocation,
    };
    Frame {
        version: 1,
        operation: Operation::StatusResponse,
        pair_id: pairing_id.or(command.pair_id),
        enrollment_id: None,
        generation: generation.or(command.generation),
        receipt: None,
        status: Some(status),
        data: None,
        failure: None,
        message: None,
    }
}

pub fn revoke_stopped(store: &mut Store, command: Frame) -> Result<Frame> {
    let record = store.read()?.ok_or(ControlError::Protocol)?;
    let pairing = record.pairing_id().ok_or(ControlError::Protocol)?;
    let generation = store.generation()?.ok_or(ControlError::Protocol)?;
    if command.pair_id.is_some_and(|pair| pair != pairing)
        || (matches!(record, Record::Grant(_) | Record::ListenerState(_))
            && command
                .generation
                .is_some_and(|expected| expected != generation))
    {
        return Err(ControlError::Protocol);
    }
    let revoked = withdraw(store, pairing, generation)?;
    let mut reply = revoked.frame(Operation::RevokeAcknowledged);
    reply.status = status_response(&command, Some(&Record::Revocation(revoked))).status;
    Ok(reply)
}

async fn write_frame(stream: &mut UnixStream, frame: &Frame) -> Result<()> {
    let bytes = crate::wire::encode(frame)?;
    stream.write_all(&bytes).await?;
    Ok(())
}

async fn read_frame(stream: &mut UnixStream) -> Result<Frame> {
    let mut length = [0; 4];
    stream.read_exact(&mut length).await?;
    let record_len = u32::from_be_bytes(length);
    if record_len == 0 || record_len as usize > MAX_RECORD_BYTES {
        return Err(ControlError::Protocol);
    }
    let mut record = vec![0; record_len as usize];
    stream.read_exact(&mut record).await?;
    let mut wire = Vec::with_capacity(length.len() + record.len());
    wire.extend_from_slice(&length);
    wire.extend_from_slice(&record);
    Ok(crate::wire::decode(&wire)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{GrantRecord, TransportIdentity};
    use crate::wire::{Operation, PairId, Phase};
    use std::os::unix::fs::PermissionsExt;

    fn owner_tempdir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    #[tokio::test]
    async fn tether_owner_exclusion() {
        let directory = owner_tempdir();
        let store = Store::open(directory.path()).unwrap();
        let mut control = Control::bind(&store).unwrap();

        assert!(Store::open(directory.path()).is_err());
        assert!(!PeerIdentity { uid: u32::MAX }.is_owner());

        let command = Frame {
            version: 1,
            operation: Operation::StatusRequest,
            pair_id: Some(PairId([9; 16])),
            enrollment_id: None,
            generation: None,
            receipt: None,
            status: None,
            data: None,
            failure: None,
            message: None,
        };
        let request_path = directory.path().to_path_buf();
        let request_task = tokio::spawn(async move { request(&request_path, command).await });

        let accepted = control.next().await.unwrap();
        assert!(accepted.peer.is_owner());
        assert_eq!(accepted.frame.operation, Operation::StatusRequest);
        accepted
            .reply
            .send(Frame {
                version: 1,
                operation: Operation::StatusResponse,
                pair_id: Some(PairId([9; 16])),
                enrollment_id: None,
                generation: None,
                receipt: None,
                status: None,
                data: None,
                failure: None,
                message: None,
            })
            .unwrap();

        let response = request_task.await.unwrap().unwrap();
        assert_eq!(response.operation, Operation::StatusResponse);
        drop(control);
        assert!(!directory.path().join(CONTROL_SOCKET).exists());

        let live_directory = owner_tempdir();
        let live_store = Store::open(live_directory.path()).unwrap();
        let live_path = live_directory.path().join(CONTROL_SOCKET);
        let live_listener = UnixListener::bind(&live_path).unwrap();
        std::fs::set_permissions(&live_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            Control::bind(&live_store),
            Err(ControlError::AlreadyBound)
        ));
        drop(live_listener);
        drop(live_store);

        let stale_store = Store::open(live_directory.path()).unwrap();
        let stale_control = Control::bind(&stale_store).unwrap();
        drop(stale_control);
        drop(stale_store);
        assert!(!live_path.exists());
    }

    #[tokio::test]
    async fn tether_stopped_owner_status_and_revoke() {
        let directory = owner_tempdir();
        let pairing_id = PairId([21; 16]);
        {
            let mut store = Store::open(directory.path()).unwrap();
            let grant = Record::Grant(GrantRecord {
                pairing_id,
                enrollment_id: [1; 32],
                generation: 1,
                phase: Phase::Committed,
                addresses: vec!["127.0.0.1:18443".into()],
                laptop_transport_ca: vec![2],
                laptop_transport_leaf_digest: [3; 32],
                gateway_transport_identity: TransportIdentity {
                    certificate_der: vec![4],
                    private_key_pkcs8: vec![5],
                },
                subject: "alice".into(),
                evidence_path: "/certs/alice.crt".into(),
                evidence_key_digest: None,
                public_client_issuer: vec![6],
                issued_leaf: vec![7],
                issued_leaf_digest: [8; 32],
                expires_at_ms: 4_000_000_000_000,
                server_ca: vec![9],
                commit_receipt: [10; 32],
            });
            store.commit(None, &grant).unwrap();
        }

        let status = request(
            directory.path(),
            Frame {
                version: 1,
                operation: Operation::StatusRequest,
                pair_id: Some(pairing_id),
                enrollment_id: None,
                generation: None,
                receipt: None,
                status: None,
                data: None,
                failure: None,
                message: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(status.operation, Operation::StatusResponse);
        assert_eq!(status.pair_id, Some(pairing_id));
        assert_eq!(status.generation, Some(1));
        assert_eq!(status.status.as_ref().unwrap().state, Phase::Incomplete);

        let acknowledgement = request(
            directory.path(),
            Frame {
                version: 1,
                operation: Operation::Revoke,
                pair_id: Some(pairing_id),
                enrollment_id: None,
                generation: Some(1),
                receipt: None,
                status: None,
                data: None,
                failure: None,
                message: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(acknowledgement.operation, Operation::RevokeAcknowledged);
        assert_eq!(acknowledgement.pair_id, Some(pairing_id));
        assert_eq!(acknowledgement.generation, Some(2));

        let revoked = request(
            directory.path(),
            Frame {
                version: 1,
                operation: Operation::StatusRequest,
                pair_id: Some(pairing_id),
                enrollment_id: None,
                generation: None,
                receipt: None,
                status: None,
                data: None,
                failure: None,
                message: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            revoked.status.as_ref().unwrap().state,
            Phase::RevocationPending
        );
    }
}
