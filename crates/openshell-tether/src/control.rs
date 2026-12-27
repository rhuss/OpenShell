// SPDX-License-Identifier: Apache-2.0

//! Owner-only local control channel for tether state.

use serde::{Deserialize, Serialize};
use std::fs::Metadata;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;

use crate::revocation::{
    RevocationError, abandon_expired_laptop_delivery, observed_record, withdraw,
};
use crate::state::Record;
use crate::store::Store;
use crate::wire::{
    FailureKind, Frame, Operation, Phase, RevocationStatus, Side, Status, WireError,
};
use openshell_core::config::TETHER_CONTROL_SOCKET as CONTROL_SOCKET;
use openshell_crypto::pki::certificate_expiry_ms;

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
    #[error("tether state directory path is too long for its control socket; use a shorter path")]
    SocketPath,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    #[error(transparent)]
    Revocation(#[from] RevocationError),
    #[error(transparent)]
    Wire(WireError),
}

impl From<WireError> for ControlError {
    fn from(error: WireError) -> Self {
        match error {
            WireError::Io(error) => Self::Io(error),
            error => Self::Wire(error),
        }
    }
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
    replies: JoinSet<()>,
}

/// Replies that an owner still sends after it gave up its control socket.
pub struct Replies(JoinSet<()>);

impl Replies {
    /// Wait until every answered request has its reply. Answer or drop all
    /// requests first. A client that does not read delays this only briefly.
    pub async fn sent(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            while self.0.join_next().await.is_some() {}
        })
        .await;
    }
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

/// Owner message about a withdrawn enrollment that the gateway may have
/// committed. The reply to a revoke carries a message only in this case.
pub const COMMITMENT_UNKNOWN: &str = "The gateway may still hold the pairing, because it may have committed this enrollment. Ask its owner to run openshell tether revoke on the gateway host. A new enrollment is possible at once.";

/// How long an idempotent request waits for the next owner of a directory
/// that is changing hands, as from `tether invite` to `tether listen`.
const OWNER_TRANSITION: Duration = Duration::from_secs(1);

/// Name of a control socket until its mode is restricted. It is no longer than
/// the final name, whose length [`socket_path`] checks.
const UNRESTRICTED_SOCKET: &str = ".control.tmp";

/// Wait after a failed accept, so running out of descriptors does not keep
/// the owner's loop busy.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// The control socket path in `directory`, if the operating system accepts
/// its length.
pub fn socket_path(directory: &Path) -> Result<PathBuf> {
    let path = directory.join(CONTROL_SOCKET);
    std::os::unix::net::SocketAddr::from_pathname(&path).map_err(|_| ControlError::SocketPath)?;
    Ok(path)
}

impl Control {
    pub fn bind(store: &Store) -> Result<Self> {
        let path = socket_path(store.directory())?;
        prepare_socket(&path)?;
        // Clients refuse a socket with an open mode. Restrict it under another
        // name first, so that none can find it before.
        let unrestricted = store.directory().join(UNRESTRICTED_SOCKET);
        cleanup_owned_socket(&unrestricted);
        let listener = UnixListener::bind(&unrestricted)?;
        if let Err(error) =
            std::fs::set_permissions(&unrestricted, std::fs::Permissions::from_mode(0o600))
                .and_then(|()| std::fs::rename(&unrestricted, &path))
        {
            cleanup_owned_socket(&unrestricted);
            return Err(error.into());
        }
        Ok(Self {
            listener,
            path,
            replies: JoinSet::new(),
        })
    }

    /// Give up the socket, so that another owner can bind it once the caller
    /// releases the store. The returned replies still reach their clients.
    pub fn close(mut self) -> Replies {
        Replies(std::mem::take(&mut self.replies))
    }

    pub async fn next(&mut self) -> Result<ControlRequest> {
        let (mut stream, _) = match self.listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                return Err(error.into());
            }
        };
        let peer = peer_identity(&stream)?;
        let frame = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut stream))
            .await
            .map_err(|_| ControlError::Protocol)??;
        let (reply, receiver) = tokio::sync::oneshot::channel();
        while self.replies.try_join_next().is_some() {}
        self.replies.spawn(async move {
            if let Ok(response) = receiver.await {
                let _ = crate::wire::write_frame(&mut stream, &response).await;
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
        || (command.operation == Operation::Revoke
            && (command.pair_id.is_some() || command.enrollment_id.is_some()));
    let deadline = tokio::time::Instant::now() + OWNER_TRANSITION;
    loop {
        let response = request_once(directory, &command).await;
        let owner_transition = match &response {
            Err(ControlError::Store(crate::store::StoreError::AlreadyLocked)) => true,
            // The owner gave up its socket somewhere between our look at its
            // path and its reply.
            Err(ControlError::Io(error)) => matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::NotConnected
                    | std::io::ErrorKind::NotFound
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
    let stale = socket_path.exists();
    if stale {
        let socket = owned_socket(&socket_path)?;
        if let Ok(mut stream) = UnixStream::connect(&socket_path).await {
            validate_live_socket(&socket)?;
            let peer = peer_identity(&stream)?;
            if !peer.is_owner() {
                return Err(ControlError::Forbidden);
            }
            crate::wire::write_frame(&mut stream, command).await?;
            let response = read_frame(&mut stream).await?;
            if response.version != 1 {
                return Err(ControlError::Protocol);
            }
            return Ok(response);
        }
    }
    if requires_live_owner(command.operation) {
        return Err(ControlError::LiveOwnerRequired);
    }
    let mut store = Store::open(directory)?;
    if stale {
        // Nobody owns the socket while this process holds the store.
        cleanup_owned_socket(&socket_path);
    }
    handle_stopped(&mut store, command.clone())
}

impl Drop for Control {
    fn drop(&mut self) {
        self.replies.detach_all();
        cleanup_owned_socket(&self.path);
    }
}

/// Remove a stale control socket. The caller holds the exclusive store lock.
///
/// An older owner that crashed between binding and restricting its socket left
/// it with its creation mode, so the mode matters only while something still
/// listens.
fn prepare_socket(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            let socket = owned_socket(path)?;
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => {
                    validate_live_socket(&socket)?;
                    return Err(ControlError::AlreadyBound);
                }
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Read the metadata of a path that must be a socket of this account.
fn owned_socket(path: &Path) -> Result<Metadata> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() || metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(ControlError::Forbidden);
    }
    Ok(metadata)
}

/// Require the restricted mode on a socket that accepted a connection.
fn validate_live_socket(socket: &Metadata) -> Result<()> {
    if socket.permissions().mode() & 0o777 != 0o600 {
        return Err(ControlError::Forbidden);
    }
    Ok(())
}

fn cleanup_owned_socket(path: &Path) {
    if owned_socket(path).is_ok() {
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
            let now_ms = crate::diagnostics::utc_now_ms().unwrap_or(i64::MAX);
            let record = observed_record(store, now_ms)?;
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
            status.expires_at = Some(enrollment.recovery_expires_at_ms());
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
            status.state = Phase::Stopped;
        }
        Some(Record::Revocation(revoked)) => {
            status.expires_at = revoked.delivery_expires_at_ms();
            frame.message = revoked
                .commitment_unknown()
                .then(|| COMMITMENT_UNKNOWN.into());
        }
        None => {}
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
            Phase::Active,
            Some(record.pairing_id),
            Some(record.generation),
            RevocationStatus::None,
        ),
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
            revoked.side,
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

/// The saved record, if the revoke request in `command` names it.
///
/// An unclaimed invitation has no pairing and must be named itself.
pub fn revocable_record(store: &Store, command: &Frame) -> Result<Record> {
    let record = store.read()?.ok_or(ControlError::Protocol)?;
    let pairing = record.pairing_id();
    let named = command
        .enrollment_id
        .is_none_or(|enrollment| enrollment == record.enrollment_id())
        && command.pair_id.is_none_or(|pair| pairing == Some(pair))
        && (pairing.is_some() || command.enrollment_id.is_some());
    let current = !matches!(record, Record::Grant(_) | Record::ListenerState(_))
        || command.generation.is_none()
        || command.generation == store.generation()?;
    if named && current {
        Ok(record)
    } else {
        Err(ControlError::Protocol)
    }
}

/// Withdraw the saved pairing for an owner request answered from saved state.
///
/// Asking again after a laptop withdrawal's credential expired drops its
/// delivery obligation, because the gateway no longer dials that pairing.
///
/// An unclaimed invitation is discarded.
pub fn revoke_stopped(store: &mut Store, command: Frame) -> Result<Frame> {
    let now_ms = crate::diagnostics::utc_now_ms().ok_or(ControlError::Protocol)?;
    abandon_expired_laptop_delivery(store, now_ms)?;
    let record = revocable_record(store, &command)?;
    if matches!(record, Record::Invitation(_)) {
        store.discard_invitation()?;
        let mut reply = inspect_response(&command, Some(&record));
        reply.operation = Operation::RevokeAcknowledged;
        if let Some(status) = &mut reply.status {
            status.state = Phase::Revoked;
            status.revocation = RevocationStatus::Confirmed;
            status.expires_at = None;
            status.last_error = None;
        }
        return Ok(reply);
    }
    let pairing = record.pairing_id().ok_or(ControlError::Protocol)?;
    let generation = store.generation()?.ok_or(ControlError::Protocol)?;
    let revoked = withdraw(store, pairing, generation)?;
    let mut reply = revoked.frame(Operation::RevokeAcknowledged);
    let inspection = inspect_response(&command, Some(&Record::Revocation(revoked)));
    reply.status = inspection.status;
    reply.message = inspection.message;
    Ok(reply)
}

/// Read one record; a peer that closes first reports an unexpected end of
/// stream so idempotent requests can retry across an owner transition.
async fn read_frame(stream: &mut UnixStream) -> Result<Frame> {
    crate::wire::read_frame(stream)
        .await?
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{
        GrantRecord, ListenerStateRecord, RevocationControl, RevocationEndpoint, RevocationRecord,
        StoredTransportIdentity,
    };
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
    async fn tether_request_waits_for_the_next_owner() {
        let directory = owner_tempdir();
        let status = Frame {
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
        // The next owner holds the directory but has not bound its socket yet.
        let store = Store::open(directory.path()).unwrap();
        let answer = async {
            tokio::time::sleep(Duration::from_millis(400)).await;
            let mut control = Control::bind(&store).unwrap();
            let request = control.next().await.unwrap();
            request
                .reply
                .send(Frame {
                    message: Some("next owner".into()),
                    ..request.frame
                })
                .unwrap();
            // An owner that gives up its socket still sends its last reply.
            let replies = control.close();
            assert!(!directory.path().join(CONTROL_SOCKET).exists());
            replies.sent().await;
        };
        let (reply, ()) = tokio::join!(request(directory.path(), status), answer);
        assert_eq!(reply.unwrap().message.as_deref(), Some("next owner"));
    }

    /// Owners replace each other all the time while a client keeps asking.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tether_requests_survive_changing_owners() {
        let directory = owner_tempdir();
        let path = directory.path().to_path_buf();
        let owners = tokio::spawn(async move {
            for _ in 0..300 {
                let store = loop {
                    match Store::open(&path) {
                        Ok(store) => break store,
                        // The client answers itself while nobody owns the path.
                        Err(crate::store::StoreError::AlreadyLocked) => {
                            tokio::task::yield_now().await;
                        }
                        Err(error) => panic!("{error}"),
                    }
                };
                let mut control = Control::bind(&store).unwrap();
                let serve = async {
                    while let Ok(request) = control.next().await {
                        let response = inspect_response(&request.frame, None);
                        let _ = request.reply.send(response);
                    }
                };
                let _ = tokio::time::timeout(Duration::from_millis(1), serve).await;
                let replies = control.close();
                drop(store);
                replies.sent().await;
            }
        });
        while !owners.is_finished() {
            let status = Frame {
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
            let reply = request(directory.path(), status).await.unwrap();
            assert_eq!(reply.operation, Operation::StatusResponse);
        }
        owners.await.unwrap();
    }

    #[tokio::test]
    async fn tether_stale_socket_recovery() {
        let status = Frame {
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
        // An owner that stopped between binding its socket and restricting it
        // leaves the creation mode behind.
        let crashed = |path: &Path| {
            let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
            listener
        };
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        let directory = owner_tempdir();
        let socket = directory.path().join(CONTROL_SOCKET);
        drop(crashed(&socket));
        let store = Store::open(directory.path()).unwrap();
        // The owner that holds the lock decides about the socket.
        assert!(request(directory.path(), status.clone()).await.is_err());
        assert!(socket.exists());
        let control = Control::bind(&store).unwrap();
        assert_eq!(mode(&socket), 0o600);
        drop(control);
        drop(store);

        // Only a running owner can approve, whatever a crash left behind.
        drop(crashed(&socket));
        assert!(socket.exists());
        let approve = Frame {
            operation: Operation::Approve,
            ..status.clone()
        };
        assert!(matches!(
            request(directory.path(), approve).await,
            Err(ControlError::LiveOwnerRequired)
        ));
        let reply = request(directory.path(), status.clone()).await.unwrap();
        assert_eq!(reply.operation, Operation::StatusResponse);
        assert!(!socket.exists());

        // A live endpoint with an open mode is neither used nor replaced.
        let live = crashed(&socket);
        let store = Store::open(directory.path()).unwrap();
        assert!(matches!(
            Control::bind(&store),
            Err(ControlError::Forbidden)
        ));
        drop(store);
        assert!(matches!(
            request(directory.path(), status.clone()).await,
            Err(ControlError::Forbidden)
        ));
        assert!(socket.exists());
        drop(live);
        std::fs::remove_file(&socket).unwrap();

        // Neither is anything that is not a socket.
        std::fs::write(&socket, "file").unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let store = Store::open(directory.path()).unwrap();
        assert!(matches!(
            Control::bind(&store),
            Err(ControlError::Forbidden)
        ));
        drop(store);
        assert!(matches!(
            request(directory.path(), status).await,
            Err(ControlError::Forbidden)
        ));
        assert_eq!(std::fs::read_to_string(&socket).unwrap(), "file");
    }

    #[test]
    fn tether_stopped_laptop_withdrawal_expiry() {
        let pairing_id = PairId([22; 16]);
        let identity = || StoredTransportIdentity {
            certificate_der: vec![4],
            private_key_pkcs8: vec![5],
        };
        let listen = RevocationEndpoint::Listen {
            address: "192.0.2.10:18443".into(),
            allow_wildcard: false,
        };
        let listener = Record::ListenerState(ListenerStateRecord {
            pairing_id,
            generation: 1,
            gateway_transport_ca: vec![2],
            gateway_transport_leaf_digest: [3; 32],
            laptop_transport_identity: identity(),
            listen_address: "192.0.2.10:18443".into(),
            allow_wildcard: false,
            local_address: "127.0.0.1:17671".into(),
            publication_receipt: [6; 32],
            enrollment_id: [7; 32],
            published_leaf: vec![8],
        });
        let revoke = Frame {
            version: 1,
            operation: Operation::Revoke,
            pair_id: Some(pairing_id),
            enrollment_id: None,
            generation: None,
            receipt: None,
            status: None,
            data: None,
            failure: None,
            message: None,
        };
        let future = 4_000_000_000_000;
        // Asking again after the withdrawn credential expired drops the
        // delivery obligation; before that, the reply names the expiry.
        for (credential_expires_at_ms, revocation, expires_at) in [
            (1, RevocationStatus::Confirmed, None),
            (future, RevocationStatus::Pending, Some(future)),
        ] {
            let directory = owner_tempdir();
            let mut store = Store::open(directory.path()).unwrap();
            store.commit(None, &listener).unwrap();
            let pending = RevocationRecord {
                pairing_id,
                generation: 2,
                dedicated_leaf_digest: Some([9; 32]),
                decided_at_ms: 1,
                status: RevocationStatus::Pending,
                receipt: [10; 32],
                enrollment_id: [7; 32],
                side: Side::Laptop,
                control: Some(RevocationControl {
                    peer_ca: vec![2],
                    peer_leaf_digest: [3; 32],
                    identity: identity(),
                    commit_receipt: [6; 32],
                    endpoint: listen.clone(),
                    credential_expires_at_ms,
                }),
            };
            store.commit(Some(1), &Record::Revocation(pending)).unwrap();

            let reply = revoke_stopped(&mut store, revoke.clone()).unwrap();
            assert_eq!(reply.operation, Operation::RevokeAcknowledged);
            let status = reply.status.unwrap();
            assert_eq!(status.revocation, revocation);
            assert_eq!(status.expires_at, expires_at);
            let Some(Record::Revocation(saved)) = store.read().unwrap() else {
                panic!("withdrawal missing");
            };
            assert_eq!(saved.status, revocation);
            assert_eq!(saved.control.is_some(), expires_at.is_some());
        }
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
                gateway_transport_identity: StoredTransportIdentity {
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
