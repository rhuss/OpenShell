// SPDX-License-Identifier: Apache-2.0

//! Gateway-side outbound tether support.

pub mod enroll;
#[allow(dead_code)]
pub mod identity;
pub mod ingress;
mod status;

use crate::ServerState;
use crate::auth::audit::{TetherEvent, tether_event};
use openshell_core::{Error, Result};
use openshell_tether::control::{
    AddressUpdateRequest, ApprovalPreview, ApproveRequest, Control, revoke_stopped, status_response,
};
use openshell_tether::diagnostics::{FailureLog, utc_now_ms};
use openshell_tether::enrollment::read_invitation;
use openshell_tether::retry::{AttemptOutcome, Retry};
use openshell_tether::revocation::{confirm, withdraw_with_receipt};
use openshell_tether::routes::Routes;
use openshell_tether::session::{ClientStream, Session, Sessions, StreamPath};
use openshell_tether::state::{GrantRecord, Record, RevocationEndpoint, RevocationRecord};
use openshell_tether::store::Store;
use openshell_tether::transport::{
    PeerTrust, TransportError, TransportIdentity as LiveTransportIdentity, candidate_deadline, dial,
};
use openshell_tether::wire::{FailureKind, Frame, Operation, PairId, Phase, Side};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinSet;

use enroll::{GatewayInvitation, confirm_publication, enroll_gateway, publication_ack};
use ingress::serve_client;
use status::GatewayDiagnostics;

/// Run the optional owner control socket and outbound worker until shutdown.
pub async fn run_gateway(
    state: Arc<ServerState>,
    store: Store,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    if state.config.tether_state_dir.is_none() {
        return Ok(());
    }

    let control = Control::bind(&store)
        .map_err(|error| Error::config(format!("failed to bind tether control: {error}")))?;
    let store = Arc::new(Mutex::new(store));
    let (changes, _) = watch::channel(());
    let (withdrawn, _) = watch::channel(None);
    let diagnostics = GatewayDiagnostics::default();
    tokio::join!(
        serve_control(
            control,
            state.clone(),
            store.clone(),
            &changes,
            &withdrawn,
            &diagnostics,
            shutdown.clone()
        ),
        connect_and_serve(state, store, &changes, &withdrawn, &diagnostics, shutdown)
    );
    Ok(())
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stopping| *stopping).await;
}

async fn wait_for_expiry(expires_at_ms: i64) {
    loop {
        let Some(now) = utc_now_ms() else {
            tokio::time::sleep(Duration::from_secs(30)).await;
            continue;
        };
        let remaining = expires_at_ms.saturating_sub(now);
        if remaining <= 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(remaining.min(30_000).cast_unsigned())).await;
    }
}

async fn serve_control(
    mut control: Control,
    state: Arc<ServerState>,
    store: Arc<Mutex<Store>>,
    changes: &watch::Sender<()>,
    withdrawn: &watch::Sender<Option<PairId>>,
    diagnostics: &GatewayDiagnostics,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut approvals = JoinSet::new();
    loop {
        let request = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown) => break,
            request = control.next() => match request {
                Ok(request) => request,
                Err(error) => {
                    tracing::debug!(%error, "tether owner control request failed");
                    continue;
                }
            },
        };
        let _ = approvals.try_join_next();
        if !request.peer.is_owner() {
            let _ = request.reply.send(control_error(
                &request.frame,
                FailureKind::PermissionDenied,
                "tether control requires the gateway owner",
            ));
            continue;
        }
        let response = match request.frame.operation {
            Operation::ApprovalPreview => match approval_inputs(&state, &request.frame) {
                Ok(inputs) => Frame {
                    data: Some(inputs.preview),
                    receipt: Some(inputs.confirmation),
                    ..request.frame
                },
                Err(error) => {
                    control_error(&request.frame, FailureKind::LocalControl, error.to_string())
                }
            },
            Operation::Approve if approvals.is_empty() => {
                let state = state.clone();
                let store = store.clone();
                let changes = changes.clone();
                approvals.spawn(async move {
                    let response = match approve(&state, &store, &request.frame).await {
                        Ok(grant) => {
                            changes.send_replace(());
                            status_response(&request.frame, Some(&Record::Grant(grant)))
                        }
                        Err(error) => control_error(
                            &request.frame,
                            FailureKind::LocalControl,
                            error.to_string(),
                        ),
                    };
                    let _ = request.reply.send(response);
                });
                continue;
            }
            Operation::Approve => control_error(
                &request.frame,
                FailureKind::ResourceExhausted,
                "tether approval is already in progress",
            ),
            Operation::StatusRequest => {
                let store = store.lock().await;
                match store.read() {
                    Ok(record) => diagnostics.response(&request.frame, record.as_ref()),
                    Err(error) => control_error(
                        &request.frame,
                        FailureKind::Internal,
                        format!("invalid tether state: {error}"),
                    ),
                }
            }
            Operation::AddressUpdate => {
                let mut store = store.lock().await;
                match update_addresses(&mut store, &request.frame) {
                    Ok((grant, routes_replaced)) => {
                        if routes_replaced {
                            changes.send_replace(());
                        }
                        status_response(&request.frame, Some(&Record::Grant(grant)))
                    }
                    Err(error) => {
                        control_error(&request.frame, FailureKind::LocalControl, error.to_string())
                    }
                }
            }
            Operation::Revoke => {
                let mut store = store.lock().await;
                let was_grant = matches!(store.read(), Ok(Some(Record::Grant(_))));
                let result = revoke_gateway(&mut store, withdrawn, &request.frame);
                if was_grant {
                    changes.send_replace(());
                }
                match result {
                    Ok(response) => {
                        if was_grant && let Some(pair) = response.pair_id {
                            tether_event(pair, TetherEvent::Revoked);
                        }
                        response
                    }
                    Err(error) => control_error(
                        &request.frame,
                        FailureKind::LocalControl,
                        format!("tether revocation failed: {error}"),
                    ),
                }
            }
            _ => control_error(
                &request.frame,
                FailureKind::Unsupported,
                "tether control operation is not implemented",
            ),
        };
        let _ = request.reply.send(response);
    }
    approvals.shutdown().await;
}

fn revoke_gateway(
    store: &mut Store,
    withdrawn: &watch::Sender<Option<PairId>>,
    command: &Frame,
) -> Result<Frame> {
    let current = store.read().map_err(store_error)?;
    let pairing = current
        .as_ref()
        .and_then(Record::pairing_id)
        .filter(|pair| command.pair_id.is_none_or(|requested| requested == *pair))
        .ok_or_else(|| Error::config("withdrawal does not match the saved pairing"))?;
    if let Some(Record::Grant(grant)) = current {
        if command
            .generation
            .is_some_and(|generation| generation != grant.generation)
        {
            return Err(Error::config(
                "withdrawal does not match the current grant generation",
            ));
        }
        withdrawn.send_replace(Some(pairing));
    }
    revoke_stopped(store, command.clone())
        .map_err(|error| Error::execution(format!("tether withdrawal failed: {error}")))
}

async fn approve(state: &ServerState, store: &Mutex<Store>, frame: &Frame) -> Result<GrantRecord> {
    let inputs = approval_inputs(state, frame)?;
    if frame.receipt != Some(inputs.confirmation) {
        return Err(Error::config(
            "tether approval changed after preview; review it again",
        ));
    }
    enroll_gateway(store, &inputs.approval, inputs.invitation, inputs.addresses).await
}

struct ApprovalInputs {
    approval: identity::Approval,
    invitation: GatewayInvitation,
    addresses: Routes,
    preview: Vec<u8>,
    confirmation: [u8; 32],
}

fn approval_inputs(state: &ServerState, frame: &Frame) -> Result<ApprovalInputs> {
    let input: ApproveRequest = control_payload(frame)?;
    if [&input.invitation, &input.user_cert, &input.server_ca]
        .iter()
        .any(|path| !path.is_absolute())
    {
        return Err(Error::config("tether approval paths must be absolute"));
    }
    let addresses = Routes::parse(&input.addresses)?;
    let (record, secret) = read_invitation(&input.invitation)
        .map_err(|error| Error::config(format!("invalid tether invitation: {error}")))?;
    let approval = identity::approval(&state.config, &input.user_cert, &input.server_ca)?;
    let preview = serde_json::to_vec(&ApprovalPreview {
        subject: approval.identity.subject.clone(),
        effective_scope: match approval.effective_scope {
            identity::EffectiveScope::PlatformAdministrator => "platform administrator",
            identity::EffectiveScope::WorkspaceUser => "workspace user",
        }
        .into(),
        source_expires_at_ms: approval.expires_at_ms,
        laptop_fingerprint: hex::encode(record.laptop_transport_leaf_digest),
        addresses: addresses.addresses().to_vec(),
    })
    .map_err(|_| Error::config("failed to encode tether approval preview"))?;
    let confirmation = openshell_crypto::sha256(
        &[
            preview.as_slice(),
            frame.data.as_deref().unwrap_or_default(),
            approval.certificate_fingerprint.as_bytes(),
            &approval.server_ca_der,
            &record.invitation_id,
            &record.secret_digest,
            &record.user_key_digest,
            &record.expires_at_ms.to_be_bytes(),
        ]
        .concat(),
    )
    .map_err(|_| Error::config("failed to bind tether approval to the preview"))?;
    Ok(ApprovalInputs {
        approval,
        invitation: GatewayInvitation { record, secret },
        addresses,
        preview,
        confirmation,
    })
}

fn update_addresses(store: &mut Store, frame: &Frame) -> Result<(GrantRecord, bool)> {
    let input: AddressUpdateRequest = control_payload(frame)?;
    let addresses = Routes::parse(&input.addresses)?.into_inner();
    let Some(Record::Grant(mut grant)) = store.read().map_err(store_error)? else {
        return Err(Error::config("tether address update requires a grant"));
    };
    if grant.phase == Phase::RevocationPending
        || frame.pair_id.is_some_and(|pair| pair != grant.pairing_id)
        || frame
            .generation
            .is_some_and(|generation| generation != grant.generation)
    {
        return Err(Error::config(
            "tether address update does not match the current grant",
        ));
    }
    let changed = addresses != grant.addresses;
    if changed {
        let expected = grant.generation;
        grant.generation += 1;
        grant.addresses = addresses;
        store
            .commit(Some(expected), &Record::Grant(grant.clone()))
            .map_err(store_error)?;
    }
    Ok((grant, changed))
}

fn control_payload<T: serde::de::DeserializeOwned>(frame: &Frame) -> Result<T> {
    let bytes = frame
        .data
        .as_deref()
        .ok_or_else(|| Error::config("missing tether control payload"))?;
    serde_json::from_slice(bytes).map_err(|_| Error::config("invalid tether control payload"))
}

fn control_error(command: &Frame, failure: FailureKind, message: impl Into<String>) -> Frame {
    Frame {
        version: 1,
        operation: Operation::Error,
        pair_id: command.pair_id,
        enrollment_id: command.enrollment_id,
        generation: command.generation,
        receipt: None,
        status: None,
        data: None,
        failure: Some(failure),
        message: Some(message.into()),
    }
}

fn store_error(error: openshell_tether::store::StoreError) -> Error {
    Error::config(format!("invalid tether state: {error}"))
}

fn is_dialable(grant: &GrantRecord) -> bool {
    matches!(
        grant.phase,
        Phase::Committed | Phase::Published | Phase::Active
    )
}

fn dialable_grant(store: &Store) -> Result<Option<GrantRecord>> {
    Ok(match store.read().map_err(store_error)? {
        Some(Record::Grant(grant)) if is_dialable(&grant) => Some(grant),
        _ => None,
    })
}

fn same_grant(current: &GrantRecord, connected: &GrantRecord) -> bool {
    current.pairing_id == connected.pairing_id
        && current.enrollment_id == connected.enrollment_id
        && current.commit_receipt == connected.commit_receipt
}

async fn connect_and_serve(
    state: Arc<ServerState>,
    store: Arc<Mutex<Store>>,
    notify: &watch::Sender<()>,
    withdrawn: &watch::Sender<Option<PairId>>,
    diagnostics: &GatewayDiagnostics,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut changes = notify.subscribe();
    let mut sessions = Sessions::default();
    while !*shutdown.borrow() {
        changes.borrow_and_update();
        let current = {
            let mut store = store.lock().await;
            store.flush_withdrawal().and_then(|()| store.read())
        };
        match current {
            Ok(Some(Record::Grant(grant))) if is_dialable(&grant) => {
                if utc_now_ms().is_some_and(|now| now >= grant.expires_at_ms) {
                    tether_event(grant.pairing_id, TetherEvent::Expired);
                    tokio::select! {
                        () = wait_for_shutdown(&mut shutdown) => return,
                        _ = changes.changed() => continue,
                    }
                }
                match Routes::parse(&grant.addresses) {
                    Ok(routes) => {
                        if let Err(error) = retry_grant(
                            &state,
                            &store,
                            &grant,
                            routes,
                            &mut sessions,
                            withdrawn,
                            diagnostics,
                            &mut changes,
                            &mut shutdown,
                        )
                        .await
                        {
                            tracing::debug!(%error, "tether peer session ended");
                        }
                        continue;
                    }
                    Err(error) => tracing::warn!(%error, "invalid tether routes"),
                }
            }
            Ok(Some(Record::Revocation(revoked))) if revoked.control.is_some() => {
                let result = tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut shutdown) => return,
                    _ = changes.changed() => continue,
                    result = connect_withdrawal(&store, &revoked) => result,
                };
                if let Err(error) = result {
                    tracing::debug!(%error, "tether withdrawal delivery pending");
                }
            }
            Ok(_) => {
                tokio::select! {
                    () = wait_for_shutdown(&mut shutdown) => return,
                    _ = changes.changed() => continue,
                }
            }
            Err(error) => tracing::warn!(%error, "failed to read the current tether grant"),
        }
        tokio::select! {
            () = wait_for_shutdown(&mut shutdown) => return,
            _ = changes.changed() => {},
            () = tokio::time::sleep(Duration::from_secs(1)) => {},
        }
    }
}

// Address replacement or shutdown cancels the pending delay and any in-flight
// connection. Once healthy, the session itself watches for withdrawal.
#[allow(clippy::too_many_arguments)]
async fn retry_grant(
    state: &Arc<ServerState>,
    store: &Mutex<Store>,
    grant: &GrantRecord,
    routes: Routes,
    sessions: &mut Sessions,
    withdrawn: &watch::Sender<Option<PairId>>,
    diagnostics: &GatewayDiagnostics,
    changes: &mut watch::Receiver<()>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<()> {
    let mut retry = Retry::new(routes);
    let mut outcome = AttemptOutcome::Disconnected;
    let mut failed_address: Option<String> = None;
    let expiry = wait_for_expiry(grant.expires_at_ms);
    tokio::pin!(expiry);
    loop {
        let (address, delay) = retry.next(outcome);
        let route = retry.snapshot();
        if let (Some(address), Some(failure)) = (failed_address.take(), route.last_error) {
            diagnostics.failed(grant.pairing_id, &address, failure, route.next_attempt_at);
        }
        diagnostics.dialing(grant.pairing_id, route);
        let result = tokio::select! {
            biased;
            () = wait_for_shutdown(shutdown) => return Ok(()),
            _ = changes.changed() => return Ok(()),
            () = &mut expiry => return Ok(()),
            result = async {
                tokio::time::sleep(delay).await;
                connect_grant(store, grant, withdrawn, &address).await
            } => result,
        };
        match result {
            Ok(Some(active)) => {
                retry.next(AttemptOutcome::Connected);
                let generation = sessions.activate(active.session).map_err(session_error)?;
                let selected_address = sessions.selected_address();
                let session = sessions
                    .current_mut(generation)
                    .ok_or_else(|| Error::execution("active tether session disappeared"))?;
                diagnostics.connected(grant.pairing_id, selected_address, session.observe());
                let result = serve_session(
                    state,
                    store,
                    session,
                    active.control,
                    active.grant,
                    withdrawn,
                    changes,
                    shutdown,
                )
                .await;
                sessions.end(generation);
                diagnostics.disconnected(grant.pairing_id);
                return result;
            }
            Ok(None) => return Ok(()),
            Err(error) => {
                failed_address = Some(address);
                outcome = AttemptOutcome::Failed(error.0);
            }
        }
    }
}

struct ActiveSession {
    session: Session,
    control: ClientStream,
    grant: GrantRecord,
}

struct AttemptFailure(FailureKind);

impl AttemptFailure {
    fn protocol(_: impl std::fmt::Display) -> Self {
        Self(FailureKind::Protocol)
    }
}

impl From<TransportError> for AttemptFailure {
    fn from(error: TransportError) -> Self {
        Self(error.failure())
    }
}

async fn connect_grant(
    store: &Mutex<Store>,
    grant: &GrantRecord,
    withdrawn: &watch::Sender<Option<PairId>>,
    address: &str,
) -> std::result::Result<Option<ActiveSession>, AttemptFailure> {
    let identity = LiveTransportIdentity::from_parts(
        grant.gateway_transport_identity.certificate_der.clone(),
        grant.gateway_transport_identity.private_key_pkcs8.clone(),
    )?;
    let trust = PeerTrust::new(
        grant.laptop_transport_ca.clone(),
        grant.laptop_transport_leaf_digest,
        Some("laptop.tether.invalid"),
    );

    let deadline = candidate_deadline(tokio::time::Instant::now());
    let attempt = async {
        let channel = dial(address, &trust, &identity, Phase::Active, deadline).await?;
        let mut session = Session::open(channel, Side::Gateway, grant.commit_receipt)
            .await
            .map_err(AttemptFailure::protocol)?;
        let (mut control, frame) = first_control(&mut session)
            .await
            .map_err(AttemptFailure::protocol)?;
        let result = {
            let mut store = store.lock().await;
            let result = process_peer_control(&mut store, grant, withdrawn, &frame)
                .map_err(AttemptFailure::protocol)?;
            if let PeerControl::Published(published) = &result {
                if *withdrawn.borrow() == Some(published.pairing_id) {
                    return Ok(None);
                }
                session
                    .enable_clients(published.pairing_id, published.commit_receipt)
                    .map_err(AttemptFailure::protocol)?;
            }
            result
        };
        match result {
            PeerControl::Published(grant) => {
                let response = publication_ack(&grant, grant.commit_receipt);
                write_frame(&mut control, &response)
                    .await
                    .map_err(AttemptFailure::protocol)?;
                session.set_selected_address(address.to_owned());
                Ok(Some(ActiveSession {
                    session,
                    control,
                    grant,
                }))
            }
            PeerControl::Withdrawn(revoked) => {
                finish_withdrawal(store, session, control, &revoked, &frame)
                    .await
                    .map_err(AttemptFailure::protocol)?;
                Ok(None)
            }
        }
    };
    tokio::time::timeout_at(deadline, attempt)
        .await
        .map_err(|_| AttemptFailure(FailureKind::Timeout))?
}

enum PeerControl {
    Published(GrantRecord),
    Withdrawn(RevocationRecord),
}

fn process_peer_control(
    store: &mut Store,
    expected: &GrantRecord,
    withdrawn: &watch::Sender<Option<PairId>>,
    frame: &Frame,
) -> Result<PeerControl> {
    let current = dialable_grant(store)?
        .filter(|current| same_grant(current, expected))
        .ok_or_else(|| Error::execution("tether grant changed before control exchange"))?;
    if frame.pair_id != Some(current.pairing_id)
        || frame.enrollment_id != Some(current.enrollment_id)
    {
        return Err(Error::transport("tether control pairing does not match"));
    }
    match frame.operation {
        Operation::Revoke if frame.receipt.is_some_and(|receipt| receipt != [0; 32]) => {
            withdrawn.send_replace(Some(current.pairing_id));
            let revoked =
                withdraw_with_receipt(store, current.pairing_id, current.generation, frame.receipt)
                    .map_err(|error| {
                        Error::execution(format!("tether withdrawal failed: {error}"))
                    })?;
            tether_event(revoked.pairing_id, TetherEvent::Revoked);
            Ok(PeerControl::Withdrawn(revoked))
        }
        Operation::Published => {
            confirm_publication(store, frame)?;
            let published = dialable_grant(store)?
                .ok_or_else(|| Error::execution("tether grant disappeared during activation"))?;
            Ok(PeerControl::Published(published))
        }
        _ => Err(Error::transport(
            "expected a tether withdrawal or publication receipt",
        )),
    }
}

async fn first_control(session: &mut Session) -> Result<(ClientStream, Frame)> {
    let mut control = session.next().await.map_err(session_error)?;
    if control.path() != StreamPath::Control {
        return Err(Error::transport("tether control stream must arrive first"));
    }
    let frame = read_frame(&mut control)
        .await?
        .ok_or_else(|| Error::transport("tether control stream closed before reconciliation"))?;
    Ok((control, frame))
}

async fn connect_withdrawal(store: &Mutex<Store>, revoked: &RevocationRecord) -> Result<()> {
    let Some(control) = &revoked.control else {
        return Ok(());
    };
    let RevocationEndpoint::Dial(addresses) = &control.endpoint else {
        return Err(Error::config("invalid gateway withdrawal destination"));
    };
    let identity = LiveTransportIdentity::from_parts(
        control.identity.certificate_der.clone(),
        control.identity.private_key_pkcs8.clone(),
    )
    .map_err(|error| Error::config(format!("invalid gateway transport identity: {error}")))?;
    let trust = PeerTrust::new(
        control.peer_ca.as_slice(),
        control.peer_leaf_digest,
        Some("laptop.tether.invalid"),
    );

    let mut last_error = Error::config("tether withdrawal has no destinations");
    let routes = Routes::parse(addresses)?;
    for address in routes.addresses() {
        let deadline = candidate_deadline(tokio::time::Instant::now());
        let attempt = async {
            let channel = dial(address, &trust, &identity, Phase::Active, deadline)
                .await
                .map_err(|error| Error::transport(format!("tether connection failed: {error}")))?;
            let mut session = Session::open(channel, Side::Gateway, control.commit_receipt)
                .await
                .map_err(session_error)?;
            let (stream, first) = first_control(&mut session).await?;
            if first.pair_id != Some(revoked.pairing_id)
                || first.enrollment_id != revoked.enrollment_id
                || !match first.operation {
                    Operation::Revoke => first.receipt.is_some_and(|id| id != [0; 32]),
                    Operation::Published => first.receipt == Some(control.commit_receipt),
                    _ => false,
                }
            {
                return Err(Error::transport("invalid tether withdrawal exchange"));
            }
            finish_withdrawal(store, session, stream, revoked, &first).await
        };
        match tokio::time::timeout_at(deadline, attempt).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) => last_error = error,
            Err(_) => last_error = Error::transport("tether withdrawal delivery timed out"),
        }
    }
    Err(last_error)
}

async fn finish_withdrawal(
    store: &Mutex<Store>,
    mut session: Session,
    mut stream: ClientStream,
    revoked: &RevocationRecord,
    first: &Frame,
) -> Result<()> {
    let response = revoked.frame(
        if first.operation == Operation::Revoke && first.receipt == revoked.receipt {
            Operation::RevokeAcknowledged
        } else {
            Operation::Revoke
        },
    );
    write_frame(&mut stream, &response).await?;
    stream.shutdown().await.map_err(frame_io)?;
    drop(stream);

    // Keep the authenticated control identity until the laptop proves delivery.
    let (mut stream, proof) = first_control(&mut session).await?;
    let confirmed = confirm(&mut *store.lock().await, &proof)
        .map_err(|error| Error::execution(format!("tether receipt rejected: {error}")))?;
    write_frame(&mut stream, &confirmed.frame(Operation::RevokeAcknowledged)).await?;
    stream.shutdown().await.map_err(frame_io)?;
    // The laptop closes after reading the response. The candidate deadline
    // also bounds this wait if the last response is lost.
    session.closed().await;
    session.shutdown().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn serve_session(
    state: &Arc<ServerState>,
    store: &Mutex<Store>,
    session: &mut Session,
    control: ClientStream,
    grant: GrantRecord,
    withdrawn: &watch::Sender<Option<PairId>>,
    changes: &mut watch::Receiver<()>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<()> {
    // All tasks in this set belong to this session's activated generation.
    // Reap completed clients throughout the session and join the set before
    // starting another generation.
    let grant = Arc::new(grant);
    let mut clients = JoinSet::new();
    let client_failures = Arc::new(std::sync::Mutex::new(FailureLog::default()));
    let mut control_open = true;
    let monitor = serve_peer_control(store, &grant, withdrawn, control);
    let expiry = wait_for_expiry(grant.expires_at_ms);
    tokio::pin!(monitor, expiry);
    let result = loop {
        tokio::select! {
            biased;
            () = wait_for_shutdown(shutdown) => {
                session.disable_clients();
                // Inner connections participate in GatewayConnections::drain.
                // Keep the outer transport alive while those clients flush.
                while clients.join_next().await.is_some() {}
                break Ok(());
            }
            () = &mut expiry => break Ok(()),
            _ = changes.changed() => {
                let current = dialable_grant(&*store.lock().await);
                match current {
                    Ok(Some(current)) if same_grant(&current, &grant) => {}
                    Ok(_) => break Ok(()),
                    Err(error) => break Err(error),
                }
            }
            control_result = &mut monitor, if control_open => {
                match control_result {
                    Ok(ControlEnd::Closed) => control_open = false,
                    Ok(ControlEnd::Revoked) => break Ok(()),
                    Err(error) => break Err(error),
                }
            }
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
            stream = session.next() => {
                let stream = match stream {
                    Ok(stream) => stream,
                    Err(error) => break Err(session_error(error)),
                };
                if stream.path() == StreamPath::Control {
                    if control_open {
                        break Err(Error::transport("duplicate tether control stream"));
                    }
                    monitor.set(serve_peer_control(store, &grant, withdrawn, stream));
                    control_open = true;
                    continue;
                }
                let store_guard = store.lock().await;
                let current = match dialable_grant(&store_guard) {
                    Ok(Some(current))
                        if same_grant(&current, &grant)
                            && matches!(current.phase, Phase::Published | Phase::Active)
                            && *withdrawn.borrow() != Some(grant.pairing_id) => current,
                    Ok(_) => break Ok(()),
                    Err(error) => break Err(error),
                };
                let state = state.clone();
                let generation = current.generation;
                let grant = if generation == grant.generation {
                    grant.clone()
                } else {
                    Arc::new(current)
                };
                let connection = state.gateway_connections.track();
                let mut withdrawn = withdrawn.subscribe();
                let client_failures = client_failures.clone();
                clients.spawn(async move {
                    let _connection = connection;
                    let pair = grant.pairing_id;
                    let admission = withdrawn.clone();
                    tokio::select! {
                        biased;
                        _ = withdrawn.wait_for(|revoked| *revoked == Some(pair)) => {}
                        result = serve_client(stream, state, grant, generation, admission, &client_failures) => {
                            if result.is_err() {
                                tracing::debug!("tether client stream ended");
                            }
                        }
                    }
                });
            }
        }
    };

    session.close();
    clients.shutdown().await;
    session.closed().await;
    result
}

enum ControlEnd {
    Closed,
    Revoked,
}

async fn serve_peer_control(
    store: &Mutex<Store>,
    grant: &GrantRecord,
    withdrawn: &watch::Sender<Option<PairId>>,
    mut stream: ClientStream,
) -> Result<ControlEnd> {
    while let Some(frame) = read_frame(&mut stream).await? {
        let result = process_peer_control(&mut *store.lock().await, grant, withdrawn, &frame)?;
        match result {
            PeerControl::Published(grant) => {
                let response = publication_ack(&grant, grant.commit_receipt);
                write_frame(&mut stream, &response).await?;
            }
            // Tear down every active client before a control-only attempt
            // delivers the response. This doesn't wait on the peer's reader.
            PeerControl::Withdrawn(_) => return Ok(ControlEnd::Revoked),
        }
    }
    stream.shutdown().await.map_err(frame_io)?;
    Ok(ControlEnd::Closed)
}

fn session_error(error: openshell_tether::session::SessionError) -> Error {
    Error::transport(format!("tether session failed: {error}"))
}

async fn read_frame(stream: &mut ClientStream) -> Result<Option<Frame>> {
    let mut length = [0; 4];
    if stream.read(&mut length[..1]).await.map_err(frame_io)? == 0 {
        return Ok(None);
    }
    stream
        .read_exact(&mut length[1..])
        .await
        .map_err(frame_io)?;
    let record_len = u32::from_be_bytes(length) as usize;
    if record_len == 0 || record_len > openshell_tether::wire::MAX_RECORD_BYTES {
        return Err(Error::transport("tether frame length is invalid"));
    }
    let mut bytes = vec![0; length.len() + record_len];
    bytes[..length.len()].copy_from_slice(&length);
    stream
        .read_exact(&mut bytes[length.len()..])
        .await
        .map_err(frame_io)?;
    openshell_tether::wire::decode(&bytes)
        .map(Some)
        .map_err(|error| Error::transport(format!("failed to decode tether frame: {error}")))
}

async fn write_frame(stream: &mut ClientStream, frame: &Frame) -> Result<()> {
    let bytes = openshell_tether::wire::encode(frame)
        .map_err(|error| Error::transport(format!("failed to encode tether frame: {error}")))?;
    stream.write_all(&bytes).await.map_err(frame_io)?;
    stream.flush().await.map_err(frame_io)
}

fn frame_io(error: std::io::Error) -> Error {
    Error::transport(format!("tether control I/O failed: {error}"))
}

#[cfg(test)]
mod tests;
