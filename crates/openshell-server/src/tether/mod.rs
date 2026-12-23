// SPDX-License-Identifier: Apache-2.0

//! Gateway-side outbound tether support.

pub mod enroll;
pub mod identity;
pub mod ingress;
mod status;

use crate::ServerState;
use crate::auth::audit::{TetherEvent, tether_event};
use openshell_core::{Error, Result};
use openshell_tether::control::{
    AddressUpdateRequest, ApprovalPreview, ApproveRequest, Control, revoke_stopped, status_response,
};
use openshell_tether::diagnostics::{FailureLog, utc_now_ms, wait_until_ms};
use openshell_tether::enrollment::read_invitation;
use openshell_tether::retry::{AttemptOutcome, Retry};
use openshell_tether::revocation::{
    ReplyRetryEnd, abandon_delivery, confirm, end_reply_retry, observed_record,
    record_confirmation, settle_confirmation, withdraw_with_receipt,
};
use openshell_tether::routes::Routes;
use openshell_tether::session::{ClientStream, Session, Sessions, StreamPath};
use openshell_tether::state::{
    GrantRecord, REPLY_RETRY, Record, RevocationControl, RevocationEndpoint, RevocationRecord,
};
use openshell_tether::store::Store;
use openshell_tether::transport::{
    ChannelPurpose, PeerTrust, TransportError, TransportIdentity, candidate_deadline, dial,
};
use openshell_tether::wire::{
    FailureKind, Frame, Operation, PairId, Phase, RevocationStatus, RouteSnapshot, Side,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use enroll::{GatewayInvitation, confirm_publication, enroll_gateway, publication_ack};
use ingress::{EvidenceCheck, PendingHandshakes, RESERVED_CLIENT_SLOTS, serve_client};
use status::GatewayDiagnostics;

/// Start the owner control socket and outbound worker if the gateway has a
/// tether state directory. They run until shutdown.
///
/// The socket is bound before this returns, so a gateway whose owner could
/// not manage its tether does not start.
pub async fn spawn_gateway(
    state: &Arc<ServerState>,
    shutdown: watch::Receiver<bool>,
) -> Result<Option<JoinHandle<()>>> {
    let Some(state_dir) = &state.config.tether_state_dir else {
        return Ok(None);
    };
    let store = Store::open_when_free(state_dir).await.map_err(|error| {
        Error::config(format!("failed to open tether state directory: {error}"))
    })?;
    let control = Control::bind(&store)
        .map_err(|error| Error::config(format!("failed to bind tether control socket: {error}")))?;
    Ok(Some(tokio::spawn(run_gateway(
        state.clone(),
        store,
        control,
        shutdown,
    ))))
}

async fn run_gateway(
    state: Arc<ServerState>,
    store: Store,
    control: Control,
    shutdown: watch::Receiver<bool>,
) {
    let worker = GatewayWorker {
        state,
        store: Arc::new(Mutex::new(store)),
        changes: watch::channel(()).0,
        withdrawn: watch::channel(None).0,
        unaudited: std::sync::Mutex::default(),
        diagnostics: GatewayDiagnostics::default(),
    };
    tokio::join!(
        worker.serve_control(control, shutdown.clone()),
        worker.connect_and_serve(shutdown)
    );
}

/// How often the worker looks at the clock again once a grant expired.
const EXPIRY_RECHECK: Duration = Duration::from_secs(30);

/// The current Unix time in milliseconds.
fn now_ms() -> Result<i64> {
    utc_now_ms().ok_or_else(|| Error::config("system time is out of range"))
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stopping| *stopping).await;
}

/// State shared by the owner control socket and the outbound worker.
struct GatewayWorker {
    state: Arc<ServerState>,
    store: Arc<Mutex<Store>>,
    /// Signals that the saved grant or its routes changed.
    changes: watch::Sender<()>,
    /// The pairing being withdrawn. It is published before the withdrawal is
    /// saved so that live streams stop at once.
    withdrawn: watch::Sender<Option<PairId>>,
    unaudited: std::sync::Mutex<Unaudited>,
    diagnostics: GatewayDiagnostics,
}

/// Steps of a withdrawal that are decided, until they are saved and in the audit
/// log.
#[derive(Default)]
struct Unaudited {
    /// The withdrawn grant and who withdrew it.
    revoked: Option<(GrantRecord, Side)>,
    /// The pairing whose withdrawal the laptop confirmed.
    confirmed: Option<PairId>,
}

/// The confirmed withdrawal whose final reply this process repeats.
struct RepeatedReply {
    pair: PairId,
    receipt: openshell_tether::Digest,
    since: Instant,
}

/// The connection schedule for one grant and route list, kept across its
/// sessions so that backoff survives a session that drops at once.
struct Dialer {
    grant: GrantRecord,
    retry: Retry,
    outcome: AttemptOutcome,
}

impl Dialer {
    fn new(grant: GrantRecord, routes: Routes) -> Self {
        Self {
            grant,
            retry: Retry::new(routes),
            outcome: AttemptOutcome::Disconnected,
        }
    }

    fn serves(&self, grant: &GrantRecord) -> bool {
        same_grant(&self.grant, grant) && self.grant.addresses == grant.addresses
    }

    /// Start over at the first address, without the backoff of earlier failures.
    fn restart(&mut self) {
        self.retry.restart();
        self.outcome = AttemptOutcome::Disconnected;
    }

    /// Record the end of an activated session that lasted `lasted`.
    fn session_ended(&mut self, lasted: Duration) {
        self.outcome = AttemptOutcome::Ended { lasted };
    }

    /// The next address, the wait before dialing it, and the route state.
    fn next(&mut self) -> (String, Duration, RouteSnapshot) {
        let (address, delay) = self.retry.next(self.outcome);
        // A wait that a change interrupts is not extended again by the
        // session that preceded it.
        if let AttemptOutcome::Ended { .. } = self.outcome {
            self.outcome = AttemptOutcome::Disconnected;
        }
        (address, delay, self.retry.snapshot())
    }
}

impl GatewayWorker {
    /// Remember who withdrew `grant` if `store` holds that decision, saved or
    /// not.
    fn note_withdrawal(&self, store: &Store, grant: &GrantRecord, initiator: Side) {
        if matches!(
            store.read(),
            Ok(Some(Record::Revocation(revoked))) if revoked.pairing_id == grant.pairing_id
        ) {
            self.unaudited.lock().unwrap().revoked = Some((grant.clone(), initiator));
        }
    }

    /// Remember that the laptop confirmed the pending withdrawal of `pair` if
    /// `store` holds that confirmation, saved or not.
    fn note_confirmation(&self, store: &Store, pair: PairId) {
        if matches!(
            store.read(),
            Ok(Some(Record::Revocation(revoked)))
                if revoked.pairing_id == pair && revoked.status == RevocationStatus::Confirmed
        ) {
            self.unaudited.lock().unwrap().confirmed = Some(pair);
        }
    }

    /// Log the steps of a withdrawal once each. Call this when they are saved.
    fn audit_withdrawal(&self) {
        let noted = std::mem::take(&mut *self.unaudited.lock().unwrap());
        if let Some((grant, initiator)) = noted.revoked {
            tether_event(
                grant.pairing_id,
                TetherEvent::Revoked {
                    grant: &grant,
                    initiator,
                },
            );
        }
        if let Some(pair) = noted.confirmed {
            tether_event(pair, TetherEvent::WithdrawalConfirmed);
        }
    }

    async fn serve_control(&self, mut control: Control, mut shutdown: watch::Receiver<bool>) {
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
                Operation::ApprovalPreview => match approval_inputs(&self.state, &request.frame) {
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
                    let state = self.state.clone();
                    let store = self.store.clone();
                    let changes = self.changes.clone();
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
                    let store = self.store.lock().await;
                    match observed_record(&store, utc_now_ms().unwrap_or(i64::MAX)) {
                        Ok(record) => self.diagnostics.response(&request.frame, record.as_ref()),
                        Err(error) => control_error(
                            &request.frame,
                            FailureKind::Internal,
                            format!("invalid tether state: {error}"),
                        ),
                    }
                }
                Operation::AddressUpdate => {
                    let mut store = self.store.lock().await;
                    match update_addresses(&mut store, &request.frame) {
                        Ok(grant) => {
                            // Notify even when the saved routes already match:
                            // a retried update may follow a commit whose
                            // notice was lost, and a live session ignores
                            // route-only changes.
                            self.changes.send_replace(());
                            status_response(&request.frame, Some(&Record::Grant(grant)))
                        }
                        Err(error) => control_error(
                            &request.frame,
                            FailureKind::LocalControl,
                            error.to_string(),
                        ),
                    }
                }
                Operation::Revoke => {
                    let mut store = self.store.lock().await;
                    let grant = match store.read() {
                        Ok(Some(Record::Grant(grant))) => Some(grant),
                        _ => None,
                    };
                    let result = revoke_gateway(&mut store, &self.withdrawn, &request.frame);
                    if let Some(grant) = &grant {
                        self.note_withdrawal(&store, grant, Side::Gateway);
                        self.changes.send_replace(());
                    }
                    match result {
                        Ok(response) => {
                            self.audit_withdrawal();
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
        effective_scope: approval.effective_scope.label().into(),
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

fn update_addresses(store: &mut Store, frame: &Frame) -> Result<GrantRecord> {
    let input: AddressUpdateRequest = control_payload(frame)?;
    let addresses = Routes::parse(&input.addresses)?;
    let Some(Record::Grant(grant)) = store.read().map_err(store_error)? else {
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
    save_addresses(store, grant, addresses)
}

/// Replace the destinations of the saved `grant`. The caller notifies the
/// worker.
fn save_addresses(
    store: &mut Store,
    mut grant: GrantRecord,
    addresses: Routes,
) -> Result<GrantRecord> {
    let addresses = addresses.into_inner();
    if addresses != grant.addresses {
        let expected = grant.generation;
        grant.generation += 1;
        grant.addresses = addresses;
        store
            .commit(Some(expected), &Record::Grant(grant.clone()))
            .map_err(store_error)?;
    }
    Ok(grant)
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

impl GatewayWorker {
    async fn connect_and_serve(&self, mut shutdown: watch::Receiver<bool>) {
        let mut changes = self.changes.subscribe();
        let mut sessions = Sessions::default();
        let mut dialer: Option<Dialer> = None;
        let mut expired = None;
        let mut repeated: Option<RepeatedReply> = None;
        // Failures are retried every second but logged less often.
        let mut state_failures = FailureLog::default();
        while !*shutdown.borrow() {
            changes.borrow_and_update();
            let current = {
                let mut store = self.store.lock().await;
                self.settled_record(&mut store)
            };
            if let Ok(record) = &current
                && let Some(ended) = repeated.take_if(|reply| {
                    !matches!(
                        record,
                        Some(Record::Revocation(revoked)) if revoked.receipt == reply.receipt
                    )
                })
            {
                let reason = "replaced";
                tether_event(ended.pair, TetherEvent::ReplyRetryEnded { reason });
            }
            match current {
                Ok(Some(Record::Grant(grant))) if is_dialable(&grant) => {
                    if utc_now_ms().is_some_and(|now| now >= grant.expires_at_ms) {
                        if expired.replace(grant.pairing_id) != Some(grant.pairing_id) {
                            tether_event(grant.pairing_id, TetherEvent::Expired);
                        }
                        // A clock that was wrong at startup may be corrected.
                        tokio::select! {
                            () = wait_for_shutdown(&mut shutdown) => return,
                            _ = changes.changed() => continue,
                            () = tokio::time::sleep(EXPIRY_RECHECK) => continue,
                        }
                    }
                    match Routes::parse(&grant.addresses) {
                        Ok(routes) => {
                            let mut current = dialer
                                .take()
                                .filter(|dialer| dialer.serves(&grant))
                                .unwrap_or_else(|| Dialer::new(grant.clone(), routes));
                            if let Err(error) = self
                                .retry_grant(
                                    &grant,
                                    &mut current,
                                    &mut sessions,
                                    &mut changes,
                                    &mut shutdown,
                                )
                                .await
                            {
                                tracing::debug!(%error, "tether peer session ended");
                            }
                            dialer = Some(current);
                            continue;
                        }
                        Err(error) => {
                            if state_failures.should_emit(FailureKind::LocalControl, Instant::now())
                            {
                                tracing::warn!(%error, "invalid tether routes");
                            }
                        }
                    }
                }
                Ok(Some(Record::Revocation(revoked))) if revoked.control.is_some() => {
                    match self
                        .deliver_withdrawal(&revoked, &mut repeated, &mut changes, &mut shutdown)
                        .await
                    {
                        Ok(()) => continue,
                        Err(error) => {
                            if state_failures.should_emit(FailureKind::Interrupted, Instant::now())
                            {
                                tracing::warn!(%error, "tether withdrawal delivery failed");
                            }
                        }
                    }
                }
                Ok(_) => {
                    tokio::select! {
                        () = wait_for_shutdown(&mut shutdown) => return,
                        _ = changes.changed() => continue,
                    }
                }
                Err(error) => {
                    if state_failures.should_emit(FailureKind::Internal, Instant::now()) {
                        tracing::warn!(%error, "failed to read or save the tether state");
                    }
                }
            }
            tokio::select! {
                () = wait_for_shutdown(&mut shutdown) => return,
                _ = changes.changed() => {},
                () = tokio::time::sleep(Duration::from_secs(1)) => {},
            }
        }
    }

    /// The saved record as the worker acts on it, once everything about it is
    /// saved in its final form.
    fn settled_record(&self, store: &mut Store) -> Result<Option<Record>> {
        store.flush_withdrawal().map_err(store_error)?;
        let withdrawal = |error| Error::execution(format!("tether withdrawal failed: {error}"));
        let now_ms = utc_now_ms();
        if let Some(now_ms) = now_ms {
            let pending = match store.read().map_err(store_error)? {
                Some(Record::Revocation(revoked))
                    if revoked.status == RevocationStatus::Pending =>
                {
                    Some(revoked.pairing_id)
                }
                _ => None,
            };
            let settled = settle_confirmation(store, now_ms);
            if let Some(pair) = pending {
                self.note_confirmation(store, pair);
            }
            settled.map_err(withdrawal)?;
        }
        self.audit_withdrawal();
        observed_record(store, now_ms.unwrap_or(i64::MAX)).map_err(withdrawal)
    }

    // Address replacement or shutdown cancels the pending delay and any
    // in-flight connection. Once healthy, the session itself watches for
    // withdrawal.
    async fn retry_grant(
        &self,
        grant: &GrantRecord,
        dialer: &mut Dialer,
        sessions: &mut Sessions,
        changes: &mut watch::Receiver<()>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<()> {
        let pair = grant.pairing_id;
        let mut failed_address: Option<String> = None;
        let expiry = wait_until_ms(grant.expires_at_ms);
        tokio::pin!(expiry);
        loop {
            let (address, delay, route) = dialer.next();
            if let (Some(address), Some(failure)) = (failed_address.take(), route.last_error) {
                self.diagnostics
                    .failed(pair, &address, failure, route.next_attempt_at);
            }
            self.diagnostics.dialing(pair, route);
            let result = tokio::select! {
                biased;
                () = wait_for_shutdown(shutdown) => return Ok(()),
                _ = changes.changed() => {
                    // The owner acted on this pairing, so the laptop may be
                    // reachable again: an approval may just have published it.
                    dialer.restart();
                    return Ok(());
                }
                () = &mut expiry => return Ok(()),
                result = async {
                    tokio::time::sleep(delay).await;
                    self.connect_grant(grant, &address).await
                } => result,
            };
            match result {
                Ok(Some(active)) => {
                    let started = Instant::now();
                    let generation = sessions.activate(active.session).map_err(session_error)?;
                    let session = sessions
                        .current_mut(generation)
                        .ok_or_else(|| Error::execution("active tether session disappeared"))?;
                    let mut announce =
                        self.diagnostics
                            .connected(pair, &address, session.observe());
                    let result = {
                        let serve = self.serve_session(
                            session,
                            active.control,
                            active.grant,
                            changes,
                            shutdown,
                        );
                        tokio::pin!(serve);
                        loop {
                            tokio::select! {
                                result = &mut serve => break result,
                                () = tokio::time::sleep_until(announce.unwrap_or_else(Instant::now)),
                                    if announce.is_some() =>
                                {
                                    self.diagnostics.announce(pair, &address);
                                    announce = None;
                                }
                            }
                        }
                    };
                    sessions.end(generation);
                    self.diagnostics.disconnected(pair, &address);
                    dialer.session_ended(started.elapsed());
                    return result;
                }
                // The pairing was withdrawn during the exchange. Keep backoff
                // in case the withdrawal could not be saved and the grant
                // remains.
                Ok(None) => {
                    dialer.outcome = AttemptOutcome::Failed(FailureKind::Interrupted);
                    self.changes.send_replace(());
                    return Ok(());
                }
                Err(error) => {
                    failed_address = Some(address);
                    dialer.outcome = AttemptOutcome::Failed(error.0);
                    // A peer withdrawal saved during the attempt replaces the
                    // grant even when its delivery exchange then failed.
                    if !self.grant_is_current(grant).await {
                        self.changes.send_replace(());
                        return Ok(());
                    }
                }
            }
        }
    }

    async fn grant_is_current(&self, grant: &GrantRecord) -> bool {
        if *self.withdrawn.borrow() == Some(grant.pairing_id) {
            return false;
        }
        matches!(
            dialable_grant(&*self.store.lock().await),
            Ok(Some(current)) if same_grant(&current, grant)
        )
    }

    async fn connect_grant(
        &self,
        grant: &GrantRecord,
        address: &str,
    ) -> std::result::Result<Option<ActiveSession>, AttemptFailure> {
        let identity = TransportIdentity::try_from(&grant.gateway_transport_identity)?;
        let trust = PeerTrust::new(
            grant.laptop_transport_ca.clone(),
            grant.laptop_transport_leaf_digest,
            Some("laptop.tether.invalid"),
        );

        let deadline = candidate_deadline(Instant::now());
        let attempt = async {
            let channel =
                dial(address, &trust, &identity, ChannelPurpose::Active, deadline).await?;
            let mut session = Session::open(channel, Side::Gateway, grant.commit_receipt)
                .await
                .map_err(AttemptFailure::protocol)?;
            let (mut control, frame) = first_control(&mut session)
                .await
                .map_err(AttemptFailure::protocol)?;
            let result = {
                let mut store = self.store.lock().await;
                let result = self
                    .process_peer_control(&mut store, grant, &frame)
                    .map_err(AttemptFailure::protocol)?;
                if let PeerControl::Published(published) = &result {
                    if *self.withdrawn.borrow() == Some(published.pairing_id) {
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
                    // End our side with the acknowledgement: the laptop drops
                    // the stream once it reads it, which can reset the stream
                    // before a later shutdown.
                    let _ = control.shutdown().await;
                    session.set_selected_address(address.to_owned());
                    Ok(Some(ActiveSession {
                        session,
                        control,
                        grant,
                    }))
                }
                PeerControl::Withdrawn(revoked) => {
                    self.finish_withdrawal(session, control, &revoked, &frame)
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

    fn process_peer_control(
        &self,
        store: &mut Store,
        expected: &GrantRecord,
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
                self.withdrawn.send_replace(Some(current.pairing_id));
                let result = withdraw_with_receipt(
                    store,
                    current.pairing_id,
                    current.generation,
                    frame.receipt,
                );
                self.note_withdrawal(store, &current, Side::Laptop);
                let revoked = result.map_err(|error| {
                    Error::execution(format!("tether withdrawal failed: {error}"))
                })?;
                self.audit_withdrawal();
                Ok(PeerControl::Withdrawn(revoked))
            }
            Operation::Published => {
                confirm_publication(store, frame)?;
                let published = dialable_grant(store)?.ok_or_else(|| {
                    Error::execution("tether grant disappeared during activation")
                })?;
                Ok(PeerControl::Published(published))
            }
            _ => Err(Error::transport(
                "expected a tether withdrawal or publication receipt",
            )),
        }
    }

    /// Deliver a saved gateway withdrawal to the laptop with backoff until
    /// the exchange finishes, the record changes, or the time for it is over.
    ///
    /// A withdrawal that the laptop has not confirmed is delivered until the
    /// withdrawn credential expires, because until then an offline laptop must
    /// learn about it. A laptop that confirmed but never received the final
    /// reply still waits for it, so the gateway repeats the reply for a limited
    /// time without reporting that as a failure. `repeated` survives the calls
    /// for the same withdrawal. The start is logged once for it, and its timer
    /// ends the retry however the clock is set.
    async fn deliver_withdrawal(
        &self,
        revoked: &RevocationRecord,
        repeated: &mut Option<RepeatedReply>,
        changes: &mut watch::Receiver<()>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<()> {
        let Some(control) = &revoked.control else {
            return Ok(());
        };
        let pair = revoked.pairing_id;
        let pending = revoked.status == RevocationStatus::Pending;
        let limit = if pending {
            None
        } else {
            let end = control.credential_expires_at_ms;
            let reply = match repeated {
                Some(reply) if reply.receipt == revoked.receipt => reply,
                _ => {
                    if utc_now_ms().is_none_or(|now| now < end) {
                        tether_event(pair, TetherEvent::ReplyRetryStarted { until_ms: end });
                    }
                    repeated.insert(RepeatedReply {
                        pair,
                        receipt: revoked.receipt,
                        since: Instant::now(),
                    })
                }
            };
            Some(reply.since + REPLY_RETRY)
        };
        // Whether the timer ended the wait and not the clock.
        let expiry = async {
            tokio::select! {
                () = wait_until_ms(control.credential_expires_at_ms) => false,
                () = tokio::time::sleep_until(limit.unwrap_or_else(Instant::now)),
                    if limit.is_some() => true,
            }
        };
        tokio::pin!(expiry);
        let (target, routes) = match DeliveryTarget::new(control) {
            Ok(target) => target,
            Err(error) => {
                tracing::warn!(%error, "tether withdrawal cannot be delivered");
                tokio::select! {
                    biased;
                    () = wait_for_shutdown(shutdown) => return Ok(()),
                    _ = changes.changed() => return Ok(()),
                    timer = &mut expiry => return self.end_delivery(revoked, timer, repeated).await,
                }
            }
        };
        let mut retry = Retry::new(routes);
        let mut outcome = AttemptOutcome::Disconnected;
        let mut failed_address: Option<String> = None;
        loop {
            let (address, delay) = retry.next(outcome);
            let route = retry.snapshot();
            if pending {
                if let (Some(address), Some(failure)) = (failed_address.take(), route.last_error) {
                    self.diagnostics
                        .failed(pair, &address, failure, route.next_attempt_at);
                }
                self.diagnostics.dialing(pair, route);
            }
            let result = tokio::select! {
                biased;
                () = wait_for_shutdown(shutdown) => return Ok(()),
                _ = changes.changed() => return Ok(()),
                timer = &mut expiry => return self.end_delivery(revoked, timer, repeated).await,
                result = async {
                    tokio::time::sleep(delay).await;
                    self.deliver_to(revoked, control, &target, &address).await
                } => result,
            };
            match result {
                Ok(()) => {
                    if repeated.take().is_some() {
                        let reason = "delivered";
                        tether_event(pair, TetherEvent::ReplyRetryEnded { reason });
                    }
                    return Ok(());
                }
                Err(error) => {
                    // The laptop's receipt may be saved before a later step
                    // of the exchange fails. Continue from the saved state.
                    if !still_delivering(&*self.store.lock().await, revoked) {
                        return Ok(());
                    }
                    failed_address = Some(address);
                    outcome = AttemptOutcome::Failed(error.0);
                }
            }
        }
    }

    /// Give up a delivery whose time is over. `timer` says that this process
    /// repeated the final reply for as long as it may.
    async fn end_delivery(
        &self,
        revoked: &RevocationRecord,
        timer: bool,
        repeated: &mut Option<RepeatedReply>,
    ) -> Result<()> {
        let mut store = self.store.lock().await;
        if !still_delivering(&store, revoked) {
            return Ok(());
        }
        let pair = revoked.pairing_id;
        let failed = |error| {
            Error::execution(format!(
                "failed to stop tether withdrawal delivery: {error}"
            ))
        };
        if revoked.status == RevocationStatus::Pending {
            abandon_delivery(&mut store, pair).map_err(failed)?;
            tether_event(pair, TetherEvent::DeliveryAbandoned);
            return Ok(());
        }
        // The clock may have been corrected since the wait began. The caller
        // then starts another wait for the end that is left.
        let now_ms = utc_now_ms().unwrap_or(i64::MAX);
        if let Some(end) = end_reply_retry(&mut store, pair, now_ms, timer).map_err(failed)? {
            *repeated = None;
            let reason = match end {
                ReplyRetryEnd::CredentialExpired => "credential_expired",
                ReplyRetryEnd::TimeLimit => "time_limit",
            };
            tether_event(pair, TetherEvent::ReplyRetryEnded { reason });
        }
        Ok(())
    }

    async fn deliver_to(
        &self,
        revoked: &RevocationRecord,
        control: &RevocationControl,
        target: &DeliveryTarget,
        address: &str,
    ) -> std::result::Result<(), AttemptFailure> {
        let deadline = candidate_deadline(Instant::now());
        let attempt = async {
            let channel = dial(
                address,
                &target.trust,
                &target.identity,
                ChannelPurpose::Active,
                deadline,
            )
            .await?;
            let mut session = Session::open(channel, Side::Gateway, control.commit_receipt)
                .await
                .map_err(AttemptFailure::protocol)?;
            let (stream, first) = first_control(&mut session)
                .await
                .map_err(AttemptFailure::protocol)?;
            if first.pair_id != Some(revoked.pairing_id)
                || first.enrollment_id != Some(revoked.enrollment_id)
                || !match first.operation {
                    Operation::Revoke => first.receipt.is_some_and(|id| id != [0; 32]),
                    Operation::Published => first.receipt == Some(control.commit_receipt),
                    _ => false,
                }
            {
                return Err(AttemptFailure(FailureKind::Protocol));
            }
            self.finish_withdrawal(session, stream, revoked, &first)
                .await
                .map_err(AttemptFailure::protocol)
        };
        tokio::time::timeout_at(deadline, attempt)
            .await
            .map_err(|_| AttemptFailure(FailureKind::Timeout))?
    }

    async fn finish_withdrawal(
        &self,
        mut session: Session,
        mut stream: ClientStream,
        revoked: &RevocationRecord,
        first: &Frame,
    ) -> Result<()> {
        let response = revoked.frame(
            if first.operation == Operation::Revoke && first.receipt == Some(revoked.receipt) {
                Operation::RevokeAcknowledged
            } else {
                Operation::Revoke
            },
        );
        write_frame(&mut stream, &response).await?;
        stream.shutdown().await.map_err(frame_io)?;
        drop(stream);

        // Save the laptop's proof of delivery before answering it.
        let rejected = |error| Error::execution(format!("tether receipt rejected: {error}"));
        let (mut stream, proof) = first_control(&mut session).await?;
        let confirmed = {
            let mut store = self.store.lock().await;
            let result = record_confirmation(&mut store, &proof);
            if revoked.status == RevocationStatus::Pending {
                self.note_confirmation(&store, revoked.pairing_id);
            }
            let confirmed = result.map_err(rejected)?;
            self.audit_withdrawal();
            confirmed
        };
        write_frame(&mut stream, &confirmed.frame(Operation::RevokeAcknowledged)).await?;
        stream.shutdown().await.map_err(frame_io)?;
        // The laptop waits until it reads this reply. Keep the control identity
        // to repeat it on the next contact unless it is known to have arrived.
        // The candidate deadline bounds the wait.
        session.delivered().await.map_err(session_error)?;
        confirm(&mut *self.store.lock().await, &proof).map_err(rejected)?;
        session.shutdown().await;
        Ok(())
    }

    async fn serve_session(
        &self,
        session: &mut Session,
        control: ClientStream,
        grant: GrantRecord,
        changes: &mut watch::Receiver<()>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<()> {
        // All tasks in this set belong to this session's activated generation.
        // Reap completed clients throughout the session and join the set
        // before starting another generation.
        let grant = Arc::new(grant);
        let evidence = Arc::new(EvidenceCheck::new(self.state.clone(), grant.clone()));
        let mut clients = JoinSet::new();
        let client_failures = Arc::new(std::sync::Mutex::new(FailureLog::default()));
        let handshakes = Arc::new(PendingHandshakes::default());
        let mut control_open = true;
        // The publication on the first control stream is already answered.
        let monitor = self.serve_peer_control(&grant, control, true);
        let expiry = wait_until_ms(grant.expires_at_ms);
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
                    let current = dialable_grant(&*self.store.lock().await);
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
                        monitor.set(self.serve_peer_control(&grant, stream, false));
                        control_open = true;
                        continue;
                    }
                    let store_guard = self.store.lock().await;
                    let current = match dialable_grant(&store_guard) {
                        Ok(Some(current))
                            if same_grant(&current, &grant)
                                && matches!(current.phase, Phase::Published | Phase::Active)
                                && *self.withdrawn.borrow() != Some(grant.pairing_id) => current,
                        Ok(_) => break Ok(()),
                        // Refuse this client only. A withdrawal ends the
                        // session without reading the state again.
                        Err(error) => {
                            let due = client_failures
                                .lock()
                                .unwrap()
                                .should_emit(FailureKind::Internal, Instant::now());
                            if due {
                                tracing::warn!(%error, "tether client refused");
                            }
                            continue;
                        }
                    };
                    let (handshake, dropped) = handshakes.admit(session.free_client_slots());
                    if dropped
                        && client_failures
                            .lock()
                            .unwrap()
                            .should_emit(FailureKind::ResourceExhausted, Instant::now())
                    {
                        tracing::warn!(
                            "tether dropped the oldest client without a finished TLS handshake: fewer than {RESERVED_CLIENT_SLOTS} client slots were free"
                        );
                    }
                    let state = self.state.clone();
                    let grant = if current.generation == grant.generation {
                        grant.clone()
                    } else {
                        Arc::new(current)
                    };
                    let connection = state.gateway_connections.track();
                    let mut withdrawn = self.withdrawn.subscribe();
                    let evidence = evidence.clone();
                    let client_failures = client_failures.clone();
                    clients.spawn(async move {
                        let _connection = connection;
                        let pair = grant.pairing_id;
                        let admission = withdrawn.clone();
                        tokio::select! {
                            biased;
                            _ = withdrawn.wait_for(|revoked| *revoked == Some(pair)) => {}
                            result = serve_client(
                                stream,
                                state,
                                grant,
                                admission,
                                evidence,
                                &client_failures,
                                handshake,
                            ) => {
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

    /// Serve one control stream from the laptop. Each stream carries a single
    /// request, and the laptop ends its side before it reads the response.
    async fn serve_peer_control(
        &self,
        grant: &GrantRecord,
        mut stream: ClientStream,
        answered: bool,
    ) -> Result<ControlEnd> {
        if !answered && let Some(frame) = read_frame(&mut stream).await? {
            let result = self.process_peer_control(&mut *self.store.lock().await, grant, &frame)?;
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
        // The laptop drops the stream once it reads the response. Neither its
        // reset nor a repeated end of our side is a failure.
        let _ = stream.shutdown().await;
        match read_frame(&mut stream).await {
            Ok(Some(_)) => Err(Error::transport(
                "tether control stream carried a second request",
            )),
            Ok(None) | Err(_) => Ok(ControlEnd::Closed),
        }
    }
}

/// The retained transport identity and laptop trust for withdrawal delivery.
struct DeliveryTarget {
    identity: TransportIdentity,
    trust: PeerTrust,
}

impl DeliveryTarget {
    fn new(control: &RevocationControl) -> Result<(Self, Routes)> {
        let RevocationEndpoint::Dial(addresses) = &control.endpoint else {
            return Err(Error::config("invalid gateway withdrawal destination"));
        };
        let identity = TransportIdentity::try_from(&control.identity).map_err(|error| {
            Error::config(format!("invalid gateway transport identity: {error}"))
        })?;
        let trust = PeerTrust::new(
            control.peer_ca.as_slice(),
            control.peer_leaf_digest,
            Some("laptop.tether.invalid"),
        );
        Ok((Self { identity, trust }, Routes::parse(addresses)?))
    }
}

/// Whether `store` still holds the withdrawal `revoked` in the same step, with
/// its exchange with the laptop unfinished.
fn still_delivering(store: &Store, revoked: &RevocationRecord) -> bool {
    matches!(
        observed_record(store, utc_now_ms().unwrap_or(i64::MAX)),
        Ok(Some(Record::Revocation(current)))
            if current.control.is_some()
                && current.receipt == revoked.receipt
                && current.status == revoked.status
    )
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

enum PeerControl {
    Published(GrantRecord),
    Withdrawn(RevocationRecord),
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

enum ControlEnd {
    Closed,
    Revoked,
}

fn session_error(error: openshell_tether::session::SessionError) -> Error {
    Error::transport(format!("tether session failed: {error}"))
}

/// Read one control record. `None` means the peer closed the stream cleanly.
async fn read_frame(stream: &mut ClientStream) -> Result<Option<Frame>> {
    openshell_tether::wire::read_frame(stream)
        .await
        .map_err(|error| Error::transport(format!("failed to read tether frame: {error}")))
}

async fn write_frame(stream: &mut ClientStream, frame: &Frame) -> Result<()> {
    openshell_tether::wire::write_frame(stream, frame)
        .await
        .map_err(|error| Error::transport(format!("failed to send tether frame: {error}")))
}

fn frame_io(error: std::io::Error) -> Error {
    Error::transport(format!("tether control I/O failed: {error}"))
}

#[cfg(test)]
mod tests;
