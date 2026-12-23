// SPDX-License-Identifier: Apache-2.0

//! Initial laptop enrollment and crash-safe publication resume.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use miette::{IntoDiagnostic, Result, WrapErr, miette};
use openshell_bootstrap::{
    ClientMaterial, ProfileReservation, StagedProfile, get_gateway_metadata, load_client_material,
    reserve_client_profile, stage_reserved_client_profile, sync_client_profile,
};
use openshell_crypto::pki::{
    KeyPair, certificate_der_from_pem, certificate_expiry_ms, certificate_matches_key,
    verify_dedicated_client_certificate,
};
use openshell_tether::control::{
    Control, ControlError, ControlRequest, revocable_record, revoke_stopped,
};
use openshell_tether::diagnostics::{utc_now_ms, wait_until_ms};
use openshell_tether::enrollment::{
    EnrollmentError, GrantPayload, Invitation, LocalEnrollment, check_fresh_invite, claim, invite,
    read_reply,
};
use openshell_tether::state::{
    EnrollmentRecord, ListenerStateRecord, Record, StoredTransportIdentity,
};
use openshell_tether::store::Store;
use openshell_tether::transport::{
    CANDIDATE_BUDGET, Channel, ChannelPurpose, PeerTrust, TransportIdentity, accept,
};
use openshell_tether::wire::{Frame, Operation, PairId, Phase, RevocationStatus};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::candidates::{Candidates, client_hello};
use super::listener::owner_reply;
use super::staging::{self, StagedKey};
use super::status::{ListenerDiagnostics, fingerprint};

/// Budget for one claim or resume exchange, from accepting its connection.
const EXCHANGE_BUDGET: Duration = Duration::from_mins(1);

/// A fresh enrollment requested by the laptop user.
#[derive(Debug, Clone)]
pub struct FreshInvite {
    pub state_dir: PathBuf,
    pub name: String,
    pub listen_address: String,
    pub allow_wildcard: bool,
    pub local_address: String,
    pub invitation_path: PathBuf,
}

/// Whether to start a new enrollment or resume the saved user transaction.
#[derive(Debug, Clone)]
pub enum InviteMode {
    Fresh(FreshInvite),
    Resume { state_dir: PathBuf },
}

/// Run initial enrollment or resume the one record owned by this state
/// directory, and answer its owner meanwhile.
///
/// An accepted revoke ends the attempt. The enrollment runs only between owner
/// requests, and it never waits between publishing the profile and saving the
/// pairing. A revoke is therefore accepted either before both or after both.
/// The ports, the profile name and the directory are free when the owner gets
/// the reply.
pub async fn enroll_laptop(store: Store, mode: InviteMode) -> Result<ListenerStateRecord> {
    // Dropped in reverse order, so the socket goes before the lock does.
    let store = Mutex::new(store);
    let mut owner = Control::bind(&locked(&store)).into_diagnostic()?;
    let (reply, response) = {
        let mut enrollment = Box::pin(enroll(&store, mode));
        loop {
            tokio::select! {
                biased;
                request = owner.next() => {
                    if let Some(ended) = answer_owner(&store, request) {
                        break ended;
                    }
                }
                result = &mut enrollment => return result,
            }
        }
    };
    let pending = matches!(
        locked(&store).read(),
        Ok(Some(Record::Revocation(revoked))) if revoked.status == RevocationStatus::Pending
    );
    let replies = owner.close();
    drop(store);
    let _ = reply.send(response);
    replies.sent().await;
    Err(if pending {
        miette!(
            "the owner revoked this tether enrollment; run openshell tether listen with the same state directory until the gateway confirms it"
        )
    } else {
        miette!("the owner revoked this tether enrollment")
    })
}

/// Lock the store for one step. No step keeps the lock while it waits.
fn locked(store: &Mutex<Store>) -> MutexGuard<'_, Store> {
    store
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Answer one owner request during enrollment. Returns the outstanding reply
/// if the request ended the attempt.
fn answer_owner(
    store: &Mutex<Store>,
    request: std::result::Result<ControlRequest, ControlError>,
) -> Option<(oneshot::Sender<Frame>, Frame)> {
    let ControlRequest { frame, peer, reply } = match request {
        Ok(request) => request,
        Err(error) => {
            tracing::debug!(%error, "tether owner control request failed");
            return None;
        }
    };
    let mut store = locked(store);
    let mut ended = false;
    let result = match frame.operation {
        _ if !peer.is_owner() => Err(miette!("tether control requires the laptop owner")),
        Operation::StatusRequest => store
            .read()
            .into_diagnostic()
            .map(|record| ListenerDiagnostics::default().response(&frame, record.as_ref())),
        Operation::Revoke => {
            revocable_record(&store, &frame)
                .into_diagnostic()
                .and_then(|_| staging::discard_key(&store))
                .and_then(|()| {
                    let result = revoke_stopped(&mut store, frame.clone()).into_diagnostic();
                    // A decision that could not be saved still ends the attempt.
                    ended =
                        result.is_ok() || matches!(store.read(), Ok(Some(Record::Revocation(_))));
                    result
                })
        }
        _ => Err(miette!(
            "tether enrollment is still waiting for the gateway; only status and revoke are available"
        )),
    };
    let response = owner_reply(frame, result);
    if ended {
        return Some((reply, response));
    }
    let _ = reply.send(response);
    None
}

async fn enroll(store: &Mutex<Store>, mode: InviteMode) -> Result<ListenerStateRecord> {
    match mode {
        InviteMode::Fresh(input) => fresh_enrollment(store, input).await,
        InviteMode::Resume { state_dir } => resume_enrollment(store, state_dir).await,
    }
}

async fn fresh_enrollment(store: &Mutex<Store>, input: FreshInvite) -> Result<ListenerStateRecord> {
    let listen_address = parse_network_address(&input.listen_address, input.allow_wildcard)?;
    let local_address = parse_local_address(&input.local_address, listen_address.port())?;
    let now = utc_now_ms().ok_or_else(|| miette!("system time is invalid"))?;
    check_fresh_invite(&locked(store), now).map_err(|error| miette!("{error}"))?;
    let network_listener = TcpListener::bind(listen_address)
        .await
        .into_diagnostic()
        .wrap_err("failed to reserve the tether network listener")?;
    let _local_listener = TcpListener::bind(local_address)
        .await
        .into_diagnostic()
        .wrap_err("failed to reserve the local client listener")?;

    let reservation = reserve_client_profile(&input.name)
        .wrap_err("failed to reserve the gateway profile name")?;
    let user_key = openshell_crypto::pki::generate_keypair()
        .into_diagnostic()
        .wrap_err("failed to generate the dedicated user key")?;
    let signing_request = openshell_crypto::pki::create_request(&user_key)
        .into_diagnostic()
        .wrap_err("failed to create the tether signing request")?;
    let user_key_digest = openshell_crypto::sha256(&user_key.public_key_der())
        .into_diagnostic()
        .wrap_err("failed to fingerprint the dedicated user key")?;
    // The saved invitation accounts for the new key, so the key of the
    // enrollment it replaces makes room first and the new one follows it.
    let (invitation, commitment_unknown) = {
        let mut store = locked(store);
        let replaced = store.generation().into_diagnostic()?;
        let commitment_unknown = matches!(
            store.read().into_diagnostic()?,
            Some(Record::Enrollment(enrollment))
                if enrollment.commitment_unknown() && now < enrollment.credential_expires_at_ms
        );
        staging::retire(&store)?;
        let invitation = invite(&mut store, &input.invitation_path, user_key_digest);
        if matches!(store.generation(), Ok(current) if current == replaced) {
            // Nothing was replaced, and the enrollment may still be resumable.
            staging::restore(&staging::key_path(&input.state_dir))?;
        }
        (invitation, commitment_unknown)
    };
    let invitation =
        invitation.map_err(|error| miette!("failed to create the tether invitation: {error}"))?;
    staging::discard_retired(&input.state_dir)?;
    let mut staged_key = StagedKey::write(&input.state_dir, &user_key).inspect_err(|_| {
        let _ = std::fs::remove_file(&input.invitation_path);
    })?;
    let key_path = staged_key.path().to_path_buf();
    if commitment_unknown {
        eprintln!(
            "The gateway may have committed the enrollment that this invitation replaces. Ask its owner to run openshell tether revoke on the gateway host before approving this invitation."
        );
    }
    eprintln!(
        "Tether invitation written to {} and expires at {}.",
        input.invitation_path.display(),
        jiff::Timestamp::from_millisecond(invitation.record.expires_at_ms).into_diagnostic()?
    );
    eprintln!(
        "Laptop SHA-256 fingerprint: {}\nRead this fingerprint to the gateway owner. Approve only if tether approve shows the same value.",
        fingerprint(&invitation.record.laptop_transport_leaf_digest)
    );
    let local = || LocalEnrollment {
        profile_name: input.name.clone(),
        client_key_reference: key_path.display().to_string(),
        listen_address: input.listen_address.clone(),
        allow_wildcard: input.allow_wildcard,
        local_address: input.local_address.clone(),
        signing_request: signing_request.clone(),
        laptop_transport_identity: StoredTransportIdentity::from(&invitation.transport),
    };
    let claimed = accept_claim(store, &network_listener, &invitation, local).await;
    // A saved enrollment refers to the key, and resume needs it. Saving can
    // fail after the claim is already installed, so only an invitation that
    // is still unclaimed releases the key.
    if claimed.is_ok() || !matches!(locked(store).read(), Ok(Some(Record::Invitation(_)))) {
        staged_key.keep();
    }
    let (mut enrollment, mut channel, deadline) = claimed?;
    let acknowledgement = Frame {
        version: 1,
        operation: Operation::ClaimAccepted,
        pair_id: Some(enrollment.pairing_id),
        enrollment_id: Some(enrollment.invitation_id),
        generation: None,
        receipt: Some(enrollment.gateway_transport_leaf_digest),
        status: None,
        data: None,
        failure: None,
        message: None,
    };
    write_frame(&mut channel, &acknowledgement, deadline).await?;
    drop(channel);

    let context = ResumeContext {
        store,
        input: &input,
        enrollment: &mut enrollment,
        transport: invitation.transport,
        user_key,
        signing_request,
        key_path,
        reservation: Some(reservation),
        profile: None,
        staged: None,
    };
    serve_resume(context, network_listener).await
}

async fn resume_enrollment(
    store: &Mutex<Store>,
    state_dir: PathBuf,
) -> Result<ListenerStateRecord> {
    let record = locked(store)
        .read()
        .map_err(|error| miette!("invalid tether state: {error}"))?;
    let Some(record) = record else {
        return Err(miette!(
            "no tether enrollment exists; start enrollment without --resume"
        ));
    };
    // An interrupted save may have left the record without a durable directory
    // entry. The gateway must not rely on it before that is finished.
    locked(store)
        .sync()
        .into_diagnostic()
        .wrap_err("failed to save the tether enrollment")?;
    let mut enrollment = match record {
        Record::Enrollment(enrollment) => enrollment,
        Record::ListenerState(saved) => {
            staging::reconcile_published(&state_dir, &saved, |warning| eprintln!("{warning}"))?;
            return Ok(saved);
        }
        Record::Invitation(_) => {
            return Err(miette!(
                "no gateway claimed the saved tether invitation; start a fresh enrollment without --resume"
            ));
        }
        Record::Revocation(revoked) if revoked.status == RevocationStatus::Pending => {
            return Err(miette!(
                "the tether pairing was withdrawn; run openshell tether listen with the same state directory until the gateway confirms it"
            ));
        }
        Record::Revocation(_) => {
            return Err(miette!(
                "the tether pairing was withdrawn; start a fresh enrollment without --resume"
            ));
        }
        Record::Grant(_) => {
            return Err(miette!(
                "this directory holds the state of a gateway; tether invite needs a laptop pairing directory"
            ));
        }
    };
    if utc_now_ms().unwrap_or(0) >= enrollment.recovery_expires_at_ms() {
        return Err(recovery_ended(&enrollment));
    }

    let listen_address =
        parse_network_address(&enrollment.listen_address, enrollment.allow_wildcard)?;
    let local_address = parse_local_address(&enrollment.local_address, listen_address.port())?;
    let network_listener = TcpListener::bind(listen_address)
        .await
        .into_diagnostic()
        .wrap_err("failed to reserve the tether network listener")?;
    let _local_listener = TcpListener::bind(local_address)
        .await
        .into_diagnostic()
        .wrap_err("failed to reserve the local client listener")?;

    let published = get_gateway_metadata(&enrollment.profile_name).is_some();
    let (user_key, profile) = if published {
        let material = load_client_material(&enrollment.profile_name)?;
        let key = KeyPair::from_pem(&material.client_key_pem)
            .into_diagnostic()
            .wrap_err("failed to load the published dedicated user key")?;
        verify_profile(&enrollment, local_address.port(), &material)?;
        (key, Some(material))
    } else {
        staging::restore(Path::new(&enrollment.client_key_reference))?;
        let key_pem = std::fs::read_to_string(&enrollment.client_key_reference)
            .into_diagnostic()
            .wrap_err("the protected staging key is missing; revoke this enrollment and start a fresh one")?;
        let key = KeyPair::from_pem(&key_pem)
            .into_diagnostic()
            .wrap_err("failed to load the protected staging key")?;
        (key, None)
    };
    let reservation = (!published)
        .then(|| reserve_client_profile(&enrollment.profile_name))
        .transpose()
        .wrap_err("failed to reserve the gateway profile name")?;
    let input = FreshInvite {
        state_dir,
        name: enrollment.profile_name.clone(),
        listen_address: enrollment.listen_address.clone(),
        allow_wildcard: enrollment.allow_wildcard,
        local_address: enrollment.local_address.clone(),
        invitation_path: PathBuf::new(),
    };

    if utc_now_ms().is_none_or(|now| now >= enrollment.expires_at_ms) {
        eprintln!(
            "The invitation expired, but the gateway may have committed this enrollment. Ask its owner to run openshell tether approve again with the same invitation. If that reports an expired invitation, stop this command and start a fresh enrollment."
        );
    }
    let saved_transport = TransportIdentity::try_from(&enrollment.laptop_transport_identity)
        .into_diagnostic()
        .wrap_err("invalid saved laptop transport identity")?;
    let saved_signing_request = enrollment.signing_request.clone();
    let saved_key_path = PathBuf::from(&enrollment.client_key_reference);
    let context = ResumeContext {
        store,
        input: &input,
        enrollment: &mut enrollment,
        transport: saved_transport,
        user_key,
        signing_request: saved_signing_request,
        key_path: saved_key_path,
        reservation,
        profile,
        staged: None,
    };
    serve_resume(context, network_listener).await
}

/// Why `enrollment` can no longer be finished, and what to do instead.
fn recovery_ended(enrollment: &EnrollmentRecord) -> miette::Report {
    if enrollment.possibly_committed() {
        miette!(
            "the tether credential expired before publication; start a fresh enrollment with openshell tether invite"
        )
    } else {
        miette!(
            "the tether invitation expired before gateway commitment; start a fresh enrollment with openshell tether invite"
        )
    }
}

/// Wait until `deadline_ms` by the wall clock or by a timer started now,
/// whichever is first. A suspended laptop stops only the timer.
async fn wait_for_expiry(deadline_ms: i64) {
    let remaining = deadline_ms.saturating_sub(utc_now_ms().unwrap_or(deadline_ms));
    let timer = Duration::from_millis(u64::try_from(remaining).unwrap_or(0));
    tokio::select! {
        () = tokio::time::sleep(timer) => {}
        () = wait_until_ms(deadline_ms) => {}
    }
}

struct ResumeContext<'a> {
    store: &'a Mutex<Store>,
    input: &'a FreshInvite,
    enrollment: &'a mut EnrollmentRecord,
    transport: TransportIdentity,
    user_key: KeyPair,
    signing_request: Vec<u8>,
    key_path: PathBuf,
    reservation: Option<ProfileReservation>,
    profile: Option<ClientMaterial>,
    staged: Option<StagedProfile>,
}

/// Read the claim frame from one unauthenticated candidate.
async fn claim_candidate(
    socket: TcpStream,
    transport: &TransportIdentity,
) -> Result<(Channel, Frame, Instant)> {
    let deadline = Instant::now() + EXCHANGE_BUDGET;
    client_hello(&socket)
        .await
        .map_err(|failure| miette!("tether claim candidate failed: {failure}"))?;
    let mut channel = accept(socket, None, transport, ChannelPurpose::Claim, deadline)
        .await
        .map_err(|error| miette!("tether claim handshake failed: {error}"))?;
    let request = read_frame(&mut channel, deadline).await?;
    Ok((channel, request, deadline))
}

/// Accept claims until one matches the saved invitation or it expires.
///
/// Returns the saved claimed enrollment with the channel and deadline of
/// the claim that created it.
async fn accept_claim(
    store: &Mutex<Store>,
    listener: &TcpListener,
    invitation: &Invitation,
    local: impl Fn() -> LocalEnrollment,
) -> Result<(EnrollmentRecord, Channel, Instant)> {
    let remaining = invitation
        .record
        .expires_at_ms
        .saturating_sub(utc_now_ms().ok_or_else(|| miette!("system time is invalid"))?);
    let expiry = Instant::now() + Duration::from_millis(u64::try_from(remaining).unwrap_or(0));
    let mut candidates = Candidates::new(listener, |socket| {
        claim_candidate(socket, &invitation.transport)
    });
    loop {
        let candidate = tokio::time::timeout_at(expiry, candidates.next())
            .await
            .map_err(|_| miette!("the tether invitation expired before a gateway claimed it"))?
            .into_diagnostic()?;
        let (channel, request, deadline) = match candidate {
            Ok(candidate) => candidate,
            Err(error) => {
                tracing::debug!(%error, "tether claim candidate rejected");
                continue;
            }
        };
        let now = utc_now_ms().ok_or_else(|| miette!("system time is invalid"))?;
        let claimed = claim(&mut locked(store), &request, now, local());
        match claimed {
            Ok(enrollment) => return Ok((enrollment, channel, deadline)),
            Err(error @ (EnrollmentError::Protocol | EnrollmentError::InvalidSecret)) => {
                tracing::debug!(%error, "tether claim candidate rejected");
            }
            Err(error) => return Err(miette!("tether claim was rejected: {error}")),
        }
    }
}

/// Authenticate one network candidate as the claiming gateway.
async fn resume_candidate(
    socket: TcpStream,
    trust: &PeerTrust,
    transport: &TransportIdentity,
) -> Result<(Channel, Instant)> {
    let deadline = Instant::now() + EXCHANGE_BUDGET;
    client_hello(&socket)
        .await
        .map_err(|failure| miette!("tether resume candidate failed: {failure}"))?;
    let channel = accept(
        socket,
        Some(trust),
        transport,
        ChannelPurpose::Resume,
        deadline,
    )
    .await
    .map_err(|error| miette!("tether resume handshake failed: {error}"))?;
    Ok((channel, deadline))
}

async fn serve_resume(
    mut context: ResumeContext<'_>,
    listener: TcpListener,
) -> Result<ListenerStateRecord> {
    let gateway_trust = PeerTrust::new(
        context.enrollment.gateway_transport_ca.clone(),
        context.enrollment.gateway_transport_leaf_digest,
        None,
    );
    let (mut channel, deadline) = {
        let transport = &context.transport;
        let expiry = wait_for_expiry(context.enrollment.recovery_expires_at_ms());
        tokio::pin!(expiry);
        let mut candidates = Candidates::new(&listener, |socket| {
            resume_candidate(socket, &gateway_trust, transport)
        });
        loop {
            let candidate = tokio::select! {
                // Expiry comes first, so a flood of rejected candidates
                // cannot hold it off.
                biased;
                () = &mut expiry => return Err(recovery_ended(context.enrollment)),
                candidate = candidates.next() => candidate.into_diagnostic()?,
            };
            match candidate {
                Ok(verified) => break verified,
                Err(error) => tracing::debug!(%error, "tether resume candidate rejected"),
            }
        }
    };
    let request = certificate_request_frame(context.enrollment, &context.signing_request);
    write_frame(&mut channel, &request, deadline).await?;
    let response = read_frame(&mut channel, deadline).await?;
    validate_envelope(
        &response,
        context.enrollment.pairing_id,
        context.enrollment.invitation_id,
    )?;

    match response.operation {
        Operation::Grant => {
            // The gateway offers its grant only while it has not committed.
            if utc_now_ms().is_none_or(|now| now >= context.enrollment.expires_at_ms) {
                return Err(miette!(
                    "the gateway never committed this enrollment and its invitation expired; start a fresh enrollment with openshell tether invite"
                ));
            }
            let grant = decode_grant(&response)?;
            verify_grant(&grant, &context.user_key)?;
            apply_grant(context.enrollment, &response, &grant)?;
            // Saved before the gateway learns that the laptop is prepared, so
            // a lost commitment can be recovered until the credential expires.
            commit_enrollment(context.store, context.enrollment.clone())?;
            let profile_port = local_port(&context.input.local_address)?;
            stage_profile(&mut context, profile_port)?;
            let prepared = receipt_frame(
                Operation::Prepared,
                context.enrollment,
                context.enrollment.commit_receipt,
            );
            write_frame(&mut channel, &prepared, deadline).await?;
            let committed = read_frame(&mut channel, deadline).await?;
            validate_envelope(
                &committed,
                context.enrollment.pairing_id,
                context.enrollment.invitation_id,
            )?;
            if committed.operation != Operation::Committed
                || committed.receipt != Some(context.enrollment.commit_receipt)
            {
                return Err(miette!("tether gateway commitment is invalid"));
            }
        }
        Operation::Committed => {
            if response.receipt != Some(context.enrollment.commit_receipt)
                && context.enrollment.commit_receipt != [0; 32]
            {
                return Err(miette!(
                    "tether commit receipt does not match the enrollment"
                ));
            }
            if context.enrollment.commit_receipt == [0; 32] {
                return Err(miette!(
                    "the gateway committed before returning tether grant material"
                ));
            }
        }
        _ => return Err(miette!("unexpected tether enrollment response")),
    }

    context.enrollment.publication_phase = Phase::Committed;
    commit_enrollment(context.store, context.enrollment.clone())?;
    if context.profile.is_none() && context.staged.is_none() {
        let profile_port = local_port(&context.input.local_address)?;
        stage_profile(&mut context, profile_port)?;
    }
    let listener_state = publish_and_confirm(&mut context, &mut channel).await?;
    Ok(listener_state)
}

async fn publish_and_confirm(
    context: &mut ResumeContext<'_>,
    channel: &mut Channel,
) -> Result<ListenerStateRecord> {
    let local_port_value = local_port(&context.input.local_address)?;
    if let Some(staged) = context.staged.take() {
        let published = staged
            .publish()
            .wrap_err("failed to publish the tether gateway profile")?;
        let material = load_client_material(&published.name)?;
        verify_profile(context.enrollment, local_port_value, &material)?;
        context.profile = Some(material);
    } else if let Some(profile) = context.profile.as_ref() {
        verify_profile(context.enrollment, local_port_value, profile)?;
        sync_client_profile(&context.enrollment.profile_name)
            .wrap_err("failed to save the tether gateway profile")?;
    }
    // The published profile holds the key now. The listener state may be handed
    // to another account, so it is saved only once the staged copy is gone.
    staging::remove(&context.key_path)?;
    let listener_state = save_pairing(context.store, context.enrollment)?;

    let mut published = receipt_frame(
        Operation::Published,
        context.enrollment,
        listener_state.publication_receipt,
    );
    published.data = Some(context.enrollment.issued_leaf.clone());
    let deadline = Instant::now() + CANDIDATE_BUDGET;
    let confirmation = async {
        write_frame(channel, &published, deadline).await?;
        let acknowledgement = read_frame(channel, deadline).await?;
        validate_envelope(
            &acknowledgement,
            listener_state.pairing_id,
            context.enrollment.invitation_id,
        )?;
        if acknowledgement.operation != Operation::PublicationAcknowledged
            || acknowledgement.receipt != Some(listener_state.publication_receipt)
        {
            return Err(miette!("tether publication acknowledgement is invalid"));
        }
        Ok(())
    };
    if confirmation.await.is_err() {
        eprintln!(
            "Gateway confirmation pending. The listener will reconcile publication on reconnect."
        );
    }
    Ok(listener_state)
}

fn stage_profile(context: &mut ResumeContext<'_>, local_port: u16) -> Result<()> {
    if let Some(material) = context.profile.as_ref() {
        verify_profile(context.enrollment, local_port, material)?;
        return Ok(());
    }
    let material = material_from_enrollment(context)?;
    let reservation = context
        .reservation
        .take()
        .ok_or_else(|| miette!("the gateway profile name was not reserved"))?;
    let staged = stage_reserved_client_profile(reservation, local_port, &material)?;
    context.staged = Some(staged);
    Ok(())
}

fn material_from_enrollment(context: &ResumeContext<'_>) -> Result<ClientMaterial> {
    let mut client_cert_pem = der_to_pem("CERTIFICATE", &context.enrollment.issued_leaf);
    client_cert_pem.push_str(&der_to_pem(
        "CERTIFICATE",
        &context.enrollment.public_client_issuer,
    ));
    Ok(ClientMaterial {
        server_ca_pem: der_to_pem("CERTIFICATE", &context.enrollment.server_ca),
        client_cert_pem,
        client_key_pem: context
            .user_key
            .serialize_pem()
            .into_diagnostic()
            .wrap_err("failed to encode the dedicated user key")?,
    })
}

fn listener_state(enrollment: &EnrollmentRecord) -> ListenerStateRecord {
    ListenerStateRecord {
        pairing_id: enrollment.pairing_id,
        generation: 1,
        gateway_transport_ca: enrollment.gateway_transport_ca.clone(),
        gateway_transport_leaf_digest: enrollment.gateway_transport_leaf_digest,
        laptop_transport_identity: enrollment.laptop_transport_identity.clone(),
        listen_address: enrollment.listen_address.clone(),
        allow_wildcard: enrollment.allow_wildcard,
        local_address: enrollment.local_address.clone(),
        publication_receipt: enrollment.commit_receipt,
        enrollment_id: enrollment.invitation_id,
        published_leaf: enrollment.issued_leaf.clone(),
    }
}

fn certificate_request_frame(enrollment: &EnrollmentRecord, signing_request: &[u8]) -> Frame {
    Frame {
        version: 1,
        operation: Operation::CertificateRequest,
        pair_id: Some(enrollment.pairing_id),
        enrollment_id: Some(enrollment.invitation_id),
        generation: None,
        receipt: None,
        status: None,
        data: Some(signing_request.to_vec()),
        failure: None,
        message: None,
    }
}

fn receipt_frame(operation: Operation, enrollment: &EnrollmentRecord, receipt: [u8; 32]) -> Frame {
    Frame {
        version: 1,
        operation,
        pair_id: Some(enrollment.pairing_id),
        enrollment_id: Some(enrollment.invitation_id),
        generation: None,
        receipt: Some(receipt),
        status: None,
        data: None,
        failure: None,
        message: None,
    }
}

fn decode_grant(frame: &Frame) -> Result<GrantPayload> {
    let data = frame
        .data
        .as_deref()
        .ok_or_else(|| miette!("tether grant has no certificate material"))?;
    serde_json::from_slice(data)
        .into_diagnostic()
        .wrap_err("failed to decode the tether grant")
}

fn verify_grant(grant: &GrantPayload, user_key: &KeyPair) -> Result<()> {
    let issuer_der = BASE64
        .decode(grant.public_client_issuer.as_bytes())
        .into_diagnostic()?;
    let leaf_der = BASE64
        .decode(grant.issued_leaf.as_bytes())
        .into_diagnostic()?;
    let server_ca = BASE64
        .decode(grant.server_ca.as_bytes())
        .into_diagnostic()?;
    if issuer_der.is_empty() || leaf_der.is_empty() || server_ca.is_empty() {
        return Err(miette!("tether grant contains empty certificate material"));
    }
    // Certificates store whole seconds.
    if certificate_expiry_ms(&leaf_der) != Some(grant.expires_at_ms.div_euclid(1000) * 1000) {
        return Err(miette!(
            "tether grant expiry does not match its client certificate"
        ));
    }
    verify_dedicated_client_certificate(&leaf_der, &issuer_der, user_key, &grant.subject)
        .into_diagnostic()
        .wrap_err("tether grant certificate does not match the approved client identity")
}

fn apply_grant(
    enrollment: &mut EnrollmentRecord,
    frame: &Frame,
    grant: &GrantPayload,
) -> Result<()> {
    enrollment.public_client_issuer = BASE64
        .decode(grant.public_client_issuer.as_bytes())
        .into_diagnostic()?;
    enrollment.issued_leaf = BASE64
        .decode(grant.issued_leaf.as_bytes())
        .into_diagnostic()?;
    enrollment.server_ca = BASE64
        .decode(grant.server_ca.as_bytes())
        .into_diagnostic()?;
    enrollment.issued_leaf_digest = openshell_crypto::sha256(&enrollment.issued_leaf)
        .into_diagnostic()
        .wrap_err("failed to fingerprint the tether client certificate")?;
    enrollment.subject.clone_from(&grant.subject);
    enrollment.credential_expires_at_ms = grant.expires_at_ms;
    enrollment.commit_receipt = frame
        .receipt
        .ok_or_else(|| miette!("tether grant has no commit receipt"))?;
    enrollment.publication_phase = Phase::Issued;
    Ok(())
}

fn verify_profile(
    enrollment: &EnrollmentRecord,
    local_port: u16,
    material: &ClientMaterial,
) -> Result<()> {
    let metadata = get_gateway_metadata(&enrollment.profile_name)
        .ok_or_else(|| miette!("published tether profile is missing"))?;
    if metadata.gateway_endpoint != format!("https://127.0.0.1:{local_port}")
        || metadata.auth_mode.as_deref() != Some("mtls")
    {
        return Err(miette!(
            "published tether profile metadata does not match enrollment"
        ));
    }
    let certificate_der = pem_certificate(&material.client_cert_pem)?;
    let ca_der = pem_certificate(&material.server_ca_pem)?;
    if certificate_der != enrollment.issued_leaf || ca_der != enrollment.server_ca {
        return Err(miette!(
            "published tether credentials do not match enrollment"
        ));
    }
    let key = KeyPair::from_pem(&material.client_key_pem)
        .into_diagnostic()
        .wrap_err("failed to load the published tether user key")?;
    if !certificate_matches_key(&certificate_der, &key)
        .into_diagnostic()
        .wrap_err("invalid published tether client certificate")?
    {
        return Err(miette!(
            "published tether key does not match its certificate"
        ));
    }
    Ok(())
}

fn pem_certificate(pem: &str) -> Result<Vec<u8>> {
    certificate_der_from_pem(pem)
        .into_diagnostic()
        .wrap_err("invalid gateway profile certificate PEM")
}

/// Save the published enrollment as the pairing that the listener serves.
fn save_pairing(
    store: &Mutex<Store>,
    enrollment: &EnrollmentRecord,
) -> Result<ListenerStateRecord> {
    let mut store = locked(store);
    let expected = store
        .generation()
        .map_err(|error| miette!("invalid tether state: {error}"))?;
    let mut listener_state = listener_state(enrollment);
    listener_state.generation = expected.map_or(1, |generation| generation + 1);
    store
        .commit(expected, &Record::ListenerState(listener_state.clone()))
        .map_err(|error| miette!("failed to persist the tether listener state: {error}"))?;
    Ok(listener_state)
}

fn commit_enrollment(store: &Mutex<Store>, enrollment: EnrollmentRecord) -> Result<()> {
    let mut store = locked(store);
    let expected = store
        .generation()
        .map_err(|error| miette!("invalid tether state: {error}"))?;
    store
        .commit(expected, &Record::Enrollment(enrollment))
        .map_err(|error| miette!("failed to persist tether enrollment: {error}"))?;
    Ok(())
}

fn validate_envelope(frame: &Frame, pair_id: PairId, enrollment_id: [u8; 32]) -> Result<()> {
    if frame.version != 1
        || frame.pair_id != Some(pair_id)
        || frame.enrollment_id != Some(enrollment_id)
    {
        return Err(miette!(
            "tether peer response belongs to another enrollment"
        ));
    }
    Ok(())
}

pub(super) fn parse_network_address(value: &str, allow_wildcard: bool) -> Result<SocketAddr> {
    let address: SocketAddr = value
        .parse()
        .into_diagnostic()
        .wrap_err("tether listen address must be an explicit IP and nonzero port")?;
    if address.port() == 0 {
        return Err(miette!("tether listen port must not be zero"));
    }
    if address.ip().is_unspecified() && !allow_wildcard {
        return Err(miette!(
            "a wildcard tether listen address requires --allow-wildcard"
        ));
    }
    Ok(address)
}

pub(super) fn parse_local_address(value: &str, network_port: u16) -> Result<SocketAddr> {
    let address: SocketAddr = value
        .parse()
        .into_diagnostic()
        .wrap_err("tether local address must be an explicit IP and nonzero port")?;
    if address.ip() != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        || address.port() == 0
        || address.port() == network_port
    {
        return Err(miette!(
            "local tether endpoint must use distinct nonzero ports on 127.0.0.1"
        ));
    }
    Ok(address)
}

fn local_port(value: &str) -> Result<u16> {
    parse_local_address(value, 0).map(|address| address.port())
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    use std::fmt::Write;

    let encoded = BASE64.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        pem.push('\n');
    }
    let _ = writeln!(pem, "-----END {label}-----");
    pem
}

async fn read_frame(channel: &mut Channel, deadline: Instant) -> Result<Frame> {
    read_reply(channel, deadline)
        .await
        .map_err(|error| match error {
            EnrollmentError::Io(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                miette!("tether peer closed the channel")
            }
            error => miette!("failed to read a tether frame: {error}"),
        })
}

async fn write_frame(channel: &mut Channel, frame: &Frame, deadline: Instant) -> Result<()> {
    tokio::time::timeout_at(
        deadline,
        openshell_tether::wire::write_frame(channel, frame),
    )
    .await
    .map_err(|_| miette!("tether peer did not accept a frame in time"))?
    .map_err(|error| miette!("failed to send a tether frame: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::net::connect_tcp_nodelay_best_effort;
    use openshell_tether::state::InvitationRecord;
    use openshell_tether::transport::{TransportError, dial};
    use openshell_tether::wire::Side;
    use std::os::unix::fs::PermissionsExt;
    use temp_env::async_with_vars;
    use tokio::task::JoinHandle;

    fn owner_tempdir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    /// Two distinct free loopback ports.
    async fn free_ports() -> (u16, u16) {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        (
            first.local_addr().unwrap().port(),
            second.local_addr().unwrap().port(),
        )
    }

    /// Dial the laptop until its listener is bound or the deadline passes.
    async fn dial_until(
        address: &str,
        trust: &PeerTrust,
        gateway: &TransportIdentity,
        purpose: ChannelPurpose,
        deadline: Instant,
    ) -> Channel {
        loop {
            match dial(address, trust, gateway, purpose, deadline).await {
                Ok(channel) => return channel,
                Err(TransportError::Connect) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("tether dial failed: {error}"),
            }
        }
    }

    async fn start_fresh(
        state_dir: &Path,
        invitation_path: PathBuf,
    ) -> JoinHandle<Result<ListenerStateRecord>> {
        let (listen_port, local_port) = free_ports().await;
        start_fresh_on(state_dir, invitation_path, listen_port, local_port)
    }

    fn start_fresh_on(
        state_dir: &Path,
        invitation_path: PathBuf,
        listen_port: u16,
        local_port: u16,
    ) -> JoinHandle<Result<ListenerStateRecord>> {
        let input = FreshInvite {
            state_dir: state_dir.to_path_buf(),
            name: "tether-recovery-demo".into(),
            listen_address: format!("127.0.0.1:{listen_port}"),
            allow_wildcard: false,
            local_address: format!("127.0.0.1:{local_port}"),
            invitation_path,
        };
        let store = Store::open(state_dir).unwrap();
        tokio::spawn(async move { enroll_laptop(store, InviteMode::Fresh(input)).await })
    }

    /// Save a claimed enrollment the gateway never committed.
    fn save_claimed_enrollment(state_dir: &Path, expires_at_ms: i64) -> PairId {
        let laptop = TransportIdentity::generate(Side::Laptop).unwrap();
        let pairing_id = PairId([4; 16]);
        let invitation = Record::Invitation(InvitationRecord {
            invitation_id: [1; 32],
            expires_at_ms,
            secret_digest: [2; 32],
            laptop_transport_ca: laptop.ca_der().to_vec(),
            laptop_transport_leaf_digest: laptop.leaf_digest(),
            user_key_digest: [3; 32],
        });
        let enrollment = Record::Enrollment(EnrollmentRecord {
            invitation_id: [1; 32],
            pairing_id,
            expires_at_ms,
            gateway_transport_leaf_digest: [5; 32],
            gateway_transport_ca: vec![6],
            laptop_transport_identity: StoredTransportIdentity::from(&laptop),
            profile_name: "tether-recovery-demo".into(),
            client_key_reference: staging::key_path(state_dir).display().to_string(),
            listen_address: "127.0.0.1:1".into(),
            allow_wildcard: false,
            local_address: "127.0.0.1:2".into(),
            signing_request: vec![7],
            issuance_receipt: [8; 32],
            public_client_issuer: Vec::new(),
            issued_leaf: Vec::new(),
            issued_leaf_digest: [0; 32],
            server_ca: Vec::new(),
            subject: String::new(),
            publication_phase: Phase::Claimed,
            credential_expires_at_ms: 0,
            commit_receipt: [0; 32],
        });
        let mut store = Store::open(state_dir).unwrap();
        store.commit(None, &invitation).unwrap();
        store.commit(Some(1), &enrollment).unwrap();
        pairing_id
    }

    fn saved_record(state_dir: &Path) -> Option<Record> {
        Store::open(state_dir).unwrap().read().unwrap()
    }

    fn frame(
        operation: Operation,
        pair_id: Option<PairId>,
        enrollment_id: Option<[u8; 32]>,
        receipt: Option<[u8; 32]>,
        data: Option<Vec<u8>>,
    ) -> Frame {
        Frame {
            version: 1,
            operation,
            pair_id,
            enrollment_id,
            generation: None,
            receipt,
            status: None,
            data,
            failure: None,
            message: None,
        }
    }

    fn invitation_values(path: &Path) -> ([u8; 32], [u8; 32], Vec<u8>, [u8; 32]) {
        let contents = std::fs::read_to_string(path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&contents).unwrap();
        let decode = |field: &str| {
            BASE64
                .decode(value[field].as_str().unwrap().as_bytes())
                .unwrap()
        };
        (
            decode("invitation_id").try_into().unwrap(),
            decode("secret").try_into().unwrap(),
            decode("laptop_transport_ca"),
            decode("laptop_transport_leaf_digest").try_into().unwrap(),
        )
    }

    async fn wait_for_file(path: &Path) {
        for _ in 0..1_000 {
            if path.exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("tether invitation was not exported");
    }

    #[test]
    fn tether_bind_addresses_are_constrained() {
        assert!(parse_network_address("192.0.2.10:18443", false).is_ok());
        assert!(parse_network_address("example.test:18443", false).is_err());
        assert!(parse_network_address("192.0.2.10:0", false).is_err());
        assert!(parse_network_address("0.0.0.0:18443", false).is_err());
        assert!(parse_network_address("0.0.0.0:18443", true).is_ok());
        assert!(parse_local_address("127.0.0.1:17671", 18443).is_ok());
        assert!(parse_local_address("127.0.0.1:18443", 18443).is_err());
        assert!(parse_local_address("0.0.0.0:17671", 18443).is_err());
        assert!(parse_local_address("127.0.0.1:0", 18443).is_err());
    }

    #[tokio::test]
    async fn tether_resume_publication() {
        let user = owner_tempdir();
        let system = owner_tempdir();
        let state = owner_tempdir();
        let expired = owner_tempdir();
        let precommit = owner_tempdir();

        Box::pin(async_with_vars(
            [
                ("XDG_CONFIG_HOME", Some(user.path())),
                ("OPENSHELL_SYSTEM_GATEWAY_DIR", Some(system.path())),
            ],
            async move {
                let (listen_port, local_port) = free_ports().await;
                let listen_address = format!("127.0.0.1:{listen_port}");
                let local_address = format!("127.0.0.1:{local_port}");
                let invitation_path = state.path().join("invitation.json");
                let input = FreshInvite {
                    state_dir: state.path().to_path_buf(),
                    name: "tether-resume-demo".into(),
                    listen_address: listen_address.clone(),
                    allow_wildcard: false,
                    local_address: local_address.clone(),
                    invitation_path: invitation_path.clone(),
                };
                let store = Store::open(state.path()).unwrap();
                let enrollment_task = {
                    let store = store;
                    let input = input.clone();
                    tokio::spawn(
                        async move { enroll_laptop(store, InviteMode::Fresh(input)).await },
                    )
                };
                wait_for_file(&invitation_path).await;
                let (invitation_id, secret, laptop_ca, laptop_digest) =
                    invitation_values(&invitation_path);
                let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
                let pairing_id = PairId([9; 16]);
                let laptop_trust = PeerTrust::new(
                    laptop_ca.clone(),
                    laptop_digest,
                    Some("laptop.tether.invalid"),
                );
                let deadline = Instant::now() + Duration::from_mins(1);

                // Stray connections stay pending while the real claim proceeds.
                let idle = connect_tcp_nodelay_best_effort(listen_address.as_str())
                    .await
                    .unwrap();
                let silent = dial(
                    &listen_address,
                    &laptop_trust,
                    &gateway,
                    ChannelPurpose::Claim,
                    deadline,
                )
                .await
                .unwrap();
                let mut forged = dial(
                    &listen_address,
                    &laptop_trust,
                    &gateway,
                    ChannelPurpose::Claim,
                    deadline,
                )
                .await
                .unwrap();
                let forged_payload = openshell_tether::enrollment::ClaimPayload {
                    secret: BASE64.encode([0xa5; 32]),
                    gateway_transport_ca: BASE64.encode(gateway.ca_der()),
                    gateway_transport_leaf_digest: BASE64.encode(gateway.leaf_digest()),
                };
                let forged_claim = frame(
                    Operation::Claim,
                    Some(PairId([8; 16])),
                    Some(invitation_id),
                    Some(gateway.leaf_digest()),
                    Some(serde_json::to_vec(&forged_payload).unwrap()),
                );
                write_frame(&mut forged, &forged_claim, deadline)
                    .await
                    .unwrap();
                assert!(read_frame(&mut forged, deadline).await.is_err());
                assert!(!enrollment_task.is_finished());

                let mut claim_channel = dial(
                    &listen_address,
                    &laptop_trust,
                    &gateway,
                    ChannelPurpose::Claim,
                    deadline,
                )
                .await
                .unwrap();
                let claim_payload = openshell_tether::enrollment::ClaimPayload {
                    secret: BASE64.encode(secret),
                    gateway_transport_ca: BASE64.encode(gateway.ca_der()),
                    gateway_transport_leaf_digest: BASE64.encode(gateway.leaf_digest()),
                };
                let claim = frame(
                    Operation::Claim,
                    Some(pairing_id),
                    Some(invitation_id),
                    Some(gateway.leaf_digest()),
                    Some(serde_json::to_vec(&claim_payload).unwrap()),
                );
                write_frame(&mut claim_channel, &claim, deadline)
                    .await
                    .unwrap();
                let accepted = read_frame(&mut claim_channel, deadline).await.unwrap();
                let pair_id = accepted.pair_id.unwrap();
                assert_eq!(accepted.operation, Operation::ClaimAccepted);
                assert_eq!(pair_id, pairing_id);
                drop((claim_channel, silent, idle));

                let mut resume_channel = dial(
                    &listen_address,
                    &laptop_trust,
                    &gateway,
                    ChannelPurpose::Resume,
                    deadline,
                )
                .await
                .unwrap();
                let certificate_request = read_frame(&mut resume_channel, deadline).await.unwrap();
                let signing_request = certificate_request.data.clone().unwrap();
                let verified_key = openshell_crypto::pki::verify_request(&signing_request).unwrap();
                let expires_at_ms = utc_now_ms().unwrap() + 86_400_000;
                let chain =
                    openshell_crypto::pki::issue_client(&verified_key, "alice", expires_at_ms)
                        .unwrap();
                let commit_receipt = openshell_crypto::sha256(&chain.leaf_der).unwrap();
                let grant_payload = GrantPayload {
                    public_client_issuer: BASE64.encode(&chain.issuer_der),
                    issued_leaf: BASE64.encode(&chain.leaf_der),
                    server_ca: BASE64.encode(&laptop_ca),
                    subject: "alice".into(),
                    expires_at_ms,
                };
                let grant = frame(
                    Operation::Grant,
                    Some(pair_id),
                    Some(invitation_id),
                    Some(commit_receipt),
                    Some(serde_json::to_vec(&grant_payload).unwrap()),
                );

                // Interrupt after grant persistence and staging, before prepare.
                write_frame(&mut resume_channel, &grant, deadline)
                    .await
                    .unwrap();
                drop(resume_channel);
                assert!(enrollment_task.await.unwrap().is_err());
                let store = Store::open(state.path()).unwrap();
                let Some(Record::Enrollment(issued)) = store.read().unwrap() else {
                    panic!("issued enrollment missing");
                };
                assert_eq!(issued.publication_phase, Phase::Issued);
                assert_eq!(issued.commit_receipt, commit_receipt);
                assert!(get_gateway_metadata(&input.name).is_none());
                drop(store);

                let store = Store::open(state.path()).unwrap();
                let resume_task = {
                    let store = store;
                    let state_dir = state.path().to_path_buf();
                    tokio::spawn(async move {
                        enroll_laptop(store, InviteMode::Resume { state_dir }).await
                    })
                };
                let mut committed_channel = dial_until(
                    &listen_address,
                    &laptop_trust,
                    &gateway,
                    ChannelPurpose::Resume,
                    deadline,
                )
                .await;
                let request = read_frame(&mut committed_channel, deadline).await.unwrap();
                assert_eq!(request.operation, Operation::CertificateRequest);
                let committed = frame(
                    Operation::Committed,
                    Some(pair_id),
                    Some(invitation_id),
                    Some(commit_receipt),
                    None,
                );
                write_frame(&mut committed_channel, &committed, deadline)
                    .await
                    .unwrap();
                let published = read_frame(&mut committed_channel, deadline).await.unwrap();
                assert_eq!(published.operation, Operation::Published);
                assert_eq!(published.receipt, Some(commit_receipt));
                assert_eq!(published.data.as_deref(), Some(chain.leaf_der.as_slice()));
                let acknowledgement = frame(
                    Operation::PublicationAcknowledged,
                    Some(pair_id),
                    Some(invitation_id),
                    Some(commit_receipt),
                    None,
                );
                write_frame(&mut committed_channel, &acknowledgement, deadline)
                    .await
                    .unwrap();
                let listener = resume_task.await.unwrap().unwrap();
                assert_eq!(listener.pairing_id, pair_id);
                assert_eq!(listener.publication_receipt, commit_receipt);
                assert!(!state.path().join("user-key.pem").exists());
                assert!(get_gateway_metadata(&input.name).is_some());
                // Simulate a crash after profile rename but before listener persistence.
                let mut gap_store = Store::open(expired.path()).unwrap();
                let gap_record = Record::Enrollment(EnrollmentRecord {
                    invitation_id,
                    pairing_id: pair_id,
                    expires_at_ms: 1,
                    gateway_transport_leaf_digest: gateway.leaf_digest(),
                    gateway_transport_ca: gateway.ca_der().to_vec(),
                    laptop_transport_identity: listener.laptop_transport_identity.clone(),
                    profile_name: input.name.clone(),
                    client_key_reference: staging::key_path(expired.path()).display().to_string(),
                    listen_address: listen_address.clone(),
                    allow_wildcard: false,
                    local_address: local_address.clone(),
                    signing_request,
                    issuance_receipt: [9; 32],
                    public_client_issuer: chain.issuer_der.clone(),
                    issued_leaf: chain.leaf_der.clone(),
                    issued_leaf_digest: openshell_crypto::sha256(&chain.leaf_der).unwrap(),
                    server_ca: laptop_ca.clone(),
                    subject: "alice".into(),
                    publication_phase: Phase::Committed,
                    credential_expires_at_ms: grant_payload.expires_at_ms,
                    commit_receipt,
                });
                let seed_invitation = Record::Invitation(InvitationRecord {
                    invitation_id,
                    expires_at_ms: 1,
                    secret_digest: [2; 32],
                    laptop_transport_ca: laptop_ca.clone(),
                    laptop_transport_leaf_digest: laptop_digest,
                    user_key_digest: [7; 32],
                });
                gap_store.commit(None, &seed_invitation).unwrap();
                gap_store.commit(Some(1), &gap_record).unwrap();
                drop(gap_store);
                let gap_store = Store::open(expired.path()).unwrap();
                let gap_task = {
                    let store = gap_store;
                    let state_dir = expired.path().to_path_buf();
                    tokio::spawn(async move {
                        enroll_laptop(store, InviteMode::Resume { state_dir }).await
                    })
                };
                let mut gap_channel = dial_until(
                    &listen_address,
                    &laptop_trust,
                    &gateway,
                    ChannelPurpose::Resume,
                    deadline,
                )
                .await;
                read_frame(&mut gap_channel, deadline).await.unwrap();
                write_frame(&mut gap_channel, &committed, deadline)
                    .await
                    .unwrap();
                let gap_published = read_frame(&mut gap_channel, deadline).await.unwrap();
                assert_eq!(gap_published.receipt, Some(commit_receipt));
                write_frame(&mut gap_channel, &acknowledgement, deadline)
                    .await
                    .unwrap();
                let gap_listener = gap_task.await.unwrap().unwrap();
                assert_eq!(gap_listener.publication_receipt, commit_receipt);
                // An expired pre-commit transaction remains actionable, not resumable.
                let mut refused_store = Store::open(precommit.path()).unwrap();
                let Record::Enrollment(mut refused_record) = gap_record.clone() else {
                    unreachable!()
                };
                refused_record.publication_phase = Phase::Claimed;
                refused_store.commit(None, &seed_invitation).unwrap();
                refused_store
                    .commit(Some(1), &Record::Enrollment(refused_record))
                    .unwrap();
                let result = enroll_laptop(
                    refused_store,
                    InviteMode::Resume {
                        state_dir: precommit.path().to_path_buf(),
                    },
                )
                .await;
                let Err(error) = result else {
                    panic!("expired pre-commit enrollment unexpectedly resumed")
                };
                assert!(error.to_string().contains("expired"));
                // A committed enrollment whose credential expired is refused
                // at once; the gateway never dials an expired grant.
                let credential_expired = owner_tempdir();
                let mut expired_store = Store::open(credential_expired.path()).unwrap();
                let Record::Enrollment(mut expired_record) = gap_record.clone() else {
                    unreachable!()
                };
                expired_record.credential_expires_at_ms = 1;
                expired_store.commit(None, &seed_invitation).unwrap();
                expired_store
                    .commit(Some(1), &Record::Enrollment(expired_record))
                    .unwrap();
                let result = tokio::time::timeout(
                    Duration::from_secs(2),
                    enroll_laptop(
                        expired_store,
                        InviteMode::Resume {
                            state_dir: credential_expired.path().to_path_buf(),
                        },
                    ),
                )
                .await
                .expect("expired committed enrollment waited for the gateway");
                let Err(error) = result else {
                    panic!("expired committed enrollment unexpectedly resumed")
                };
                assert!(
                    error
                        .to_string()
                        .contains("credential expired before publication"),
                    "{error}"
                );
            },
        ))
        .await;
    }

    #[tokio::test]
    async fn tether_staging_key_recovery() {
        let user = owner_tempdir();
        let system = owner_tempdir();
        let state = owner_tempdir();
        let expired = owner_tempdir();
        let claimed = owner_tempdir();
        let exports = owner_tempdir();

        Box::pin(async_with_vars(
            [
                ("XDG_CONFIG_HOME", Some(user.path())),
                ("OPENSHELL_SYSTEM_GATEWAY_DIR", Some(system.path())),
            ],
            async move {
                // Stopping before a claim removes the staging key.
                let key = staging::key_path(state.path());
                let first = exports.path().join("first.json");
                let task = start_fresh(state.path(), first.clone()).await;
                wait_for_file(&first).await;
                let abandoned = std::fs::read_to_string(&key).unwrap();
                task.abort();
                assert!(matches!(task.await, Err(error) if error.is_cancelled()));
                assert!(!key.exists());
                assert!(matches!(
                    saved_record(state.path()),
                    Some(Record::Invitation(_))
                ));

                // A fresh invitation replaces an unclaimed one and a key a
                // killed process left behind.
                std::fs::write(&key, &abandoned).unwrap();
                let second = exports.path().join("second.json");
                let task = start_fresh(state.path(), second.clone()).await;
                wait_for_file(&second).await;
                let replaced = std::fs::read_to_string(&key).unwrap();
                assert!(replaced.contains("PRIVATE KEY"));
                assert_ne!(replaced, abandoned);
                task.abort();
                let _ = task.await;
                assert!(!key.exists());

                // It also replaces an expired enrollment the gateway never
                // committed, with its staging key.
                save_claimed_enrollment(expired.path(), 1);
                let expired_key = staging::key_path(expired.path());
                std::fs::write(&expired_key, "stale").unwrap();
                let third = exports.path().join("third.json");
                let task = start_fresh(expired.path(), third.clone()).await;
                wait_for_file(&third).await;
                assert!(
                    std::fs::read_to_string(&expired_key)
                        .unwrap()
                        .contains("PRIVATE KEY")
                );
                task.abort();
                let _ = task.await;
                assert!(matches!(
                    saved_record(expired.path()),
                    Some(Record::Invitation(_))
                ));

                // A claim still in progress is kept until revoked.
                let pairing =
                    save_claimed_enrollment(claimed.path(), utc_now_ms().unwrap() + 600_000);
                let claimed_key = staging::key_path(claimed.path());
                std::fs::write(&claimed_key, "claimed").unwrap();
                let fourth = exports.path().join("fourth.json");
                let Err(error) = start_fresh(claimed.path(), fourth.clone())
                    .await
                    .await
                    .unwrap()
                else {
                    panic!("a fresh invitation replaced a claim in progress");
                };
                assert!(error.to_string().contains("revoke"), "{error}");
                assert_eq!(std::fs::read_to_string(&claimed_key).unwrap(), "claimed");
                assert!(!fourth.exists());

                staging::discard_revoked(claimed.path()).unwrap();
                assert!(!claimed_key.exists());
                let revoke = frame(Operation::Revoke, Some(pairing), None, None, None);
                let reply = openshell_tether::control::request(claimed.path(), revoke)
                    .await
                    .unwrap();
                assert_eq!(reply.operation, Operation::RevokeAcknowledged);
                let Some(Record::Revocation(revoked)) = saved_record(claimed.path()) else {
                    panic!("the unfinished enrollment was not discarded");
                };
                assert!(revoked.control.is_none());
                let fifth = exports.path().join("fifth.json");
                let task = start_fresh(claimed.path(), fifth.clone()).await;
                wait_for_file(&fifth).await;
                task.abort();
                let _ = task.await;
                assert!(!claimed_key.exists());
            },
        ))
        .await;
    }

    /// A laptop enrollment saved after the gateway issued its credential.
    struct IssuedEnrollment {
        state: tempfile::TempDir,
        record: EnrollmentRecord,
        gateway: TransportIdentity,
        laptop_trust: PeerTrust,
        key_pem: String,
    }

    impl IssuedEnrollment {
        /// Save an enrollment in `phase` for the profile `name`, with its
        /// staging key and an invitation that expires at `expires_at_ms`.
        async fn save(name: &str, phase: Phase, expires_at_ms: i64) -> Self {
            let state = owner_tempdir();
            let laptop = TransportIdentity::generate(Side::Laptop).unwrap();
            let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
            let key = openshell_crypto::pki::generate_keypair().unwrap();
            let signing_request = openshell_crypto::pki::create_request(&key).unwrap();
            let verified = openshell_crypto::pki::verify_request(&signing_request).unwrap();
            let credential_expires_at_ms = utc_now_ms().unwrap() + 86_400_000;
            let chain =
                openshell_crypto::pki::issue_client(&verified, "alice", credential_expires_at_ms)
                    .unwrap();
            let (listen_port, local_port) = free_ports().await;
            let key_path = staging::key_path(state.path());
            let key_pem = key.serialize_pem().unwrap();
            std::fs::write(&key_path, &key_pem).unwrap();
            let record = EnrollmentRecord {
                invitation_id: [1; 32],
                pairing_id: PairId([4; 16]),
                expires_at_ms,
                gateway_transport_leaf_digest: gateway.leaf_digest(),
                gateway_transport_ca: gateway.ca_der().to_vec(),
                laptop_transport_identity: StoredTransportIdentity::from(&laptop),
                profile_name: name.into(),
                client_key_reference: key_path.display().to_string(),
                listen_address: format!("127.0.0.1:{listen_port}"),
                allow_wildcard: false,
                local_address: format!("127.0.0.1:{local_port}"),
                signing_request,
                issuance_receipt: [8; 32],
                public_client_issuer: chain.issuer_der.clone(),
                issued_leaf: chain.leaf_der.clone(),
                issued_leaf_digest: openshell_crypto::sha256(&chain.leaf_der).unwrap(),
                server_ca: laptop.ca_der().to_vec(),
                subject: "alice".into(),
                publication_phase: phase,
                credential_expires_at_ms,
                commit_receipt: [9; 32],
            };
            let invitation = Record::Invitation(InvitationRecord {
                invitation_id: record.invitation_id,
                expires_at_ms,
                secret_digest: [2; 32],
                laptop_transport_ca: laptop.ca_der().to_vec(),
                laptop_transport_leaf_digest: laptop.leaf_digest(),
                user_key_digest: openshell_crypto::sha256(&key.public_key_der()).unwrap(),
            });
            let mut store = Store::open(state.path()).unwrap();
            store.commit(None, &invitation).unwrap();
            store
                .commit(Some(1), &Record::Enrollment(record.clone()))
                .unwrap();
            let laptop_trust = PeerTrust::new(
                laptop.ca_der(),
                laptop.leaf_digest(),
                Some("laptop.tether.invalid"),
            );
            Self {
                state,
                record,
                gateway,
                laptop_trust,
                key_pem,
            }
        }

        fn key_path(&self) -> PathBuf {
            staging::key_path(self.state.path())
        }

        fn resume(&self) -> JoinHandle<Result<ListenerStateRecord>> {
            let state_dir = self.state.path().to_path_buf();
            let store = Store::open(&state_dir).unwrap();
            tokio::spawn(
                async move { enroll_laptop(store, InviteMode::Resume { state_dir }).await },
            )
        }

        fn frame(&self, operation: Operation) -> Frame {
            frame(
                operation,
                Some(self.record.pairing_id),
                Some(self.record.invitation_id),
                Some(self.record.commit_receipt),
                None,
            )
        }

        fn revoke(&self) -> Frame {
            let pairing = Some(self.record.pairing_id);
            frame(Operation::Revoke, pairing, None, None, None)
        }

        /// Dial the resumed laptop as the gateway and read its first request.
        async fn dial(&self) -> (Channel, Instant) {
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut channel = dial_until(
                &self.record.listen_address,
                &self.laptop_trust,
                &self.gateway,
                ChannelPurpose::Resume,
                deadline,
            )
            .await;
            let request = read_frame(&mut channel, deadline).await.unwrap();
            assert_eq!(request.operation, Operation::CertificateRequest);
            (channel, deadline)
        }

        /// The grant that the gateway returns until it commits.
        fn grant(&self) -> Frame {
            let payload = GrantPayload {
                public_client_issuer: BASE64.encode(&self.record.public_client_issuer),
                issued_leaf: BASE64.encode(&self.record.issued_leaf),
                server_ca: BASE64.encode(&self.record.server_ca),
                subject: self.record.subject.clone(),
                expires_at_ms: self.record.credential_expires_at_ms,
            };
            Frame {
                data: Some(serde_json::to_vec(&payload).unwrap()),
                ..self.frame(Operation::Grant)
            }
        }

        /// Answer the resumed laptop with the saved commitment. Returns the
        /// published receipt, or an error if the laptop stops first.
        async fn commit(&self) -> Result<Frame> {
            let (mut channel, deadline) = self.dial().await;
            write_frame(&mut channel, &self.frame(Operation::Committed), deadline).await?;
            let published = read_frame(&mut channel, deadline).await?;
            write_frame(
                &mut channel,
                &self.frame(Operation::PublicationAcknowledged),
                deadline,
            )
            .await?;
            Ok(published)
        }
    }

    // The guard for the process environment stays on one thread.
    #[allow(clippy::future_not_send)]
    async fn with_profiles(test: impl Future<Output = ()>) {
        let user = owner_tempdir();
        let system = owner_tempdir();
        Box::pin(async_with_vars(
            [
                ("XDG_CONFIG_HOME", Some(user.path())),
                ("OPENSHELL_SYSTEM_GATEWAY_DIR", Some(system.path())),
            ],
            test,
        ))
        .await;
    }

    #[tokio::test]
    async fn tether_unrecognized_key_is_kept() {
        with_profiles(async {
            let exports = owner_tempdir();
            let state = owner_tempdir();
            let key = staging::key_path(state.path());
            std::fs::write(&key, "someone else's key").unwrap();
            let export = exports.path().join("first.json");
            let task = start_fresh(state.path(), export.clone()).await;
            let result = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("the invitation replaced a key it does not own")
                .unwrap();
            let Err(error) = result else {
                panic!("enrollment finished without a gateway");
            };
            assert!(error.to_string().contains("does not belong"), "{error}");
            assert_eq!(std::fs::read_to_string(&key).unwrap(), "someone else's key");
            assert!(!export.exists());
            assert!(saved_record(state.path()).is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn tether_invitation_needs_a_usable_control_socket() {
        with_profiles(async {
            // The listener could never bind its owner socket in a directory
            // whose path is this long, so nothing is worth enrolling there.
            let parent = owner_tempdir();
            let state = parent.path().join("t".repeat(110));
            let export = parent.path().join("invitation.json");
            let task = start_fresh(&state, export.clone()).await;
            let result = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("an invitation was issued for an unusable directory")
                .unwrap();
            let Err(error) = result else {
                panic!("enrollment finished without a gateway");
            };
            assert!(error.to_string().contains("too long"), "{error}");
            assert!(!export.exists());
            assert!(saved_record(&state).is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn tether_grant_expiry_must_match_its_certificate() {
        let enrollment =
            IssuedEnrollment::save("tether-expiry-demo", Phase::Issued, i64::MAX).await;
        let key = KeyPair::from_pem(&enrollment.key_pem).unwrap();
        let mut grant = decode_grant(&enrollment.grant()).unwrap();
        verify_grant(&grant, &key).unwrap();
        // The laptop waits for this time before it gives up a withdrawal.
        for expires_at_ms in [1, grant.expires_at_ms + 1_000, i64::MAX] {
            grant.expires_at_ms = expires_at_ms;
            assert!(verify_grant(&grant, &key).is_err(), "{expires_at_ms}");
        }
    }

    #[tokio::test]
    async fn tether_resume_names_the_next_step() {
        with_profiles(async {
            let state = owner_tempdir();
            let resume = || async {
                let store = Store::open(state.path()).unwrap();
                let state_dir = state.path().to_path_buf();
                enroll_laptop(store, InviteMode::Resume { state_dir })
                    .await
                    .err()
                    .expect("an enrollment without a claim was resumed")
                    .to_string()
            };

            // Nobody claimed the invitation, so only a fresh one helps.
            let exports = owner_tempdir();
            invite(
                &mut Store::open(state.path()).unwrap(),
                &exports.path().join("invitation.json"),
                [1; 32],
            )
            .unwrap();
            let error = resume().await;
            assert!(error.contains("without --resume"), "{error}");
            assert!(!error.contains("revoke"), "{error}");

            let enrollment =
                IssuedEnrollment::save("tether-revoked-demo", Phase::Committed, 1).await;
            for (confirmed, step) in [(false, "tether listen"), (true, "without --resume")] {
                let mut store = Store::open(enrollment.state.path()).unwrap();
                let generation = store.generation().unwrap().unwrap();
                let revoked = openshell_tether::revocation::withdraw(
                    &mut store,
                    enrollment.record.pairing_id,
                    generation,
                )
                .unwrap();
                if confirmed {
                    let receipt = revoked.frame(Operation::RevokeAcknowledged);
                    openshell_tether::revocation::confirm(&mut store, &receipt).unwrap();
                }
                drop(store);
                let Err(error) = enrollment.resume().await.unwrap() else {
                    panic!("a withdrawn enrollment was resumed");
                };
                assert!(error.to_string().contains(step), "{error}");
            }
        })
        .await;
    }

    async fn owner_request(state_dir: &Path, request: Frame) -> Frame {
        openshell_tether::control::request(state_dir, request)
            .await
            .unwrap()
    }

    async fn owner_status(state_dir: &Path) -> Frame {
        owner_request(
            state_dir,
            frame(Operation::StatusRequest, None, None, None, None),
        )
        .await
    }

    #[tokio::test]
    async fn tether_owner_discards_a_waiting_invitation() {
        with_profiles(async {
            let exports = owner_tempdir();
            let state = owner_tempdir();
            let export = exports.path().join("invitation.json");
            let (listen_port, local_port) = free_ports().await;
            let task = start_fresh_on(state.path(), export.clone(), listen_port, local_port);
            wait_for_file(&export).await;
            let (invitation_id, _, laptop_ca, laptop_digest) = invitation_values(&export);

            let inspection = owner_status(state.path()).await;
            assert_eq!(inspection.enrollment_id, Some(invitation_id));
            let status = inspection.status.unwrap();
            assert_eq!(status.state, Phase::Incomplete);
            assert_eq!(status.active_streams, Some(0));

            // Gateway commands and a revoke of something else change nothing.
            let revoke = frame(Operation::Revoke, None, None, None, None);
            for refused in [
                frame(Operation::Approve, None, None, None, None),
                frame(Operation::AddressUpdate, None, None, None, None),
                revoke.clone(),
                Frame {
                    enrollment_id: Some([0xee; 32]),
                    ..revoke.clone()
                },
                Frame {
                    pair_id: Some(PairId([0xee; 16])),
                    enrollment_id: Some(invitation_id),
                    ..revoke.clone()
                },
            ] {
                let reply = owner_request(state.path(), refused).await;
                assert_eq!(reply.operation, Operation::Error);
            }
            assert!(staging::key_path(state.path()).exists());
            assert!(!task.is_finished());

            let revoke = Frame {
                enrollment_id: Some(invitation_id),
                ..revoke
            };
            let reply = owner_request(state.path(), revoke).await;
            assert_eq!(reply.operation, Operation::RevokeAcknowledged);
            assert_eq!(
                reply.status.unwrap().revocation,
                RevocationStatus::Confirmed
            );

            // Everything is free as soon as the owner has the reply.
            assert!(saved_record(state.path()).is_none());
            assert!(!staging::key_path(state.path()).exists());
            for port in [listen_port, local_port] {
                TcpListener::bind(("127.0.0.1", port)).await.unwrap();
            }
            drop(reserve_client_profile("tether-recovery-demo").unwrap());
            let trust = PeerTrust::new(laptop_ca, laptop_digest, Some("laptop.tether.invalid"));
            let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
            let late = dial(
                &format!("127.0.0.1:{listen_port}"),
                &trust,
                &gateway,
                ChannelPurpose::Claim,
                Instant::now() + Duration::from_secs(5),
            )
            .await;
            assert!(matches!(late, Err(TransportError::Connect)));
            let Err(error) = task.await.unwrap() else {
                panic!("a revoked invitation finished");
            };
            assert!(error.to_string().contains("revoked"), "{error}");
        })
        .await;
    }

    #[tokio::test]
    async fn tether_owner_ends_a_waiting_enrollment() {
        with_profiles(async {
            for (name, phase, status, unknown) in [
                (
                    "tether-owner-claimed",
                    Phase::Claimed,
                    RevocationStatus::Confirmed,
                    false,
                ),
                (
                    "tether-owner-issued",
                    Phase::Issued,
                    RevocationStatus::Confirmed,
                    true,
                ),
                (
                    "tether-owner-committed",
                    Phase::Committed,
                    RevocationStatus::Pending,
                    false,
                ),
            ] {
                let expires_at_ms = utc_now_ms().unwrap() + 600_000;
                let enrollment = IssuedEnrollment::save(name, phase, expires_at_ms).await;
                let state_dir = enrollment.state.path();
                let resumed = enrollment.resume();
                // The laptop waits for the gateway's answer to its request.
                let (mut channel, deadline) = enrollment.dial().await;
                let inspection = owner_status(state_dir).await;
                assert_eq!(inspection.pair_id, Some(enrollment.record.pairing_id));
                assert_eq!(inspection.status.unwrap().active_streams, Some(0));

                let revoke = frame(
                    Operation::Revoke,
                    Some(enrollment.record.pairing_id),
                    None,
                    None,
                    None,
                );
                let reply = owner_request(state_dir, revoke).await;
                assert_eq!(reply.operation, Operation::RevokeAcknowledged);
                assert_eq!(reply.status.unwrap().revocation, status, "{name}");
                assert_eq!(reply.message.is_some(), unknown, "{name}");

                // The gateway's commitment comes too late to publish anything.
                let _ = write_frame(
                    &mut channel,
                    &enrollment.frame(Operation::Committed),
                    deadline,
                )
                .await;
                assert!(read_frame(&mut channel, deadline).await.is_err());
                let Err(error) = resumed.await.unwrap() else {
                    panic!("{name} finished after its owner revoked it");
                };
                assert!(error.to_string().contains("revoked"), "{error}");
                assert_eq!(
                    error.to_string().contains("tether listen"),
                    status == RevocationStatus::Pending,
                    "{error}"
                );
                assert!(get_gateway_metadata(name).is_none());
                assert!(!enrollment.key_path().exists());
                assert!(matches!(
                    saved_record(state_dir),
                    Some(Record::Revocation(saved)) if saved.status == status
                ));
            }
        })
        .await;
    }

    /// Revoke an issued enrollment before the gateway's commitment arrives.
    #[tokio::test]
    async fn tether_revoke_before_the_commitment_prevents_publication() {
        with_profiles(async {
            let name = "tether-revoke-first";
            let expires_at_ms = utc_now_ms().unwrap() + 600_000;
            let enrollment = IssuedEnrollment::save(name, Phase::Issued, expires_at_ms).await;
            let resumed = enrollment.resume();
            let (mut channel, deadline) = enrollment.dial().await;
            let reply = owner_request(enrollment.state.path(), enrollment.revoke()).await;
            assert_eq!(reply.operation, Operation::RevokeAcknowledged);

            // The laptop still has the connection, but nobody reads it.
            let committed = enrollment.frame(Operation::Committed);
            let _ = write_frame(&mut channel, &committed, deadline).await;
            assert!(read_frame(&mut channel, deadline).await.is_err());
            assert!(resumed.await.unwrap().is_err());
            assert!(get_gateway_metadata(name).is_none());
            let Some(Record::Revocation(saved)) = saved_record(enrollment.state.path()) else {
                panic!("the withdrawal is missing");
            };
            assert_eq!(saved.status, RevocationStatus::Confirmed);
            assert!(saved.commitment_unknown());
        })
        .await;
    }

    /// Revoke after the laptop published the pairing and before the gateway
    /// acknowledged that. The gateway holds the pairing, so it is owed the
    /// withdrawal.
    #[tokio::test]
    async fn tether_revoke_after_publication_is_owed_to_the_gateway() {
        with_profiles(async {
            let name = "tether-revoke-second";
            let expires_at_ms = utc_now_ms().unwrap() + 600_000;
            let enrollment = IssuedEnrollment::save(name, Phase::Issued, expires_at_ms).await;
            let resumed = enrollment.resume();
            let (mut channel, deadline) = enrollment.dial().await;
            let committed = enrollment.frame(Operation::Committed);
            write_frame(&mut channel, &committed, deadline)
                .await
                .unwrap();
            let published = read_frame(&mut channel, deadline).await.unwrap();
            assert_eq!(published.operation, Operation::Published);

            let reply = owner_request(enrollment.state.path(), enrollment.revoke()).await;
            assert_eq!(reply.operation, Operation::RevokeAcknowledged);
            assert_eq!(reply.status.unwrap().revocation, RevocationStatus::Pending);
            let Err(error) = resumed.await.unwrap() else {
                panic!("the enrollment finished after its owner revoked it");
            };
            assert!(error.to_string().contains("tether listen"), "{error}");
            assert!(get_gateway_metadata(name).is_some());
            let Some(Record::Revocation(saved)) = saved_record(enrollment.state.path()) else {
                panic!("the withdrawal is missing");
            };
            assert_eq!(saved.status, RevocationStatus::Pending);
            assert!(!saved.commitment_unknown());
        })
        .await;
    }

    #[tokio::test]
    async fn tether_claim_survives_failed_directory_sync() {
        if nix::unistd::Uid::effective().is_root() {
            // Directory permissions do not bind root, so the sync cannot fail.
            return;
        }
        with_profiles(async {
            let exports = owner_tempdir();
            let state = owner_tempdir();
            let export = exports.path().join("invitation.json");
            let (listen_port, local_port) = free_ports().await;
            let address = format!("127.0.0.1:{listen_port}");
            let task = start_fresh_on(state.path(), export.clone(), listen_port, local_port);
            wait_for_file(&export).await;
            let (invitation_id, secret, laptop_ca, laptop_digest) = invitation_values(&export);
            let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
            let trust = PeerTrust::new(laptop_ca, laptop_digest, Some("laptop.tether.invalid"));
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut channel = dial(&address, &trust, &gateway, ChannelPurpose::Claim, deadline)
                .await
                .unwrap();

            // Renaming into the directory still works, but it cannot be opened
            // for the sync that follows.
            let mode = |mode| {
                std::fs::set_permissions(state.path(), std::fs::Permissions::from_mode(mode))
                    .unwrap();
            };
            mode(0o300);
            let payload = openshell_tether::enrollment::ClaimPayload {
                secret: BASE64.encode(secret),
                gateway_transport_ca: BASE64.encode(gateway.ca_der()),
                gateway_transport_leaf_digest: BASE64.encode(gateway.leaf_digest()),
            };
            let claim = frame(
                Operation::Claim,
                Some(PairId([9; 16])),
                Some(invitation_id),
                Some(gateway.leaf_digest()),
                Some(serde_json::to_vec(&payload).unwrap()),
            );
            write_frame(&mut channel, &claim, deadline).await.unwrap();
            // A claim that may not survive a crash is not acknowledged.
            assert!(read_frame(&mut channel, deadline).await.is_err());
            assert!(task.await.unwrap().is_err());
            mode(0o700);

            let Some(Record::Enrollment(claimed)) = saved_record(state.path()) else {
                panic!("the claim was not installed");
            };
            assert_eq!(claimed.publication_phase, Phase::Claimed);
            assert!(Path::new(&claimed.client_key_reference).exists());

            // The same gateway can continue with the preserved key.
            let store = Store::open(state.path()).unwrap();
            let state_dir = state.path().to_path_buf();
            let resumed = tokio::spawn(async move {
                enroll_laptop(store, InviteMode::Resume { state_dir }).await
            });
            let mut channel =
                dial_until(&address, &trust, &gateway, ChannelPurpose::Resume, deadline).await;
            let request = read_frame(&mut channel, deadline).await.unwrap();
            assert_eq!(request.operation, Operation::CertificateRequest);
            assert_eq!(request.data, Some(claimed.signing_request));
            drop(channel);
            assert!(resumed.await.unwrap().is_err());
        })
        .await;
    }

    #[tokio::test]
    async fn tether_key_is_removed_before_handoff() {
        with_profiles(async {
            let enrollment =
                IssuedEnrollment::save("tether-handoff-demo", Phase::Committed, 1).await;

            // A key that cannot be removed keeps the pairing out of the
            // listener's hands, and the enrollment stays resumable.
            let resumed = enrollment.resume();
            let blocker = async {
                let (mut channel, deadline) = enrollment.dial().await;
                std::fs::remove_file(enrollment.key_path()).unwrap();
                std::fs::create_dir(enrollment.key_path()).unwrap();
                write_frame(
                    &mut channel,
                    &enrollment.frame(Operation::Committed),
                    deadline,
                )
                .await
                .unwrap();
                read_frame(&mut channel, deadline).await
            };
            assert!(blocker.await.is_err());
            let Err(error) = resumed.await.unwrap() else {
                panic!("the pairing was handed over with its key in place");
            };
            assert!(format!("{error:?}").contains("user-key.pem"), "{error:?}");
            assert!(matches!(
                saved_record(enrollment.state.path()),
                Some(Record::Enrollment(saved)) if saved.committed()
            ));

            std::fs::remove_dir(enrollment.key_path()).unwrap();
            std::fs::write(enrollment.key_path(), &enrollment.key_pem).unwrap();

            // The profile is already published, but its publication may have
            // been cut short. The staged key is the only other copy, so it
            // stays until the profile is known to survive a crash.
            if !nix::unistd::Uid::effective().is_root() {
                let gateways = std::env::var_os("XDG_CONFIG_HOME")
                    .map(|config| Path::new(&config).join("openshell/gateways"))
                    .unwrap();
                let mode = |mode| {
                    std::fs::set_permissions(&gateways, std::fs::Permissions::from_mode(mode))
                        .unwrap();
                };
                mode(0o300);
                let resumed = enrollment.resume();
                let committed = enrollment.commit().await;
                mode(0o700);
                assert!(committed.is_err());
                assert!(resumed.await.unwrap().is_err());
                assert!(enrollment.key_path().exists());
            }

            // The retry only has to remove the key and save the pairing.
            let resumed = enrollment.resume();
            enrollment.commit().await.unwrap();
            resumed.await.unwrap().unwrap();
            assert!(!enrollment.key_path().exists());
        })
        .await;
    }

    #[tokio::test]
    async fn tether_leftover_key_is_reconciled() {
        with_profiles(async {
            let enrollment =
                IssuedEnrollment::save("tether-leftover-demo", Phase::Committed, 1).await;
            let listener = ListenerStateRecord {
                generation: 3,
                ..listener_state(&enrollment.record)
            };
            Store::open(enrollment.state.path())
                .unwrap()
                .commit(Some(2), &Record::ListenerState(listener.clone()))
                .unwrap();

            // Revoking the pairing removes its key, which the withdrawal could
            // not account for later.
            staging::discard_revoked(enrollment.state.path()).unwrap();
            assert!(!enrollment.key_path().exists());
            std::fs::write(enrollment.key_path(), &enrollment.key_pem).unwrap();

            // A key left next to a published pairing is removed by both ways
            // to start the listener.
            let resumed = enrollment.resume().await.unwrap().unwrap();
            assert_eq!(resumed.pairing_id, listener.pairing_id);
            assert!(!enrollment.key_path().exists());
            for (contents, kept) in [
                (enrollment.key_pem.as_str(), false),
                ("someone else's key", true),
            ] {
                std::fs::write(enrollment.key_path(), contents).unwrap();
                let store = Store::open(enrollment.state.path()).unwrap();
                let listening = tokio::spawn(super::super::listener::run_listener(store));
                // The listener binds its local endpoint after the cleanup.
                let local = enrollment.record.local_address.as_str();
                let started = tokio::time::timeout(Duration::from_secs(10), async {
                    while connect_tcp_nodelay_best_effort(local).await.is_err() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await;
                assert!(started.is_ok(), "the listener did not start");
                listening.abort();
                let _ = listening.await;
                assert_eq!(enrollment.key_path().exists(), kept);
                let _ = std::fs::remove_file(enrollment.key_path());
            }
        })
        .await;
    }

    #[tokio::test]
    async fn tether_lost_commitment_recovers_after_invitation_expiry() {
        with_profiles(async {
            let expires_at_ms = utc_now_ms().unwrap() + 3_000;
            let enrollment =
                IssuedEnrollment::save("tether-lost-commit-demo", Phase::Issued, expires_at_ms)
                    .await;

            // The laptop prepares, and the gateway's commitment never arrives.
            let resumed = enrollment.resume();
            let (mut channel, deadline) = enrollment.dial().await;
            write_frame(&mut channel, &enrollment.grant(), deadline)
                .await
                .unwrap();
            let prepared = read_frame(&mut channel, deadline).await.unwrap();
            assert_eq!(prepared.operation, Operation::Prepared);
            drop(channel);
            assert!(resumed.await.unwrap().is_err());
            assert!(get_gateway_metadata("tether-lost-commit-demo").is_none());

            // The invitation expires before the laptop owner resumes.
            while utc_now_ms().unwrap() < expires_at_ms {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let resumed = enrollment.resume();
            let published = tokio::select! {
                published = enrollment.commit() => published.unwrap(),
                () = async {
                    while !resumed.is_finished() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                } => panic!("the committed enrollment did not resume"),
            };
            assert_eq!(published.operation, Operation::Published);
            let listener = resumed.await.unwrap().unwrap();
            assert_eq!(
                listener.publication_receipt,
                enrollment.record.commit_receipt
            );
            assert!(get_gateway_metadata("tether-lost-commit-demo").is_some());
        })
        .await;
    }

    #[tokio::test]
    async fn tether_failed_invitation_keeps_the_recoverable_enrollment() {
        with_profiles(async {
            let enrollment = IssuedEnrollment::save("tether-kept-key-demo", Phase::Issued, 1).await;

            // Repeating the original command fails, because its invitation file
            // still exists. The saved enrollment can still be resumed.
            let exports = owner_tempdir();
            let export = exports.path().join("invitation.json");
            std::fs::write(&export, "the first invitation").unwrap();
            let task = start_fresh(enrollment.state.path(), export).await;
            assert!(task.await.unwrap().is_err());
            assert!(matches!(
                saved_record(enrollment.state.path()),
                Some(Record::Enrollment(saved)) if saved == enrollment.record
            ));
            assert_eq!(
                std::fs::read_to_string(enrollment.key_path()).unwrap(),
                enrollment.key_pem
            );

            let resumed = enrollment.resume();
            enrollment.commit().await.unwrap();
            resumed.await.unwrap().unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn tether_expired_enrollment_needs_a_commitment() {
        with_profiles(async {
            let enrollment =
                IssuedEnrollment::save("tether-uncommitted-demo", Phase::Issued, 1).await;
            let resumed = enrollment.resume();
            // A gateway that never committed offers its grant again. Preparing
            // now would let it commit after the invitation expired.
            let (mut channel, deadline) = tokio::select! {
                dialed = enrollment.dial() => dialed,
                () = async {
                    while !resumed.is_finished() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                } => panic!("the possibly committed enrollment did not resume"),
            };
            write_frame(&mut channel, &enrollment.grant(), deadline)
                .await
                .unwrap();
            assert!(read_frame(&mut channel, deadline).await.is_err());
            let Err(error) = resumed.await.unwrap() else {
                panic!("an expired enrollment was published without a commitment");
            };
            assert!(error.to_string().contains("never committed"), "{error}");
            assert!(get_gateway_metadata("tether-uncommitted-demo").is_none());
            assert!(matches!(
                saved_record(enrollment.state.path()),
                Some(Record::Enrollment(saved)) if saved == enrollment.record
            ));
        })
        .await;
    }

    #[tokio::test]
    async fn tether_resume_wait_is_bounded() {
        with_profiles(async {
            let hour = Duration::from_hours(1);
            let now = utc_now_ms().unwrap();
            for (name, phase, expires_at_ms, wait, message) in [
                (
                    "tether-claimed-demo",
                    Phase::Claimed,
                    now + 600_000,
                    Duration::from_mins(10),
                    "invitation expired",
                ),
                (
                    "tether-issued-demo",
                    Phase::Issued,
                    now + 600_000,
                    hour * 24,
                    "credential expired",
                ),
                (
                    "tether-committed-demo",
                    Phase::Committed,
                    1,
                    hour * 24,
                    "credential expired",
                ),
            ] {
                let enrollment = IssuedEnrollment::save(name, phase, expires_at_ms).await;
                tokio::time::pause();
                let start = Instant::now();
                let result = tokio::time::timeout(hour * 48, enrollment.resume()).await;
                let waited = start.elapsed();
                tokio::time::resume();
                let Err(error) = result
                    .unwrap_or_else(|_| panic!("{name} kept waiting for the gateway"))
                    .unwrap()
                else {
                    panic!("{name} finished without a gateway");
                };
                assert!(error.to_string().contains(message), "{error}");
                assert!(error.to_string().contains("tether invite"), "{error}");
                let margin = Duration::from_mins(1);
                assert!(
                    waited + margin >= wait && waited <= wait + margin,
                    "{name} waited {waited:?}"
                );
                // The state stays available to status, revoke and resume.
                assert!(matches!(
                    saved_record(enrollment.state.path()),
                    Some(Record::Enrollment(saved)) if saved == enrollment.record
                ));
                assert!(enrollment.key_path().exists());
                TcpListener::bind(&enrollment.record.listen_address)
                    .await
                    .unwrap();
            }
        })
        .await;
    }
}
