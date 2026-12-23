// SPDX-License-Identifier: Apache-2.0

//! Gateway-side enrollment issuance and publication confirmation.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use openshell_core::{Error, Result};
use openshell_tether::enrollment::{ClaimPayload, EnrollmentError, GrantPayload, read_reply};
use openshell_tether::routes::Routes;
use openshell_tether::state::{
    EnrollmentAttempt, GrantRecord, InvitationRecord, Record, StoredTransportIdentity,
};
use openshell_tether::store::Store;
use openshell_tether::transport::{
    ChannelPurpose, PeerTrust, TransportIdentity, candidate_deadline, dial,
};
use openshell_tether::wire::{Frame, Operation, PairId, Phase, Side};
use tokio::sync::Mutex;

use super::identity::Approval;

/// Invitation material supplied to the gateway host.
///
/// The durable record contains only the secret digest; the one-use secret is
/// kept in this in-memory value and never persisted by the gateway.
#[derive(Clone)]
pub struct GatewayInvitation {
    pub record: InvitationRecord,
    pub secret: [u8; 32],
}

/// Issue a dedicated client credential and durably commit the pending grant.
pub async fn enroll_gateway(
    store: &Mutex<Store>,
    approval: &Approval,
    invitation: GatewayInvitation,
    addresses: Routes,
) -> Result<GrantRecord> {
    let gateway_transport = {
        let store = store.lock().await;
        if let Some(grant) = enrollment_grant(&store, approval, &invitation.record)? {
            TransportIdentity::try_from(&grant.gateway_transport_identity)
        } else if let Some(attempt) = saved_attempt(&store, &invitation.record)? {
            attempt.transport()
        } else {
            TransportIdentity::generate(Side::Gateway)
        }
        .map_err(|error| Error::config(format!("invalid gateway transport identity: {error}")))?
    };
    enroll_gateway_with_transport(store, approval, invitation, addresses, gateway_transport).await
}

fn enrollment_grant(
    store: &Store,
    approval: &Approval,
    invitation: &InvitationRecord,
) -> Result<Option<GrantRecord>> {
    let invitation_id = invitation.invitation_id;
    match store.read().map_err(store_error)? {
        None => Ok(None),
        // The gateway owner's approval of a new invitation replaces a withdrawn
        // pairing, including one whose laptop never confirmed the withdrawal.
        Some(Record::Revocation(revoked))
            if revoked.side == Side::Gateway && revoked.enrollment_id != invitation_id =>
        {
            Ok(None)
        }
        Some(Record::Grant(grant))
            if grant.enrollment_id == invitation_id
                && grant.laptop_transport_ca == invitation.laptop_transport_ca
                && grant.laptop_transport_leaf_digest
                    == invitation.laptop_transport_leaf_digest
                && grant.subject == approval.identity.subject
                && grant.evidence_path == approval.evidence_path.to_string_lossy()
                && grant.evidence_key_digest == Some(approval.evidence_key_digest)
                && grant.phase != Phase::RevocationPending =>
        {
            Ok(Some(grant))
        }
        Some(_) => Err(Error::config(
            "tether state already contains another pairing or enrollment; revoke it with openshell tether revoke first",
        )),
    }
}

/// The identity saved by an earlier approval of the same invitation.
fn saved_attempt(
    store: &Store,
    invitation: &InvitationRecord,
) -> Result<Option<EnrollmentAttempt>> {
    Ok(store
        .attempt()
        .map_err(store_error)?
        .filter(|attempt| attempt.invitation_id == invitation.invitation_id))
}

/// Save the identity that claims `invitation` before the claim is sent.
///
/// Returns its pairing ID and whether an earlier approval may already have
/// sent the same claim.
fn begin_attempt(
    store: &mut Store,
    invitation: &InvitationRecord,
    gateway_transport: &TransportIdentity,
) -> Result<(PairId, bool)> {
    let identity = StoredTransportIdentity::from(gateway_transport);
    if let Some(attempt) = saved_attempt(store, invitation)?
        && attempt.gateway_transport_identity == identity
    {
        // The earlier approval may have stopped before its save was durable.
        store
            .sync()
            .map_err(|error| Error::config(format!("failed to save tether enrollment: {error}")))?;
        return Ok((attempt.pairing_id, true));
    }
    let pairing_id = openshell_crypto::random_bytes::<16>()
        .map(PairId)
        .map_err(|error| Error::config(format!("failed to create pairing ID: {error}")))?;
    store
        .save_attempt(&EnrollmentAttempt {
            invitation_id: invitation.invitation_id,
            pairing_id,
            gateway_transport_ca: gateway_transport.ca_der().to_vec(),
            gateway_transport_identity: identity,
        })
        .map_err(|error| Error::config(format!("failed to save tether enrollment: {error}")))?;
    Ok((pairing_id, false))
}

async fn enroll_gateway_with_transport(
    store: &Mutex<Store>,
    approval: &Approval,
    invitation: GatewayInvitation,
    addresses: Routes,
    gateway_transport: TransportIdentity,
) -> Result<GrantRecord> {
    let record = invitation.record.clone();
    let grant = exchange_enrollment(
        store,
        approval,
        invitation,
        addresses.clone(),
        gateway_transport,
    )
    .await?;
    // A resumed grant still lists the addresses of an earlier approval.
    let mut store = store.lock().await;
    let current = enrollment_grant(&store, approval, &record)?
        .filter(|current| current.commit_receipt == grant.commit_receipt)
        .ok_or_else(|| Error::config("tether enrollment changed before it was approved"))?;
    super::save_addresses(&mut store, current, addresses)
}

async fn exchange_enrollment(
    store: &Mutex<Store>,
    approval: &Approval,
    invitation: GatewayInvitation,
    addresses: Routes,
    gateway_transport: TransportIdentity,
) -> Result<GrantRecord> {
    let record = invitation.record;
    let existing = enrollment_grant(&*store.lock().await, approval, &record)?;
    if let Some(grant) = &existing
        && matches!(grant.phase, Phase::Published | Phase::Active)
    {
        return Ok(grant.clone());
    }
    let committed = existing
        .as_ref()
        .is_some_and(|grant| grant.phase == Phase::Committed);
    if !committed && super::now_ms()? >= record.expires_at_ms {
        return Err(Error::config("tether invitation has expired"));
    }

    // The laptop pins the identity in the first claim it accepts, and it may
    // have accepted one even if this gateway stopped right after sending it.
    let (pairing_id, mut claim_attempted) = match &existing {
        Some(grant) => (grant.pairing_id, false),
        None => begin_attempt(&mut *store.lock().await, &record, &gateway_transport)?,
    };
    let trust = PeerTrust::new(
        record.laptop_transport_ca.clone(),
        record.laptop_transport_leaf_digest,
        Some("laptop.tether.invalid"),
    );
    let claim = existing
        .is_none()
        .then(|| claim_frame(&record, &invitation.secret, &gateway_transport, pairing_id));
    let mut claim_accepted = existing.is_some();
    let mut last_error = None;
    for address in addresses.addresses() {
        let deadline = candidate_deadline(tokio::time::Instant::now());
        let attempt = async {
            let resume = || async {
                let mut channel = dial(
                    address,
                    &trust,
                    &gateway_transport,
                    ChannelPurpose::Resume,
                    deadline,
                )
                .await
                .map_err(candidate_error)?;
                let request = read_reply(&mut channel, deadline)
                    .await
                    .map_err(enrollment_error)?;
                Ok::<_, Error>((channel, request))
            };

            let resumed = if claim_attempted || claim_accepted {
                match resume().await {
                    Ok(exchange) => Some(exchange),
                    Err(error) if claim_accepted => return Err(error),
                    Err(_) => None,
                }
            } else {
                None
            };
            let (mut channel, request) = if let Some(exchange) = resumed {
                exchange
            } else {
                let claim = claim
                    .as_ref()
                    .ok_or_else(|| Error::config("tether claim is unavailable"))?;
                let mut channel = dial(
                    address,
                    &trust,
                    &gateway_transport,
                    ChannelPurpose::Claim,
                    deadline,
                )
                .await
                .map_err(candidate_error)?;
                // Once a write starts, the peer may have durably accepted the
                // claim even when the acknowledgement never reaches us.
                claim_attempted = true;
                if write_frame(&mut channel, claim).await.is_ok() {
                    match read_reply(&mut channel, deadline).await {
                        Ok(reply) => {
                            validate_reply(
                                &reply,
                                Operation::ClaimAccepted,
                                pairing_id,
                                record.invitation_id,
                            )?;
                            if reply.receipt != Some(gateway_transport.leaf_digest()) {
                                return Err(Error::config(
                                    "tether claim peer did not acknowledge the gateway key",
                                ));
                            }
                            claim_accepted = true;
                        }
                        Err(EnrollmentError::Io(_)) => {}
                        Err(error) => return Err(enrollment_error(error)),
                    }
                }
                drop(channel);
                resume().await?
            };
            validate_reply(
                &request,
                Operation::CertificateRequest,
                pairing_id,
                record.invitation_id,
            )?;
            claim_accepted = true;
            let signing_request = request
                .data
                .ok_or_else(|| Error::config("tether enrollment request has no signing request"))?;
            let verified_key =
                openshell_crypto::pki::verify_request(&signing_request).map_err(|error| {
                    Error::config(format!("invalid tether signing request: {error}"))
                })?;
            let user_key_digest = openshell_crypto::sha256(&verified_key.public_key_der())
                .map_err(|_| Error::config("failed to fingerprint tether user key"))?;
            if user_key_digest != record.user_key_digest {
                return Err(Error::config(
                    "tether signing request does not match the invited user key",
                ));
            }

            let grant = {
                let mut store = store.lock().await;
                match enrollment_grant(&store, approval, &record)? {
                    Some(grant) => grant,
                    None => issue_and_stage_grant(
                        &mut store,
                        approval,
                        &record,
                        pairing_id,
                        addresses.clone(),
                        &gateway_transport,
                        &verified_key,
                    )?,
                }
            };
            if grant.phase == Phase::Issued {
                let grant_frame = grant_payload_frame(&grant)?;
                write_frame(&mut channel, &grant_frame).await?;
                let prepared = read_reply(&mut channel, deadline)
                    .await
                    .map_err(enrollment_error)?;
                validate_reply(
                    &prepared,
                    Operation::Prepared,
                    pairing_id,
                    record.invitation_id,
                )?;
                if prepared.receipt != Some(grant.commit_receipt) {
                    return Err(Error::config(
                        "tether preparation receipt does not match the issued grant",
                    ));
                }
            }

            let committed = {
                let mut store = store.lock().await;
                let current = enrollment_grant(&store, approval, &record)?
                    .filter(|current| current.commit_receipt == grant.commit_receipt)
                    .ok_or_else(|| Error::config("tether enrollment changed before commitment"))?;
                commit_grant(&mut store, current)?
            };

            // Once committed, a lost setup exchange must leave the worker able
            // to reconcile publication on an authenticated live connection.
            let publication = async {
                write_frame(&mut channel, &committed_frame(&committed)).await?;
                let frame = read_reply(&mut channel, deadline)
                    .await
                    .map_err(enrollment_error)?;
                let (ack, grant) = {
                    let mut store = store.lock().await;
                    let receipt = confirm_publication(&mut store, &frame)?;
                    let published = enrollment_grant(&store, approval, &record)?
                        .ok_or_else(|| Error::config("published tether grant disappeared"))?;
                    (publication_ack(&published, receipt), published)
                };
                // The published record survives loss of this acknowledgement.
                let _ = write_frame(&mut channel, &ack).await;
                Ok::<_, Error>(grant)
            };
            let published = tokio::time::timeout_at(deadline, publication).await;
            Ok(published.ok().and_then(Result::ok).unwrap_or(committed))
        };
        match tokio::time::timeout_at(deadline, attempt).await {
            Ok(Ok(grant)) => return Ok(grant),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => last_error = Some(Error::transport("tether candidate deadline expired")),
        }
        // Once this approval committed the grant, the worker can finish the
        // publication. A grant committed before it may belong to a laptop that
        // resumes at another address, so try them all.
        if !committed && let Some(grant) = committed_grant(store, approval, &record).await? {
            return Ok(grant);
        }
    }
    if let Some(grant) = committed_grant(store, approval, &record).await? {
        return Ok(grant);
    }
    Err(last_error
        .unwrap_or_else(|| Error::config("no approved tether destinations were supplied")))
}

/// The saved grant for `invitation` once the gateway has committed it.
async fn committed_grant(
    store: &Mutex<Store>,
    approval: &Approval,
    invitation: &InvitationRecord,
) -> Result<Option<GrantRecord>> {
    let saved = enrollment_grant(&*store.lock().await, approval, invitation)?;
    Ok(saved.filter(super::is_dialable))
}

fn issue_and_stage_grant(
    store: &mut Store,
    approval: &Approval,
    invitation: &InvitationRecord,
    pairing_id: PairId,
    addresses: Routes,
    gateway_transport: &TransportIdentity,
    verified_key: &openshell_crypto::pki::VerifiedKey,
) -> Result<GrantRecord> {
    let now_ms = super::now_ms()?;
    let max_expiry = now_ms.saturating_add(openshell_crypto::pki::MAX_CLIENT_VALIDITY_MS);
    // X.509 encodes certificate validity at whole-second precision.
    let expires_at_ms = approval.expires_at_ms.min(max_expiry).div_euclid(1000) * 1000;
    if expires_at_ms <= now_ms {
        return Err(Error::config("approved tether user certificate is expired"));
    }
    let chain = openshell_crypto::pki::issue_client(
        verified_key,
        &approval.identity.subject,
        expires_at_ms,
    )
    .map_err(|error| Error::config(format!("failed to issue tether client credential: {error}")))?;
    let issued_leaf_digest = openshell_crypto::sha256(&chain.leaf_der)
        .map_err(|_| Error::config("failed to fingerprint tether client leaf"))?;
    let commit_receipt = openshell_crypto::sha256(
        &[
            &invitation.invitation_id,
            pairing_id.0.as_slice(),
            &issued_leaf_digest,
            &invitation.user_key_digest,
        ]
        .concat(),
    )
    .map_err(|_| Error::config("failed to create tether commit receipt"))?;
    let expected = store
        .generation()
        .map_err(|error| Error::config(format!("invalid tether state: {error}")))?;
    let grant = GrantRecord {
        pairing_id,
        enrollment_id: invitation.invitation_id,
        generation: expected.unwrap_or(0) + 1,
        phase: Phase::Issued,
        addresses: addresses.into_inner(),
        laptop_transport_ca: invitation.laptop_transport_ca.clone(),
        laptop_transport_leaf_digest: invitation.laptop_transport_leaf_digest,
        gateway_transport_identity: StoredTransportIdentity::from(gateway_transport),
        subject: approval.identity.subject.clone(),
        evidence_path: approval.evidence_path.display().to_string(),
        evidence_key_digest: Some(approval.evidence_key_digest),
        public_client_issuer: chain.issuer_der,
        issued_leaf: chain.leaf_der,
        issued_leaf_digest,
        expires_at_ms,
        server_ca: approval.server_ca_der.clone(),
        commit_receipt,
    };
    store
        .commit(expected, &Record::Grant(grant.clone()))
        .map_err(|error| Error::config(format!("failed to stage tether grant: {error}")))?;
    // The grant holds the identity now and takes precedence over the attempt.
    if let Err(error) = store.clear_attempt() {
        tracing::warn!(%error, "failed to remove the finished tether claim");
    }
    crate::auth::audit::tether_event(
        grant.pairing_id,
        crate::auth::audit::TetherEvent::CredentialIssued {
            grant: &grant,
            effective_scope: approval.effective_scope.label(),
            evidence_certificate_sha256: &approval.certificate_fingerprint,
        },
    );
    Ok(grant)
}

fn commit_grant(store: &mut Store, mut grant: GrantRecord) -> Result<GrantRecord> {
    if matches!(
        grant.phase,
        Phase::Committed | Phase::Published | Phase::Active
    ) {
        return Ok(grant);
    }
    grant.phase = Phase::Committed;
    let expected = store
        .generation()
        .map_err(|error| Error::config(format!("invalid tether state: {error}")))?;
    grant.generation = expected.map_or(1, |generation| generation + 1);
    store
        .commit(expected, &Record::Grant(grant.clone()))
        .map_err(|error| Error::config(format!("failed to commit tether grant: {error}")))?;
    Ok(grant)
}

fn claim_frame(
    invitation: &InvitationRecord,
    secret: &[u8; 32],
    gateway_transport: &TransportIdentity,
    pairing_id: PairId,
) -> Frame {
    let payload = serde_json::to_vec(&ClaimPayload {
        secret: BASE64.encode(secret),
        gateway_transport_ca: BASE64.encode(gateway_transport.ca_der()),
        gateway_transport_leaf_digest: BASE64.encode(gateway_transport.leaf_digest()),
    })
    .unwrap_or_default();
    Frame {
        version: 1,
        operation: Operation::Claim,
        pair_id: Some(pairing_id),
        enrollment_id: Some(invitation.invitation_id),
        generation: None,
        receipt: Some(gateway_transport.leaf_digest()),
        status: None,
        data: Some(payload),
        failure: None,
        message: None,
    }
}

fn grant_payload_frame(grant: &GrantRecord) -> Result<Frame> {
    let payload = serde_json::to_vec(&GrantPayload {
        public_client_issuer: BASE64.encode(&grant.public_client_issuer),
        issued_leaf: BASE64.encode(&grant.issued_leaf),
        server_ca: BASE64.encode(&grant.server_ca),
        subject: grant.subject.clone(),
        expires_at_ms: grant.expires_at_ms,
    })
    .map_err(|_| Error::config("failed to encode tether grant"))?;
    Ok(Frame {
        version: 1,
        operation: Operation::Grant,
        pair_id: Some(grant.pairing_id),
        enrollment_id: Some(grant.enrollment_id),
        generation: Some(grant.generation),
        receipt: Some(grant.commit_receipt),
        status: None,
        data: Some(payload),
        failure: None,
        message: None,
    })
}

fn committed_frame(grant: &GrantRecord) -> Frame {
    Frame {
        version: 1,
        operation: Operation::Committed,
        pair_id: Some(grant.pairing_id),
        enrollment_id: Some(grant.enrollment_id),
        generation: Some(grant.generation),
        receipt: Some(grant.commit_receipt),
        status: None,
        data: None,
        failure: None,
        message: None,
    }
}

fn validate_reply(
    frame: &Frame,
    operation: Operation,
    pairing_id: PairId,
    enrollment_id: [u8; 32],
) -> Result<()> {
    if frame.version != 1
        || frame.operation != operation
        || frame.pair_id != Some(pairing_id)
        || frame.enrollment_id != Some(enrollment_id)
    {
        return Err(Error::config("tether enrollment peer response is invalid"));
    }
    Ok(())
}

async fn write_frame(
    channel: &mut openshell_tether::transport::Channel,
    frame: &Frame,
) -> Result<()> {
    openshell_tether::wire::write_frame(channel, frame)
        .await
        .map_err(|error| Error::config(format!("failed to send tether frame: {error}")))
}

#[cfg(test)]
async fn read_frame(channel: &mut openshell_tether::transport::Channel) -> Result<Frame> {
    openshell_tether::wire::read_frame(channel)
        .await
        .map_err(|error| Error::config(format!("failed to read tether frame: {error}")))?
        .ok_or_else(|| Error::config("tether peer closed the channel"))
}

fn candidate_error(error: openshell_tether::transport::TransportError) -> Error {
    Error::config(format!("tether candidate failed: {error}"))
}

fn enrollment_error(error: EnrollmentError) -> Error {
    Error::config(format!("tether enrollment exchange failed: {error}"))
}

/// Confirm a matching publication and activate the committed grant once.
pub fn confirm_publication(store: &mut Store, published: &Frame) -> Result<[u8; 32]> {
    if published.version != 1 || published.operation != Operation::Published {
        return Err(Error::config("invalid tether publication receipt"));
    }
    let Some(Record::Grant(mut grant)) = store
        .read()
        .map_err(|error| Error::config(format!("invalid tether state: {error}")))?
    else {
        return Err(Error::config("tether publication has no committed grant"));
    };
    if !matches!(
        grant.phase,
        Phase::Committed | Phase::Published | Phase::Active
    ) {
        return Err(Error::config("tether publication has no committed grant"));
    }
    if published.pair_id != Some(grant.pairing_id)
        || published.enrollment_id != Some(grant.enrollment_id)
        || published.receipt != Some(grant.commit_receipt)
    {
        return Err(Error::config(
            "tether publication receipt does not match the grant",
        ));
    }
    let Some(published_leaf) = published.data.as_deref() else {
        return Err(Error::config(
            "tether publication receipt has no issued leaf",
        ));
    };
    let published_leaf_digest = openshell_crypto::sha256(published_leaf)
        .map_err(|_| Error::config("failed to fingerprint published tether leaf"))?;
    if published_leaf_digest != grant.issued_leaf_digest {
        return Err(Error::config(
            "published tether leaf does not match the grant",
        ));
    }
    if matches!(grant.phase, Phase::Published | Phase::Active) {
        return Ok(grant.commit_receipt);
    }
    grant.phase = Phase::Published;
    grant.generation = grant.generation.saturating_add(1);
    let expected = store
        .generation()
        .map_err(|error| Error::config(format!("invalid tether state: {error}")))?;
    store
        .commit(expected, &Record::Grant(grant))
        .map_err(|error| Error::config(format!("failed to activate tether grant: {error}")))?;
    let Some(Record::Grant(activated)) = store
        .read()
        .map_err(|error| Error::config(format!("invalid tether state: {error}")))?
    else {
        return Err(Error::config("tether grant disappeared during activation"));
    };
    crate::auth::audit::tether_event(
        activated.pairing_id,
        crate::auth::audit::TetherEvent::Enrolled(&activated),
    );
    Ok(activated.commit_receipt)
}

pub(super) fn publication_ack(grant: &GrantRecord, receipt: [u8; 32]) -> Frame {
    Frame {
        operation: Operation::PublicationAcknowledged,
        receipt: Some(receipt),
        ..committed_frame(grant)
    }
}

fn store_error(error: openshell_tether::store::StoreError) -> Error {
    Error::config(format!("invalid tether state: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::identity::{Identity, IdentityProvider};
    use openshell_tether::transport::accept;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    fn owner_tempdir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    fn approval(expires_at_ms: i64) -> Approval {
        Approval {
            identity: Identity {
                subject: "alice".into(),
                display_name: Some("alice".into()),
                roles: Vec::new(),
                scopes: Vec::new(),
                provider: IdentityProvider::Mtls,
            },
            effective_scope: super::super::identity::EffectiveScope::PlatformAdministrator,
            server_ca_der: vec![5],
            evidence_path: std::path::PathBuf::from("/certs/alice.crt"),
            evidence_key_digest: [42; 32],
            certificate_fingerprint: "fingerprint".into(),
            expires_at_ms,
        }
    }

    fn test_material() -> (
        GatewayInvitation,
        Approval,
        Vec<u8>,
        TransportIdentity,
        TransportIdentity,
    ) {
        let user_key = openshell_crypto::pki::generate_keypair().unwrap();
        let signing_request = openshell_crypto::pki::create_request(&user_key).unwrap();
        let user_key_digest = openshell_crypto::sha256(&user_key.public_key_der()).unwrap();
        let secret = [2; 32];
        let laptop = TransportIdentity::generate(Side::Laptop).unwrap();
        let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
        let now_ms = super::super::now_ms().unwrap();
        let invitation = GatewayInvitation {
            record: InvitationRecord {
                invitation_id: [1; 32],
                expires_at_ms: now_ms + 600_000,
                secret_digest: openshell_crypto::sha256(&secret).unwrap(),
                laptop_transport_ca: laptop.ca_der().to_vec(),
                laptop_transport_leaf_digest: laptop.leaf_digest(),
                user_key_digest,
            },
            secret,
        };
        let approved = approval(now_ms + 86_400_000);
        (invitation, approved, signing_request, laptop, gateway)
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

    enum Interruption {
        None,
        ClaimReply,
        Grant,
        /// Acknowledge the claim with a key other than the gateway's.
        ClaimReceipt,
        /// Request a certificate for a key other than the invited one.
        ForeignKey,
        /// Prepare with a receipt other than the issued grant's.
        PreparedReceipt,
    }

    async fn spawn_laptop(
        laptop: TransportIdentity,
        gateway: TransportIdentity,
        signing_request: Vec<u8>,
        secret: [u8; 32],
        invitation_id: [u8; 32],
        interruption: Interruption,
        resume_pair: Option<PairId>,
    ) -> (String, tokio::task::JoinHandle<([u8; 32], [u8; 32])>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_mins(1);
            let pair_id = if let Some(pair_id) = resume_pair {
                pair_id
            } else {
                let (socket, _) = listener.accept().await.unwrap();
                let mut claim = accept(socket, None, &laptop, ChannelPurpose::Claim, deadline)
                    .await
                    .unwrap();
                let claim_request = read_frame(&mut claim).await.unwrap();
                let payload: ClaimPayload =
                    serde_json::from_slice(claim_request.data.as_deref().unwrap()).unwrap();
                assert_eq!(
                    BASE64.decode(payload.secret.as_bytes()).unwrap(),
                    secret.to_vec()
                );
                let pair_id = claim_request.pair_id.unwrap();
                let acknowledged = if matches!(interruption, Interruption::ClaimReceipt) {
                    [9; 32]
                } else {
                    gateway.leaf_digest()
                };
                let acknowledgement = frame(
                    Operation::ClaimAccepted,
                    Some(pair_id),
                    Some(invitation_id),
                    Some(acknowledged),
                    None,
                );
                if !matches!(interruption, Interruption::ClaimReply) {
                    write_frame(&mut claim, &acknowledgement).await.unwrap();
                }
                drop(claim);
                if matches!(interruption, Interruption::ClaimReceipt) {
                    return ([0; 32], [0; 32]);
                }

                pair_id
            };
            let (socket, _) = listener.accept().await.unwrap();
            let gateway_trust =
                PeerTrust::new(gateway.ca_der().to_vec(), gateway.leaf_digest(), None);
            let mut resume = accept(
                socket,
                Some(&gateway_trust),
                &laptop,
                ChannelPurpose::Resume,
                deadline,
            )
            .await
            .unwrap();
            let signing_request = if matches!(interruption, Interruption::ForeignKey) {
                let foreign = openshell_crypto::pki::generate_keypair().unwrap();
                openshell_crypto::pki::create_request(&foreign).unwrap()
            } else {
                signing_request
            };
            let request = frame(
                Operation::CertificateRequest,
                Some(pair_id),
                Some(invitation_id),
                None,
                Some(signing_request),
            );
            write_frame(&mut resume, &request).await.unwrap();
            if matches!(interruption, Interruption::ForeignKey) {
                return ([0; 32], [0; 32]);
            }
            let grant = read_frame(&mut resume).await.unwrap();
            if grant.operation == Operation::Committed {
                return (grant.receipt.unwrap(), [0; 32]);
            }
            assert_eq!(grant.operation, Operation::Grant);
            let payload: GrantPayload =
                serde_json::from_slice(grant.data.as_deref().unwrap()).unwrap();
            let leaf = BASE64.decode(payload.issued_leaf.as_bytes()).unwrap();
            let leaf_digest = openshell_crypto::sha256(&leaf).unwrap();
            let receipt = grant.receipt.unwrap();
            if matches!(interruption, Interruption::Grant) {
                return (receipt, leaf_digest);
            }

            let prepared_receipt = if matches!(interruption, Interruption::PreparedReceipt) {
                [9; 32]
            } else {
                receipt
            };
            let prepared = frame(
                Operation::Prepared,
                Some(pair_id),
                Some(invitation_id),
                Some(prepared_receipt),
                None,
            );
            write_frame(&mut resume, &prepared).await.unwrap();
            if matches!(interruption, Interruption::PreparedReceipt) {
                return (receipt, leaf_digest);
            }
            let committed = read_frame(&mut resume).await.unwrap();
            assert_eq!(committed.operation, Operation::Committed);
            assert_eq!(committed.receipt, Some(receipt));
            (receipt, leaf_digest)
        });
        (address, task)
    }

    #[tokio::test]
    async fn tether_enrollment_failover() {
        let directory = owner_tempdir();
        let store = Mutex::new(Store::open(directory.path()).unwrap());
        let (invitation, approved, signing_request, laptop, gateway) = test_material();

        let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_address = stalled.local_addr().unwrap().to_string();
        let stalled_task = tokio::spawn(async move {
            let (_socket, _) = stalled.accept().await.unwrap();
            std::future::pending::<()>().await;
        });

        let (working_address, working_task) = spawn_laptop(
            laptop,
            gateway.clone(),
            signing_request,
            invitation.secret,
            invitation.record.invitation_id,
            Interruption::ClaimReply,
            None,
        )
        .await;

        let routes = Routes::parse(&[stalled_address, working_address]).unwrap();
        let start = tokio::time::Instant::now();
        let grant =
            enroll_gateway_with_transport(&store, &approved, invitation, routes, gateway).await;

        let grant = grant.unwrap();
        let (receipt, leaf_digest) = working_task.await.unwrap();
        assert_eq!(grant.commit_receipt, receipt);
        assert_eq!(grant.issued_leaf_digest, leaf_digest);
        assert_eq!(grant.phase, Phase::Committed);
        assert!(
            start.elapsed() >= openshell_tether::transport::CANDIDATE_BUDGET
                && start.elapsed() < openshell_tether::transport::CANDIDATE_BUDGET * 2
        );
        stalled_task.abort();
    }

    #[tokio::test]
    async fn tether_issue_once() {
        let directory = owner_tempdir();
        let store = Mutex::new(Store::open(directory.path()).unwrap());
        let (invitation, approved, signing_request, laptop, gateway) = test_material();

        let (address, dropped) = spawn_laptop(
            laptop.clone(),
            gateway.clone(),
            signing_request.clone(),
            invitation.secret,
            invitation.record.invitation_id,
            Interruption::Grant,
            None,
        )
        .await;
        let routes = Routes::parse(&[address]).unwrap();
        assert!(
            enroll_gateway_with_transport(
                &store,
                &approved,
                invitation.clone(),
                routes.clone(),
                gateway.clone(),
            )
            .await
            .is_err()
        );
        let (first_receipt, first_leaf) = dropped.await.unwrap();
        let Some(Record::Grant(staged)) = store.lock().await.read().unwrap() else {
            panic!("staged tether grant missing");
        };
        assert_eq!(staged.phase, Phase::Issued);
        assert_eq!(staged.commit_receipt, first_receipt);
        assert_eq!(staged.issued_leaf_digest, first_leaf);

        let (address, completed) = spawn_laptop(
            laptop.clone(),
            gateway.clone(),
            signing_request.clone(),
            invitation.secret,
            invitation.record.invitation_id,
            Interruption::None,
            Some(staged.pairing_id),
        )
        .await;
        let routes = Routes::parse(&[address]).unwrap();
        let grant = enroll_gateway_with_transport(
            &store,
            &approved,
            invitation.clone(),
            routes.clone(),
            gateway.clone(),
        )
        .await
        .unwrap();
        let (second_receipt, second_leaf) = completed.await.unwrap();
        assert_eq!(grant.phase, Phase::Committed);
        assert_eq!(grant.commit_receipt, first_receipt);
        assert_eq!(grant.commit_receipt, second_receipt);
        assert_eq!(grant.issued_leaf_digest, first_leaf);
        assert_eq!(grant.issued_leaf_digest, second_leaf);
        // Each approval lists another address; the last one is saved.
        assert_eq!(grant.addresses, routes.addresses());

        let (address, resumed) = spawn_laptop(
            laptop,
            gateway.clone(),
            signing_request,
            invitation.secret,
            invitation.record.invitation_id,
            Interruption::None,
            Some(grant.pairing_id),
        )
        .await;
        let routes = Routes::parse(&[address]).unwrap();
        let retry =
            enroll_gateway_with_transport(&store, &approved, invitation, routes.clone(), gateway)
                .await
                .unwrap();
        assert_eq!(retry.addresses, routes.addresses());
        assert!(matches!(
            store.lock().await.read().unwrap(),
            Some(Record::Grant(saved)) if saved == retry
        ));
        assert_eq!(retry.pairing_id, grant.pairing_id);
        assert_eq!(retry.commit_receipt, grant.commit_receipt);
        assert_eq!(retry.issued_leaf_digest, grant.issued_leaf_digest);
        let (third_receipt, _third_leaf) = resumed.await.unwrap();
        assert_eq!(third_receipt, grant.commit_receipt);

        let published = Frame {
            version: 1,
            operation: Operation::Published,
            pair_id: Some(grant.pairing_id),
            enrollment_id: Some(grant.enrollment_id),
            generation: None,
            receipt: Some(grant.commit_receipt),
            status: None,
            data: Some(grant.issued_leaf.clone()),
            failure: None,
            message: None,
        };
        assert_eq!(
            confirm_publication(&mut *store.lock().await, &published).unwrap(),
            grant.commit_receipt
        );
        assert_eq!(
            confirm_publication(&mut *store.lock().await, &published).unwrap(),
            grant.commit_receipt
        );
        let Some(Record::Grant(activated)) = store.lock().await.read().unwrap() else {
            panic!("activated grant missing");
        };
        assert_eq!(activated.phase, Phase::Published);

        let mut mismatched = published;
        mismatched.receipt = Some([7; 32]);
        assert!(confirm_publication(&mut *store.lock().await, &mismatched).is_err());
    }

    #[tokio::test]
    async fn tether_repeated_approval_tries_every_address() {
        let directory = owner_tempdir();
        let store = Mutex::new(Store::open(directory.path()).unwrap());
        let (invitation, approved, signing_request, laptop, gateway) = test_material();
        let mut committed =
            super::super::ingress::tests::grant([6; 32], "alice", 4_000_000_000_000);
        committed.generation = 1;
        committed.phase = Phase::Committed;
        committed.enrollment_id = invitation.record.invitation_id;
        committed.laptop_transport_ca = laptop.ca_der().to_vec();
        committed.laptop_transport_leaf_digest = laptop.leaf_digest();
        committed.gateway_transport_identity = StoredTransportIdentity::from(&gateway);
        committed.evidence_path = approved.evidence_path.display().to_string();
        committed.evidence_key_digest = Some(approved.evidence_key_digest);
        store
            .lock()
            .await
            .commit(None, &Record::Grant(committed.clone()))
            .unwrap();

        // The commitment was lost, and the laptop resumes at the second
        // address. Only the first one is refused.
        let refused = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unreachable = refused.local_addr().unwrap().to_string();
        drop(refused);
        let (address, resumed) = spawn_laptop(
            laptop,
            gateway.clone(),
            signing_request,
            invitation.secret,
            invitation.record.invitation_id,
            Interruption::None,
            Some(committed.pairing_id),
        )
        .await;
        let routes = Routes::parse(&[unreachable.clone(), address]).unwrap();
        let grant = enroll_gateway(&store, &approved, invitation.clone(), routes.clone())
            .await
            .unwrap();
        let (receipt, _) = tokio::time::timeout(Duration::from_secs(5), resumed)
            .await
            .expect("the approval never reached the resuming laptop")
            .unwrap();
        assert_eq!(receipt, committed.commit_receipt);
        assert_eq!(grant.addresses, routes.addresses());

        // A laptop that already published answers no resume. The approval
        // still saves the new list for the worker.
        let routes = Routes::parse(&[unreachable]).unwrap();
        let grant = enroll_gateway(&store, &approved, invitation, routes.clone())
            .await
            .unwrap();
        assert_eq!(grant.commit_receipt, committed.commit_receipt);
        assert_eq!(grant.addresses, routes.addresses());
    }

    #[tokio::test]
    async fn tether_enrollment_rejects_misbehaving_laptop() {
        for (interruption, expected, staged) in [
            (
                Interruption::ClaimReceipt,
                "did not acknowledge the gateway key",
                None,
            ),
            (
                Interruption::ForeignKey,
                "does not match the invited user key",
                None,
            ),
            (
                Interruption::PreparedReceipt,
                "preparation receipt does not match the issued grant",
                Some(Phase::Issued),
            ),
        ] {
            let directory = owner_tempdir();
            let store = Mutex::new(Store::open(directory.path()).unwrap());
            let (invitation, approved, signing_request, laptop, gateway) = test_material();
            let (address, laptop_task) = spawn_laptop(
                laptop,
                gateway.clone(),
                signing_request,
                invitation.secret,
                invitation.record.invitation_id,
                interruption,
                None,
            )
            .await;
            let routes = Routes::parse(&[address]).unwrap();
            let Err(error) =
                enroll_gateway_with_transport(&store, &approved, invitation, routes, gateway).await
            else {
                panic!("enrollment accepted a laptop that failed: {expected}");
            };
            assert!(error.to_string().contains(expected), "{error}");
            laptop_task.await.unwrap();
            // Nothing the laptop could not prove is committed.
            let saved = store.lock().await.read().unwrap();
            match saved {
                None => assert_eq!(staged, None),
                Some(Record::Grant(grant)) => assert_eq!(Some(grant.phase), staged),
                Some(_) => panic!("unexpected tether state after {expected}"),
            }
        }
    }

    #[tokio::test]
    async fn tether_reapproval_replaces_undelivered_withdrawal() {
        let directory = owner_tempdir();
        let store = Mutex::new(Store::open(directory.path()).unwrap());
        let (invitation, approved, signing_request, laptop, gateway) = test_material();

        // The gateway withdrew a pairing whose laptop no longer answers, so
        // the withdrawal still waits for delivery.
        let unreachable = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut previous = super::super::ingress::tests::grant([6; 32], "alice", 4_000_000_000_000);
        previous.generation = 1;
        previous.phase = Phase::Committed;
        previous.addresses = vec![unreachable.local_addr().unwrap().to_string()];
        drop(unreachable);
        {
            let mut store = store.lock().await;
            store
                .commit(None, &Record::Grant(previous.clone()))
                .unwrap();
            let revoked =
                openshell_tether::revocation::withdraw(&mut store, previous.pairing_id, 1).unwrap();
            assert!(revoked.delivery_expires_at_ms().is_some());
        }

        let (address, laptop_task) = spawn_laptop(
            laptop,
            gateway.clone(),
            signing_request,
            invitation.secret,
            invitation.record.invitation_id,
            Interruption::None,
            None,
        )
        .await;
        let routes = Routes::parse(&[address]).unwrap();
        let grant = enroll_gateway_with_transport(&store, &approved, invitation, routes, gateway)
            .await
            .unwrap();
        let (receipt, _) = laptop_task.await.unwrap();
        assert_eq!(grant.phase, Phase::Committed);
        assert_eq!(grant.commit_receipt, receipt);
        assert_ne!(grant.pairing_id, previous.pairing_id);
        assert!(matches!(
            store.lock().await.read().unwrap(),
            Some(Record::Grant(saved)) if saved.pairing_id == grant.pairing_id
        ));
    }

    /// A laptop that saved a claim: the gateway identity it pinned and the
    /// pairing it belongs to.
    struct SavedClaim {
        trust: PeerTrust,
        gateway_leaf_digest: [u8; 32],
        pairing_id: PairId,
    }

    /// Accept one claim, acknowledge it, and disappear before the gateway can
    /// continue.
    async fn claim_and_disappear(
        listener: tokio::net::TcpListener,
        laptop: &TransportIdentity,
    ) -> SavedClaim {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        // A gateway that sent this claim before looks for a claimed enrollment
        // first. This laptop has none, so that attempt fails.
        let mut channel = loop {
            let (socket, _) = listener.accept().await.unwrap();
            if let Ok(channel) = accept(socket, None, laptop, ChannelPurpose::Claim, deadline).await
            {
                break channel;
            }
        };
        let request = read_frame(&mut channel).await.unwrap();
        let payload: ClaimPayload =
            serde_json::from_slice(request.data.as_deref().unwrap()).unwrap();
        let ca = BASE64.decode(payload.gateway_transport_ca).unwrap();
        let gateway_leaf_digest = request.receipt.unwrap();
        assert_eq!(
            payload.gateway_transport_leaf_digest,
            BASE64.encode(gateway_leaf_digest)
        );
        let accepted = frame(
            Operation::ClaimAccepted,
            request.pair_id,
            request.enrollment_id,
            request.receipt,
            None,
        );
        write_frame(&mut channel, &accepted).await.unwrap();
        SavedClaim {
            trust: PeerTrust::new(ca, gateway_leaf_digest, None),
            gateway_leaf_digest,
            pairing_id: request.pair_id.unwrap(),
        }
    }

    #[tokio::test]
    async fn tether_claimed_identity_survives_gateway_restart() {
        let directory = owner_tempdir();
        let (invitation, approved, signing_request, laptop, _) = test_material();

        // The laptop saves the claim, and the gateway stops before its first
        // grant is written.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let routes = Routes::parse(&[listener.local_addr().unwrap().to_string()]).unwrap();
        let store = Mutex::new(Store::open(directory.path()).unwrap());
        let (first, claimed) = tokio::join!(
            enroll_gateway(&store, &approved, invitation.clone(), routes),
            claim_and_disappear(listener, &laptop),
        );
        assert!(first.is_err());
        // The unfinished attempt is no pairing.
        assert!(store.lock().await.read().unwrap().is_none());
        assert_eq!(store.lock().await.generation().unwrap(), None);
        let attempt = store.lock().await.attempt().unwrap().unwrap();
        assert_eq!(attempt.pairing_id, claimed.pairing_id);
        drop(store);

        // Approving the same invitation again continues that claim.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let routes = Routes::parse(&[listener.local_addr().unwrap().to_string()]).unwrap();
        let invitation_id = invitation.record.invitation_id;
        let resume = async {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            let (socket, _) = listener.accept().await.unwrap();
            let mut channel = accept(
                socket,
                Some(&claimed.trust),
                &laptop,
                ChannelPurpose::Resume,
                deadline,
            )
            .await
            .map_err(|error| format!("the claiming gateway changed its identity: {error}"))?;
            let reply = |operation, receipt, data| {
                frame(
                    operation,
                    Some(claimed.pairing_id),
                    Some(invitation_id),
                    receipt,
                    data,
                )
            };
            let request = reply(Operation::CertificateRequest, None, Some(signing_request));
            write_frame(&mut channel, &request).await.unwrap();
            let grant = read_frame(&mut channel).await.unwrap();
            assert_eq!(grant.operation, Operation::Grant);
            let prepared = reply(Operation::Prepared, grant.receipt, None);
            write_frame(&mut channel, &prepared).await.unwrap();
            let committed = read_frame(&mut channel).await.unwrap();
            assert_eq!(committed.operation, Operation::Committed);
            Ok::<_, String>(())
        };
        let store = Mutex::new(Store::open(directory.path()).unwrap());
        let (second, resumed) = tokio::join!(
            enroll_gateway(&store, &approved, invitation, routes),
            resume,
        );
        resumed.unwrap();
        let grant = second.unwrap();
        assert_eq!(grant.pairing_id, claimed.pairing_id);
        assert_eq!(grant.phase, Phase::Committed);
        let saved = TransportIdentity::try_from(&grant.gateway_transport_identity).unwrap();
        assert_eq!(saved.leaf_digest(), claimed.gateway_leaf_digest);
        assert!(store.lock().await.attempt().unwrap().is_none());
    }

    #[tokio::test]
    async fn tether_claim_waits_for_a_durable_attempt() {
        if rustix::process::geteuid().is_root() {
            // Directory permissions do not bind root, so the sync cannot fail.
            return;
        }
        let directory = owner_tempdir();
        let mode = |mode| {
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(mode))
                .unwrap();
        };
        let store = Mutex::new(Store::open(directory.path()).unwrap());
        let (invitation, approved, _, laptop, _) = test_material();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let routes = Routes::parse(&[listener.local_addr().unwrap().to_string()]).unwrap();

        // Renaming into the directory still works, but it cannot be opened for
        // the sync that follows. Neither approval may contact the laptop.
        mode(0o300);
        for _ in 0..2 {
            let result = tokio::time::timeout(
                Duration::from_secs(5),
                enroll_gateway(&store, &approved, invitation.clone(), routes.clone()),
            )
            .await
            .expect("the gateway dialed with an identity it could lose");
            assert!(result.is_err());
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        mode(0o700);
        let attempt = store.lock().await.attempt().unwrap().unwrap();
        let (_, claimed) = tokio::join!(
            enroll_gateway(&store, &approved, invitation, routes),
            claim_and_disappear(listener, &laptop),
        );
        assert_eq!(claimed.pairing_id, attempt.pairing_id);
    }

    #[tokio::test]
    async fn tether_attempt_belongs_to_one_invitation() {
        let directory = owner_tempdir();
        let store = Mutex::new(Store::open(directory.path()).unwrap());
        let (first, approved, _, laptop, _) = test_material();
        let mut second = first.clone();
        second.record.invitation_id = [7; 32];

        // An unreachable laptop leaves the attempt in place, and only another
        // invitation replaces it.
        let mut attempts = Vec::new();
        for invitation in [&first, &first, &second] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let routes = Routes::parse(&[listener.local_addr().unwrap().to_string()]).unwrap();
            let (result, claimed) = tokio::join!(
                enroll_gateway(&store, &approved, invitation.clone(), routes),
                claim_and_disappear(listener, &laptop),
            );
            assert!(result.is_err());
            attempts.push((claimed.pairing_id, claimed.gateway_leaf_digest));
        }
        assert_eq!(attempts[0], attempts[1]);
        assert_ne!(attempts[1].0, attempts[2].0);
        assert_ne!(attempts[1].1, attempts[2].1);
        let mut store = store.into_inner();
        assert_eq!(store.attempt().unwrap().unwrap().invitation_id, [7; 32]);

        // The attempt is nothing the gateway could report, dial or withdraw.
        assert!(super::super::dialable_grant(&store).unwrap().is_none());
        let observed = openshell_tether::revocation::observed_record(&store, i64::MAX);
        assert!(observed.unwrap().is_none());
        let revoke = frame(Operation::Revoke, Some(attempts[2].0), None, None, None);
        assert!(openshell_tether::control::revoke_stopped(&mut store, revoke).is_err());
        assert!(store.read().unwrap().is_none());
    }
}
