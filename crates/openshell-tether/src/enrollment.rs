// SPDX-License-Identifier: Apache-2.0

//! Invitation, claim, and authenticated enrollment transitions.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

use crate::diagnostics::utc_now_ms;
use crate::revocation::{RevocationError, abandon_expired_laptop_delivery, withdraw};
use crate::state::{
    EnrollmentRecord, InvitationRecord, Record, StateError, StoredTransportIdentity,
};
use crate::store::{Store, StoreError};
use crate::transport::{Channel, TransportIdentity};
use crate::wire::{Frame, MAX_RECORD_BYTES, Operation, Phase, RevocationStatus, Side, WireError};

const INVITATION_LIFETIME_MS: i64 = 10 * 60 * 1000;

type Result<T, E = EnrollmentError> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum EnrollmentError {
    #[error("tether peer did not reply in time")]
    Deadline,
    #[error("tether enrollment protocol is invalid")]
    Protocol,
    #[error("tether invitation expired")]
    Expired,
    #[error("tether invitation secret is invalid")]
    InvalidSecret,
    #[error(
        "tether state holds an enrollment or pairing in progress; revoke it or wait for its invitation to expire"
    )]
    Occupied,
    #[error(
        "the gateway committed the saved tether enrollment; finish it with tether invite --resume while the gateway owner runs tether approve again with the same invitation, or revoke it with tether revoke"
    )]
    Committed,
    #[error(
        "the saved tether withdrawal awaits gateway confirmation; keep tether listen running until the gateway confirms it, or enroll again once the withdrawn credential expires"
    )]
    WithdrawalPending,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error(transparent)]
    Wire(WireError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Crypto(#[from] openshell_crypto::CryptoError),
    #[error(transparent)]
    Transport(#[from] crate::transport::TransportError),
    #[error(transparent)]
    Revocation(#[from] RevocationError),
}

impl From<WireError> for EnrollmentError {
    fn from(error: WireError) -> Self {
        match error {
            WireError::Io(error) => Self::Io(error),
            error => Self::Wire(error),
        }
    }
}

/// A fresh invitation and the in-memory transport identity that serves it.
pub struct Invitation {
    pub record: InvitationRecord,
    pub transport: TransportIdentity,
}

#[derive(Serialize, Deserialize)]
struct InvitationFile {
    version: u8,
    invitation_id: String,
    expires_at_ms: i64,
    secret: String,
    laptop_transport_ca: String,
    laptop_transport_leaf_digest: String,
    user_key_digest: String,
}

/// Read the bounded invitation export supplied by the gateway owner.
pub fn read_invitation(path: &Path) -> Result<(InvitationRecord, [u8; 32])> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    // Check the opened file, without blocking on one that is not regular.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(EnrollmentError::Protocol);
    }
    let mut contents = Vec::new();
    file.take(MAX_RECORD_BYTES as u64 + 1)
        .read_to_end(&mut contents)?;
    if contents.len() > MAX_RECORD_BYTES {
        return Err(EnrollmentError::Protocol);
    }
    let input: InvitationFile =
        serde_json::from_slice(&contents).map_err(|_| EnrollmentError::Protocol)?;
    if input.version != 1 {
        return Err(EnrollmentError::Protocol);
    }
    let secret = decode_digest(&input.secret)?;
    let record = InvitationRecord {
        invitation_id: decode_digest(&input.invitation_id)?,
        expires_at_ms: input.expires_at_ms,
        secret_digest: openshell_crypto::sha256(&secret)?,
        laptop_transport_ca: BASE64
            .decode(input.laptop_transport_ca)
            .map_err(|_| EnrollmentError::Protocol)?,
        laptop_transport_leaf_digest: decode_digest(&input.laptop_transport_leaf_digest)?,
        user_key_digest: decode_digest(&input.user_key_digest)?,
    };
    Record::Invitation(record.clone()).validate()?;
    Ok((record, secret))
}

/// Gateway data sent with a one-use claim.
#[derive(Serialize, Deserialize)]
pub struct ClaimPayload {
    pub secret: String,
    pub gateway_transport_ca: String,
    pub gateway_transport_leaf_digest: String,
}

/// Laptop-local values saved with a claimed enrollment.
pub struct LocalEnrollment {
    pub profile_name: String,
    /// Path of the protected staging key for the dedicated user key.
    pub client_key_reference: String,
    pub listen_address: String,
    pub allow_wildcard: bool,
    pub local_address: String,
    /// Proof-of-possession request for the dedicated user key.
    pub signing_request: Vec<u8>,
    /// The transport identity that served the invitation.
    pub laptop_transport_identity: StoredTransportIdentity,
}

/// Public certificate material sent with a grant.
#[derive(Serialize, Deserialize)]
pub struct GrantPayload {
    pub public_client_issuer: String,
    pub issued_leaf: String,
    pub server_ca: String,
    pub subject: String,
    pub expires_at_ms: i64,
}

/// Check that a fresh invitation may replace the saved laptop state.
///
/// A fresh invitation replaces no state, an unclaimed invitation, an
/// enrollment not known to be committed whose invitation expired by
/// `now_ms`, or a withdrawn laptop pairing with nothing left to deliver.
/// A committed enrollment and a laptop withdrawal still owed to the gateway
/// are replaceable once their dedicated credential expired by `now_ms`,
/// because the gateway never dials an expired pairing. Any other record
/// belongs to an enrollment or pairing still in progress.
pub fn check_fresh_invite(store: &Store, now_ms: i64) -> Result<()> {
    match store.read()? {
        None | Some(Record::Invitation(_)) => Ok(()),
        Some(Record::Enrollment(enrollment)) if enrollment.committed() => {
            if now_ms < enrollment.credential_expires_at_ms {
                Err(EnrollmentError::Committed)
            } else {
                Ok(())
            }
        }
        Some(Record::Enrollment(enrollment)) if now_ms >= enrollment.expires_at_ms => Ok(()),
        Some(Record::Revocation(revoked)) if revoked.side == Side::Laptop => {
            if revoked.status == RevocationStatus::Confirmed
                || revoked
                    .delivery_expires_at_ms()
                    .is_none_or(|expiry| expiry <= now_ms)
            {
                Ok(())
            } else {
                Err(EnrollmentError::WithdrawalPending)
            }
        }
        Some(_) => Err(EnrollmentError::Occupied),
    }
}

/// Create a fresh one-use invitation and export it to a new private file.
///
/// The invitation replaces the saved state when [`check_fresh_invite`]
/// allows it, after discarding an expired committed enrollment and dropping
/// the delivery obligation of an expired laptop withdrawal.
pub fn invite(store: &mut Store, output: &Path, user_key: [u8; 32]) -> Result<Invitation> {
    invite_at(
        store,
        output,
        user_key,
        utc_now_ms().ok_or(EnrollmentError::Protocol)?,
    )
}

/// Discard a committed enrollment whose dedicated credential expired by
/// `now_ms`. Like a revoke, it leaves a confirmed withdrawal with nothing to
/// deliver, which a fresh invitation may replace.
fn discard_expired_enrollment(store: &mut Store, now_ms: i64) -> Result<()> {
    if let Some(Record::Enrollment(enrollment)) = store.read()?
        && enrollment.committed()
        && enrollment.credential_expires_at_ms <= now_ms
    {
        let generation = store.generation()?.ok_or(EnrollmentError::Protocol)?;
        withdraw(store, enrollment.pairing_id, generation)?;
    }
    Ok(())
}

fn invite_at(
    store: &mut Store,
    output: &Path,
    user_key: [u8; 32],
    now_ms: i64,
) -> Result<Invitation> {
    check_fresh_invite(store, now_ms)?;
    discard_expired_enrollment(store, now_ms)?;
    abandon_expired_laptop_delivery(store, now_ms)?;
    let transport = TransportIdentity::generate(Side::Laptop)?;
    let secret = openshell_crypto::random_bytes::<32>()?;
    let secret_digest = openshell_crypto::sha256(&secret)?;
    let invitation_id = openshell_crypto::sha256(
        &[
            secret.as_slice(),
            &user_key,
            transport.certificate_der(),
            &openshell_crypto::random_bytes::<16>()?,
        ]
        .concat(),
    )?;
    let expires_at_ms = now_ms + INVITATION_LIFETIME_MS;
    let record = InvitationRecord {
        invitation_id,
        expires_at_ms,
        secret_digest,
        laptop_transport_ca: transport.ca_der().to_vec(),
        laptop_transport_leaf_digest: transport.leaf_digest(),
        user_key_digest: user_key,
    };

    write_invitation_file(output, &record, &secret)?;
    let expected = store.generation()?;
    if let Err(error) = store.commit(expected, &Record::Invitation(record.clone())) {
        let _ = std::fs::remove_file(output);
        return Err(error.into());
    }
    Ok(Invitation { record, transport })
}

/// Verify a one-use claim and durably save the complete claimed enrollment.
///
/// [`StoreError::NotDurable`] means that the claim is saved and can resume,
/// but must not be acknowledged yet.
pub fn claim(
    store: &mut Store,
    request: &Frame,
    now_ms: i64,
    local: LocalEnrollment,
) -> Result<EnrollmentRecord> {
    if request.version != 1 || request.operation != Operation::Claim {
        return Err(EnrollmentError::Protocol);
    }
    let Some(Record::Invitation(invitation)) = store.read()? else {
        return Err(EnrollmentError::Protocol);
    };
    if request.enrollment_id != Some(invitation.invitation_id) {
        return Err(EnrollmentError::Protocol);
    }
    if now_ms >= invitation.expires_at_ms {
        return Err(EnrollmentError::Expired);
    }
    let Some(payload_bytes) = request.data.as_deref() else {
        return Err(EnrollmentError::Protocol);
    };
    let payload: ClaimPayload =
        serde_json::from_slice(payload_bytes).map_err(|_| EnrollmentError::Protocol)?;
    let secret = BASE64
        .decode(payload.secret.as_bytes())
        .map_err(|_| EnrollmentError::Protocol)?;
    let supplied_digest = openshell_crypto::sha256(&secret)?;
    if !openshell_crypto::pki::secret_matches(&invitation.secret_digest, &supplied_digest) {
        return Err(EnrollmentError::InvalidSecret);
    }
    if invitation.user_key_digest == [0; 32] {
        return Err(EnrollmentError::Protocol);
    }
    let Some(pairing_id) = request.pair_id else {
        return Err(EnrollmentError::Protocol);
    };
    let gateway_leaf_digest = decode_digest(&payload.gateway_transport_leaf_digest)?;
    let gateway_transport_ca = BASE64
        .decode(payload.gateway_transport_ca.as_bytes())
        .map_err(|_| EnrollmentError::Protocol)?;
    let receipt = openshell_crypto::sha256(
        &[
            &invitation.invitation_id,
            pairing_id.0.as_slice(),
            &secret,
            &gateway_leaf_digest,
        ]
        .concat(),
    )?;
    let enrollment = EnrollmentRecord {
        invitation_id: invitation.invitation_id,
        pairing_id,
        expires_at_ms: invitation.expires_at_ms,
        gateway_transport_leaf_digest: gateway_leaf_digest,
        gateway_transport_ca,
        laptop_transport_identity: local.laptop_transport_identity,
        profile_name: local.profile_name,
        client_key_reference: local.client_key_reference,
        listen_address: local.listen_address,
        allow_wildcard: local.allow_wildcard,
        local_address: local.local_address,
        signing_request: local.signing_request,
        issuance_receipt: receipt,
        public_client_issuer: Vec::new(),
        issued_leaf: Vec::new(),
        issued_leaf_digest: [0; 32],
        server_ca: Vec::new(),
        subject: String::new(),
        publication_phase: Phase::Claimed,
        credential_expires_at_ms: 0,
        commit_receipt: [0; 32],
    };
    let expected = store.generation()?;
    match store.commit(expected, &Record::Enrollment(enrollment.clone())) {
        // The claim is installed. Finish saving it before it is acknowledged.
        Err(StoreError::NotDurable(_)) => store.sync()?,
        result => {
            result?;
        }
    }
    Ok(enrollment)
}

/// Read the peer's next enrollment record before `deadline`.
///
/// A peer that closes the channel first reports an unexpected end of stream,
/// and an error record is rejected as a protocol failure. The caller checks
/// that the record answers its request.
pub async fn read_reply(channel: &mut Channel, deadline: tokio::time::Instant) -> Result<Frame> {
    let frame = tokio::time::timeout_at(deadline, crate::wire::read_frame(channel))
        .await
        .map_err(|_| EnrollmentError::Deadline)??
        .ok_or_else(|| EnrollmentError::Io(std::io::ErrorKind::UnexpectedEof.into()))?;
    if frame.operation == Operation::Error {
        return Err(EnrollmentError::Protocol);
    }
    Ok(frame)
}

fn write_invitation_file(
    output: &Path,
    record: &InvitationRecord,
    secret: &[u8; 32],
) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let contents = serde_json::to_vec(&InvitationFile {
        version: 1,
        invitation_id: BASE64.encode(record.invitation_id),
        expires_at_ms: record.expires_at_ms,
        secret: BASE64.encode(secret),
        laptop_transport_ca: BASE64.encode(&record.laptop_transport_ca),
        laptop_transport_leaf_digest: BASE64.encode(record.laptop_transport_leaf_digest),
        user_key_digest: BASE64.encode(record.user_key_digest),
    })
    .map_err(|_| EnrollmentError::Protocol)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output)?;
    let result = (|| -> Result<()> {
        file.write_all(&contents)?;
        file.sync_all()?;
        openshell_core::paths::set_file_owner_only(output)
            .map_err(|_| EnrollmentError::Protocol)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(output);
    }
    result
}

fn decode_digest(value: &str) -> Result<[u8; 32]> {
    BASE64
        .decode(value.as_bytes())
        .map_err(|_| EnrollmentError::Protocol)?
        .try_into()
        .map_err(|_| EnrollmentError::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ListenerStateRecord;
    use crate::transport::{ChannelPurpose, PeerTrust, accept, candidate_deadline, dial};
    use crate::wire::PairId;
    use std::os::unix::fs::PermissionsExt;

    fn owner_tempdir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    fn local(transport: &TransportIdentity) -> LocalEnrollment {
        LocalEnrollment {
            profile_name: "tether-demo".into(),
            client_key_reference: "/state/user-key.pem".into(),
            listen_address: "192.0.2.10:18443".into(),
            allow_wildcard: false,
            local_address: "127.0.0.1:17671".into(),
            signing_request: vec![4],
            laptop_transport_identity: transport.into(),
        }
    }

    fn claim_frame(invitation_id: [u8; 32], secret: [u8; 32], pairing_id: PairId) -> Frame {
        let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
        let payload = ClaimPayload {
            secret: BASE64.encode(secret),
            gateway_transport_ca: BASE64.encode(gateway.ca_der()),
            gateway_transport_leaf_digest: BASE64.encode(gateway.leaf_digest()),
        };
        Frame {
            version: 1,
            operation: Operation::Claim,
            pair_id: Some(pairing_id),
            enrollment_id: Some(invitation_id),
            generation: None,
            receipt: Some(gateway.leaf_digest()),
            status: None,
            data: Some(serde_json::to_vec(&payload).unwrap()),
            failure: None,
            message: None,
        }
    }

    fn invitation_secret(path: &Path) -> [u8; 32] {
        let contents = std::fs::read_to_string(path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&contents).unwrap();
        BASE64
            .decode(value["secret"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap()
    }

    #[test]
    fn tether_single_claim() {
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let user_key = [7; 32];
        let output = directory.path().join("invitation.json");
        let invitation = invite(&mut store, &output, user_key).unwrap();
        assert!(output.is_file());
        let mode = std::fs::metadata(&output).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let pairing_id = PairId([9; 16]);
        let first_secret = invitation_secret(&output);
        let first_request = claim_frame(invitation.record.invitation_id, first_secret, pairing_id);
        assert!(matches!(
            claim(
                &mut store,
                &first_request,
                invitation.record.expires_at_ms,
                local(&invitation.transport)
            ),
            Err(EnrollmentError::Expired)
        ));

        // A fresh unused invitation replaces its predecessor.
        let second_output = directory.path().join("invitation-2.json");
        let invitation = invite(&mut store, &second_output, user_key).unwrap();
        let secret = invitation_secret(&second_output);
        assert_eq!(
            invitation.record.secret_digest,
            openshell_crypto::sha256(&secret).unwrap()
        );
        if let Some(Record::Invitation(stored)) = store.read().unwrap() {
            assert_eq!(stored.secret_digest, invitation.record.secret_digest);
        } else {
            panic!("fresh invitation was not stored");
        }
        assert_ne!(
            invitation.record.invitation_id,
            openshell_crypto::sha256(&user_key).unwrap()
        );

        let wrong = claim_frame(invitation.record.invitation_id, [3; 32], pairing_id);
        assert!(matches!(
            claim(
                &mut store,
                &wrong,
                invitation.record.expires_at_ms - 1,
                local(&invitation.transport)
            ),
            Err(EnrollmentError::InvalidSecret)
        ));

        let request = claim_frame(invitation.record.invitation_id, secret, pairing_id);
        let claimed = claim(
            &mut store,
            &request,
            invitation.record.expires_at_ms - 1,
            local(&invitation.transport),
        )
        .unwrap();
        assert_eq!(claimed.pairing_id, pairing_id);
        assert_eq!(claimed.invitation_id, invitation.record.invitation_id);
        assert_eq!(claimed.expires_at_ms, invitation.record.expires_at_ms);
        assert_eq!(claimed.publication_phase, Phase::Claimed);
        // The single commit saves the laptop-local values, not claim data.
        assert_eq!(claimed.profile_name, "tether-demo");
        assert_eq!(claimed.client_key_reference, "/state/user-key.pem");
        assert_eq!(claimed.signing_request, vec![4]);
        assert_eq!(
            claimed.laptop_transport_identity.certificate_der,
            invitation.transport.certificate_der()
        );
        assert!(
            matches!(store.read().unwrap(), Some(Record::Enrollment(saved)) if saved == claimed)
        );
        assert!(matches!(
            claim(
                &mut store,
                &request,
                invitation.record.expires_at_ms - 1,
                local(&invitation.transport)
            ),
            Err(EnrollmentError::Protocol)
        ));
    }

    #[test]
    fn tether_fresh_invite_replaces_stale_enrollment() {
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let output = directory.path().join("invitation.json");
        let invitation = invite(&mut store, &output, [7; 32]).unwrap();
        let request = claim_frame(
            invitation.record.invitation_id,
            invitation_secret(&output),
            PairId([9; 16]),
        );
        let claimed = claim(
            &mut store,
            &request,
            invitation.record.expires_at_ms - 1,
            local(&invitation.transport),
        )
        .unwrap();

        // An enrollment in progress is not replaced before its invitation expires.
        let replacement = directory.path().join("invitation-2.json");
        assert!(matches!(
            check_fresh_invite(&store, claimed.expires_at_ms - 1),
            Err(EnrollmentError::Occupied)
        ));
        assert!(matches!(
            invite(&mut store, &replacement, [7; 32]),
            Err(EnrollmentError::Occupied)
        ));
        assert!(!replacement.exists());
        check_fresh_invite(&store, claimed.expires_at_ms).unwrap();

        // An expired uncommitted enrollment gives way to a fresh invitation.
        let mut expired = claimed;
        expired.expires_at_ms = 1;
        let expected = store.generation().unwrap();
        store
            .commit(expected, &Record::Enrollment(expired))
            .unwrap();
        let fresh = invite(&mut store, &replacement, [7; 32]).unwrap();
        assert!(matches!(store.read().unwrap(),
            Some(Record::Invitation(saved)) if saved == fresh.record));

        // A committed enrollment resumes publication instead.
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let output = directory.path().join("invitation.json");
        let invitation = invite(&mut store, &output, [7; 32]).unwrap();
        claim(
            &mut store,
            &claim_frame(
                invitation.record.invitation_id,
                invitation_secret(&output),
                PairId([9; 16]),
            ),
            invitation.record.expires_at_ms - 1,
            local(&invitation.transport),
        )
        .unwrap();
        let Some(Record::Enrollment(mut committed)) = store.read().unwrap() else {
            panic!("claimed enrollment missing");
        };
        committed.expires_at_ms = 1;
        committed.public_client_issuer = vec![13];
        committed.issued_leaf = vec![14];
        committed.issued_leaf_digest = [15; 32];
        committed.server_ca = vec![16];
        committed.subject = "alice".into();
        committed.credential_expires_at_ms = 4_000_000_000_000;
        committed.commit_receipt = [17; 32];
        committed.publication_phase = Phase::Committed;
        let expected = store.generation().unwrap();
        store
            .commit(expected, &Record::Enrollment(committed.clone()))
            .unwrap();
        let output = directory.path().join("invitation-2.json");
        assert!(matches!(
            invite(&mut store, &output, [7; 32]),
            Err(EnrollmentError::Committed)
        ));
        assert!(!output.exists());

        // Once its credential expired, a fresh invitation discards it.
        committed.credential_expires_at_ms = 1;
        let expected = store.generation().unwrap();
        store
            .commit(expected, &Record::Enrollment(committed))
            .unwrap();
        let fresh = invite(&mut store, &output, [7; 32]).unwrap();
        assert!(matches!(store.read().unwrap(),
            Some(Record::Invitation(saved)) if saved == fresh.record));
    }

    fn listener_state(published_leaf: Vec<u8>) -> ListenerStateRecord {
        let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
        let laptop = TransportIdentity::generate(Side::Laptop).unwrap();
        ListenerStateRecord {
            pairing_id: PairId([9; 16]),
            generation: 1,
            gateway_transport_ca: gateway.ca_der().to_vec(),
            gateway_transport_leaf_digest: gateway.leaf_digest(),
            laptop_transport_identity: (&laptop).into(),
            listen_address: "192.0.2.10:18443".into(),
            allow_wildcard: false,
            local_address: "127.0.0.1:17671".into(),
            publication_receipt: [2; 32],
            enrollment_id: [3; 32],
            published_leaf,
        }
    }

    #[test]
    fn tether_invite_after_expired_withdrawal() {
        // Revoking a pairing whose credential has expired leaves nothing to
        // deliver, so the laptop may enroll again at once.
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let key = openshell_crypto::pki::generate_keypair().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let expired = openshell_crypto::pki::self_signed(params, &key)
            .unwrap()
            .der()
            .to_vec();
        let laptop = listener_state(expired);
        store
            .commit(None, &Record::ListenerState(laptop.clone()))
            .unwrap();
        withdraw(&mut store, laptop.pairing_id, 1).unwrap();
        let fresh = invite(
            &mut store,
            &directory.path().join("invitation.json"),
            [7; 32],
        )
        .unwrap();
        assert!(matches!(store.read().unwrap(),
            Some(Record::Invitation(saved)) if saved == fresh.record));

        // A withdrawal still owed to the gateway blocks a new invitation
        // until the withdrawn credential expires.
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let request = openshell_crypto::pki::create_request(&key).unwrap();
        let verified = openshell_crypto::pki::verify_request(&request).unwrap();
        let chain = openshell_crypto::pki::issue_client(
            &verified,
            "alice",
            utc_now_ms().unwrap() + 86_400_000,
        )
        .unwrap();
        let laptop = listener_state(chain.leaf_der);
        store
            .commit(None, &Record::ListenerState(laptop.clone()))
            .unwrap();
        let pending = withdraw(&mut store, laptop.pairing_id, 1).unwrap();
        let expiry = pending.delivery_expires_at_ms().unwrap();
        let output = directory.path().join("invitation.json");
        assert!(matches!(
            invite(&mut store, &output, [7; 32]),
            Err(EnrollmentError::WithdrawalPending)
        ));
        assert!(matches!(
            check_fresh_invite(&store, expiry - 1),
            Err(EnrollmentError::WithdrawalPending)
        ));
        assert!(!output.exists());
        let fresh = invite_at(&mut store, &output, [7; 32], expiry).unwrap();
        assert!(matches!(store.read().unwrap(),
            Some(Record::Invitation(saved)) if saved == fresh.record));
    }

    #[test]
    fn tether_concurrent_claims() {
        let directory = owner_tempdir();
        let state_dir = directory.path().to_path_buf();
        let mut store = Store::open(&state_dir).unwrap();
        let output = directory.path().join("invitation.json");
        let invitation = invite(&mut store, &output, [7; 32]).unwrap();
        let secret = invitation_secret(&output);
        drop(store);

        // Two gateways present the same invitation at the same time.
        let start = std::sync::Barrier::new(2);
        let claims: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = [PairId([9; 16]), PairId([10; 16])]
                .into_iter()
                .map(|pairing_id| {
                    let request = claim_frame(invitation.record.invitation_id, secret, pairing_id);
                    let local = local(&invitation.transport);
                    let (start, state_dir) = (&start, &state_dir);
                    scope.spawn(move || {
                        start.wait();
                        let mut store = loop {
                            match Store::open(state_dir) {
                                Err(StoreError::AlreadyLocked) => std::thread::yield_now(),
                                result => break result.unwrap(),
                            }
                        };
                        let now_ms = invitation.record.expires_at_ms - 1;
                        claim(&mut store, &request, now_ms, local)
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect()
        });
        let accepted: Vec<_> = claims.iter().flatten().collect();
        assert_eq!(accepted.len(), 1);
        assert!(
            claims
                .iter()
                .any(|claim| matches!(claim, Err(EnrollmentError::Protocol)))
        );

        let store = Store::open(&state_dir).unwrap();
        assert!(matches!(store.read().unwrap(),
            Some(Record::Enrollment(saved)) if saved == *accepted[0]));
    }

    #[tokio::test]
    async fn tether_stalled_enrollment() {
        let laptop = TransportIdentity::generate(Side::Laptop).unwrap();
        let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server_laptop = laptop.clone();
        let server_trust = PeerTrust::new(gateway.ca_der().to_vec(), gateway.leaf_digest(), None);
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let setup_deadline = tokio::time::Instant::now() + std::time::Duration::from_hours(1);
            accept(
                socket,
                Some(&server_trust),
                &server_laptop,
                ChannelPurpose::Resume,
                setup_deadline,
            )
            .await
            .unwrap()
        });
        let mut client = dial(
            &address,
            &PeerTrust::new(
                laptop.ca_der().to_vec(),
                laptop.leaf_digest(),
                Some("laptop.tether.invalid"),
            ),
            &gateway,
            ChannelPurpose::Resume,
            tokio::time::Instant::now() + std::time::Duration::from_hours(1),
        )
        .await
        .unwrap();
        let server = server.await.unwrap();

        // A peer that never sends its record cannot hold the candidate
        // past its budget.
        tokio::time::pause();
        let start = tokio::time::Instant::now();
        assert!(matches!(
            read_reply(&mut client, candidate_deadline(start)).await,
            Err(EnrollmentError::Deadline)
        ));
        assert!(
            start.elapsed()
                <= crate::transport::CANDIDATE_BUDGET + std::time::Duration::from_millis(10)
        );
        tokio::time::resume();
        drop(server);
    }
}
