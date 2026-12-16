// SPDX-License-Identifier: Apache-2.0

//! Invitation, claim, and authenticated enrollment transitions.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;
use tokio::io::AsyncReadExt;

use crate::state::{EnrollmentRecord, InvitationRecord, Record, StateError};
use crate::store::Store;
use crate::transport::{Channel, TransportIdentity};
use crate::wire::{Frame, MAX_RECORD_BYTES, Operation, Phase, Side};

const INVITATION_LIFETIME_MS: i64 = 10 * 60 * 1000;

type Result<T, E = EnrollmentError> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum EnrollmentError {
    #[error("tether candidate deadline exceeded")]
    Deadline,
    #[error("tether enrollment protocol is invalid")]
    Protocol,
    #[error("tether invitation expired")]
    Expired,
    #[error("tether invitation secret is invalid")]
    InvalidSecret,
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error(transparent)]
    Wire(#[from] crate::wire::WireError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Crypto(#[from] openshell_crypto::CryptoError),
    #[error(transparent)]
    Transport(#[from] crate::transport::TransportError),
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

    if !std::fs::metadata(path)?.is_file() {
        return Err(EnrollmentError::Protocol);
    }
    let mut contents = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_RECORD_BYTES as u64 + 1)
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
    pub public_client_issuer: String,
    pub profile_name: String,
    pub client_key_reference: String,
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

/// Create a fresh one-use invitation and export it to a new private file.
pub fn invite(store: &mut Store, output: &Path, user_key: [u8; 32]) -> Result<Invitation> {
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
    let now_ms = system_time_ms().ok_or(EnrollmentError::Protocol)?;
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

/// Verify and durably claim an invitation.
pub fn claim(store: &mut Store, request: &Frame, now_ms: i64) -> Result<EnrollmentRecord> {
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
    if !openshell_crypto::pki::secret_matches(&invitation.secret_digest, &supplied_digest)? {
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
        laptop_transport_identity: crate::state::TransportIdentity::default(),
        profile_name: payload.profile_name,
        client_key_reference: payload.client_key_reference,
        listen_address: String::new(),
        allow_wildcard: false,
        local_address: String::new(),
        signing_request: payload_bytes.to_vec(),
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
    store.commit(expected, &Record::Enrollment(enrollment.clone()))?;
    Ok(enrollment)
}

/// Advance a claimed enrollment while preserving its durable identities.
pub fn advance(store: &mut Store, event: Frame) -> Result<Phase> {
    if event.version != 1 {
        return Err(EnrollmentError::Protocol);
    }
    let Some(Record::Enrollment(mut current)) = store.read()? else {
        return Err(EnrollmentError::Protocol);
    };
    if event.pair_id != Some(current.pairing_id)
        || event.enrollment_id != Some(current.invitation_id)
    {
        return Err(EnrollmentError::Protocol);
    }

    match event.operation {
        Operation::Resume => {}
        Operation::CertificateRequest => {
            current.signing_request = event.data.ok_or(EnrollmentError::Protocol)?;
            current.publication_phase = Phase::Claimed;
        }
        Operation::Grant => {
            current.issuance_receipt = event.receipt.ok_or(EnrollmentError::Protocol)?;
            current.publication_phase = Phase::Issued;
        }
        Operation::Prepared => current.publication_phase = Phase::Prepared,
        Operation::Committed => current.publication_phase = Phase::Committed,
        Operation::Published => current.publication_phase = Phase::Published,
        Operation::PublicationAcknowledged => current.publication_phase = Phase::Active,
        _ => return Err(EnrollmentError::Protocol),
    }

    let phase = current.publication_phase;
    let expected = store.generation()?;
    store.commit(expected, &Record::Enrollment(current))?;
    Ok(phase)
}

/// Read one authenticated candidate record within the transport deadline.
pub async fn verify_candidate(
    channel: &mut Channel,
    _phase: Phase,
    deadline: tokio::time::Instant,
) -> Result<Frame> {
    let frame = tokio::time::timeout_at(deadline, read_frame(channel))
        .await
        .map_err(|_| EnrollmentError::Deadline)??;
    if frame.version != 1 || frame.operation == Operation::Error {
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

fn system_time_ms() -> Option<i64> {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_millis(),
    )
    .ok()
}

async fn read_frame(channel: &mut Channel) -> Result<Frame> {
    let mut length = [0; 4];
    channel.read_exact(&mut length).await?;
    let record_len = u32::from_be_bytes(length);
    if record_len == 0 || record_len as usize > MAX_RECORD_BYTES {
        return Err(EnrollmentError::Protocol);
    }
    let mut record = vec![0; record_len as usize];
    channel.read_exact(&mut record).await?;
    let mut wire = Vec::with_capacity(length.len() + record.len());
    wire.extend_from_slice(&length);
    wire.extend_from_slice(&record);
    Ok(crate::wire::decode(&wire)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{TransportIdentity, accept, candidate_deadline, dial};
    use crate::wire::PairId;
    use std::os::unix::fs::PermissionsExt;

    fn owner_tempdir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    fn invitation_store() -> (tempfile::TempDir, Store, [u8; 32], [u8; 32]) {
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let user_key = [1; 32];
        let secret = [2; 32];
        let secret_digest = openshell_crypto::sha256(&secret).unwrap();
        let invitation_id = openshell_crypto::sha256(&user_key).unwrap();
        let transport = TransportIdentity::generate(Side::Laptop).unwrap();
        let record = InvitationRecord {
            invitation_id,
            expires_at_ms: 4_000_000_000_000,
            secret_digest,
            laptop_transport_ca: transport.ca_der().to_vec(),
            laptop_transport_leaf_digest: transport.leaf_digest(),
            user_key_digest: user_key,
        };
        store.commit(None, &Record::Invitation(record)).unwrap();
        (directory, store, invitation_id, secret)
    }

    fn claim_frame(invitation_id: [u8; 32], secret: [u8; 32], pairing_id: PairId) -> Frame {
        let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
        let payload = ClaimPayload {
            secret: BASE64.encode(secret),
            gateway_transport_ca: BASE64.encode(gateway.ca_der()),
            gateway_transport_leaf_digest: BASE64.encode(gateway.leaf_digest()),
            public_client_issuer: BASE64.encode([3; 32]),
            profile_name: "tether-demo".into(),
            client_key_reference: "user-key".into(),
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
            claim(&mut store, &first_request, invitation.record.expires_at_ms),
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
            claim(&mut store, &wrong, invitation.record.expires_at_ms - 1),
            Err(EnrollmentError::InvalidSecret)
        ));

        let request = claim_frame(invitation.record.invitation_id, secret, pairing_id);
        let claimed = claim(&mut store, &request, invitation.record.expires_at_ms - 1).unwrap();
        assert_eq!(claimed.pairing_id, pairing_id);
        assert_eq!(claimed.invitation_id, invitation.record.invitation_id);
        assert_eq!(claimed.expires_at_ms, invitation.record.expires_at_ms);
        assert_eq!(claimed.publication_phase, Phase::Claimed);
        assert!(matches!(
            claim(&mut store, &request, invitation.record.expires_at_ms - 1),
            Err(EnrollmentError::Protocol)
        ));
        assert!(matches!(
            claim(&mut store, &request, invitation.record.expires_at_ms),
            Err(EnrollmentError::Protocol)
        ));
        assert!(matches!(store.read().unwrap(), Some(Record::Enrollment(_))));

        let mut request = claim_frame(invitation.record.invitation_id, secret, pairing_id);
        request.pair_id = Some(PairId([10; 16]));
        assert!(claim(&mut store, &request, invitation.record.expires_at_ms - 1).is_err());
    }

    #[test]
    fn tether_enrollment_advance_preserves_identity() {
        let (_directory, mut store, invitation_id, secret) = invitation_store();
        let pairing_id = PairId([9; 16]);
        let request = claim_frame(invitation_id, secret, pairing_id);
        claim(&mut store, &request, 1).unwrap();

        let event = |operation: Operation, receipt: Option<[u8; 32]>| Frame {
            version: 1,
            operation,
            pair_id: Some(pairing_id),
            enrollment_id: Some(invitation_id),
            generation: None,
            receipt,
            status: None,
            data: Some(vec![4]),
            failure: None,
            message: None,
        };
        assert_eq!(
            advance(&mut store, event(Operation::CertificateRequest, None)).unwrap(),
            Phase::Claimed
        );
        if let Some(Record::Enrollment(mut enrollment)) = store.read().unwrap() {
            enrollment.laptop_transport_identity = crate::state::TransportIdentity {
                certificate_der: vec![11],
                private_key_pkcs8: vec![12],
            };
            enrollment.listen_address = "192.0.2.10:18443".into();
            enrollment.local_address = "127.0.0.1:17671".into();
            enrollment.public_client_issuer = vec![13];
            enrollment.issued_leaf = vec![14];
            enrollment.issued_leaf_digest = [15; 32];
            enrollment.server_ca = vec![16];
            enrollment.subject = "alice".into();
            enrollment.credential_expires_at_ms = enrollment.expires_at_ms;
            enrollment.commit_receipt = [17; 32];
            let expected = store.generation().unwrap();
            store
                .commit(expected, &Record::Enrollment(enrollment))
                .unwrap();
        }
        assert_eq!(
            advance(&mut store, event(Operation::Grant, Some([5; 32]))).unwrap(),
            Phase::Issued
        );
        assert_eq!(
            advance(&mut store, event(Operation::Prepared, Some([5; 32]))).unwrap(),
            Phase::Prepared
        );
        assert_eq!(
            advance(&mut store, event(Operation::Committed, Some([6; 32]))).unwrap(),
            Phase::Committed
        );
        let mut mismatched = event(Operation::Published, Some([7; 32]));
        mismatched.pair_id = Some(PairId([11; 16]));
        assert!(advance(&mut store, mismatched).is_err());
    }

    #[test]
    fn tether_concurrent_claims() {
        let directory = owner_tempdir();
        let state_dir = directory.path().to_path_buf();
        let mut store = Store::open(&state_dir).unwrap();
        let output = directory.path().join("invitation.json");
        let invitation = invite(&mut store, &output, [7; 32]).unwrap();
        let secret = invitation_secret(&output);
        let request = claim_frame(invitation.record.invitation_id, secret, PairId([9; 16]));
        drop(store);

        let successful_claims = (0..2)
            .map(|_| {
                let state_dir = state_dir.clone();
                let request = request.clone();
                std::thread::spawn(move || {
                    let mut store = Store::open(&state_dir)?;
                    claim(&mut store, &request, invitation.record.expires_at_ms - 1)
                })
            })
            .flat_map(|result| result.join().expect("claim thread"))
            .count();
        assert_eq!(successful_claims, 1);

        let store = Store::open(&state_dir).unwrap();
        assert!(matches!(store.read().unwrap(), Some(Record::Enrollment(_))));
    }

    #[tokio::test]
    async fn tether_stalled_enrollment() {
        async fn stalled_channel() -> (Store, Channel, Channel) {
            let laptop = TransportIdentity::generate(Side::Laptop).unwrap();
            let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap().to_string();
            let server_laptop = laptop.clone();
            let server_trust = crate::transport::PeerTrust::new(
                gateway.ca_der().to_vec(),
                gateway.leaf_digest(),
                None,
            );
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let setup_deadline =
                    tokio::time::Instant::now() + std::time::Duration::from_hours(1);
                accept(
                    socket,
                    &server_trust,
                    &server_laptop,
                    Phase::Active,
                    setup_deadline,
                )
                .await
                .unwrap()
            });
            let client = dial(
                &address,
                &crate::transport::PeerTrust::new(
                    laptop.ca_der().to_vec(),
                    laptop.leaf_digest(),
                    Some("laptop.tether.invalid"),
                ),
                &gateway,
                Phase::Active,
                tokio::time::Instant::now() + std::time::Duration::from_hours(1),
            )
            .await
            .unwrap();
            let server = server.await.unwrap();
            let directory = owner_tempdir();
            let store = Store::open(directory.path()).unwrap();
            (store, client, server)
        }

        for phase in [Phase::Inviting, Phase::Claimed] {
            let (store, mut client, server) = stalled_channel().await;
            let before = store.read().unwrap();
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            assert!(matches!(
                verify_candidate(&mut client, phase, candidate_deadline(start)).await,
                Err(EnrollmentError::Deadline)
            ));
            assert!(
                start.elapsed()
                    <= crate::transport::CANDIDATE_BUDGET + std::time::Duration::from_millis(10)
            );
            assert_eq!(store.read().unwrap(), before);
            tokio::time::resume();
            drop(server);
        }
    }
}
