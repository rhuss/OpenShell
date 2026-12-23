// SPDX-License-Identifier: Apache-2.0

//! Versioned tether state records and transition rules.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;
use thiserror::Error;

use crate::Digest;
use crate::encoding::{binary, fixed, fixed_option};
use crate::wire::{Generation, PairId, Phase, RevocationStatus, Side};

pub const STATE_VERSION: u8 = 1;

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Record {
    Invitation(InvitationRecord),
    Enrollment(EnrollmentRecord),
    Grant(GrantRecord),
    ListenerState(ListenerStateRecord),
    Revocation(RevocationRecord),
}

impl Record {
    #[must_use]
    pub fn pairing_id(&self) -> Option<PairId> {
        match self {
            Self::Invitation(_) => None,
            Self::Enrollment(record) => Some(record.pairing_id),
            Self::Grant(record) => Some(record.pairing_id),
            Self::ListenerState(record) => Some(record.pairing_id),
            Self::Revocation(record) => Some(record.pairing_id),
        }
    }

    /// The invitation this record started from. Unlike the pairing, it is
    /// known before a gateway claims the invitation.
    #[must_use]
    pub fn enrollment_id(&self) -> Digest {
        match self {
            Self::Invitation(record) => record.invitation_id,
            Self::Enrollment(record) => record.invitation_id,
            Self::Grant(record) => record.enrollment_id,
            Self::ListenerState(record) => record.enrollment_id,
            Self::Revocation(record) => record.enrollment_id,
        }
    }

    #[must_use]
    pub fn generation(&self) -> Option<Generation> {
        match self {
            Self::Grant(record) => Some(record.generation),
            Self::ListenerState(record) => Some(record.generation),
            Self::Revocation(record) => Some(record.generation),
            Self::Invitation(_) | Self::Enrollment(_) => None,
        }
    }

    pub fn validate(&self) -> Result<(), StateError> {
        match self {
            Self::Invitation(record) => {
                nonempty_digest(&record.invitation_id)?;
                nonempty_digest(&record.secret_digest)?;
                nonempty_digest(&record.laptop_transport_leaf_digest)?;
                nonempty_digest(&record.user_key_digest)?;
                nonempty_bytes(&record.laptop_transport_ca)?;
                positive_time(record.expires_at_ms)?;
            }
            Self::Enrollment(record) => {
                nonempty_digest(&record.invitation_id)?;
                positive_time(record.expires_at_ms)?;
                nonempty_digest(&record.gateway_transport_leaf_digest)?;
                nonempty_digest(&record.issuance_receipt)?;
                nonempty_bytes(&record.signing_request)?;
                nonempty_string(&record.profile_name)?;
                nonempty_string(&record.client_key_reference)?;
                nonempty_bytes(&record.gateway_transport_ca)?;
                nonempty_identity(&record.laptop_transport_identity)?;
                nonempty_string(&record.listen_address)?;
                nonempty_string(&record.local_address)?;
                match record.publication_phase {
                    Phase::Claimed => {}
                    Phase::Issued | Phase::Committed => {
                        nonempty_bytes(&record.public_client_issuer)?;
                        nonempty_bytes(&record.issued_leaf)?;
                        nonempty_digest(&record.issued_leaf_digest)?;
                        nonempty_bytes(&record.server_ca)?;
                        nonempty_string(&record.subject)?;
                        positive_time(record.credential_expires_at_ms)?;
                        nonempty_digest(&record.commit_receipt)?;
                    }
                    _ => return Err(StateError::InvalidRecord),
                }
            }
            Self::Grant(record) => {
                positive_generation(record.generation)?;
                nonempty_digest(&record.enrollment_id)?;
                nonempty_digest(&record.issued_leaf_digest)?;
                nonempty_digest(&record.commit_receipt)?;
                nonempty_bytes(&record.laptop_transport_ca)?;
                nonempty_bytes(&record.public_client_issuer)?;
                nonempty_bytes(&record.issued_leaf)?;
                nonempty_bytes(&record.server_ca)?;
                nonempty_string(&record.subject)?;
                nonempty_string(&record.evidence_path)?;
                if record.addresses.is_empty() {
                    return Err(StateError::InvalidRecord);
                }
                positive_time(record.expires_at_ms)?;
                if !matches!(
                    record.phase,
                    Phase::Issued
                        | Phase::Prepared
                        | Phase::Committed
                        | Phase::Published
                        | Phase::Active
                        | Phase::RevocationPending
                ) {
                    return Err(StateError::InvalidRecord);
                }
            }
            Self::ListenerState(record) => {
                positive_generation(record.generation)?;
                nonempty_digest(&record.gateway_transport_leaf_digest)?;
                nonempty_bytes(&record.gateway_transport_ca)?;
                nonempty_identity(&record.laptop_transport_identity)?;
                nonempty_string(&record.listen_address)?;
                nonempty_string(&record.local_address)?;
                nonempty_digest(&record.publication_receipt)?;
                nonempty_digest(&record.enrollment_id)?;
                nonempty_bytes(&record.published_leaf)?;
            }
            Self::Revocation(record) => {
                positive_generation(record.generation)?;
                if let Some(leaf) = &record.dedicated_leaf_digest {
                    nonempty_digest(leaf)?;
                }
                nonempty_digest(&record.receipt)?;
                nonempty_digest(&record.enrollment_id)?;
                positive_time(record.decided_at_ms)?;
                match (record.status, &record.control) {
                    // Pending always means a delivery obligation remains.
                    (RevocationStatus::None, _) | (RevocationStatus::Pending, None) => {
                        return Err(StateError::InvalidRecord);
                    }
                    (_, None) => {}
                    // The laptop keeps its identity after confirmation to
                    // finish the delivery exchange. A gateway record may still
                    // hold one that belongs in a [`WithdrawalDelivery`].
                    (_, Some(control)) => control.validate(record.side)?,
                }
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Invitation(_) => "Invitation",
            Self::Enrollment(_) => "Enrollment",
            Self::Grant(_) => "Grant",
            Self::ListenerState(_) => "ListenerState",
            Self::Revocation(_) => "Revocation",
        };
        f.debug_struct("Record")
            .field("kind", &format_args!("{kind}"))
            .field("pairing_id", &self.pairing_id())
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct InvitationRecord {
    #[serde(with = "fixed")]
    pub invitation_id: Digest,
    pub expires_at_ms: i64,
    #[serde(with = "fixed")]
    pub secret_digest: Digest,
    #[serde(with = "binary")]
    pub laptop_transport_ca: Vec<u8>,
    #[serde(with = "fixed")]
    pub laptop_transport_leaf_digest: Digest,
    #[serde(with = "fixed")]
    pub user_key_digest: Digest,
}

/// Laptop enrollment from claim until publication.
///
/// The laptop advances `publication_phase` from `Claimed` to `Issued` when it
/// saves the grant material, and to `Committed` when the gateway commits.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct EnrollmentRecord {
    #[serde(with = "fixed")]
    pub invitation_id: Digest,
    pub pairing_id: PairId,
    pub expires_at_ms: i64,
    #[serde(with = "fixed")]
    pub gateway_transport_leaf_digest: Digest,
    #[serde(with = "binary")]
    pub gateway_transport_ca: Vec<u8>,
    pub laptop_transport_identity: StoredTransportIdentity,
    pub profile_name: String,
    pub client_key_reference: String,
    pub listen_address: String,
    pub allow_wildcard: bool,
    pub local_address: String,
    #[serde(with = "binary")]
    pub signing_request: Vec<u8>,
    #[serde(with = "fixed")]
    pub issuance_receipt: Digest,
    #[serde(with = "binary")]
    pub public_client_issuer: Vec<u8>,
    #[serde(with = "binary")]
    pub issued_leaf: Vec<u8>,
    #[serde(with = "fixed")]
    pub issued_leaf_digest: Digest,
    #[serde(with = "binary")]
    pub server_ca: Vec<u8>,
    pub subject: String,
    pub publication_phase: Phase,
    pub credential_expires_at_ms: i64,
    #[serde(with = "fixed")]
    pub commit_receipt: Digest,
}

impl EnrollmentRecord {
    /// Whether the gateway committed this enrollment's grant.
    #[must_use]
    pub fn committed(&self) -> bool {
        self.publication_phase == Phase::Committed
    }

    /// Whether the gateway may hold a commitment for this enrollment.
    ///
    /// The laptop saves `Issued` before it reports that it is prepared, and
    /// the gateway commits on that report. From then on a lost reply may have
    /// been the commitment.
    #[must_use]
    pub fn possibly_committed(&self) -> bool {
        matches!(self.publication_phase, Phase::Issued | Phase::Committed)
    }

    /// Whether the laptop cannot tell if the gateway committed, so that only
    /// the gateway's owner can end the pairing it may hold.
    #[must_use]
    pub fn commitment_unknown(&self) -> bool {
        self.possibly_committed() && !self.committed()
    }

    /// When this enrollment can no longer be finished: with its credential
    /// once the gateway may have committed it, and with its invitation before.
    #[must_use]
    pub fn recovery_expires_at_ms(&self) -> i64 {
        if self.possibly_committed() {
            self.credential_expires_at_ms
        } else {
            self.expires_at_ms
        }
    }
}

/// The identity a gateway claims an invitation with.
///
/// The laptop pins this identity when it accepts the claim, so the gateway
/// saves it before it sends one and claims the same invitation only with it.
/// An attempt is kept apart from [`Record`]: it proves nothing about the
/// laptop and is no pairing to report, dial, admit or withdraw.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct EnrollmentAttempt {
    #[serde(with = "fixed")]
    pub invitation_id: Digest,
    pub pairing_id: PairId,
    #[serde(with = "binary")]
    pub gateway_transport_ca: Vec<u8>,
    pub gateway_transport_identity: StoredTransportIdentity,
}

impl EnrollmentAttempt {
    pub fn validate(&self) -> Result<(), StateError> {
        nonempty_digest(&self.invitation_id)?;
        nonempty_bytes(&self.gateway_transport_ca)?;
        nonempty_identity(&self.gateway_transport_identity)
    }

    /// The transport identity, complete enough to repeat the claim.
    pub fn transport(
        &self,
    ) -> Result<crate::transport::TransportIdentity, crate::transport::TransportError> {
        Ok(
            crate::transport::TransportIdentity::try_from(&self.gateway_transport_identity)?
                .with_ca(self.gateway_transport_ca.clone()),
        )
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct GrantRecord {
    pub pairing_id: PairId,
    #[serde(with = "fixed")]
    pub enrollment_id: Digest,
    pub generation: Generation,
    pub phase: Phase,
    pub addresses: Vec<String>,
    #[serde(with = "binary")]
    pub laptop_transport_ca: Vec<u8>,
    #[serde(with = "fixed")]
    pub laptop_transport_leaf_digest: Digest,
    pub gateway_transport_identity: StoredTransportIdentity,
    pub subject: String,
    pub evidence_path: String,
    #[serde(default, with = "fixed_option")]
    pub evidence_key_digest: Option<Digest>,
    #[serde(with = "binary")]
    pub public_client_issuer: Vec<u8>,
    #[serde(with = "binary")]
    pub issued_leaf: Vec<u8>,
    #[serde(with = "fixed")]
    pub issued_leaf_digest: Digest,
    pub expires_at_ms: i64,
    #[serde(with = "binary")]
    pub server_ca: Vec<u8>,
    #[serde(with = "fixed")]
    pub commit_receipt: Digest,
}

/// Published laptop pairing served by `tether listen`.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ListenerStateRecord {
    pub pairing_id: PairId,
    pub generation: Generation,
    #[serde(with = "binary")]
    pub gateway_transport_ca: Vec<u8>,
    #[serde(with = "fixed")]
    pub gateway_transport_leaf_digest: Digest,
    pub laptop_transport_identity: StoredTransportIdentity,
    pub listen_address: String,
    pub allow_wildcard: bool,
    pub local_address: String,
    #[serde(with = "fixed")]
    pub publication_receipt: Digest,
    #[serde(with = "fixed")]
    pub enrollment_id: Digest,
    #[serde(with = "binary")]
    pub published_leaf: Vec<u8>,
}

/// Terminal withdrawal of a pairing.
///
/// `status` is `Pending` until the peer confirms the decision. After that, the
/// laptop keeps `control` to finish the delivery exchange until the gateway
/// answers its delivery receipt. The gateway moves its `control` to a
/// [`WithdrawalDelivery`], because older builds refuse a confirmed gateway
/// record that still has one.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub pairing_id: PairId,
    pub generation: Generation,
    /// Digest of the withdrawn dedicated client leaf, when this owner holds
    /// one. A laptop enrollment withdrawn before it received its grant has
    /// none.
    #[serde(with = "fixed_option")]
    pub dedicated_leaf_digest: Option<Digest>,
    pub decided_at_ms: i64,
    pub status: RevocationStatus,
    #[serde(with = "fixed")]
    pub receipt: Digest,
    #[serde(with = "fixed")]
    pub enrollment_id: Digest,
    pub side: Side,
    pub control: Option<RevocationControl>,
}

/// Transport material retained to deliver a withdrawal to the peer.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RevocationControl {
    #[serde(with = "binary")]
    pub peer_ca: Vec<u8>,
    #[serde(with = "fixed")]
    pub peer_leaf_digest: Digest,
    pub identity: StoredTransportIdentity,
    #[serde(with = "fixed")]
    pub commit_receipt: Digest,
    pub endpoint: RevocationEndpoint,
    /// Expiry of the withdrawn dedicated credential. Past it the peer can no
    /// longer use the pairing, so the delivery obligation may be dropped.
    pub credential_expires_at_ms: i64,
}

impl RevocationControl {
    fn validate(&self, side: Side) -> Result<(), StateError> {
        nonempty_digest(&self.peer_leaf_digest)?;
        nonempty_digest(&self.commit_receipt)?;
        nonempty_bytes(&self.peer_ca)?;
        nonempty_identity(&self.identity)?;
        positive_time(self.credential_expires_at_ms)?;
        match (&self.endpoint, side) {
            (RevocationEndpoint::Dial(_), Side::Gateway)
            | (RevocationEndpoint::Listen { .. }, Side::Laptop) => Ok(()),
            _ => Err(StateError::InvalidRecord),
        }
    }
}

/// How long the gateway repeats its final withdrawal reply after the laptop
/// confirmed the withdrawal.
pub const REPLY_RETRY: Duration = Duration::from_hours(24);

/// What the gateway needs to repeat its final reply to a laptop that confirmed
/// a withdrawal.
///
/// It is kept apart from the confirmed [`RevocationRecord`] and means nothing
/// without it.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct WithdrawalDelivery {
    pub pairing_id: PairId,
    #[serde(with = "fixed")]
    pub enrollment_id: Digest,
    #[serde(with = "fixed")]
    pub receipt: Digest,
    /// When the gateway saved the laptop's confirmation.
    pub confirmed_at_ms: i64,
    pub control: RevocationControl,
}

impl WithdrawalDelivery {
    pub fn validate(&self) -> Result<(), StateError> {
        nonempty_digest(&self.enrollment_id)?;
        nonempty_digest(&self.receipt)?;
        positive_time(self.confirmed_at_ms)?;
        self.control.validate(Side::Gateway)
    }

    /// Whether this belongs to the withdrawal in `revoked`.
    #[must_use]
    pub fn belongs_to(&self, revoked: &RevocationRecord) -> bool {
        revoked.side == Side::Gateway
            && self.pairing_id == revoked.pairing_id
            && self.enrollment_id == revoked.enrollment_id
            && self.receipt == revoked.receipt
    }

    /// When the gateway stops repeating the reply, seen from `now_ms`.
    ///
    /// A confirmation in the future means that the clock was ahead then or is
    /// behind now. It counts as `now_ms` here, but the saved time stays, so the
    /// end is right again once the clock is.
    #[must_use]
    pub fn ends_at_ms(&self, now_ms: i64) -> i64 {
        let limit = i64::try_from(REPLY_RETRY.as_millis()).unwrap_or(i64::MAX);
        self.confirmed_at_ms
            .min(now_ms)
            .saturating_add(limit)
            .min(self.control.credential_expires_at_ms)
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationEndpoint {
    Dial(Vec<String>),
    Listen {
        address: String,
        allow_wildcard: bool,
    },
}

/// Persisted transport leaf and private key. The transport CA key is never
/// saved.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoredTransportIdentity {
    #[serde(with = "binary")]
    pub certificate_der: Vec<u8>,
    #[serde(with = "binary")]
    pub private_key_pkcs8: Vec<u8>,
}

impl fmt::Debug for StoredTransportIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredTransportIdentity")
            .field("certificate_der", &self.certificate_der.len())
            .field("private_key", &"[redacted]")
            .finish()
    }
}

impl From<&crate::transport::TransportIdentity> for StoredTransportIdentity {
    fn from(identity: &crate::transport::TransportIdentity) -> Self {
        Self {
            certificate_der: identity.certificate_der().to_vec(),
            private_key_pkcs8: identity.private_key_pkcs8(),
        }
    }
}

impl TryFrom<&StoredTransportIdentity> for crate::transport::TransportIdentity {
    type Error = crate::transport::TransportError;

    fn try_from(stored: &StoredTransportIdentity) -> Result<Self, Self::Error> {
        Self::from_parts(
            stored.certificate_der.clone(),
            stored.private_key_pkcs8.clone(),
        )
    }
}

pub fn validate_transition(current: Option<&Record>, next: &Record) -> Result<(), StateError> {
    let continues = |current: &Record| current.pairing_id() == next.pairing_id();
    let allowed = match (current, next) {
        (None, Record::Invitation(_) | Record::Grant(_) | Record::ListenerState(_))
        | (Some(Record::Invitation(_)), Record::Invitation(_) | Record::Enrollment(_)) => true,
        // A fresh invitation may replace an enrollment the laptop does not
        // know to be committed. Callers check that its invitation has expired.
        (Some(Record::Enrollment(enrollment)), Record::Invitation(_)) => !enrollment.committed(),
        (
            Some(current @ Record::Enrollment(_)),
            Record::Enrollment(_) | Record::ListenerState(_),
        )
        | (Some(current @ Record::Grant(_)), Record::Grant(_) | Record::Revocation(_))
        | (Some(current @ Record::ListenerState(_)), Record::Revocation(_)) => continues(current),
        // The laptop owner may withdraw an enrollment. One the laptop does not
        // know to be committed, or whose credential expired before the
        // decision, owes no delivery; otherwise the gateway holds the
        // commitment and must learn of the withdrawal.
        (Some(Record::Enrollment(enrollment)), Record::Revocation(revoked)) => {
            let owed = enrollment.committed()
                && revoked.decided_at_ms < enrollment.credential_expires_at_ms;
            revoked.pairing_id == enrollment.pairing_id
                && revoked.side == Side::Laptop
                && revoked.control.is_some() == owed
        }
        (Some(Record::Revocation(revoked)), Record::Revocation(updated)) => {
            revocation_update_allowed(revoked, updated)
        }
        (Some(Record::Revocation(revoked)), next) => replaces_revocation(revoked, next),
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(StateError::InvalidTransition)
    }
}

/// A saved decision only moves to `Confirmed`, keeping its identity. The
/// delivery transport is either kept across that step or dropped.
fn revocation_update_allowed(revoked: &RevocationRecord, updated: &RevocationRecord) -> bool {
    updated.pairing_id == revoked.pairing_id
        && updated.receipt == revoked.receipt
        && updated.enrollment_id == revoked.enrollment_id
        && updated.side == revoked.side
        && updated.decided_at_ms == revoked.decided_at_ms
        && updated.dedicated_leaf_digest == revoked.dedicated_leaf_digest
        && updated.status == RevocationStatus::Confirmed
        && (updated.control.is_none()
            || (revoked.status == RevocationStatus::Pending && updated.control == revoked.control))
}

/// A withdrawn pairing gives way to a new enrollment on the same side.
///
/// The gateway owner's own decision suffices for a new grant: a pending
/// delivery to the old laptop is best effort and ends with the replacement.
/// The laptop starts a new invitation only once no delivery remains pending.
fn replaces_revocation(revoked: &RevocationRecord, next: &Record) -> bool {
    match next {
        Record::Grant(grant) => {
            revoked.side == Side::Gateway
                && grant.pairing_id != revoked.pairing_id
                && grant.enrollment_id != revoked.enrollment_id
        }
        Record::Invitation(_) => {
            revoked.side == Side::Laptop
                && (revoked.status == RevocationStatus::Confirmed || revoked.control.is_none())
        }
        _ => false,
    }
}

#[derive(Debug, Error)]
pub enum StateError {
    #[error("invalid tether record")]
    InvalidRecord,
    #[error("invalid tether state transition")]
    InvalidTransition,
}

fn nonempty_digest(digest: &Digest) -> Result<(), StateError> {
    if digest.iter().all(|byte| *byte == 0) {
        Err(StateError::InvalidRecord)
    } else {
        Ok(())
    }
}

fn nonempty_identity(identity: &StoredTransportIdentity) -> Result<(), StateError> {
    nonempty_bytes(&identity.certificate_der)?;
    nonempty_bytes(&identity.private_key_pkcs8)
}

fn nonempty_bytes(bytes: &[u8]) -> Result<(), StateError> {
    if bytes.is_empty() {
        Err(StateError::InvalidRecord)
    } else {
        Ok(())
    }
}

fn nonempty_string(value: &str) -> Result<(), StateError> {
    if value.is_empty() {
        Err(StateError::InvalidRecord)
    } else {
        Ok(())
    }
}

fn positive_time(value: i64) -> Result<(), StateError> {
    if value > 0 {
        Ok(())
    } else {
        Err(StateError::InvalidRecord)
    }
}

fn positive_generation(value: Generation) -> Result<(), StateError> {
    if value > 0 {
        Ok(())
    } else {
        Err(StateError::InvalidRecord)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> StoredTransportIdentity {
        StoredTransportIdentity {
            certificate_der: vec![1],
            private_key_pkcs8: vec![2],
        }
    }

    fn invitation() -> Record {
        Record::Invitation(InvitationRecord {
            invitation_id: [1; 32],
            expires_at_ms: 4_000_000_000_000,
            secret_digest: [2; 32],
            laptop_transport_ca: vec![3],
            laptop_transport_leaf_digest: [4; 32],
            user_key_digest: [5; 32],
        })
    }

    fn enrollment(phase: Phase) -> EnrollmentRecord {
        EnrollmentRecord {
            invitation_id: [1; 32],
            pairing_id: PairId([9; 16]),
            expires_at_ms: 4_000_000_000_000,
            gateway_transport_leaf_digest: [6; 32],
            gateway_transport_ca: vec![7],
            laptop_transport_identity: identity(),
            profile_name: "tether-demo".into(),
            client_key_reference: "/state/user-key.pem".into(),
            listen_address: "192.0.2.10:18443".into(),
            allow_wildcard: false,
            local_address: "127.0.0.1:17671".into(),
            signing_request: vec![8],
            issuance_receipt: [9; 32],
            public_client_issuer: vec![10],
            issued_leaf: vec![11],
            issued_leaf_digest: [12; 32],
            server_ca: vec![13],
            subject: "alice".into(),
            publication_phase: phase,
            credential_expires_at_ms: 4_000_000_000_000,
            commit_receipt: [14; 32],
        }
    }

    fn revocation(side: Side, control: bool) -> RevocationRecord {
        RevocationRecord {
            pairing_id: PairId([9; 16]),
            generation: 2,
            dedicated_leaf_digest: Some([12; 32]),
            decided_at_ms: 1,
            status: if control {
                RevocationStatus::Pending
            } else {
                RevocationStatus::Confirmed
            },
            receipt: [15; 32],
            enrollment_id: [1; 32],
            side,
            control: control.then(|| RevocationControl {
                peer_ca: vec![16],
                peer_leaf_digest: [17; 32],
                identity: identity(),
                commit_receipt: [14; 32],
                endpoint: match side {
                    Side::Gateway => RevocationEndpoint::Dial(vec!["192.0.2.10:18443".into()]),
                    Side::Laptop => RevocationEndpoint::Listen {
                        address: "192.0.2.10:18443".into(),
                        allow_wildcard: false,
                    },
                },
                credential_expires_at_ms: 4_000_000_000_000,
            }),
        }
    }

    #[test]
    fn tether_enrollment_phases() {
        for phase in [Phase::Claimed, Phase::Issued, Phase::Committed] {
            Record::Enrollment(enrollment(phase)).validate().unwrap();
        }
        for phase in [Phase::Prepared, Phase::Published, Phase::Active] {
            assert!(Record::Enrollment(enrollment(phase)).validate().is_err());
        }
    }

    #[test]
    fn tether_recovery_deadline_follows_the_commitment() {
        for (phase, possibly_committed) in [
            (Phase::Claimed, false),
            (Phase::Issued, true),
            (Phase::Committed, true),
        ] {
            let mut enrollment = enrollment(phase);
            enrollment.expires_at_ms = 1;
            enrollment.credential_expires_at_ms = 2;
            assert_eq!(enrollment.possibly_committed(), possibly_committed);
            assert_eq!(enrollment.commitment_unknown(), phase == Phase::Issued);
            assert_eq!(
                enrollment.recovery_expires_at_ms(),
                if possibly_committed { 2 } else { 1 }
            );
        }
    }

    #[test]
    fn tether_enrollment_replacement() {
        // Only an enrollment the gateway never committed gives way to a new
        // invitation or to a local discard.
        for phase in [Phase::Claimed, Phase::Issued] {
            let current = Record::Enrollment(enrollment(phase));
            validate_transition(Some(&current), &invitation()).unwrap();
            validate_transition(
                Some(&current),
                &Record::Revocation(revocation(Side::Laptop, false)),
            )
            .unwrap();
        }
        // A committed enrollment owes the gateway its withdrawal.
        let committed = Record::Enrollment(enrollment(Phase::Committed));
        assert!(validate_transition(Some(&committed), &invitation()).is_err());
        assert!(
            validate_transition(
                Some(&committed),
                &Record::Revocation(revocation(Side::Laptop, false)),
            )
            .is_err()
        );
        validate_transition(
            Some(&committed),
            &Record::Revocation(revocation(Side::Laptop, true)),
        )
        .unwrap();
        let claimed = Record::Enrollment(enrollment(Phase::Claimed));
        assert!(
            validate_transition(
                Some(&claimed),
                &Record::Revocation(revocation(Side::Laptop, true)),
            )
            .is_err()
        );
        // A committed enrollment whose credential expired before the
        // decision is discarded too.
        let mut expired = enrollment(Phase::Committed);
        expired.credential_expires_at_ms = 1;
        validate_transition(
            Some(&Record::Enrollment(expired)),
            &Record::Revocation(revocation(Side::Laptop, false)),
        )
        .unwrap();
    }

    #[test]
    fn tether_pending_withdrawal_owes_delivery() {
        Record::Revocation(revocation(Side::Gateway, true))
            .validate()
            .unwrap();
        Record::Revocation(revocation(Side::Gateway, false))
            .validate()
            .unwrap();
        let mut pending_without_delivery = revocation(Side::Gateway, false);
        pending_without_delivery.status = RevocationStatus::Pending;
        assert!(
            Record::Revocation(pending_without_delivery)
                .validate()
                .is_err()
        );
        let mut mismatched = revocation(Side::Gateway, true);
        mismatched.side = Side::Laptop;
        assert!(Record::Revocation(mismatched).validate().is_err());
    }
}
