// SPDX-License-Identifier: Apache-2.0

//! Versioned tether state records and transition rules.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize, Serializer, de::Error as _};
use std::fmt;
use thiserror::Error;

use crate::Digest;
use crate::wire::{Generation, PairId, Phase, RevocationStatus};

pub const STATE_VERSION: u8 = 1;

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Record {
    Invitation(InvitationRecord),
    Enrollment(EnrollmentRecord),
    Grant(GrantRecord),
    ListenerState(ListenerStateRecord),
    Registration(RegistrationRecord),
    Revocation(RevocationRecord),
}

impl Record {
    #[must_use]
    pub fn kind(&self) -> RecordKind {
        match self {
            Self::Invitation(_) => RecordKind::Invitation,
            Self::Enrollment(_) => RecordKind::Enrollment,
            Self::Grant(_) => RecordKind::Grant,
            Self::ListenerState(_) => RecordKind::ListenerState,
            Self::Registration(_) => RecordKind::Registration,
            Self::Revocation(_) => RecordKind::Revocation,
        }
    }

    #[must_use]
    pub fn pairing_id(&self) -> Option<PairId> {
        match self {
            Self::Invitation(_) | Self::Registration(_) => None,
            Self::Enrollment(record) => Some(record.pairing_id),
            Self::Grant(record) => Some(record.pairing_id),
            Self::ListenerState(record) => Some(record.pairing_id),
            Self::Revocation(record) => Some(record.pairing_id),
        }
    }

    #[must_use]
    pub fn generation(&self) -> Option<Generation> {
        match self {
            Self::Grant(record) => Some(record.generation),
            Self::ListenerState(record) => Some(record.generation),
            Self::Revocation(record) => Some(record.generation),
            Self::Invitation(_) | Self::Enrollment(_) | Self::Registration(_) => None,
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
                if matches!(
                    record.publication_phase,
                    Phase::Issued
                        | Phase::Prepared
                        | Phase::Committed
                        | Phase::Published
                        | Phase::Active
                ) {
                    nonempty_bytes(&record.laptop_transport_identity.certificate_der)?;
                    nonempty_bytes(&record.laptop_transport_identity.private_key_pkcs8)?;
                    nonempty_string(&record.listen_address)?;
                    nonempty_string(&record.local_address)?;
                    nonempty_bytes(&record.public_client_issuer)?;
                    nonempty_bytes(&record.issued_leaf)?;
                    nonempty_digest(&record.issued_leaf_digest)?;
                    nonempty_bytes(&record.server_ca)?;
                    nonempty_string(&record.subject)?;
                    positive_time(record.credential_expires_at_ms)?;
                    nonempty_digest(&record.commit_receipt)?;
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
                nonempty_string(&record.listen_address)?;
                nonempty_string(&record.local_address)?;
                if !matches!(
                    record.phase,
                    Phase::Active | Phase::RevocationPending | Phase::Revoked | Phase::Expired
                ) {
                    return Err(StateError::InvalidRecord);
                }
            }
            Self::Registration(record) => {
                nonempty_bytes(&record.server_ca)?;
                nonempty_bytes(&record.client_certificate)?;
                nonempty_string(&record.name)?;
                nonempty_string(&record.endpoint)?;
                nonempty_string(&record.auth_mode)?;
                nonempty_string(&record.client_key_reference)?;
            }
            Self::Revocation(record) => {
                positive_generation(record.generation)?;
                nonempty_digest(&record.dedicated_leaf_digest)?;
                positive_time(record.decided_at_ms)?;
                if record.status == RevocationStatus::None {
                    return Err(StateError::InvalidRecord);
                }
                if let Some(control) = &record.control {
                    let receipt = record.receipt.as_ref().ok_or(StateError::InvalidRecord)?;
                    nonempty_digest(receipt)?;
                    nonempty_digest(&control.peer_leaf_digest)?;
                    nonempty_digest(&control.commit_receipt)?;
                    nonempty_bytes(&control.peer_ca)?;
                    nonempty_bytes(&control.identity.certificate_der)?;
                    nonempty_bytes(&control.identity.private_key_pkcs8)?;
                    if (record.status == RevocationStatus::Confirmed
                        && record.side != Some(crate::wire::Side::Laptop))
                        || !matches!(
                            (&control.endpoint, record.side),
                            (
                                RevocationEndpoint::Dial(_),
                                Some(crate::wire::Side::Gateway)
                            ) | (
                                RevocationEndpoint::Listen { .. },
                                Some(crate::wire::Side::Laptop)
                            )
                        )
                    {
                        return Err(StateError::InvalidRecord);
                    }
                }
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("kind", &self.kind())
            .field("pairing_id", &self.pairing_id())
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RecordKind {
    Invitation,
    Enrollment,
    Grant,
    ListenerState,
    Registration,
    Revocation,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct InvitationRecord {
    #[serde(with = "digest")]
    pub invitation_id: Digest,
    pub expires_at_ms: i64,
    #[serde(with = "digest")]
    pub secret_digest: Digest,
    #[serde(with = "binary")]
    pub laptop_transport_ca: Vec<u8>,
    #[serde(with = "digest")]
    pub laptop_transport_leaf_digest: Digest,
    #[serde(with = "digest")]
    pub user_key_digest: Digest,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct EnrollmentRecord {
    #[serde(with = "digest")]
    pub invitation_id: Digest,
    pub pairing_id: PairId,
    pub expires_at_ms: i64,
    #[serde(with = "digest")]
    pub gateway_transport_leaf_digest: Digest,
    #[serde(with = "binary")]
    pub gateway_transport_ca: Vec<u8>,
    #[serde(default)]
    pub laptop_transport_identity: TransportIdentity,
    pub profile_name: String,
    pub client_key_reference: String,
    pub listen_address: String,
    #[serde(default)]
    pub allow_wildcard: bool,
    pub local_address: String,
    #[serde(with = "binary")]
    pub signing_request: Vec<u8>,
    #[serde(with = "digest")]
    pub issuance_receipt: Digest,
    #[serde(with = "binary")]
    pub public_client_issuer: Vec<u8>,
    #[serde(with = "binary")]
    pub issued_leaf: Vec<u8>,
    #[serde(with = "digest")]
    pub issued_leaf_digest: Digest,
    #[serde(with = "binary")]
    pub server_ca: Vec<u8>,
    pub subject: String,
    pub publication_phase: Phase,
    pub credential_expires_at_ms: i64,
    #[serde(with = "digest")]
    pub commit_receipt: Digest,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct GrantRecord {
    pub pairing_id: PairId,
    #[serde(with = "digest")]
    pub enrollment_id: Digest,
    pub generation: Generation,
    pub phase: Phase,
    pub addresses: Vec<String>,
    #[serde(with = "binary")]
    pub laptop_transport_ca: Vec<u8>,
    #[serde(with = "digest")]
    pub laptop_transport_leaf_digest: Digest,
    pub gateway_transport_identity: TransportIdentity,
    pub subject: String,
    pub evidence_path: String,
    #[serde(default, with = "digest_option")]
    pub evidence_key_digest: Option<Digest>,
    #[serde(with = "binary")]
    pub public_client_issuer: Vec<u8>,
    #[serde(with = "binary")]
    pub issued_leaf: Vec<u8>,
    #[serde(with = "digest")]
    pub issued_leaf_digest: Digest,
    pub expires_at_ms: i64,
    #[serde(with = "binary")]
    pub server_ca: Vec<u8>,
    #[serde(with = "digest")]
    pub commit_receipt: Digest,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ListenerStateRecord {
    pub pairing_id: PairId,
    pub generation: Generation,
    pub phase: Phase,
    #[serde(with = "binary")]
    pub gateway_transport_ca: Vec<u8>,
    #[serde(with = "digest")]
    pub gateway_transport_leaf_digest: Digest,
    pub laptop_transport_identity: TransportIdentity,
    pub listen_address: String,
    #[serde(default)]
    pub allow_wildcard: bool,
    pub local_address: String,
    #[serde(with = "digest_option")]
    pub revocation_receipt: Option<Digest>,
    #[serde(default, with = "digest_option")]
    pub publication_receipt: Option<Digest>,
    #[serde(default, with = "digest_option")]
    pub enrollment_id: Option<Digest>,
    #[serde(default, with = "binary")]
    pub published_leaf: Vec<u8>,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistrationRecord {
    pub pairing_id: PairId,
    pub name: String,
    pub endpoint: String,
    pub auth_mode: String,
    #[serde(with = "binary")]
    pub server_ca: Vec<u8>,
    #[serde(with = "binary")]
    pub client_certificate: Vec<u8>,
    pub client_key_reference: String,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub pairing_id: PairId,
    pub generation: Generation,
    #[serde(with = "digest")]
    pub dedicated_leaf_digest: Digest,
    pub decided_at_ms: i64,
    pub status: RevocationStatus,
    #[serde(default, with = "digest_option")]
    pub receipt: Option<Digest>,
    #[serde(default, with = "digest_option")]
    pub enrollment_id: Option<Digest>,
    #[serde(default)]
    pub side: Option<crate::wire::Side>,
    #[serde(default)]
    pub control: Option<RevocationControl>,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RevocationControl {
    #[serde(with = "binary")]
    pub peer_ca: Vec<u8>,
    #[serde(with = "digest")]
    pub peer_leaf_digest: Digest,
    pub identity: TransportIdentity,
    #[serde(with = "digest")]
    pub commit_receipt: Digest,
    pub endpoint: RevocationEndpoint,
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

#[derive(Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransportIdentity {
    #[serde(with = "binary")]
    pub certificate_der: Vec<u8>,
    #[serde(with = "binary")]
    pub private_key_pkcs8: Vec<u8>,
}

impl fmt::Debug for TransportIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportIdentity")
            .field("certificate_der", &self.certificate_der.len())
            .field("private_key", &"[redacted]")
            .finish()
    }
}

pub fn validate_transition(current: Option<&Record>, next: &Record) -> Result<(), StateError> {
    if let Some(Record::Revocation(revoked)) = current {
        if let Record::Revocation(updated) = next {
            return if updated.pairing_id == revoked.pairing_id
                && updated.receipt == revoked.receipt
                && updated.enrollment_id == revoked.enrollment_id
                && updated.side == revoked.side
                && updated.decided_at_ms == revoked.decided_at_ms
                && updated.dedicated_leaf_digest == revoked.dedicated_leaf_digest
                && updated.status == RevocationStatus::Confirmed
                && (updated.control.is_none()
                    || (revoked.status == RevocationStatus::Pending
                        && revoked.side == Some(crate::wire::Side::Laptop)
                        && updated.control == revoked.control))
            {
                Ok(())
            } else {
                Err(StateError::InvalidTransition)
            };
        }
        let fresh = match next {
            Record::Grant(grant) => {
                revoked.side != Some(crate::wire::Side::Laptop)
                    && grant.pairing_id != revoked.pairing_id
                    && Some(grant.enrollment_id) != revoked.enrollment_id
            }
            Record::Invitation(_) => revoked.side == Some(crate::wire::Side::Laptop),
            _ => false,
        };
        return if fresh
            && (revoked.status == RevocationStatus::Confirmed || revoked.control.is_none())
        {
            Ok(())
        } else {
            Err(StateError::InvalidTransition)
        };
    }

    let allowed = match current.map(Record::kind) {
        None => matches!(
            next.kind(),
            RecordKind::Invitation
                | RecordKind::Grant
                | RecordKind::ListenerState
                | RecordKind::Registration
        ),
        Some(RecordKind::Invitation) => {
            matches!(next.kind(), RecordKind::Invitation | RecordKind::Enrollment)
        }
        Some(RecordKind::Enrollment) => {
            matches!(
                next.kind(),
                RecordKind::Enrollment | RecordKind::ListenerState
            )
        }
        Some(RecordKind::Grant) => {
            matches!(next.kind(), RecordKind::Grant | RecordKind::Revocation)
        }
        Some(RecordKind::ListenerState | RecordKind::Revocation) => {
            next.kind() == RecordKind::Revocation
        }
        Some(RecordKind::Registration) => next.kind() == RecordKind::Registration,
    };
    if !allowed
        || current.is_some_and(|current| {
            current.pairing_id().is_some() && current.pairing_id() != next.pairing_id()
        })
    {
        return Err(StateError::InvalidTransition);
    }
    Ok(())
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

mod digest {
    use super::*;

    pub fn serialize<S: Serializer>(value: &Digest, serializer: S) -> Result<S::Ok, S::Error> {
        BASE64.encode(value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Digest, D::Error> {
        let value = BASE64
            .decode(String::deserialize(deserializer)?.as_bytes())
            .map_err(D::Error::custom)?;
        value
            .try_into()
            .map_err(|_| D::Error::custom("digest must be 32 bytes"))
    }
}

mod digest_option {
    use super::*;

    pub fn serialize<S: Serializer>(
        value: &Option<Digest>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => BASE64.encode(value).serialize(serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Digest>, D::Error> {
        let value = Option::<String>::deserialize(deserializer)?;
        value
            .map(|value| {
                BASE64
                    .decode(value.as_bytes())
                    .map_err(D::Error::custom)?
                    .try_into()
                    .map_err(|_| D::Error::custom("digest must be 32 bytes"))
            })
            .transpose()
    }
}

mod binary {
    use super::*;

    pub fn serialize<S: Serializer>(value: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error> {
        BASE64.encode(value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        BASE64
            .decode(String::deserialize(deserializer)?.as_bytes())
            .map_err(D::Error::custom)
    }
}
