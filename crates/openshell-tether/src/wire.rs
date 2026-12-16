// SPDX-License-Identifier: Apache-2.0

//! Versioned, length-prefixed records for tether enrollment and control.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::de::Error as _;
use serde::{Deserialize, Serialize, Serializer};
use std::fmt;
use thiserror::Error;

/// Maximum JSON record size, excluding the four-byte length prefix.
pub const MAX_RECORD_BYTES: usize = 65_536;

/// Maximum complete wire record size, including the four-byte length prefix.
pub const MAX_FRAME_BYTES: usize = MAX_RECORD_BYTES + 4;

type Result<T, E = WireError> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum WireError {
    #[error("tether record is empty")]
    Empty,
    #[error("tether record is truncated")]
    Truncated,
    #[error("tether record is malformed")]
    Malformed,
    #[error("unsupported tether protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("tether record exceeds the 64 KiB limit")]
    TooLarge,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Side {
    Gateway,
    Laptop,
}

impl Serialize for Side {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Self::Gateway => "gateway",
            Self::Laptop => "laptop",
        })
    }
}

impl<'de> Deserialize<'de> for Side {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "gateway" => Ok(Self::Gateway),
            "laptop" => Ok(Self::Laptop),
            _ => Err(D::Error::custom("unknown tether side")),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Phase {
    Disabled,
    Inviting,
    Claimed,
    Issued,
    Prepared,
    Committed,
    Published,
    Active,
    RevocationPending,
    Revoked,
    Expired,
    Stopped,
    Waiting,
    Retrying,
    VerificationFailed,
    Incomplete,
    Connected,
}

impl Serialize for Phase {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Self::Disabled => "disabled",
            Self::Inviting => "inviting",
            Self::Claimed => "claimed",
            Self::Issued => "issued",
            Self::Prepared => "prepared",
            Self::Committed => "committed",
            Self::Published => "published",
            Self::Active => "active",
            Self::RevocationPending => "revocation_pending",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Stopped => "stopped",
            Self::Waiting => "waiting",
            Self::Retrying => "retrying",
            Self::VerificationFailed => "verification_failed",
            Self::Incomplete => "incomplete",
            Self::Connected => "connected",
        })
    }
}

impl<'de> Deserialize<'de> for Phase {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "disabled" => Ok(Self::Disabled),
            "inviting" => Ok(Self::Inviting),
            "claimed" => Ok(Self::Claimed),
            "issued" => Ok(Self::Issued),
            "prepared" => Ok(Self::Prepared),
            "committed" => Ok(Self::Committed),
            "published" => Ok(Self::Published),
            "active" => Ok(Self::Active),
            "revocation_pending" => Ok(Self::RevocationPending),
            "revoked" => Ok(Self::Revoked),
            "expired" => Ok(Self::Expired),
            "stopped" => Ok(Self::Stopped),
            "waiting" => Ok(Self::Waiting),
            "retrying" => Ok(Self::Retrying),
            "verification_failed" => Ok(Self::VerificationFailed),
            "incomplete" => Ok(Self::Incomplete),
            "connected" => Ok(Self::Connected),
            _ => Err(D::Error::custom("unknown tether phase")),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    ApprovalPreview,
    Approve,
    AddressUpdate,
    Claim,
    ClaimAccepted,
    Resume,
    CertificateRequest,
    Grant,
    Prepared,
    Committed,
    Published,
    PublicationAcknowledged,
    Control,
    Revoke,
    RevokeAcknowledged,
    StatusRequest,
    StatusResponse,
    Error,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    Timeout,
    Dns,
    Connect,
    Tls,
    PeerVerification,
    Protocol,
    Revoked,
    Expired,
    Interrupted,
    LocalControl,
    PermissionDenied,
    ResourceExhausted,
    AddressUnavailable,
    Unsupported,
    Internal,
}

impl FailureKind {
    pub fn verification_failed(self) -> bool {
        matches!(self, Self::PeerVerification | Self::Protocol)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Dns => "dns",
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::PeerVerification => "peer_verification",
            Self::Protocol => "protocol",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Interrupted => "interrupted",
            Self::LocalControl => "local_control",
            Self::PermissionDenied => "permission_denied",
            Self::ResourceExhausted => "resource_exhausted",
            Self::AddressUnavailable => "address_unavailable",
            Self::Unsupported => "unsupported",
            Self::Internal => "internal",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PairId(pub [u8; 16]);

impl Serialize for PairId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        BASE64.encode(self.0).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PairId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        let bytes = BASE64.decode(value.as_bytes()).map_err(D::Error::custom)?;
        let array: [u8; 16] = bytes
            .try_into()
            .map_err(|_| D::Error::custom("pair ID must be 16 bytes"))?;
        Ok(Self(array))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteSnapshot {
    pub selected_address: Option<String>,
    pub last_error: Option<FailureKind>,
    pub next_attempt_at: Option<i64>,
}

impl Serialize for RouteSnapshot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Repr<'a> {
            selected_address: Option<&'a str>,
            last_error: Option<FailureKind>,
            next_attempt_at: Option<i64>,
        }
        Repr {
            selected_address: self.selected_address.as_deref(),
            last_error: self.last_error,
            next_attempt_at: self.next_attempt_at,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RouteSnapshot {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Repr {
            selected_address: Option<String>,
            last_error: Option<FailureKind>,
            next_attempt_at: Option<i64>,
        }
        let repr = Repr::deserialize(deserializer)?;
        Ok(Self {
            selected_address: repr.selected_address,
            last_error: repr.last_error,
            next_attempt_at: repr.next_attempt_at,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationStatus {
    None,
    Pending,
    Confirmed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub side: Side,
    pub state: Phase,
    pub pairing_id: Option<PairId>,
    #[serde(default, with = "digest_option")]
    pub peer_fingerprint: Option<[u8; 32]>,
    pub subject: Option<String>,
    pub expires_at: Option<i64>,
    pub local_endpoint: Option<String>,
    pub selected_address: Option<String>,
    pub active_streams: Option<u32>,
    pub last_connected_at: Option<i64>,
    pub last_error: Option<FailureKind>,
    pub next_attempt_at: Option<i64>,
    pub revocation: RevocationStatus,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Frame {
    pub version: u8,
    pub operation: Operation,
    #[serde(default)]
    pub pair_id: Option<PairId>,
    #[serde(default, with = "digest_option")]
    pub enrollment_id: Option<[u8; 32]>,
    #[serde(default)]
    pub generation: Option<u64>,
    #[serde(default, with = "digest_option")]
    pub receipt: Option<[u8; 32]>,
    #[serde(default)]
    pub status: Option<Status>,
    #[serde(default, with = "payload_option")]
    pub data: Option<Vec<u8>>,
    #[serde(default)]
    pub failure: Option<FailureKind>,
    #[serde(default)]
    pub message: Option<String>,
}

pub type Generation = u64;

mod digest_option {
    use super::*;

    pub fn serialize<S: Serializer, const N: usize>(
        value: &Option<[u8; N]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => BASE64.encode(value).serialize(serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> Result<Option<[u8; N]>, D::Error> {
        let value = Option::<String>::deserialize(deserializer)?;
        value
            .map(|value| {
                let bytes = BASE64.decode(value.as_bytes()).map_err(D::Error::custom)?;
                bytes
                    .try_into()
                    .map_err(|_| D::Error::custom("binary field has wrong length"))
            })
            .transpose()
    }
}

mod payload_option {
    use super::*;

    pub fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => BASE64.encode(value).serialize(serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let value = Option::<String>::deserialize(deserializer)?;
        value
            .map(|value| BASE64.decode(value.as_bytes()).map_err(D::Error::custom))
            .transpose()
    }
}

pub fn encode(frame: &Frame) -> Result<Vec<u8>> {
    let record = serde_json::to_vec(frame).map_err(|_| WireError::Malformed)?;
    if record.len() > MAX_RECORD_BYTES {
        return Err(WireError::TooLarge);
    }
    let record_len = u32::try_from(record.len()).map_err(|_| WireError::TooLarge)?;
    let mut bytes = Vec::with_capacity(MAX_FRAME_BYTES);
    bytes.extend_from_slice(&record_len.to_be_bytes());
    bytes.extend_from_slice(&record);
    Ok(bytes)
}

pub fn decode(bytes: &[u8]) -> Result<Frame> {
    if bytes.is_empty() {
        return Err(WireError::Empty);
    }
    if bytes.len() < 4 {
        return Err(WireError::Truncated);
    }
    let record_len = u32::from_be_bytes(bytes[0..4].try_into().expect("four-byte slice")) as usize;
    if record_len == 0 {
        return Err(WireError::Empty);
    }
    if record_len > MAX_RECORD_BYTES {
        return Err(WireError::TooLarge);
    }
    if bytes.len() < 4 + record_len {
        return Err(WireError::Truncated);
    }
    if bytes.len() > 4 + record_len {
        return Err(WireError::Malformed);
    }
    let record = &bytes[4..4 + record_len];
    let value =
        serde_json::from_slice::<serde_json::Value>(record).map_err(|_| WireError::Malformed)?;
    let version = value
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .ok_or(WireError::Malformed)?;
    if version != 1 {
        let version = u8::try_from(version).map_err(|_| WireError::UnsupportedVersion(u8::MAX))?;
        return Err(WireError::UnsupportedVersion(version));
    }
    serde_json::from_value(value).map_err(|_| WireError::Malformed)
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = serde_json::to_value(self).map_err(|_| fmt::Error)?;
        let name = value.as_str().ok_or(fmt::Error)?;
        f.write_str(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame() -> Frame {
        Frame {
            version: 1,
            operation: Operation::Claim,
            pair_id: Some(PairId([7; 16])),
            enrollment_id: Some([8; 32]),
            generation: Some(9),
            receipt: Some([10; 32]),
            status: None,
            data: Some(vec![11, 12]),
            failure: Some(FailureKind::Timeout),
            message: Some("claim".into()),
        }
    }

    #[test]
    fn tether_frame_limits() {
        let valid = frame();
        let encoded = encode(&valid).expect("valid frame encodes");
        assert!(encoded.len() <= MAX_FRAME_BYTES);
        assert_eq!(decode(&encoded).expect("valid frame decodes"), valid);

        assert!(matches!(decode(&[]), Err(WireError::Empty)));
        assert!(matches!(
            decode(&encoded[..encoded.len() - 1]),
            Err(WireError::Truncated)
        ));
        assert!(matches!(decode(&[0, 0]), Err(WireError::Truncated)));

        let malformed = {
            let record = b"{invalid";
            let mut frame = u32::try_from(record.len()).unwrap().to_be_bytes().to_vec();
            frame.extend_from_slice(record);
            frame
        };
        assert!(matches!(decode(&malformed), Err(WireError::Malformed)));

        let record = br#"{"version":1,"pair_id":null,"status":null,"data":null,"failure":null,"message":null}"#;
        let missing_field = {
            let mut prefix = u32::try_from(record.len()).unwrap().to_be_bytes().to_vec();
            prefix.extend_from_slice(record);
            prefix
        };
        assert!(matches!(decode(&missing_field), Err(WireError::Malformed)));

        let record = br#"{"version":99,"operation":"claim","pair_id":null,"status":null,"data":null,"failure":null,"message":null}"#;
        let unknown_version = {
            let mut prefix = u32::try_from(record.len()).unwrap().to_be_bytes().to_vec();
            prefix.extend_from_slice(record);
            prefix
        };
        assert!(matches!(
            decode(&unknown_version),
            Err(WireError::UnsupportedVersion(99))
        ));

        assert!(matches!(
            decode(&[0, 1, 0, 1, 0, 0]),
            Err(WireError::TooLarge)
        ));
        let mut oversized = encoded;
        let record_len = u32::try_from(MAX_RECORD_BYTES + 1).unwrap();
        oversized.resize(record_len as usize, b'x');
        oversized[0..4].copy_from_slice(&record_len.to_be_bytes());
        assert!(matches!(decode(&oversized), Err(WireError::TooLarge)));

        let valid_json = serde_json::to_vec(&frame()).expect("serialize JSON");
        let padding = MAX_RECORD_BYTES - valid_json.len();
        let mut max_record = valid_json;
        max_record.resize(max_record.len() + padding, b' ');
        assert_eq!(max_record.len(), MAX_RECORD_BYTES);
        let mut max_frame = u32::try_from(MAX_RECORD_BYTES)
            .unwrap()
            .to_be_bytes()
            .to_vec();
        max_frame.extend_from_slice(&max_record);
        assert!(decode(&max_frame).is_ok());
    }
}
