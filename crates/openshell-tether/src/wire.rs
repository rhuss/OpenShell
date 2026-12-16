// SPDX-License-Identifier: Apache-2.0

//! Versioned, length-prefixed records for tether enrollment and control.

use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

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
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Gateway,
    Laptop,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    ApprovalPreview,
    Approve,
    AddressUpdate,
    Claim,
    ClaimAccepted,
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
}

/// Display a wire enum by its serialized protocol name.
fn write_wire_name(value: &impl Serialize, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => f.write_str(&name),
        _ => Err(fmt::Error),
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_wire_name(self, f)
    }
}

impl fmt::Display for FailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_wire_name(self, f)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PairId(#[serde(with = "crate::encoding::fixed")] pub [u8; 16]);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RouteSnapshot {
    pub selected_address: Option<String>,
    pub last_error: Option<FailureKind>,
    pub next_attempt_at: Option<i64>,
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
    #[serde(default, with = "crate::encoding::fixed_option")]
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
    #[serde(default, with = "crate::encoding::fixed_option")]
    pub enrollment_id: Option<[u8; 32]>,
    #[serde(default)]
    pub generation: Option<u64>,
    #[serde(default, with = "crate::encoding::fixed_option")]
    pub receipt: Option<[u8; 32]>,
    #[serde(default)]
    pub status: Option<Status>,
    #[serde(default, with = "crate::encoding::binary_option")]
    pub data: Option<Vec<u8>>,
    #[serde(default)]
    pub failure: Option<FailureKind>,
    #[serde(default)]
    pub message: Option<String>,
}

pub type Generation = u64;

/// Read one length-prefixed record.
///
/// Returns `None` when the stream ends cleanly before the first byte of a
/// record. A stream that ends inside a record is an I/O error.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Frame>> {
    let mut length = [0; 4];
    if reader.read(&mut length[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut length[1..]).await?;
    let record_len = u32::from_be_bytes(length) as usize;
    if record_len == 0 {
        return Err(WireError::Empty);
    }
    if record_len > MAX_RECORD_BYTES {
        return Err(WireError::TooLarge);
    }
    let mut bytes = vec![0; length.len() + record_len];
    bytes[..length.len()].copy_from_slice(&length);
    reader.read_exact(&mut bytes[length.len()..]).await?;
    decode(&bytes).map(Some)
}

/// Write and flush one length-prefixed record.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &Frame) -> Result<()> {
    let bytes = encode(frame)?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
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

    #[tokio::test]
    async fn tether_frame_stream() {
        let valid = frame();
        let (mut writer, mut reader) = tokio::io::duplex(MAX_FRAME_BYTES);
        write_frame(&mut writer, &valid).await.unwrap();
        write_frame(&mut writer, &valid).await.unwrap();
        drop(writer);
        assert_eq!(read_frame(&mut reader).await.unwrap(), Some(valid.clone()));
        assert_eq!(read_frame(&mut reader).await.unwrap(), Some(valid.clone()));
        assert_eq!(read_frame(&mut reader).await.unwrap(), None);

        let encoded = encode(&valid).unwrap();
        let mut truncated = &encoded[..encoded.len() - 1];
        assert!(matches!(
            read_frame(&mut truncated).await,
            Err(WireError::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        let mut empty: &[u8] = &[0, 0, 0, 0];
        assert!(matches!(
            read_frame(&mut empty).await,
            Err(WireError::Empty)
        ));
        let mut oversized: &[u8] = &[0, 1, 0, 1];
        assert!(matches!(
            read_frame(&mut oversized).await,
            Err(WireError::TooLarge)
        ));
    }

    #[test]
    fn tether_wire_names() {
        assert_eq!(
            serde_json::to_value(Phase::VerificationFailed).unwrap(),
            "verification_failed"
        );
        assert_eq!(serde_json::to_value(Side::Laptop).unwrap(), "laptop");
        assert_eq!(
            serde_json::from_value::<Phase>("revocation_pending".into()).unwrap(),
            Phase::RevocationPending
        );
        assert!(serde_json::from_value::<Side>("router".into()).is_err());
        assert_eq!(
            FailureKind::PeerVerification.to_string(),
            "peer_verification"
        );
        assert_eq!(
            Operation::PublicationAcknowledged.to_string(),
            "publication_acknowledged"
        );
        let pair = PairId([7; 16]);
        let encoded = serde_json::to_value(pair).unwrap();
        assert!(encoded.is_string());
        assert_eq!(serde_json::from_value::<PairId>(encoded).unwrap(), pair);
        assert!(serde_json::from_value::<PairId>("AAAA".into()).is_err());
    }
}
