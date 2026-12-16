// SPDX-License-Identifier: Apache-2.0

//! Durable, terminal withdrawal shared by the two paired owners.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::Digest;
use crate::state::{Record, RevocationControl, RevocationEndpoint, RevocationRecord};
use crate::store::{Store, StoreError};
use crate::wire::{Frame, Generation, Operation, PairId, RevocationStatus, Side};

#[derive(Debug, thiserror::Error)]
pub enum RevocationError {
    #[error("withdrawal does not match the saved pairing")]
    Pairing,
    #[error("withdrawal confirmation does not match the saved decision")]
    Receipt,
    #[error("could not create the withdrawal decision")]
    Decision,
    #[error(transparent)]
    Store(#[from] StoreError),
}

type Result<T> = std::result::Result<T, RevocationError>;

impl RevocationRecord {
    pub fn frame(&self, operation: Operation) -> Frame {
        Frame {
            version: 1,
            operation,
            pair_id: Some(self.pairing_id),
            enrollment_id: self.enrollment_id,
            generation: Some(self.generation),
            receipt: self.receipt,
            status: None,
            data: None,
            failure: None,
            message: None,
        }
    }
}

pub fn withdraw(store: &mut Store, id: PairId, generation: Generation) -> Result<RevocationRecord> {
    withdraw_with_receipt(store, id, generation, None)
}

/// Use the authenticated peer's receipt when recording its first withdrawal.
pub fn withdraw_with_receipt(
    store: &mut Store,
    id: PairId,
    generation: Generation,
    peer_receipt: Option<Digest>,
) -> Result<RevocationRecord> {
    store.flush_withdrawal()?;
    let record = store.read()?.ok_or(RevocationError::Pairing)?;
    if record.pairing_id() != Some(id) {
        return Err(RevocationError::Pairing);
    }
    if let Record::Revocation(existing) = record {
        return Ok(existing);
    }
    if store.generation()? != Some(generation) {
        return Err(RevocationError::Pairing);
    }
    let (side, enrollment_id, leaf, control) = match record {
        Record::Grant(grant) => (
            Side::Gateway,
            Some(grant.enrollment_id),
            grant.issued_leaf_digest,
            RevocationControl {
                peer_ca: grant.laptop_transport_ca,
                peer_leaf_digest: grant.laptop_transport_leaf_digest,
                identity: grant.gateway_transport_identity,
                commit_receipt: grant.commit_receipt,
                endpoint: RevocationEndpoint::Dial(grant.addresses),
            },
        ),
        Record::ListenerState(listener) => (
            Side::Laptop,
            listener.enrollment_id,
            openshell_crypto::sha256(&listener.published_leaf)
                .map_err(|_| RevocationError::Decision)?,
            RevocationControl {
                peer_ca: listener.gateway_transport_ca,
                peer_leaf_digest: listener.gateway_transport_leaf_digest,
                identity: listener.laptop_transport_identity,
                commit_receipt: listener
                    .publication_receipt
                    .ok_or(RevocationError::Pairing)?,
                endpoint: RevocationEndpoint::Listen {
                    address: listener.listen_address,
                    allow_wildcard: listener.allow_wildcard,
                },
            },
        ),
        _ => return Err(RevocationError::Pairing),
    };
    let receipt = match peer_receipt {
        Some(receipt) if receipt != [0; 32] => receipt,
        Some(_) => return Err(RevocationError::Receipt),
        None => openshell_crypto::random_bytes().map_err(|_| RevocationError::Decision)?,
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| RevocationError::Decision)?;
    let revoked = RevocationRecord {
        pairing_id: id,
        generation: generation.checked_add(1).ok_or(RevocationError::Decision)?,
        dedicated_leaf_digest: leaf,
        decided_at_ms: i64::try_from(now.as_millis()).map_err(|_| RevocationError::Decision)?,
        status: RevocationStatus::Pending,
        receipt: Some(receipt),
        enrollment_id,
        side: Some(side),
        control: Some(control),
    };
    store.stage_withdrawal(revoked.clone())?;
    Ok(revoked)
}

/// Confirm a saved decision and remove its now-obsolete transport credentials.
pub fn confirm(store: &mut Store, receipt: &Frame) -> Result<RevocationRecord> {
    apply_confirmation(store, receipt, false)
}

/// Persist gateway confirmation before sending it a delivery receipt. Retain
/// the laptop's control identity until that delivery exchange finishes.
pub fn record_gateway_confirmation(store: &mut Store, receipt: &Frame) -> Result<RevocationRecord> {
    apply_confirmation(store, receipt, true)
}

fn apply_confirmation(
    store: &mut Store,
    receipt: &Frame,
    retain_control: bool,
) -> Result<RevocationRecord> {
    store.flush_withdrawal()?;
    let Some(Record::Revocation(mut revoked)) = store.read()? else {
        return Err(RevocationError::Pairing);
    };
    if receipt.version != 1
        || receipt.operation != Operation::RevokeAcknowledged
        || receipt.pair_id != Some(revoked.pairing_id)
        || receipt.enrollment_id != revoked.enrollment_id
        || receipt.receipt.is_none()
        || receipt.receipt != revoked.receipt
    {
        return Err(RevocationError::Receipt);
    }
    if retain_control && revoked.side != Some(Side::Laptop) {
        return Err(RevocationError::Pairing);
    }
    if revoked.status == RevocationStatus::Pending || (!retain_control && revoked.control.is_some())
    {
        let expected = revoked.generation;
        revoked.generation = expected.checked_add(1).ok_or(RevocationError::Decision)?;
        revoked.status = RevocationStatus::Confirmed;
        if !retain_control {
            revoked.control = None;
        }
        store.stage_withdrawal(revoked.clone())?;
    }
    Ok(revoked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{GrantRecord, ListenerStateRecord, TransportIdentity};
    use crate::wire::Phase;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn tether_terminal_grant() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut store = Store::open(path).unwrap();
        let mut grant = test_grant();
        let pair = grant.pairing_id;
        store.commit(None, &Record::Grant(grant.clone())).unwrap();

        // Whichever owner operation wins the lock, publication must never restore a withdrawn grant.
        let other_directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            other_directory.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let mut other = Store::open(other_directory.path()).unwrap();
        other.commit(None, &Record::Grant(grant.clone())).unwrap();
        let other = std::sync::Mutex::new(other);
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let publication = scope.spawn(|| {
                start.wait();
                let mut store = other.lock().unwrap();
                let mut published = grant.clone();
                published.generation = 2;
                published.phase = Phase::Published;
                store.commit(Some(1), &Record::Grant(published))
            });
            start.wait();
            let revoked = {
                let mut store = other.lock().unwrap();
                let generation = store.generation().unwrap().unwrap();
                withdraw(&mut store, pair, generation).unwrap()
            };
            let _ = publication.join().unwrap();
            assert!(matches!(other.lock().unwrap().read().unwrap(),
                Some(Record::Revocation(current)) if current.receipt == revoked.receipt));
        });

        store.fail_next_withdrawal_write();
        assert!(withdraw(&mut store, pair, 1).is_err());
        let Some(Record::Revocation(fenced)) = store.read().unwrap() else {
            panic!("withdrawal must fence further admission");
        };
        grant.generation = 2;
        grant.phase = Phase::Published;
        assert!(
            store
                .commit(Some(1), &Record::Grant(grant.clone()))
                .is_err()
        );
        let revoked = withdraw(&mut store, pair, 1).unwrap();
        assert_eq!(revoked.receipt, fenced.receipt);
        assert_eq!(revoked.status, RevocationStatus::Pending);
        drop(store);

        let mut store = Store::open(path).unwrap();
        assert!(store.commit(Some(2), &Record::Grant(grant)).is_err());
        let duplicate = withdraw(&mut store, pair, 1).unwrap();
        assert_eq!(duplicate.receipt, revoked.receipt);
        let mut ack = duplicate.frame(Operation::RevokeAcknowledged);
        ack.receipt = Some([42; 32]);
        assert!(confirm(&mut store, &ack).is_err());
        ack.receipt = revoked.receipt;
        let confirmed = confirm(&mut store, &ack).unwrap();
        assert_eq!(confirmed.status, RevocationStatus::Confirmed);
        assert!(confirmed.control.is_none());
        assert_eq!(confirm(&mut store, &ack).unwrap().receipt, revoked.receipt);
    }

    #[test]
    fn tether_laptop_confirmation_survives_interrupted_delivery() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut store = Store::open(path).unwrap();
        let grant = test_grant();
        let laptop = ListenerStateRecord {
            pairing_id: grant.pairing_id,
            generation: 1,
            phase: Phase::Active,
            gateway_transport_ca: grant.laptop_transport_ca,
            gateway_transport_leaf_digest: grant.laptop_transport_leaf_digest,
            laptop_transport_identity: grant.gateway_transport_identity,
            listen_address: "127.0.0.1:1234".into(),
            allow_wildcard: false,
            local_address: "127.0.0.1:4321".into(),
            revocation_receipt: None,
            publication_receipt: Some(grant.commit_receipt),
            enrollment_id: Some(grant.enrollment_id),
            published_leaf: grant.issued_leaf,
        };
        store
            .commit(None, &Record::ListenerState(laptop.clone()))
            .unwrap();
        let decision = withdraw(&mut store, laptop.pairing_id, 1).unwrap();
        let proof = decision.frame(Operation::RevokeAcknowledged);
        let confirmed = record_gateway_confirmation(&mut store, &proof).unwrap();
        assert_eq!(confirmed.status, RevocationStatus::Confirmed);
        assert!(confirmed.control.is_some());
        drop(store);

        let mut store = Store::open(path).unwrap();
        let duplicate = withdraw(&mut store, laptop.pairing_id, 1).unwrap();
        assert_eq!(duplicate.receipt, decision.receipt);
        assert!(duplicate.control.is_some());
        let late = Record::ListenerState(ListenerStateRecord {
            generation: 4,
            ..laptop
        });
        assert!(store.commit(Some(3), &late).is_err());
        assert!(confirm(&mut store, &proof).unwrap().control.is_none());
    }

    fn test_grant() -> GrantRecord {
        GrantRecord {
            pairing_id: PairId([1; 16]),
            enrollment_id: [2; 32],
            generation: 1,
            phase: Phase::Committed,
            addresses: vec!["127.0.0.1:1234".into()],
            laptop_transport_ca: vec![3],
            laptop_transport_leaf_digest: [4; 32],
            gateway_transport_identity: TransportIdentity {
                certificate_der: vec![5],
                private_key_pkcs8: vec![6],
            },
            subject: "alice".into(),
            evidence_path: "/certs/alice.crt".into(),
            evidence_key_digest: None,
            public_client_issuer: vec![7],
            issued_leaf: vec![8],
            issued_leaf_digest: [9; 32],
            expires_at_ms: 4_000_000_000_000,
            server_ca: vec![10],
            commit_receipt: [11; 32],
        }
    }
}
