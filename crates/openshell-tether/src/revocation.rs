// SPDX-License-Identifier: Apache-2.0

//! Durable, terminal withdrawal shared by the two paired owners.

use crate::Digest;
use crate::state::{Record, RevocationControl, RevocationEndpoint, RevocationRecord};
use crate::store::{Store, StoreError};
use crate::wire::{Frame, Generation, Operation, PairId, Phase, RevocationStatus, Side};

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
            enrollment_id: Some(self.enrollment_id),
            generation: Some(self.generation),
            receipt: Some(self.receipt),
            status: None,
            data: None,
            failure: None,
            message: None,
        }
    }

    /// Expiry of the withdrawn dedicated credential while a delivery
    /// obligation remains, or `None` when nothing is owed to the peer.
    #[must_use]
    pub fn delivery_expires_at_ms(&self) -> Option<i64> {
        self.control
            .as_ref()
            .map(|control| control.credential_expires_at_ms)
    }

    /// Whether this laptop withdrew an enrollment that the gateway may have
    /// committed without the laptop knowing. Nothing is owed to the gateway,
    /// but only its owner can end the pairing it may hold.
    #[must_use]
    pub fn commitment_unknown(&self) -> bool {
        self.side == Side::Laptop
            && self.control.is_none()
            && unknown_commitment_receipt(self.pairing_id, &self.enrollment_id)
                .is_ok_and(|receipt| receipt == self.receipt)
    }
}

/// The receipt of a withdrawn enrollment whose commitment is unknown.
///
/// No peer ever sees this receipt. Deriving it from the enrollment lets the
/// saved withdrawal tell this case apart from a confirmed one, in a format
/// that older builds read as well.
fn unknown_commitment_receipt(pairing: PairId, enrollment: &Digest) -> Result<Digest> {
    openshell_crypto::sha256(
        &[
            b"openshell tether: commitment unknown".as_slice(),
            &pairing.0,
            enrollment,
        ]
        .concat(),
    )
    .map_err(|_| RevocationError::Decision)
}

/// Record the owner's withdrawal of the saved pairing.
///
/// See [`withdraw_with_receipt`] for which records carry a delivery
/// obligation.
pub fn withdraw(store: &mut Store, id: PairId, generation: Generation) -> Result<RevocationRecord> {
    withdraw_with_receipt(store, id, generation, None)
}

/// Use the authenticated peer's receipt when recording its first withdrawal.
///
/// A gateway grant the gateway never committed (phase `Issued` or
/// `Prepared`) is withdrawn with no delivery obligation: the laptop never
/// received a commitment and has no listener to inform. A laptop enrollment
/// not known to be committed is discarded the same way (see
/// [`crate::state::EnrollmentRecord::commitment_unknown`]), and so are a
/// committed laptop enrollment and a laptop pairing whose dedicated
/// credential has expired, because the gateway never dials an expired
/// pairing. Every other withdrawal, including an unexpired committed laptop
/// enrollment that never published, keeps the transport needed to deliver it
/// to the peer.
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
    let now_ms = crate::diagnostics::utc_now_ms().ok_or(RevocationError::Decision)?;
    let commitment_unknown = matches!(
        &record,
        Record::Enrollment(enrollment)
            if enrollment.commitment_unknown() && now_ms < enrollment.credential_expires_at_ms
    );
    let (side, enrollment_id, leaf, control) = match record {
        Record::Grant(grant) => {
            let committed = !matches!(grant.phase, Phase::Issued | Phase::Prepared);
            (
                Side::Gateway,
                grant.enrollment_id,
                Some(grant.issued_leaf_digest),
                committed.then_some(RevocationControl {
                    peer_ca: grant.laptop_transport_ca,
                    peer_leaf_digest: grant.laptop_transport_leaf_digest,
                    identity: grant.gateway_transport_identity,
                    commit_receipt: grant.commit_receipt,
                    endpoint: RevocationEndpoint::Dial(grant.addresses),
                    credential_expires_at_ms: grant.expires_at_ms,
                }),
            )
        }
        Record::Enrollment(enrollment) => {
            // The gateway may hold the commitment until the credential
            // expires, so it learns of the withdrawal like a published pairing.
            let owed = enrollment.committed() && now_ms < enrollment.credential_expires_at_ms;
            (
                Side::Laptop,
                enrollment.invitation_id,
                (enrollment.publication_phase != Phase::Claimed)
                    .then_some(enrollment.issued_leaf_digest),
                owed.then_some(RevocationControl {
                    peer_ca: enrollment.gateway_transport_ca,
                    peer_leaf_digest: enrollment.gateway_transport_leaf_digest,
                    identity: enrollment.laptop_transport_identity,
                    commit_receipt: enrollment.commit_receipt,
                    endpoint: RevocationEndpoint::Listen {
                        address: enrollment.listen_address,
                        allow_wildcard: enrollment.allow_wildcard,
                    },
                    credential_expires_at_ms: enrollment.credential_expires_at_ms,
                }),
            )
        }
        Record::ListenerState(listener) => {
            let credential_expires_at_ms =
                openshell_crypto::pki::certificate_expiry_ms(&listener.published_leaf)
                    .ok_or(RevocationError::Decision)?;
            (
                Side::Laptop,
                listener.enrollment_id,
                Some(
                    openshell_crypto::sha256(&listener.published_leaf)
                        .map_err(|_| RevocationError::Decision)?,
                ),
                (credential_expires_at_ms > now_ms).then_some(RevocationControl {
                    credential_expires_at_ms,
                    peer_ca: listener.gateway_transport_ca,
                    peer_leaf_digest: listener.gateway_transport_leaf_digest,
                    identity: listener.laptop_transport_identity,
                    commit_receipt: listener.publication_receipt,
                    endpoint: RevocationEndpoint::Listen {
                        address: listener.listen_address,
                        allow_wildcard: listener.allow_wildcard,
                    },
                }),
            )
        }
        _ => return Err(RevocationError::Pairing),
    };
    let receipt = match peer_receipt {
        Some(receipt) if receipt != [0; 32] => receipt,
        Some(_) => return Err(RevocationError::Receipt),
        None if commitment_unknown => unknown_commitment_receipt(id, &enrollment_id)?,
        None => openshell_crypto::random_bytes().map_err(|_| RevocationError::Decision)?,
    };
    let revoked = RevocationRecord {
        pairing_id: id,
        generation: generation.checked_add(1).ok_or(RevocationError::Decision)?,
        dedicated_leaf_digest: leaf,
        decided_at_ms: now_ms,
        status: if control.is_some() {
            RevocationStatus::Pending
        } else {
            RevocationStatus::Confirmed
        },
        receipt,
        enrollment_id,
        side,
        control,
    };
    store.stage_withdrawal(revoked.clone())?;
    Ok(revoked)
}

/// Drop the delivery obligation of a saved withdrawal without the peer's
/// receipt.
///
/// The decision stays terminal and keeps its receipt. Only the retained
/// transport identity and endpoint are removed, so this owner never contacts
/// the peer for it again and a replacement pairing may follow. Use it once
/// the withdrawn credential has expired (see
/// [`RevocationRecord::delivery_expires_at_ms`]) or when the owner approves a
/// replacement pairing. A withdrawal with nothing left to deliver is returned
/// unchanged.
pub fn abandon_delivery(store: &mut Store, id: PairId) -> Result<RevocationRecord> {
    store.flush_withdrawal()?;
    let Some(Record::Revocation(mut revoked)) = store.read()? else {
        return Err(RevocationError::Pairing);
    };
    if revoked.pairing_id != id {
        return Err(RevocationError::Pairing);
    }
    if revoked.control.is_none() {
        return Ok(revoked);
    }
    revoked.generation = revoked
        .generation
        .checked_add(1)
        .ok_or(RevocationError::Decision)?;
    revoked.status = RevocationStatus::Confirmed;
    revoked.control = None;
    store.stage_withdrawal(revoked.clone())?;
    Ok(revoked)
}

/// Drop the delivery obligation of a laptop withdrawal once the withdrawn
/// credential has expired by `now_ms`.
///
/// The gateway never dials a pairing past its credential expiry, so such a
/// withdrawal could never be confirmed. Returns the saved withdrawal when its
/// obligation was dropped; any other state is left unchanged.
pub fn abandon_expired_laptop_delivery(
    store: &mut Store,
    now_ms: i64,
) -> Result<Option<RevocationRecord>> {
    store.flush_withdrawal()?;
    match store.read()? {
        Some(Record::Revocation(revoked))
            if revoked.side == Side::Laptop
                && revoked
                    .delivery_expires_at_ms()
                    .is_some_and(|expiry| expiry <= now_ms) =>
        {
            abandon_delivery(store, revoked.pairing_id).map(Some)
        }
        _ => Ok(None),
    }
}

/// Confirm a saved decision and remove its now-obsolete transport credentials.
pub fn confirm(store: &mut Store, receipt: &Frame) -> Result<RevocationRecord> {
    apply_confirmation(store, receipt, false)
}

/// Persist the peer's confirmation before answering it.
///
/// The control identity stays until the delivery exchange finishes, so that a
/// lost answer can be repeated after a restart. [`confirm`] then removes it.
pub fn record_confirmation(store: &mut Store, receipt: &Frame) -> Result<RevocationRecord> {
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
        || receipt.enrollment_id != Some(revoked.enrollment_id)
        || receipt.receipt != Some(revoked.receipt)
    {
        return Err(RevocationError::Receipt);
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
    use crate::state::{GrantRecord, ListenerStateRecord, StoredTransportIdentity};
    use crate::store::CrashStage;
    use std::os::unix::fs::PermissionsExt;

    fn owner_tempdir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    #[test]
    fn tether_terminal_grant() {
        let directory = owner_tempdir();
        let path = directory.path();
        let mut store = Store::open(path).unwrap();
        let mut grant = test_grant();
        let pair = grant.pairing_id;
        store.commit(None, &Record::Grant(grant.clone())).unwrap();

        // Whichever owner operation wins the lock, publication must never restore a withdrawn grant.
        let other_directory = owner_tempdir();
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

        store.fail_next_withdrawal_write_at(CrashStage::BeforeWrite);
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
        assert_eq!(revoked.delivery_expires_at_ms(), Some(grant.expires_at_ms));
        drop(store);

        let mut store = Store::open(path).unwrap();
        assert!(store.commit(Some(2), &Record::Grant(grant)).is_err());
        let duplicate = withdraw(&mut store, pair, 1).unwrap();
        assert_eq!(duplicate.receipt, revoked.receipt);
        let mut ack = duplicate.frame(Operation::RevokeAcknowledged);
        ack.receipt = Some([42; 32]);
        assert!(confirm(&mut store, &ack).is_err());
        ack.receipt = Some(revoked.receipt);
        let confirmed = confirm(&mut store, &ack).unwrap();
        assert_eq!(confirmed.status, RevocationStatus::Confirmed);
        assert!(confirmed.control.is_none());
        assert_eq!(confirmed.delivery_expires_at_ms(), None);
        assert_eq!(confirm(&mut store, &ack).unwrap().receipt, revoked.receipt);
    }

    #[test]
    fn tether_withdrawal_survives_interrupted_rename() {
        for stage in [CrashStage::AfterRename, CrashStage::AfterDirectorySync] {
            let directory = owner_tempdir();
            let mut store = Store::open(directory.path()).unwrap();
            let grant = test_grant();
            let pair = grant.pairing_id;
            store.commit(None, &Record::Grant(grant.clone())).unwrap();

            store.fail_next_withdrawal_write_at(stage);
            assert!(withdraw(&mut store, pair, 1).is_err());
            let Some(Record::Revocation(fenced)) = store.read().unwrap() else {
                panic!("withdrawal must fence further admission");
            };
            // The terminal record is already on disk; the retry must finish
            // that same decision instead of conflicting with it.
            assert_eq!(store.generation().unwrap(), Some(2));
            let published = Record::Grant(GrantRecord {
                generation: 3,
                phase: Phase::Published,
                ..grant
            });
            assert!(store.commit(Some(2), &published).is_err());
            let revoked = withdraw(&mut store, pair, 1).unwrap();
            assert_eq!(revoked.receipt, fenced.receipt);
            assert!(store.commit(Some(2), &published).is_err());
            drop(store);

            let store = Store::open(directory.path()).unwrap();
            assert!(matches!(store.read().unwrap(),
                Some(Record::Revocation(saved)) if saved.receipt == fenced.receipt));
        }
    }

    #[test]
    fn tether_uncommitted_grant_withdrawal() {
        for phase in [Phase::Issued, Phase::Prepared] {
            let directory = owner_tempdir();
            let mut store = Store::open(directory.path()).unwrap();
            let grant = GrantRecord {
                phase,
                ..test_grant()
            };
            store.commit(None, &Record::Grant(grant.clone())).unwrap();
            let revoked = withdraw(&mut store, grant.pairing_id, 1).unwrap();
            assert!(revoked.control.is_none());
            assert_eq!(revoked.status, RevocationStatus::Confirmed);
            assert_eq!(revoked.delivery_expires_at_ms(), None);

            // Nothing blocks a new approval once nothing remains to deliver.
            let replacement = GrantRecord {
                pairing_id: PairId([12; 16]),
                enrollment_id: [13; 32],
                generation: 3,
                ..test_grant()
            };
            store.commit(Some(2), &Record::Grant(replacement)).unwrap();
        }
    }

    #[test]
    fn tether_abandoned_delivery() {
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let grant = test_grant();
        store.commit(None, &Record::Grant(grant.clone())).unwrap();
        let revoked = withdraw(&mut store, grant.pairing_id, 1).unwrap();
        assert_eq!(revoked.status, RevocationStatus::Pending);

        assert!(abandon_delivery(&mut store, PairId([12; 16])).is_err());
        let abandoned = abandon_delivery(&mut store, grant.pairing_id).unwrap();
        assert_eq!(abandoned.receipt, revoked.receipt);
        assert_eq!(abandoned.status, RevocationStatus::Confirmed);
        assert!(abandoned.control.is_none());
        assert_eq!(abandoned.generation, 3);
        assert_eq!(
            abandon_delivery(&mut store, grant.pairing_id)
                .unwrap()
                .generation,
            3
        );
        // The decision itself stays terminal for the withdrawn pairing.
        assert_eq!(
            withdraw(&mut store, grant.pairing_id, 1).unwrap().receipt,
            revoked.receipt
        );
        let replacement = Record::Grant(GrantRecord {
            pairing_id: PairId([12; 16]),
            enrollment_id: [13; 32],
            generation: 4,
            ..test_grant()
        });
        store.commit(Some(3), &replacement).unwrap();
    }

    #[test]
    fn tether_gateway_replacement_supersedes_delivery() {
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let grant = test_grant();
        store.commit(None, &Record::Grant(grant.clone())).unwrap();
        let revoked = withdraw(&mut store, grant.pairing_id, 1).unwrap();
        assert_eq!(revoked.status, RevocationStatus::Pending);

        // The gateway owner's decision suffices for a new pairing, but never
        // for the withdrawn pairing or enrollment.
        for (pairing_id, enrollment_id) in [
            (grant.pairing_id, [13; 32]),
            (PairId([12; 16]), grant.enrollment_id),
        ] {
            let reused = Record::Grant(GrantRecord {
                pairing_id,
                enrollment_id,
                generation: 3,
                ..test_grant()
            });
            assert!(store.commit(Some(2), &reused).is_err());
        }
        let replacement = Record::Grant(GrantRecord {
            pairing_id: PairId([12; 16]),
            enrollment_id: [13; 32],
            generation: 3,
            ..test_grant()
        });
        store.commit(Some(2), &replacement).unwrap();
    }

    #[test]
    fn tether_laptop_pending_withdrawal_blocks_invitation() {
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let laptop = listener_state();
        store
            .commit(None, &Record::ListenerState(laptop.clone()))
            .unwrap();
        withdraw(&mut store, laptop.pairing_id, 1).unwrap();
        let invitation = invitation();
        assert!(store.commit(Some(2), &invitation).is_err());
        abandon_delivery(&mut store, laptop.pairing_id).unwrap();
        store.commit(Some(3), &invitation).unwrap();
    }

    #[test]
    fn tether_uncommitted_enrollment_withdrawal() {
        for (phase, leaf) in [
            (Phase::Claimed, None),
            (Phase::Issued, Some([31; 32])),
            (Phase::Committed, None),
        ] {
            let directory = owner_tempdir();
            let mut store = Store::open(directory.path()).unwrap();
            let enrollment = enrollment(phase);
            store.commit(None, &invitation()).unwrap();
            store
                .commit(Some(1), &Record::Enrollment(enrollment.clone()))
                .unwrap();
            let revoked = withdraw(&mut store, enrollment.pairing_id, 2).unwrap();
            if phase == Phase::Committed {
                // The gateway may hold the commitment, so the laptop owes it
                // the withdrawal through its saved listen address.
                assert_eq!(revoked.status, RevocationStatus::Pending);
                let control = revoked.control.unwrap();
                assert_eq!(control.commit_receipt, enrollment.commit_receipt);
                assert_eq!(control.peer_ca, enrollment.gateway_transport_ca);
                assert_eq!(
                    control.credential_expires_at_ms,
                    enrollment.credential_expires_at_ms
                );
                assert!(matches!(
                    control.endpoint,
                    RevocationEndpoint::Listen { ref address, .. } if *address == enrollment.listen_address
                ));
                assert!(store.commit(Some(3), &invitation()).is_err());
                continue;
            }
            assert_eq!(revoked.side, Side::Laptop);
            assert_eq!(revoked.status, RevocationStatus::Confirmed);
            assert!(revoked.control.is_none());
            assert_eq!(revoked.dedicated_leaf_digest, leaf);
            assert_eq!(revoked.enrollment_id, enrollment.invitation_id);
            // Asking again still tells whether the gateway may have committed.
            let repeated = withdraw(&mut store, enrollment.pairing_id, 2).unwrap();
            assert_eq!(repeated.receipt, revoked.receipt);
            assert_eq!(repeated.commitment_unknown(), phase == Phase::Issued);
            // The laptop may enroll again at once.
            store.commit(Some(3), &invitation()).unwrap();
        }
    }

    #[test]
    fn tether_expired_laptop_withdrawal() {
        // A pairing whose credential has expired leaves nothing to deliver.
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let laptop = ListenerStateRecord {
            published_leaf: expired_leaf(),
            ..listener_state()
        };
        store
            .commit(None, &Record::ListenerState(laptop.clone()))
            .unwrap();
        let revoked = withdraw(&mut store, laptop.pairing_id, 1).unwrap();
        assert_eq!(revoked.status, RevocationStatus::Confirmed);
        assert!(revoked.control.is_none());
        assert!(revoked.dedicated_leaf_digest.is_some());
        store.commit(Some(2), &invitation()).unwrap();

        // So does a committed enrollment whose credential has expired.
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let committed = crate::state::EnrollmentRecord {
            credential_expires_at_ms: 1,
            ..enrollment(Phase::Committed)
        };
        store.commit(None, &invitation()).unwrap();
        store
            .commit(Some(1), &Record::Enrollment(committed.clone()))
            .unwrap();
        let revoked = withdraw(&mut store, committed.pairing_id, 2).unwrap();
        assert_eq!(revoked.status, RevocationStatus::Confirmed);
        assert!(revoked.control.is_none());
        assert_eq!(revoked.dedicated_leaf_digest, Some([31; 32]));
        store.commit(Some(3), &invitation()).unwrap();

        // An unknown commitment no longer matters once its credential expired.
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let issued = crate::state::EnrollmentRecord {
            credential_expires_at_ms: 1,
            ..enrollment(Phase::Issued)
        };
        store.commit(None, &invitation()).unwrap();
        store
            .commit(Some(1), &Record::Enrollment(issued.clone()))
            .unwrap();
        let revoked = withdraw(&mut store, issued.pairing_id, 2).unwrap();
        assert!(!revoked.commitment_unknown());
    }

    #[test]
    fn tether_pending_laptop_withdrawal_expires() {
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let laptop = listener_state();
        store
            .commit(None, &Record::ListenerState(laptop.clone()))
            .unwrap();
        let revoked = withdraw(&mut store, laptop.pairing_id, 1).unwrap();
        let expiry = revoked.delivery_expires_at_ms().unwrap();
        assert!(
            abandon_expired_laptop_delivery(&mut store, expiry - 1)
                .unwrap()
                .is_none()
        );
        assert!(matches!(store.read().unwrap(),
            Some(Record::Revocation(saved)) if saved.status == RevocationStatus::Pending));

        let abandoned = abandon_expired_laptop_delivery(&mut store, expiry)
            .unwrap()
            .unwrap();
        assert_eq!(abandoned.receipt, revoked.receipt);
        assert_eq!(abandoned.status, RevocationStatus::Confirmed);
        assert!(abandoned.control.is_none());
        assert!(
            abandon_expired_laptop_delivery(&mut store, expiry)
                .unwrap()
                .is_none()
        );
        store.commit(Some(3), &invitation()).unwrap();

        // The gateway drops its own deliveries; this rule is the laptop's.
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let grant = test_grant();
        store.commit(None, &Record::Grant(grant.clone())).unwrap();
        withdraw(&mut store, grant.pairing_id, 1).unwrap();
        assert!(
            abandon_expired_laptop_delivery(&mut store, i64::MAX)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn tether_laptop_confirmation_survives_interrupted_delivery() {
        let directory = owner_tempdir();
        let path = directory.path();
        let mut store = Store::open(path).unwrap();
        let grant = test_grant();
        let (published_leaf, credential_expires_at_ms) = issued_leaf();
        let laptop = ListenerStateRecord {
            pairing_id: grant.pairing_id,
            generation: 1,
            gateway_transport_ca: grant.laptop_transport_ca,
            gateway_transport_leaf_digest: grant.laptop_transport_leaf_digest,
            laptop_transport_identity: grant.gateway_transport_identity,
            listen_address: "127.0.0.1:1234".into(),
            allow_wildcard: false,
            local_address: "127.0.0.1:4321".into(),
            publication_receipt: grant.commit_receipt,
            enrollment_id: grant.enrollment_id,
            published_leaf,
        };
        store
            .commit(None, &Record::ListenerState(laptop.clone()))
            .unwrap();
        let decision = withdraw(&mut store, laptop.pairing_id, 1).unwrap();
        assert_eq!(
            decision.delivery_expires_at_ms(),
            Some(credential_expires_at_ms)
        );
        let proof = decision.frame(Operation::RevokeAcknowledged);
        let confirmed = record_confirmation(&mut store, &proof).unwrap();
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

    fn invitation() -> Record {
        Record::Invitation(crate::state::InvitationRecord {
            invitation_id: [21; 32],
            expires_at_ms: 4_000_000_000_000,
            secret_digest: [22; 32],
            laptop_transport_ca: vec![23],
            laptop_transport_leaf_digest: [24; 32],
            user_key_digest: [25; 32],
        })
    }

    fn listener_state() -> ListenerStateRecord {
        let grant = test_grant();
        ListenerStateRecord {
            pairing_id: grant.pairing_id,
            generation: 1,
            gateway_transport_ca: grant.laptop_transport_ca,
            gateway_transport_leaf_digest: grant.laptop_transport_leaf_digest,
            laptop_transport_identity: grant.gateway_transport_identity,
            listen_address: "127.0.0.1:1234".into(),
            allow_wildcard: false,
            local_address: "127.0.0.1:4321".into(),
            publication_receipt: grant.commit_receipt,
            enrollment_id: grant.enrollment_id,
            published_leaf: issued_leaf().0,
        }
    }

    fn enrollment(phase: Phase) -> crate::state::EnrollmentRecord {
        let issued = phase != Phase::Claimed;
        crate::state::EnrollmentRecord {
            invitation_id: [30; 32],
            pairing_id: PairId([1; 16]),
            expires_at_ms: 4_000_000_000_000,
            gateway_transport_leaf_digest: [4; 32],
            gateway_transport_ca: vec![3],
            laptop_transport_identity: StoredTransportIdentity {
                certificate_der: vec![5],
                private_key_pkcs8: vec![6],
            },
            profile_name: "tether-demo".into(),
            client_key_reference: "/state/user-key.pem".into(),
            listen_address: "192.0.2.10:18443".into(),
            allow_wildcard: false,
            local_address: "127.0.0.1:17671".into(),
            signing_request: vec![7],
            issuance_receipt: [8; 32],
            public_client_issuer: if issued { vec![9] } else { Vec::new() },
            issued_leaf: if issued { vec![10] } else { Vec::new() },
            issued_leaf_digest: if issued { [31; 32] } else { [0; 32] },
            server_ca: if issued { vec![11] } else { Vec::new() },
            subject: if issued {
                "alice".into()
            } else {
                String::new()
            },
            publication_phase: phase,
            credential_expires_at_ms: if issued { 4_000_000_000_000 } else { 0 },
            commit_receipt: if issued { [12; 32] } else { [0; 32] },
        }
    }

    fn expired_leaf() -> Vec<u8> {
        let key = openshell_crypto::pki::generate_keypair().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        openshell_crypto::pki::self_signed(params, &key)
            .unwrap()
            .der()
            .to_vec()
    }

    fn issued_leaf() -> (Vec<u8>, i64) {
        let key = openshell_crypto::pki::generate_keypair().unwrap();
        let request = openshell_crypto::pki::create_request(&key).unwrap();
        let verified = openshell_crypto::pki::verify_request(&request).unwrap();
        let expires_at_ms = crate::diagnostics::utc_now_ms().unwrap() + 86_400_000;
        let chain = openshell_crypto::pki::issue_client(&verified, "alice", expires_at_ms).unwrap();
        (chain.leaf_der, expires_at_ms.div_euclid(1000) * 1000)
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
            gateway_transport_identity: StoredTransportIdentity {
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
