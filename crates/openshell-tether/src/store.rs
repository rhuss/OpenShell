// SPDX-License-Identifier: Apache-2.0

//! Owner-only persistent storage for one tether state directory.

use openshell_core::config::{
    OwnerOnlyDirError, validate_owner_only_dir, validate_owner_only_dir_path,
};
use rustix::fs::{FlockOperation, flock};
use rustix::process::geteuid;
use serde::{Deserialize, Serialize};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;

use crate::state::{
    EnrollmentAttempt, Record, RevocationRecord, STATE_VERSION, StateError, WithdrawalDelivery,
    validate_transition,
};
use crate::wire::Generation;

const MAX_STATE_BYTES: u64 = 1024 * 1024;
const STATE_FILE: &str = "state.json";
const ATTEMPT_FILE: &str = "enrollment-attempt.json";
const DELIVERY_FILE: &str = "withdrawal-delivery.json";
const LOCK_FILE: &str = ".lock";
const TEMPORARY_PREFIX: &str = ".state.json.";
const TEMPORARY_SUFFIX: &str = ".tmp";
const OPEN_WAIT: Duration = Duration::from_secs(1);

type Result<T, E = StoreError> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("tether state directory is unsafe")]
    UnsafePath,
    #[error("tether state directory is already locked")]
    AlreadyLocked,
    #[error("tether state has invalid permissions or ownership")]
    UnsafeState,
    #[error("tether state is malformed or unsupported")]
    MalformedState,
    #[error("tether state generation conflict")]
    Conflict,
    /// The new record replaced the old one, but a crash may still undo that
    /// until [`Store::sync`] succeeds.
    #[error("tether state was replaced but could not be made durable: {0}")]
    NotDurable(#[source] std::io::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    State(#[from] StateError),
}

#[derive(Serialize, Deserialize)]
struct StoredRecord {
    version: u8,
    generation: Generation,
    record: Record,
}

#[derive(Serialize, Deserialize)]
struct StoredAttempt {
    version: u8,
    attempt: EnrollmentAttempt,
}

#[derive(Serialize, Deserialize)]
struct StoredDelivery {
    version: u8,
    delivery: WithdrawalDelivery,
}

pub struct Store {
    directory: PathBuf,
    _lock: File,
    pending_withdrawal: Option<RevocationRecord>,
    /// A delivery that is not in its file yet. It is saved before
    /// `pending_withdrawal`, because the file proves the confirmation if the
    /// gateway stops between the two.
    unsaved_delivery: Option<WithdrawalDelivery>,
    #[cfg(test)]
    withdrawal_crash: Option<CrashStage>,
    #[cfg(test)]
    delivery_fails: bool,
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum CrashStage {
    BeforeWrite,
    AfterWrite,
    AfterRename,
    AfterDirectorySync,
}

static TEMPORARY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

impl Store {
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub(crate) fn validate_existing_directory(path: &Path) -> Result<()> {
        validate_owner_only_dir(path).map_err(directory_error)
    }

    /// Open a state directory that must already exist.
    pub fn open_existing(directory: &Path) -> Result<Self> {
        Self::validate_existing_directory(directory)?;
        Self::open(directory)
    }

    /// Open a state directory for a long-running owner.
    ///
    /// While no owner runs, commands such as `tether status` hold the directory
    /// for a moment. This waits up to a second for them.
    pub async fn open_when_free(directory: &Path) -> Result<Self> {
        let deadline = tokio::time::Instant::now() + OPEN_WAIT;
        loop {
            match Self::open(directory) {
                Err(StoreError::AlreadyLocked) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                result => return result,
            }
        }
    }

    /// Open a state directory, creating it if it does not exist.
    pub fn open(directory: &Path) -> Result<Self> {
        validate_owner_only_dir_path(directory).map_err(directory_error)?;
        create_or_validate_directory(directory)?;
        let lock_path = directory.join(LOCK_FILE);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)?;
        validate_private_file(&lock_path)?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| StoreError::AlreadyLocked)?;
        remove_abandoned_files(directory);
        let store = Self {
            directory: directory.to_path_buf(),
            _lock: lock,
            pending_withdrawal: None,
            unsaved_delivery: None,
            #[cfg(test)]
            withdrawal_crash: None,
            #[cfg(test)]
            delivery_fails: false,
        };
        if store.state_path().exists() {
            store.read_stored()?;
        }
        Ok(store)
    }

    pub fn read(&self) -> Result<Option<Record>> {
        if let Some(fenced) = &self.pending_withdrawal {
            return Ok(Some(Record::Revocation(fenced.clone())));
        }
        Ok(self.read_stored()?.map(|stored| stored.record))
    }

    pub fn generation(&self) -> Result<Option<Generation>> {
        Ok(self.read_stored()?.map(|stored| stored.generation))
    }

    /// Replace the saved record after checking its generation and transition.
    ///
    /// [`StoreError::NotDurable`] reports a record that is already installed.
    /// Every other error leaves the previous record in place.
    pub fn commit(&mut self, expected: Option<Generation>, next: &Record) -> Result<Generation> {
        if self.pending_withdrawal.is_some() {
            return Err(StoreError::Conflict);
        }
        let (generation, bytes) = self.prepare_commit(expected, next)?;
        self.write_stored(&bytes)?;
        if matches!(next, Record::Grant(_)) {
            // A leftover file belongs to no saved withdrawal and is ignored.
            let _ = self.clear_delivery();
        }
        Ok(generation)
    }

    /// The gateway identity saved for an invitation that has no grant yet.
    pub fn attempt(&self) -> Result<Option<EnrollmentAttempt>> {
        let Some(bytes) = read_private_file(&self.directory.join(ATTEMPT_FILE))? else {
            return Ok(None);
        };
        let stored = serde_json::from_slice::<StoredAttempt>(&bytes)
            .map_err(|_| StoreError::MalformedState)?;
        if stored.version != STATE_VERSION {
            return Err(StoreError::MalformedState);
        }
        stored.attempt.validate()?;
        Ok(Some(stored.attempt))
    }

    /// Durably save `attempt`, replacing the one for an earlier invitation.
    pub fn save_attempt(&mut self, attempt: &EnrollmentAttempt) -> Result<()> {
        attempt.validate()?;
        let bytes = serde_json::to_vec(&StoredAttempt {
            version: STATE_VERSION,
            attempt: attempt.clone(),
        })
        .map_err(|_| StoreError::MalformedState)?;
        self.write_file(&self.directory.join(ATTEMPT_FILE), &bytes)
    }

    /// Remove the saved attempt once a grant holds its identity.
    pub fn clear_attempt(&mut self) -> Result<()> {
        self.remove(ATTEMPT_FILE)
    }

    /// The means to repeat the final reply of a gateway withdrawal.
    ///
    /// The withdrawal is complete without it, so a file that cannot be used
    /// counts as missing.
    #[must_use]
    pub fn delivery(&self) -> Option<WithdrawalDelivery> {
        if let Some(unsaved) = &self.unsaved_delivery {
            return Some(unsaved.clone());
        }
        let bytes = read_private_file(&self.directory.join(DELIVERY_FILE)).ok()??;
        let stored = serde_json::from_slice::<StoredDelivery>(&bytes).ok()?;
        (stored.version == STATE_VERSION && stored.delivery.validate().is_ok())
            .then_some(stored.delivery)
    }

    /// Durably save `delivery`, replacing an earlier one.
    pub fn save_delivery(&mut self, delivery: &WithdrawalDelivery) -> Result<()> {
        delivery.validate()?;
        let bytes = serde_json::to_vec(&StoredDelivery {
            version: STATE_VERSION,
            delivery: delivery.clone(),
        })
        .map_err(|_| StoreError::MalformedState)?;
        self.write_file(&self.directory.join(DELIVERY_FILE), &bytes)
    }

    /// Remove the saved delivery, usable or not.
    pub fn clear_delivery(&mut self) -> Result<()> {
        self.unsaved_delivery = None;
        if self.delivery_blocked() {
            return Ok(());
        }
        self.remove(DELIVERY_FILE)
    }

    /// Whether a directory has the name of the delivery file. It is not ours,
    /// and no file can replace it.
    fn delivery_blocked(&self) -> bool {
        std::fs::symlink_metadata(self.directory.join(DELIVERY_FILE))
            .is_ok_and(|metadata| metadata.is_dir())
    }

    /// Save the delivery that waits for it. One that can never be saved stays in
    /// memory and holds nothing up.
    fn flush_delivery(&mut self) -> Result<()> {
        let Some(delivery) = self.unsaved_delivery.clone() else {
            return Ok(());
        };
        if self.delivery_blocked() {
            return Ok(());
        }
        #[cfg(test)]
        if std::mem::take(&mut self.delivery_fails) {
            return Err(std::io::Error::other("simulated full disk").into());
        }
        self.save_delivery(&delivery)?;
        self.unsaved_delivery = None;
        Ok(())
    }

    /// Save the peer's confirmation in `next`, and before it the `delivery` that
    /// repeats the final reply. [`Self::flush_withdrawal`] retries both.
    pub(crate) fn stage_confirmation(
        &mut self,
        delivery: Option<WithdrawalDelivery>,
        next: RevocationRecord,
    ) -> Result<()> {
        if delivery.is_some() {
            self.unsaved_delivery = delivery;
        }
        self.stage_withdrawal(next)
    }

    fn remove(&self, name: &str) -> Result<()> {
        match std::fs::remove_file(self.directory.join(name)) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    /// Remove an unclaimed invitation, so that no gateway can claim it.
    ///
    /// A crash may undo the removal, but the laptop identity that serves the
    /// invitation is never saved, so the invitation stays useless.
    pub fn discard_invitation(&mut self) -> Result<()> {
        if !matches!(self.read()?, Some(Record::Invitation(_))) {
            return Err(StoreError::Conflict);
        }
        std::fs::remove_file(self.state_path())?;
        let _ = self.sync();
        Ok(())
    }

    /// Finish making the installed record durable.
    pub fn sync(&self) -> Result<()> {
        sync_directory(&self.directory)
    }

    pub(crate) fn stage_withdrawal(&mut self, next: RevocationRecord) -> Result<()> {
        self.pending_withdrawal = Some(next);
        self.flush_withdrawal()
    }

    /// Retry a failed withdrawal write while continuing to fence the pairing.
    pub fn flush_withdrawal(&mut self) -> Result<()> {
        self.flush_delivery()?;
        let Some(next) = &self.pending_withdrawal else {
            return Ok(());
        };
        let expected = next.generation.checked_sub(1).ok_or(StoreError::Conflict)?;
        let current = self.read_stored()?.ok_or(StoreError::Conflict)?;
        let terminal = Record::Revocation(next.clone());
        #[cfg(test)]
        if let Some(stage) = self.withdrawal_crash.take() {
            self.commit_crash_after(stage, Some(expected), &terminal)?;
        }
        if current.record == terminal {
            // A previous rename may have succeeded before directory sync failed.
            self.sync()?;
        } else {
            let (_, bytes) = self.prepare_commit(Some(expected), &terminal)?;
            self.write_stored(&bytes)?;
        }
        self.pending_withdrawal = None;
        Ok(())
    }

    /// Interrupt the next withdrawal write at `stage`.
    #[cfg(test)]
    pub(crate) fn fail_next_withdrawal_write_at(&mut self, stage: CrashStage) {
        self.withdrawal_crash = Some(stage);
    }

    /// Fail the next write of a delivery file.
    #[cfg(test)]
    pub(crate) fn fail_next_delivery_write(&mut self) {
        self.delivery_fails = true;
    }

    fn state_path(&self) -> PathBuf {
        self.directory.join(STATE_FILE)
    }

    fn read_stored(&self) -> Result<Option<StoredRecord>> {
        let Some(bytes) = read_private_file(&self.state_path())? else {
            return Ok(None);
        };
        let stored = serde_json::from_slice::<StoredRecord>(&bytes)
            .map_err(|_| StoreError::MalformedState)?;
        if stored.version != STATE_VERSION || stored.generation == 0 {
            return Err(StoreError::MalformedState);
        }
        stored.record.validate()?;
        Ok(Some(stored))
    }

    fn prepare_commit(
        &self,
        expected: Option<Generation>,
        next: &Record,
    ) -> Result<(Generation, Vec<u8>)> {
        let current = self.read_stored()?;
        let current_generation = current.as_ref().map(|stored| stored.generation);
        if current_generation != expected {
            return Err(StoreError::Conflict);
        }
        if let Some(current) = &current
            && current.record == *next
        {
            return Ok((current.generation, Vec::new()));
        }
        validate_transition(current.as_ref().map(|stored| &stored.record), next)?;
        next.validate()?;
        let generation = current_generation.map_or(1, |generation| generation + 1);
        if let Some(record_generation) = next.generation()
            && record_generation != generation
        {
            return Err(StateError::InvalidRecord.into());
        }
        let stored = StoredRecord {
            version: STATE_VERSION,
            generation,
            record: next.clone(),
        };
        let bytes = serde_json::to_vec(&stored).map_err(|_| StoreError::MalformedState)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(StoreError::MalformedState);
        }
        Ok((generation, bytes))
    }

    fn write_stored(&self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.write_file(&self.state_path(), bytes)
    }

    fn write_file(&self, destination: &Path, bytes: &[u8]) -> Result<()> {
        let temporary = self.temporary_path();
        let result = write_temporary_then_rename(&temporary, destination, &self.directory, bytes);
        if result.is_err() && temporary.exists() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }

    #[cfg(test)]
    fn commit_crash_after(
        &self,
        stage: CrashStage,
        expected: Option<Generation>,
        next: &Record,
    ) -> Result<Generation> {
        let (generation, bytes) = self.prepare_commit(expected, next)?;
        if bytes.is_empty() {
            return Err(StoreError::Conflict);
        }
        let temporary = self.temporary_path();
        let result = write_with_crash_stage(
            stage,
            &temporary,
            &self.state_path(),
            &self.directory,
            &bytes,
        );
        if result.is_err() && temporary.exists() {
            let _ = std::fs::remove_file(&temporary);
        }
        result?;
        Ok(generation)
    }

    fn temporary_path(&self) -> PathBuf {
        let sequence = TEMPORARY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        self.directory.join(format!(
            "{TEMPORARY_PREFIX}{}.{sequence}{TEMPORARY_SUFFIX}",
            process::id()
        ))
    }
}

fn create_or_validate_directory(directory: &Path) -> Result<()> {
    match validate_owner_only_dir(directory) {
        Err(OwnerOnlyDirError::Io(error)) if error.kind() == ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.mode(0o700).recursive(true).create(directory)?;
            validate_owner_only_dir(directory).map_err(directory_error)
        }
        result => result.map_err(directory_error),
    }
}

/// Remove temporary files of an owner that stopped while saving. The caller
/// holds the directory lock, so no other owner is writing one. A file that
/// cannot be removed does not make the saved state unusable.
fn remove_abandoned_files(directory: &Path) {
    for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
        if entry.file_name().to_str().is_some_and(|name| {
            name.starts_with(TEMPORARY_PREFIX) && name.ends_with(TEMPORARY_SUFFIX)
        }) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn directory_error(error: OwnerOnlyDirError) -> StoreError {
    match error {
        OwnerOnlyDirError::Path => StoreError::UnsafePath,
        OwnerOnlyDirError::NotDirectory | OwnerOnlyDirError::Owner | OwnerOnlyDirError::Mode => {
            StoreError::UnsafeState
        }
        OwnerOnlyDirError::Io(error) => StoreError::Io(error),
    }
}

/// Read a bounded owner-only file, or `None` if it does not exist.
fn read_private_file(path: &Path) -> Result<Option<Vec<u8>>> {
    if !path.exists() {
        return Ok(None);
    }
    validate_private_file(path)?;
    if std::fs::metadata(path)?.len() > MAX_STATE_BYTES {
        return Err(StoreError::MalformedState);
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_STATE_BYTES)
        .read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

fn validate_private_file(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.uid() != geteuid().as_raw() {
        return Err(StoreError::UnsafeState);
    }
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(StoreError::UnsafeState);
    }
    Ok(())
}

fn sync_directory(directory: &Path) -> Result<()> {
    File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(StoreError::NotDurable)
}

fn write_temporary_then_rename(
    temporary: &Path,
    destination: &Path,
    directory: &Path,
    bytes: &[u8],
) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(temporary, destination)?;
    sync_directory(directory)
}

#[cfg(test)]
fn write_with_crash_stage(
    stage: CrashStage,
    temporary: &Path,
    destination: &Path,
    directory: &Path,
    bytes: &[u8],
) -> Result<()> {
    if matches!(stage, CrashStage::BeforeWrite) {
        return Err(std::io::Error::other("simulated crash").into());
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(temporary)?;
    file.write_all(bytes)?;
    if matches!(stage, CrashStage::AfterWrite) {
        return Err(std::io::Error::other("simulated crash").into());
    }
    file.sync_all()?;
    std::fs::rename(temporary, destination)?;
    if matches!(stage, CrashStage::AfterRename) {
        return Err(std::io::Error::other("simulated crash").into());
    }
    File::open(directory)?.sync_all()?;
    if matches!(stage, CrashStage::AfterDirectorySync) {
        return Err(std::io::Error::other("simulated crash").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{PairId, Phase};
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn owner_tempdir() -> TempDir {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    fn invitation() -> Record {
        Record::Invitation(crate::state::InvitationRecord {
            invitation_id: [1; 32],
            expires_at_ms: 4_000_000_000_000,
            secret_digest: [2; 32],
            laptop_transport_ca: vec![3],
            laptop_transport_leaf_digest: [4; 32],
            user_key_digest: [5; 32],
        })
    }

    fn enrollment(pairing_id: PairId) -> Record {
        Record::Enrollment(crate::state::EnrollmentRecord {
            invitation_id: [1; 32],
            pairing_id,
            expires_at_ms: 4_000_000_000_000,
            gateway_transport_leaf_digest: [6; 32],
            gateway_transport_ca: vec![10],
            laptop_transport_identity: crate::state::StoredTransportIdentity {
                certificate_der: vec![11],
                private_key_pkcs8: vec![12],
            },
            profile_name: "tether-demo".into(),
            client_key_reference: "user-key".into(),
            listen_address: "192.0.2.10:18443".into(),
            allow_wildcard: false,
            local_address: "127.0.0.1:17671".into(),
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
        })
    }

    #[test]
    fn tether_state_crash() {
        for stage in [
            CrashStage::BeforeWrite,
            CrashStage::AfterWrite,
            CrashStage::AfterRename,
            CrashStage::AfterDirectorySync,
        ] {
            let directory = owner_tempdir();
            let mut store = Store::open(directory.path()).unwrap();
            store.commit(None, &invitation()).unwrap();
            let old = store.read().unwrap().unwrap();
            let next = enrollment(PairId([9; 16]));
            assert!(store.commit_crash_after(stage, Some(1), &next).is_err());
            drop(store);
            let reopened = Store::open(directory.path()).unwrap();
            let observed = reopened.read().unwrap().unwrap();
            match stage {
                CrashStage::BeforeWrite | CrashStage::AfterWrite => assert_eq!(observed, old),
                CrashStage::AfterRename | CrashStage::AfterDirectorySync => {
                    assert_eq!(observed, next);
                }
            }
        }
    }

    /// A process that stopped while saving leaves its temporary file, which
    /// holds key material. The next owner may have the same process ID, as in
    /// a container.
    #[test]
    fn tether_interrupted_write_leaves_nothing_behind() {
        let directory = owner_tempdir();
        let abandoned: Vec<_> = (0..64)
            .map(|offset| {
                let sequence = TEMPORARY_SEQUENCE.load(Ordering::Relaxed) + offset;
                directory
                    .path()
                    .join(format!(".state.json.{}.{sequence}.tmp", process::id()))
            })
            .collect();
        for path in &abandoned {
            std::fs::write(path, "private key").unwrap();
        }
        let unrelated = directory.path().join("notes.tmp");
        std::fs::write(&unrelated, "").unwrap();

        let mut store = Store::open(directory.path()).unwrap();
        store.commit(None, &invitation()).unwrap();
        assert!(abandoned.iter().all(|path| !path.exists()));
        assert!(unrelated.exists());
    }

    /// Pairings outlive the binary that saved them. Each line is a complete
    /// state file; add lines for new formats and never change existing ones.
    #[test]
    fn tether_saved_state_stays_readable() {
        for line in include_str!("../testdata/state-v1.jsonl").lines() {
            let directory = owner_tempdir();
            let path = directory.path().join(STATE_FILE);
            std::fs::write(&path, line).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let store = Store::open(directory.path()).unwrap();
            let saved = store.read_stored().unwrap().unwrap();
            assert_eq!(
                serde_json::to_value(&saved).unwrap(),
                serde_json::from_str::<serde_json::Value>(line).unwrap()
            );
        }
    }

    /// The same holds for the file that repeats a final withdrawal reply.
    #[test]
    fn tether_saved_delivery_stays_readable() {
        let saved = include_str!("../testdata/withdrawal-delivery-v1.json");
        let directory = owner_tempdir();
        let path = directory.path().join(DELIVERY_FILE);
        std::fs::write(&path, saved).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut store = Store::open(directory.path()).unwrap();
        let delivery = store.delivery().unwrap();
        store.save_delivery(&delivery).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap(),
            serde_json::from_str::<serde_json::Value>(saved).unwrap()
        );
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn tether_store_safety() {
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        assert!(Store::open(directory.path()).is_err());
        store.commit(None, &invitation()).unwrap();
        assert!(store.commit(Some(0), &invitation()).is_err());
        assert_eq!(store.commit(Some(1), &invitation()).unwrap(), 1);
        drop(store);

        assert!(Store::open(Path::new("relative")).is_err());
        let traversal = directory.path().join("..").join("state");
        assert!(Store::open(&traversal).is_err());
        let state_path = directory.path().join(STATE_FILE);
        let mode = std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let permissive = tempfile::tempdir().unwrap();
        std::fs::set_permissions(permissive.path(), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(Store::open(permissive.path()).is_err());

        let symlinked = tempfile::tempdir().unwrap();
        let target = symlinked.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = symlinked.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(Store::open(&link).is_err());
    }

    #[test]
    fn tether_state_rejects_unsupported_and_stale_records() {
        let directory = owner_tempdir();
        let mut store = Store::open(directory.path()).unwrap();
        let generation = store.commit(None, &invitation()).unwrap();
        assert_eq!(generation, 1);
        drop(store);

        let original = std::fs::read(directory.path().join(STATE_FILE)).unwrap();
        let unsupported = String::from_utf8(original.clone()).unwrap().replacen(
            "\"version\":1",
            "\"version\":99",
            1,
        );
        std::fs::write(directory.path().join(STATE_FILE), unsupported).unwrap();
        assert!(Store::open(directory.path()).is_err());
        std::fs::write(directory.path().join(STATE_FILE), original).unwrap();

        let mut store = Store::open(directory.path()).unwrap();
        let next = enrollment(PairId([10; 16]));
        assert!(store.commit(Some(0), &next).is_err());
        assert!(store.commit(Some(1), &next).is_ok());
    }
}
