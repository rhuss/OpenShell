// SPDX-License-Identifier: Apache-2.0

//! The dedicated user key between its invitation and its published profile.
//!
//! The key waits in the laptop state directory. The saved record accounts for
//! it: an invitation by the digest of its public key, an enrollment by its
//! path, and a listener pairing by the certificate it belongs to. A key that
//! the record does not account for may be someone else's file, so it is never
//! removed or replaced. The key is written after its invitation is saved and
//! removed before the pairing is saved for the listener, so a crash leaves
//! either no key or one the record accounts for.

use std::fs::File;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use miette::{IntoDiagnostic, Result, WrapErr, miette};
use openshell_crypto::pki::{KeyPair, certificate_matches_key};
use openshell_tether::state::{ListenerStateRecord, Record};
use openshell_tether::store::Store;

const STAGING_KEY: &str = "user-key.pem";
/// A key that is still being written. Only tethering uses this name.
const PARTIAL_KEY: &str = ".user-key.pem.tmp";

/// Path of the staged key inside the laptop state directory.
pub(super) fn key_path(state_dir: &Path) -> PathBuf {
    state_dir.join(STAGING_KEY)
}

/// Removes a new key again unless a saved claim may refer to it.
pub(super) struct StagedKey {
    path: PathBuf,
    keep: bool,
}

impl StagedKey {
    /// Durably write `key` for the invitation just saved in `state_dir`,
    /// without replacing an existing file.
    pub fn write(state_dir: &Path, key: &KeyPair) -> Result<Self> {
        let pem = key
            .serialize_pem()
            .into_diagnostic()
            .wrap_err("failed to encode the dedicated user key")?;
        let path = key_path(state_dir);
        let partial = state_dir.join(PARTIAL_KEY);
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&partial)
            .and_then(|mut file| {
                file.write_all(pem.as_bytes())?;
                file.sync_all()?;
                // Linking fails when the destination exists.
                std::fs::hard_link(&partial, &path)
            });
        let _ = std::fs::remove_file(&partial);
        written
            .into_diagnostic()
            .wrap_err("failed to create protected tether user staging key")?;
        let staged = Self { path, keep: false };
        sync_directory(state_dir)?;
        Ok(staged)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Leave the key in place for the saved enrollment that refers to it.
    pub fn keep(&mut self) {
        self.keep = true;
    }
}

impl Drop for StagedKey {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Remove the key of the replaceable enrollment saved in `store`.
///
/// Fails without touching a key that the saved record does not account for.
pub(super) fn clear(store: &Store) -> Result<()> {
    let path = key_path(store.directory());
    let record = store.read().into_diagnostic()?;
    if exists(&path) && !accounts_for(record.as_ref(), &path) {
        return Err(miette!(
            "{} does not belong to a saved tether enrollment; move it to another directory or choose another --state-dir",
            path.display()
        ));
    }
    remove(&path)
}

/// Remove the key of an unfinished enrollment before its owner revokes it.
///
/// A directory in use by another process is left alone, because that process
/// answers for its key.
pub(super) fn discard_revoked(state_dir: &Path) -> Result<()> {
    let Ok(store) = Store::open(state_dir) else {
        return Ok(());
    };
    let path = key_path(state_dir);
    match store.read().into_diagnostic()? {
        Some(record @ Record::Enrollment(_)) if accounts_for(Some(&record), &path) => remove(&path),
        _ => Ok(()),
    }
}

/// Remove a key that outlived the publication of `saved`, so the listener
/// state never carries the user's credential.
pub(super) fn reconcile_published(state_dir: &Path, saved: &ListenerStateRecord) -> Result<()> {
    let path = key_path(state_dir);
    if !exists(&path) && !exists(&state_dir.join(PARTIAL_KEY)) {
        return Ok(());
    }
    if exists(&path) && !matches_leaf(&path, &saved.published_leaf) {
        eprintln!(
            "{} does not belong to this tether pairing. Move it before giving another account access to this directory.",
            path.display()
        );
        return Ok(());
    }
    remove(&path)
}

/// Remove the staged key at `path` and make its removal durable.
pub(super) fn remove(path: &Path) -> Result<()> {
    for path in [&path.with_file_name(PARTIAL_KEY), path] {
        match std::fs::remove_file(path) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                return Err(error).into_diagnostic().wrap_err_with(|| {
                    format!(
                        "failed to remove the staged tether user key {}; remove it and run the command again",
                        path.display()
                    )
                });
            }
            _ => {}
        }
    }
    match path.parent() {
        Some(directory) if directory.exists() => sync_directory(directory),
        _ => Ok(()),
    }
}

fn accounts_for(record: Option<&Record>, path: &Path) -> bool {
    match record {
        Some(Record::Invitation(invitation)) => read_key(path)
            .and_then(|key| openshell_crypto::sha256(&key.public_key_der()).ok())
            .is_some_and(|digest| digest == invitation.user_key_digest),
        Some(Record::Enrollment(enrollment)) => {
            let reference = Path::new(&enrollment.client_key_reference);
            reference == path
                || matches!(
                    (reference.canonicalize(), path.canonicalize()),
                    (Ok(reference), Ok(path)) if reference == path
                )
        }
        Some(Record::ListenerState(listener)) => matches_leaf(path, &listener.published_leaf),
        _ => false,
    }
}

fn matches_leaf(path: &Path, leaf: &[u8]) -> bool {
    read_key(path).is_some_and(|key| certificate_matches_key(leaf, &key).unwrap_or(false))
}

fn read_key(path: &Path) -> Option<KeyPair> {
    KeyPair::from_pem(&std::fs::read_to_string(path).ok()?).ok()
}

fn exists(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to sync {}", path.display()))
}
