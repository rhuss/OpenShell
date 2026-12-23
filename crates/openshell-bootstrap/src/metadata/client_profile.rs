// SPDX-License-Identifier: Apache-2.0

//! Dedicated per-user gateway profiles published by tether enrollment.

use super::GatewayMetadata;
use crate::paths::{
    system_gateway_dir, user_gateway_dir, user_gateways_dir, validated_gateway_name,
};
use miette::{IntoDiagnostic, Result, WrapErr};
use rustix::fs::{CWD, RenameFlags};
use std::fs::File;
use std::path::{Path, PathBuf};

/// Dedicated client material for one tether-published gateway profile.
#[derive(Debug, Clone)]
pub struct ClientMaterial {
    /// Public CA that authenticates the gateway's loopback server.
    pub server_ca_pem: String,
    /// Dedicated client certificate chain.
    pub client_cert_pem: String,
    /// Private key matching `client_cert_pem`.
    pub client_key_pem: String,
}

/// A complete profile waiting to be atomically published.
pub struct StagedProfile {
    metadata: GatewayMetadata,
    staging_path: PathBuf,
    _lock: File,
}

/// A reserved gateway profile name held across enrollment.
pub struct ProfileReservation {
    name: String,
    lock: File,
}

impl Drop for StagedProfile {
    fn drop(&mut self) {
        if self.staging_path.exists() {
            let _ = std::fs::remove_dir_all(&self.staging_path);
        }
    }
}

/// Reserve a profile name before an invitation is exported.
///
/// The reservation checks both user and system namespaces and holds the
/// profile lock until the returned value is consumed by staging or dropped.
pub fn reserve_client_profile(name: &str) -> Result<ProfileReservation> {
    validated_gateway_name(name)?;
    let lock = acquire_profile_lock(name)?;
    if user_gateway_dir(name)?.exists() || system_gateway_dir(name)?.exists() {
        return Err(miette::miette!(
            "gateway profile '{name}' already exists in the user or system registry"
        ));
    }
    Ok(ProfileReservation {
        name: name.to_string(),
        lock,
    })
}

/// Stage a complete per-user profile for an already reserved name.
///
/// The name stays reserved against both user and system profiles while the
/// returned handle is alive. Publication never changes the active gateway and
/// never reads credentials from an installed package profile.
pub fn stage_reserved_client_profile(
    reservation: ProfileReservation,
    port: u16,
    material: &ClientMaterial,
) -> Result<StagedProfile> {
    if port == 0 {
        return Err(miette::miette!("gateway profile port must not be zero"));
    }
    validate_client_material(material)?;
    let name = reservation.name;
    if user_gateway_dir(&name)?.exists() || system_gateway_dir(&name)?.exists() {
        return Err(miette::miette!(
            "gateway profile '{name}' already exists in the user or system registry"
        ));
    }

    let staging_parent = user_gateways_dir()?.join(".staging");
    openshell_core::paths::create_dir_restricted(&staging_parent)?;
    let staged = tempfile::Builder::new()
        .prefix(&format!("{name}-"))
        .tempdir_in(&staging_parent)
        .into_diagnostic()
        .wrap_err("failed to create gateway profile staging directory")?
        .keep();
    if let Err(error) = write_staged_profile(&staged, &name, port, material) {
        let _ = std::fs::remove_dir_all(&staged);
        return Err(error);
    }

    let metadata = client_profile_metadata(&name, port);
    Ok(StagedProfile {
        metadata,
        staging_path: staged,
        _lock: reservation.lock,
    })
}

/// Finish making a published profile durable.
///
/// A publication that was cut short may have renamed the profile into place
/// without syncing the directory that lists it.
pub fn sync_client_profile(name: &str) -> Result<()> {
    user_gateway_dir(name)?
        .parent()
        .map_or(Ok(()), sync_directory)
}

/// Load the dedicated mTLS material for a published user profile.
pub fn load_client_material(name: &str) -> Result<ClientMaterial> {
    let directory = user_gateway_dir(name)?;
    let read = |file: &str| {
        std::fs::read_to_string(directory.join(file))
            .into_diagnostic()
            .wrap_err_with(|| format!("failed to read gateway profile file {file}"))
    };
    Ok(ClientMaterial {
        server_ca_pem: read("mtls/ca.crt")?,
        client_cert_pem: read("mtls/tls.crt")?,
        client_key_pem: read("mtls/tls.key")?,
    })
}

impl StagedProfile {
    /// Atomically publish the staged profile with no-replace semantics.
    ///
    /// The rename fails if the destination exists, including an empty
    /// directory. On failure the staging directory is removed when `self`
    /// drops and any existing profile stays untouched.
    pub fn publish(self) -> Result<GatewayMetadata> {
        let destination = user_gateway_dir(&self.metadata.name)?;
        if let Some(parent) = destination.parent() {
            openshell_core::paths::create_dir_restricted(parent)?;
        }
        rename_noreplace(&self.staging_path, &destination)
            .into_diagnostic()
            .wrap_err_with(|| {
                format!(
                    "failed to publish gateway profile '{}' without replacing an existing entry",
                    self.metadata.name
                )
            })?;
        if let Some(parent) = destination.parent() {
            sync_directory(parent)?;
        }
        Ok(self.metadata.clone())
    }
}

fn write_staged_profile(
    directory: &Path,
    name: &str,
    port: u16,
    material: &ClientMaterial,
) -> Result<()> {
    // Every file and directory is synced before the profile is published, so
    // a profile that survives a crash or power loss is complete.
    let mtls = directory.join("mtls");
    openshell_core::paths::create_dir_restricted(&mtls)?;
    write_durable(&mtls.join("ca.crt"), material.server_ca_pem.as_bytes())
        .wrap_err("failed to stage gateway CA")?;
    write_durable(&mtls.join("tls.crt"), material.client_cert_pem.as_bytes())
        .wrap_err("failed to stage gateway client certificate")?;
    write_durable(&mtls.join("tls.key"), material.client_key_pem.as_bytes())
        .wrap_err("failed to stage gateway client key")?;

    let metadata = client_profile_metadata(name, port);
    let contents = serde_json::to_string_pretty(&metadata)
        .into_diagnostic()
        .wrap_err("failed to serialize staged gateway metadata")?;
    write_durable(&directory.join("metadata.json"), contents.as_bytes())
        .wrap_err("failed to stage gateway metadata")?;
    sync_directory(&mtls)?;
    sync_directory(directory)
}

/// Write a new owner-only file and sync its contents to disk.
fn write_durable(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .into_diagnostic()?;
    file.write_all(contents).into_diagnostic()?;
    file.sync_all().into_diagnostic()
}

fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to sync {}", path.display()))
}

/// A tether profile reaches the gateway through the local listener, but the
/// gateway itself runs on another machine, so the profile is remote: commands
/// that hand the gateway a path on this machine's disk must refuse it.
fn client_profile_metadata(name: &str, port: u16) -> GatewayMetadata {
    GatewayMetadata {
        name: name.to_string(),
        gateway_endpoint: format!("https://127.0.0.1:{port}"),
        is_remote: true,
        gateway_port: port,
        auth_mode: Some("mtls".to_string()),
        ..Default::default()
    }
}

fn acquire_profile_lock(name: &str) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let lock_directory = user_gateways_dir()?.join(".locks");
    openshell_core::paths::create_dir_restricted(&lock_directory)?;
    let path = lock_directory.join(format!("{name}.lock"));
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to open gateway profile lock {}", path.display()))?;
    openshell_core::paths::set_file_owner_only(&path)?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .into_diagnostic()
        .wrap_err_with(|| format!("gateway profile '{name}' is already being registered"))?;
    Ok(lock)
}

fn validate_client_material(material: &ClientMaterial) -> Result<()> {
    use openshell_crypto::pki::{KeyPair, certificate_der_from_pem, certificate_matches_key};

    certificate_der_from_pem(&material.server_ca_pem)
        .into_diagnostic()
        .wrap_err("failed to parse gateway CA PEM")?;
    let client_der = certificate_der_from_pem(&material.client_cert_pem)
        .into_diagnostic()
        .wrap_err("failed to parse gateway client certificate PEM")?;
    let key = KeyPair::from_pem(&material.client_key_pem)
        .into_diagnostic()
        .wrap_err("failed to load gateway client key")?;
    if !certificate_matches_key(&client_der, &key)
        .into_diagnostic()
        .wrap_err("failed to parse gateway client certificate")?
    {
        return Err(miette::miette!(
            "gateway client certificate does not match its private key"
        ));
    }
    Ok(())
}

/// Rename `source` to `destination` in one atomic step that fails if
/// `destination` exists.
///
/// Linux uses `renameat2` with `RENAME_NOREPLACE` on every libc, and macOS
/// uses `renameatx_np` with `RENAME_EXCL`.
fn rename_noreplace(source: &Path, destination: &Path) -> std::io::Result<()> {
    rustix::fs::renameat_with(CWD, source, CWD, destination, RenameFlags::NOREPLACE)
        .map_err(std::io::Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::tests::{with_tmp_xdg_and_system, write_system_metadata};
    use crate::metadata::{
        list_gateways, load_active_gateway, save_active_gateway, store_gateway_metadata,
    };
    use std::os::unix::fs::PermissionsExt;

    fn stage_client_profile(
        name: &str,
        port: u16,
        material: &ClientMaterial,
    ) -> Result<StagedProfile> {
        stage_reserved_client_profile(reserve_client_profile(name)?, port, material)
    }

    fn test_material() -> ClientMaterial {
        let bundle = crate::pki::generate_pki(&[]).unwrap();
        ClientMaterial {
            server_ca_pem: bundle.ca_cert_pem,
            client_cert_pem: bundle.client_cert_pem,
            client_key_pem: bundle.client_key_pem,
        }
    }

    fn staging_entries(user: &Path) -> usize {
        std::fs::read_dir(user.join("openshell/gateways/.staging"))
            .unwrap()
            .count()
    }

    #[test]
    fn tether_profile_collision() {
        let user = tempfile::tempdir().unwrap();
        let system = tempfile::tempdir().unwrap();

        with_tmp_xdg_and_system(user.path(), system.path(), |user, system| {
            let material = test_material();

            assert!(stage_client_profile("../escape", 17671, &material).is_err());
            assert!(stage_client_profile("zero-port", 0, &material).is_err());

            let mismatched = ClientMaterial {
                client_key_pem: test_material().client_key_pem,
                ..material.clone()
            };
            assert!(stage_client_profile("key-mismatch", 17671, &mismatched).is_err());

            write_system_metadata(&system.join("gateways"), "system-gw", "https://system");
            assert!(stage_client_profile("system-gw", 17671, &material).is_err());

            let reservation = reserve_client_profile("reserved-demo").unwrap();
            assert!(stage_client_profile("reserved-demo", 17671, &material).is_err());
            let reserved = stage_reserved_client_profile(reservation, 17671, &material).unwrap();
            drop(reserved);

            store_gateway_metadata("user-gw", &GatewayMetadata::default()).unwrap();
            assert!(stage_client_profile("user-gw", 17671, &material).is_err());

            save_active_gateway("existing").unwrap();
            let first = stage_client_profile("tether-demo", 17671, &material).unwrap();
            assert!(stage_client_profile("tether-demo", 17671, &material).is_err());
            drop(first);
            assert!(!user.join("openshell/gateways/tether-demo").exists());

            let staged = stage_client_profile("tether-demo", 17671, &material).unwrap();
            let published = staged.publish().unwrap();
            assert_eq!(published.name, "tether-demo");
            assert_eq!(published.gateway_endpoint, "https://127.0.0.1:17671");
            assert_eq!(published.auth_mode.as_deref(), Some("mtls"));
            // The endpoint is the local listener, but the gateway runs on
            // another machine: nothing may assume it shares this filesystem.
            assert!(published.is_remote);
            assert_eq!(load_active_gateway().as_deref(), Some("existing"));

            let profile = user.join("openshell/gateways/tether-demo");
            assert_eq!(
                std::fs::read_to_string(profile.join("mtls/ca.crt")).unwrap(),
                material.server_ca_pem
            );
            assert_eq!(
                std::fs::read_to_string(profile.join("mtls/tls.crt")).unwrap(),
                material.client_cert_pem
            );
            assert_eq!(
                std::fs::read_to_string(profile.join("mtls/tls.key")).unwrap(),
                material.client_key_pem
            );
            let mode = std::fs::metadata(profile.join("mtls/tls.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            let matching = list_gateways()
                .unwrap()
                .into_iter()
                .filter(|metadata| metadata.name == "tether-demo")
                .count();
            assert_eq!(matching, 1);
            assert!(stage_client_profile("tether-demo", 17671, &material).is_err());
        });
    }

    #[test]
    fn publish_never_replaces_a_profile_created_after_staging() {
        let user = tempfile::tempdir().unwrap();
        let system = tempfile::tempdir().unwrap();

        with_tmp_xdg_and_system(user.path(), system.path(), |user, _| {
            let material = test_material();

            // A populated profile appears between staging and publication.
            let staged = stage_client_profile("race-demo", 17671, &material).unwrap();
            let existing = user.join("openshell/gateways/race-demo");
            std::fs::create_dir_all(&existing).unwrap();
            std::fs::write(existing.join("metadata.json"), "sentinel").unwrap();
            assert_eq!(staging_entries(user), 1);

            assert!(staged.publish().is_err());
            assert_eq!(
                std::fs::read_to_string(existing.join("metadata.json")).unwrap(),
                "sentinel"
            );
            assert_eq!(std::fs::read_dir(&existing).unwrap().count(), 1);
            assert_eq!(staging_entries(user), 0);

            // A plain rename would replace an empty directory, so this case
            // only passes when the rename itself refuses to replace.
            let staged = stage_client_profile("empty-demo", 17671, &material).unwrap();
            let empty = user.join("openshell/gateways/empty-demo");
            std::fs::create_dir_all(&empty).unwrap();

            assert!(staged.publish().is_err());
            assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
            assert_eq!(staging_entries(user), 0);
        });
    }
}
