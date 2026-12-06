use crate::error::{io, KeyfileError};
use crate::layout::IdentityLayout;
use crate::storage_policy::KeyStoragePolicy;
use identity_crypto::jwk_duo::{KeyDuo, KeyDuoSerializer};
use identity_crypto::{pb, PrincipalId};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::private_fs::{self, MAX_KEY_FILE_BYTES, MAX_PUBLIC_FILE_BYTES};

#[cfg(test)]
use std::cell::RefCell;
#[cfg(test)]
use std::ffi::OsStr;

pub const ROOT_FILE: &str = "root.jwk.json";
pub const DEVICE_FILE: &str = "device.jwk.json";
pub const DELEGATION_FILE: &str = "delegation.json";
pub const AGENT_ID_FILE: &str = "agent_id";
pub const HISTORY_FILE: &str = "retired_devices.json";
pub const ROTATIONS_FILE: &str = "rotations.json";
pub const LOCK_FILE: &str = ".lock";

#[cfg(test)]
thread_local! {
    /// Failpoint for crash-simulation unit tests: while set, every
    /// `write_private_at` whose target has this file name fails before it
    /// creates anything. Thread-local, so parallel tests cannot see each other.
    pub(crate) static FAIL_ON: RefCell<Option<&'static str>> = const { RefCell::new(None) };
}

/// Makes the next writes to `name` in this thread fail (`None` clears it).
#[cfg(test)]
pub(crate) fn fail_writes_to(name: Option<&'static str>) {
    FAIL_ON.with(|f| *f.borrow_mut() = name);
}

#[cfg(test)]
pub(crate) fn injected_failure(p: &Path) -> bool {
    let name = FAIL_ON.with(|f| *f.borrow());
    name.is_some_and(|name| p.file_name() == Some(OsStr::new(name)))
}

fn path(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

/// The directory a bare relative name lives in. `Path::parent` of `"x"` is
/// `Some("")`, which is not a usable directory, so it becomes `"."`.
#[cfg(test)]
fn parent_dir(p: &Path) -> &Path {
    match p.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// Reads a public file through `private_fs::read_regular_file`. A missing file is `Missing`.
fn read_public(p: &Path, policy: &KeyStoragePolicy) -> Result<Vec<u8>, KeyfileError> {
    private_fs::read_regular_file(p, MAX_PUBLIC_FILE_BYTES, policy)
}

fn parse<T: serde::de::DeserializeOwned>(
    p: &Path,
    policy: &KeyStoragePolicy,
) -> Result<T, KeyfileError> {
    serde_json::from_slice(&read_public(p, policy)?).map_err(|e| KeyfileError::Parse {
        path: p.to_path_buf(),
        msg: e.to_string(),
    })
}

/// Writes `bytes` to `p` as a mode-0600 file through `private_fs`.
pub(crate) fn write_private(p: &Path, bytes: &[u8]) -> Result<(), KeyfileError> {
    private_fs::write_private_atomic(p, bytes, 0o600)
}

/// Writes `bytes` to `p` through the caller-chosen temporary path `tmp`.
///
/// The temporary file is opened with `create_new` (O_EXCL), so an existing
/// entry at `tmp`, including a symlink (dangling or not), makes the open fail.
/// It is never followed, reused or removed by this call. Only a temporary this
/// call created is removed on error.
#[cfg(test)]
pub(crate) fn write_private_at(p: &Path, bytes: &[u8], tmp: &Path) -> Result<(), KeyfileError> {
    crate::private_fs::write_private_via(p, bytes, 0o600, tmp)
}

pub fn write_duo(dir: &Path, name: &str, duo: &KeyDuo) -> Result<(), KeyfileError> {
    let p = path(dir, name);
    // An export failure is a failure to produce the bytes, not a parse error.
    let text = KeyDuoSerializer::export_key_duo_jwk(duo).map_err(|e| KeyfileError::Serialize {
        path: p.clone(),
        msg: e.to_string(),
    })?;
    write_private(&p, text.as_bytes())
}

/// Reads a key set under the default storage policy.
pub fn read_duo(dir: &Path, name: &str) -> Result<KeyDuo, KeyfileError> {
    read_duo_in(dir, name, &KeyStoragePolicy::default())
}

/// [`read_duo`] under `policy`.
pub(crate) fn read_duo_in(
    dir: &Path,
    name: &str,
    policy: &KeyStoragePolicy,
) -> Result<KeyDuo, KeyfileError> {
    let p = path(dir, name);
    let bytes = private_fs::read_private_file(&p, MAX_KEY_FILE_BYTES, policy)?;
    let text = std::str::from_utf8(&bytes).map_err(|e| KeyfileError::Parse {
        path: p.clone(),
        msg: e.to_string(),
    })?;
    KeyDuoSerializer::import_key_duo_jwk(text).map_err(|e| KeyfileError::Parse {
        path: p,
        msg: e.to_string(),
    })
}

/// Reads one private key-set file at an arbitrary path.
pub fn read_duo_file(path: &Path) -> Result<KeyDuo, KeyfileError> {
    let bytes =
        match private_fs::read_private_file(path, MAX_KEY_FILE_BYTES, &KeyStoragePolicy::default())
        {
            Ok(bytes) => bytes,
            Err(KeyfileError::NotAFile(_) | KeyfileError::TooLarge { .. }) => {
                return Err(KeyfileError::NotAKeySet(path.to_path_buf()))
            }
            Err(error) => return Err(error),
        };
    let text =
        std::str::from_utf8(&bytes).map_err(|_| KeyfileError::NotAKeySet(path.to_path_buf()))?;
    KeyDuoSerializer::import_key_duo_jwk(text)
        .map_err(|_| KeyfileError::NotAKeySet(path.to_path_buf()))
}

pub fn write_delegation(dir: &Path, delegation: &pb::KeyDelegation) -> Result<(), KeyfileError> {
    write_json(dir, DELEGATION_FILE, delegation)
}

pub fn read_delegation(dir: &Path) -> Result<pb::KeyDelegation, KeyfileError> {
    read_delegation_in(dir, &KeyStoragePolicy::default())
}

pub(crate) fn read_delegation_in(
    dir: &Path,
    policy: &KeyStoragePolicy,
) -> Result<pb::KeyDelegation, KeyfileError> {
    parse(&path(dir, DELEGATION_FILE), policy)
}

pub fn write_history(dir: &Path, history: &pb::DeviceHistory) -> Result<(), KeyfileError> {
    write_json(dir, HISTORY_FILE, history)
}

/// The retired-device history. A missing file is an empty history. A file that
/// exists but cannot be read or parsed is an error, never an empty history.
pub fn read_history(dir: &Path) -> Result<pb::DeviceHistory, KeyfileError> {
    read_history_in(dir, &KeyStoragePolicy::default())
}

pub(crate) fn read_history_in(
    dir: &Path,
    policy: &KeyStoragePolicy,
) -> Result<pb::DeviceHistory, KeyfileError> {
    read_optional(dir, HISTORY_FILE, policy)
}

pub fn write_rotations(dir: &Path, rotations: &pb::RootRotations) -> Result<(), KeyfileError> {
    write_json(dir, ROTATIONS_FILE, rotations)
}

/// The root rotation chain. A missing file is an empty chain. A file that
/// exists but cannot be read or parsed is an error.
pub fn read_rotations(dir: &Path) -> Result<pb::RootRotations, KeyfileError> {
    read_rotations_in(dir, &KeyStoragePolicy::default())
}

pub(crate) fn read_rotations_in(
    dir: &Path,
    policy: &KeyStoragePolicy,
) -> Result<pb::RootRotations, KeyfileError> {
    read_optional(dir, ROTATIONS_FILE, policy)
}

pub fn write_principal_id(dir: &Path, id: &PrincipalId) -> Result<(), KeyfileError> {
    write_private(&path(dir, AGENT_ID_FILE), id.to_string().as_bytes())
}

pub fn read_principal_id(dir: &Path) -> Result<PrincipalId, KeyfileError> {
    read_principal_id_in(dir, &KeyStoragePolicy::default())
}

pub(crate) fn read_principal_id_in(
    dir: &Path,
    policy: &KeyStoragePolicy,
) -> Result<PrincipalId, KeyfileError> {
    let p = path(dir, AGENT_ID_FILE);
    let text = String::from_utf8(read_public(&p, policy)?).map_err(|e| KeyfileError::Parse {
        path: p.clone(),
        msg: e.to_string(),
    })?;
    PrincipalId::parse_canonical(text.trim()).map_err(|e| KeyfileError::Parse {
        path: p,
        msg: e.to_string(),
    })
}

fn write_json<T: serde::Serialize>(dir: &Path, name: &str, value: &T) -> Result<(), KeyfileError> {
    let p = path(dir, name);
    let text = serde_json::to_string_pretty(value).map_err(|e| KeyfileError::Serialize {
        path: p.clone(),
        msg: e.to_string(),
    })?;
    write_private(&p, text.as_bytes())
}

/// Reads an optional file. Only `NotFound` means "absent" (an empty value).
/// A broken symlink, a permission error or a parse error is an error, so
/// retired keys are never dropped silently.
fn read_optional<T: serde::de::DeserializeOwned + Default>(
    dir: &Path,
    name: &str,
    policy: &KeyStoragePolicy,
) -> Result<T, KeyfileError> {
    let p = path(dir, name);
    match fs::symlink_metadata(&p) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(io(&p, e)),
        Ok(_) => parse(&p, policy),
    }
}

/// Refuses (`NotAFile`) when any of `names` in `dir` is a symlink. A write
/// replaces a file by rename and so would replace the link, taking the key out
/// of the place its owner chose. Checked before any write of an operation.
/// Applies under every policy.
pub(crate) fn refuse_linked(dir: &Path, names: &[&str]) -> Result<(), KeyfileError> {
    for name in names {
        let p = path(dir, name);
        match fs::symlink_metadata(&p) {
            Ok(meta) if meta.file_type().is_symlink() => return Err(KeyfileError::NotAFile(p)),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(io(&p, e)),
        }
    }
    Ok(())
}

/// Creates the agent directory (mode 0700) when it is missing, then checks it.
/// Used by `init` and `save`, the operations that may create the directory.
pub(crate) fn ensure_dir(dir: &Path, policy: &KeyStoragePolicy) -> Result<(), KeyfileError> {
    private_fs::create_private_dir(dir, policy)
}

fn open_lock_file(dir: &Path, policy: &KeyStoragePolicy) -> Result<File, KeyfileError> {
    private_fs::open_private_lock_file(&dir.join(LOCK_FILE), policy)
}

/// The exclusive advisory lock for a mutation. It is held until the returned
/// `File` is dropped, so the caller keeps it alive for the whole operation.
pub(crate) fn lock_exclusive(dir: &Path, policy: &KeyStoragePolicy) -> Result<File, KeyfileError> {
    let lock_path = path(dir, LOCK_FILE);
    let file = open_lock_file(dir, policy)?;
    file.lock().map_err(|e| io(&lock_path, e))?;
    Ok(file)
}

/// The shared advisory lock for a read. When `.lock` cannot be created because
/// the directory is read-only, returns `None` and the caller reads without a
/// lock. Any other failure is an error.
pub(crate) fn lock_shared(
    dir: &Path,
    policy: &KeyStoragePolicy,
) -> Result<Option<File>, KeyfileError> {
    let lock_path = path(dir, LOCK_FILE);
    match open_lock_file(dir, policy) {
        Ok(file) => {
            file.lock_shared().map_err(|e| io(&lock_path, e))?;
            Ok(Some(file))
        }
        Err(KeyfileError::Io { source, .. })
            if matches!(
                source.kind(),
                ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Creates the layout's directories when missing and checks them.
pub(crate) fn ensure_layout(layout: &IdentityLayout) -> Result<(), KeyfileError> {
    let policy = layout.storage_policy();
    if layout.is_split() {
        ensure_dir(layout.root_dir(), &policy)?;
    }
    ensure_dir(layout.device_dir(), &policy)
}

/// Checks the layout's directories under its storage policy; creates nothing.
pub(crate) fn check_layout(layout: &IdentityLayout) -> Result<(), KeyfileError> {
    let policy = layout.storage_policy();
    if layout.is_split() {
        private_fs::check_private_dir(layout.root_dir(), &policy)?;
    }
    private_fs::check_private_dir(layout.device_dir(), &policy)
}

/// Exclusive locks for an operation that touches the root: `root_dir/.lock`,
/// then `device_dir/.lock`. A single layout has one lock, taken once (two
/// `flock`s on one file from one process would deadlock).
pub(crate) fn lock_layout_exclusive(layout: &IdentityLayout) -> Result<Vec<File>, KeyfileError> {
    let policy = layout.storage_policy();
    let mut locks = Vec::new();
    if layout.is_split() {
        locks.push(lock_exclusive(layout.root_dir(), &policy)?);
    }
    locks.push(lock_exclusive(layout.device_dir(), &policy)?);
    Ok(locks)
}

/// Shared locks in the same order as [`lock_layout_exclusive`]. A directory
/// whose `.lock` cannot be created (read-only) is read without one.
pub(crate) fn lock_layout_shared(layout: &IdentityLayout) -> Result<Vec<File>, KeyfileError> {
    let policy = layout.storage_policy();
    let mut locks = Vec::new();
    if layout.is_split() {
        locks.extend(lock_shared(layout.root_dir(), &policy)?);
    }
    locks.extend(lock_shared(layout.device_dir(), &policy)?);
    Ok(locks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn tmp_entries(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect()
    }

    #[test]
    fn planted_symlink_tmp_is_refused() {
        let dir = private_dir();
        let victim = dir.path().join("victim");
        fs::write(&victim, b"unchanged").unwrap();
        let target = dir.path().join(ROOT_FILE);
        let tmp = dir.path().join(".root.jwk.json.1.0.tmp");
        symlink(&victim, &tmp).unwrap();
        let result = write_private_at(&target, b"new key", &tmp);
        assert!(matches!(result, Err(KeyfileError::Io { .. })));
        assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
        assert!(!target.exists());
        assert!(
            fs::symlink_metadata(&tmp).unwrap().file_type().is_symlink(),
            "the planted link is left alone"
        );
    }

    #[test]
    fn dangling_symlink_tmp_is_refused_and_its_target_is_not_created() {
        let dir = private_dir();
        let attacker_target = dir.path().join("created-by-attacker");
        let target = dir.path().join(ROOT_FILE);
        let tmp = dir.path().join(".root.jwk.json.2.0.tmp");
        symlink(&attacker_target, &tmp).unwrap();
        let result = write_private_at(&target, b"new key", &tmp);
        assert!(matches!(result, Err(KeyfileError::Io { .. })));
        assert!(
            !attacker_target.exists(),
            "O_EXCL does not follow a dangling link"
        );
        assert!(!target.exists());
    }

    #[test]
    fn existing_tmp_is_not_removed_when_the_exclusive_open_fails() {
        let dir = private_dir();
        let target = dir.path().join(ROOT_FILE);
        let tmp = dir.path().join(".root.jwk.json.3.0.tmp");
        fs::write(&tmp, b"someone else's file").unwrap();
        let result = write_private_at(&target, b"new key", &tmp);
        assert!(matches!(result, Err(KeyfileError::Io { .. })));
        assert_eq!(fs::read(&tmp).unwrap(), b"someone else's file");
        assert!(!target.exists());
    }

    #[test]
    fn failed_write_removes_its_tmp() {
        let dir = private_dir();
        let target = dir.path().join(ROOT_FILE);
        fs::create_dir(&target).unwrap();
        fs::write(target.join("child"), b"x").unwrap();
        let tmp = dir.path().join(".root.jwk.json.4.0.tmp");
        let result = write_private_at(&target, b"new key", &tmp);
        assert!(
            result.is_err(),
            "renaming a file onto a non-empty directory fails"
        );
        assert!(
            !tmp.exists(),
            "the temporary file this call created is removed"
        );
        assert!(tmp_entries(dir.path()).is_empty());
        assert!(target.join("child").is_file(), "the directory is untouched");
    }

    #[test]
    fn written_file_is_0600_even_over_a_loose_file() {
        let dir = private_dir();
        let target = dir.path().join(ROOT_FILE);
        fs::write(&target, b"old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&target, b"new").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(tmp_entries(dir.path()).is_empty());
    }

    #[test]
    fn parent_of_a_bare_name_is_the_current_directory() {
        assert_eq!(parent_dir(Path::new("root.jwk.json")), Path::new("."));
        assert_eq!(parent_dir(Path::new("dir/root.jwk.json")), Path::new("dir"));
    }

    #[test]
    fn serialization_failure_is_serialize_not_parse() {
        struct Failing;
        impl serde::Serialize for Failing {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("nope"))
            }
        }
        let dir = private_dir();
        let err = write_json(dir.path(), "x.json", &Failing).unwrap_err();
        assert!(
            matches!(&err, KeyfileError::Serialize { path, .. } if path == &dir.path().join("x.json")),
            "{err:?}"
        );
        assert!(!dir.path().join("x.json").exists());
    }
}
