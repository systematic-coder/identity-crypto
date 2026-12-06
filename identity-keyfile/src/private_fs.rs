//! Private-file primitives: atomic 0600 writes, 0700 directories and checked
//! reads. Every private key-set path goes through here.

use crate::error::{io, KeyfileError};
use crate::storage_policy::{EntryFacts, KeyStoragePolicy, Refusal};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

/// Maximum accepted size of a private key-set file.
pub const MAX_KEY_FILE_BYTES: usize = 16 * 1024;
/// Maximum accepted size of a public file inside a checked directory.
pub const MAX_PUBLIC_FILE_BYTES: usize = 1024 * 1024;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A process-unique suffix for temporary names. The only temp counter in the crate.
pub(crate) fn next_temp_suffix() -> u64 {
    TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// 128 random bits from the standard library's per-instance random hasher keys
/// (seeded from the operating system), mixed with the process counter. Not a
/// secret: it only has to be unguessable enough that a stale file never collides.
fn random_u128() -> u128 {
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(salt);
        h.write_u32(std::process::id());
        h.finish() as u128
    };
    let n = next_temp_suffix();
    (part(n) << 64) | part(!n)
}

/// The directory a bare relative name lives in. `Path::parent` of `"x"` is
/// `Some("")`, which is not a usable directory, so it becomes `"."`.
fn parent_dir(p: &Path) -> &Path {
    match p.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// Writes `bytes` to `path` as a private file of `mode` (0600 or 0400), through
/// a unique temporary name in the same directory. The temporary is opened with
/// O_EXCL, fsynced, renamed over `path`, and the parent is fsynced. A temporary
/// this call created is removed on failure. The parent must exist.
pub fn write_private_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), KeyfileError> {
    let name = path
        .file_name()
        .ok_or_else(|| {
            io(
                path,
                std::io::Error::new(ErrorKind::InvalidInput, "no file name"),
            )
        })?
        .to_string_lossy()
        .into_owned();
    let tmp = parent_dir(path).join(format!(".{name}.{:032x}.tmp", random_u128()));
    write_private_via(path, bytes, mode, &tmp)
}

/// [`write_private_atomic`] through the caller-chosen temporary path `tmp`.
/// The temporary is opened with O_EXCL, so an existing entry at `tmp` (even a
/// dangling symlink) is refused and never touched.
pub(crate) fn write_private_via(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    tmp: &Path,
) -> Result<(), KeyfileError> {
    #[cfg(test)]
    if crate::files::injected_failure(path) {
        return Err(io(path, std::io::Error::other("injected failure")));
    }
    if mode != 0o600 && mode != 0o400 {
        return Err(KeyfileError::InvalidMode(mode));
    }
    // Never replace a symlink: the key would leave the place its owner chose.
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(KeyfileError::NotAFile(path.to_path_buf()))
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(io(path, e)),
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(tmp).map_err(|e| io(tmp, e))?;
    let staged = (|| -> Result<(), KeyfileError> {
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| io(tmp, e))?;
        file.write_all(bytes).map_err(|e| io(tmp, e))?;
        file.sync_all().map_err(|e| io(tmp, e))?;
        fs::rename(tmp, path).map_err(|e| io(path, e))
    })();
    if let Err(error) = staged {
        // Best effort: the temporary is ours; the original error is what matters.
        let _ = fs::remove_file(tmp);
        return Err(error);
    }
    let dir = parent_dir(path);
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| io(dir, e))
}

/// Creates `path` and any missing ancestors with mode 0700, then checks it
/// under `policy`. An existing entry is never changed.
pub fn create_private_dir(path: &Path, policy: &KeyStoragePolicy) -> Result<(), KeyfileError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .map_err(|e| io(path, e))?;
        }
        Err(e) => return Err(io(path, e)),
    }
    check_private_dir(path, policy)
}

/// Requires an existing directory. Writes nothing. Under `policy` it also
/// refuses a symlink, group or other access, and an owner other than the
/// effective user, each only when that flag is on. A path that is not a
/// directory is `NotADir`.
pub fn check_private_dir(path: &Path, policy: &KeyStoragePolicy) -> Result<(), KeyfileError> {
    let uid = effective_uid();
    check_private_dir_with_uid(path, policy, uid)
}

/// [`check_private_dir`] against an explicit owner uid.
pub(crate) fn check_private_dir_with_uid(
    path: &Path,
    policy: &KeyStoragePolicy,
    uid: u32,
) -> Result<(), KeyfileError> {
    let found = if policy.refuse_symlinks {
        fs::symlink_metadata(path)
    } else {
        fs::metadata(path)
    };
    let meta = match found {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(KeyfileError::Missing(path.to_path_buf()))
        }
        Err(e) => return Err(io(path, e)),
    };
    let is_symlink = meta.file_type().is_symlink();
    if !meta.is_dir() && !is_symlink {
        return Err(KeyfileError::NotADir(path.to_path_buf()));
    }
    let facts = EntryFacts {
        is_symlink,
        mode: meta.mode(),
        uid: meta.uid(),
    };
    match policy.refusal(&facts, uid) {
        None => Ok(()),
        Some(Refusal::Symlink | Refusal::Loose) => {
            Err(KeyfileError::InsecureDir(path.to_path_buf()))
        }
        Some(Refusal::OtherOwner) => Err(KeyfileError::WrongOwner(path.to_path_buf())),
    }
}

/// Opens `path` for reading without blocking on a FIFO. With
/// `refuse_symlinks` the last component is not followed (`InsecureFile`).
fn open_for_read(path: &Path, policy: &KeyStoragePolicy) -> Result<File, KeyfileError> {
    let mut flags = libc::O_NONBLOCK;
    if policy.refuse_symlinks {
        flags |= libc::O_NOFOLLOW;
    }
    OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound => KeyfileError::Missing(path.to_path_buf()),
            _ if error.raw_os_error() == Some(libc::ELOOP) => {
                KeyfileError::InsecureFile(path.to_path_buf())
            }
            _ => io(path, error),
        })
}

/// Reads at most `cap` bytes from an open regular file. Longer is `TooLarge`.
fn read_capped(
    file: &mut File,
    path: &Path,
    cap: usize,
) -> Result<Zeroizing<Vec<u8>>, KeyfileError> {
    // Capacity cap + 1 so the buffer never reallocates (no stray unzeroed copy).
    let mut bytes = Zeroizing::new(Vec::with_capacity(cap + 1));
    (&mut *file)
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| io(path, error))?;
    if bytes.len() > cap {
        return Err(KeyfileError::TooLarge {
            path: path.to_path_buf(),
            cap,
        });
    }
    Ok(bytes)
}

/// Maps a policy refusal on a file to its error.
fn file_refusal(refusal: Refusal, path: &Path) -> KeyfileError {
    match refusal {
        Refusal::Symlink | Refusal::Loose => KeyfileError::InsecureFile(path.to_path_buf()),
        Refusal::OtherOwner => KeyfileError::WrongOwner(path.to_path_buf()),
    }
}

/// The facts about an opened (so never a symlink) file.
fn handle_facts(meta: &fs::Metadata) -> EntryFacts {
    EntryFacts {
        is_symlink: false,
        mode: meta.mode(),
        uid: meta.uid(),
    }
}

/// Reads a private file: a non-regular file and one over `cap` bytes are
/// refused under every policy. Under `policy` it also refuses a symlink, group
/// or other access, and another owner, each only when that flag is on. The
/// returned bytes are zeroized on drop.
pub fn read_private_file(
    path: &Path,
    cap: usize,
    policy: &KeyStoragePolicy,
) -> Result<Zeroizing<Vec<u8>>, KeyfileError> {
    let uid = effective_uid();
    let mut file = open_for_read(path, policy)?;
    let meta = file.metadata().map_err(|error| io(path, error))?;
    if !meta.is_file() {
        return Err(KeyfileError::NotAFile(path.to_path_buf()));
    }
    if let Some(refusal) = policy.refusal(&handle_facts(&meta), uid) {
        return Err(file_refusal(refusal, path));
    }
    read_capped(&mut file, path, cap)
}

/// The effective user id of this process. Wraps `geteuid`, so callers need no
/// `unsafe` of their own.
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Checks an already-opened file handle: a regular file (`NotAFile`
/// otherwise), and under `policy` group or other access and another owner. Used
/// for lock files, which are opened with O_NOFOLLOW|O_CREAT and then checked on
/// the handle, not the path, so the check cannot be raced.
pub fn check_private_file_handle(
    file: &File,
    path: &Path,
    policy: &KeyStoragePolicy,
) -> Result<(), KeyfileError> {
    let uid = effective_uid();
    let meta = file.metadata().map_err(|error| io(path, error))?;
    if !meta.is_file() {
        return Err(KeyfileError::NotAFile(path.to_path_buf()));
    }
    match policy.refusal(&handle_facts(&meta), uid) {
        None => Ok(()),
        Some(refusal) => Err(file_refusal(refusal, path)),
    }
}

/// Opens (creating it with mode 0600 when missing) the lock file at `path`
/// without following a symlink (O_NOFOLLOW under every policy, so a dangling
/// link's target is never created), then checks the opened handle with
/// [`check_private_file_handle`].
/// Errors: `Missing` (parent absent), `NotAFile` (symlink or non-regular),
/// `InsecureFile` and `WrongOwner` (only when the policy says so), `Io`. The
/// caller takes the advisory lock.
pub fn open_private_lock_file(
    path: &Path,
    policy: &KeyStoragePolicy,
) -> Result<File, KeyfileError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| match e.kind() {
            ErrorKind::NotFound => KeyfileError::Missing(path.to_path_buf()),
            _ if e.raw_os_error() == Some(libc::ELOOP) => {
                KeyfileError::NotAFile(path.to_path_buf())
            }
            _ => io(path, e),
        })?;
    check_private_file_handle(&file, path, policy)?;
    Ok(file)
}

/// Reads a public file inside a directory: no mode or owner check, a
/// non-regular file and one over `cap` bytes refused, a symlink refused only
/// under `refuse_symlinks`.
pub fn read_regular_file(
    path: &Path,
    cap: usize,
    policy: &KeyStoragePolicy,
) -> Result<Vec<u8>, KeyfileError> {
    let mut file = open_for_read(path, policy)?;
    let meta = file.metadata().map_err(|error| io(path, error))?;
    if !meta.is_file() {
        return Err(KeyfileError::NotAFile(path.to_path_buf()));
    }
    let mut bytes = read_capped(&mut file, path, cap)?;
    Ok(std::mem::take(&mut *bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn other_uid_dir_refused_only_with_refuse_other_owner() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let me = effective_uid();
        let own = KeyStoragePolicy {
            refuse_other_owner: true,
            ..Default::default()
        };
        check_private_dir_with_uid(dir.path(), &own, me).unwrap();
        check_private_dir_with_uid(dir.path(), &KeyStoragePolicy::default(), me + 1).unwrap();
        let err = check_private_dir_with_uid(dir.path(), &own, me + 1).unwrap_err();
        assert!(
            matches!(&err, KeyfileError::WrongOwner(p) if p == dir.path()),
            "{err:?}"
        );
    }
}
