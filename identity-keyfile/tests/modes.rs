//! Task 7: key files are read checked (mode, owner, no symlink, capped);
//! public files are only capped; the identity dir must be private.

use identity_keyfile::private_fs::MAX_PUBLIC_FILE_BYTES;
use identity_keyfile::*;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

const NOW: i64 = 1_000_000;
const TTL: i64 = 30 * 86_400;

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A private scratch parent and an identity made by `init` at `<parent>/daemon`.
fn made() -> (tempfile::TempDir, PathBuf) {
    let parent = tempfile::tempdir().unwrap();
    chmod(parent.path(), 0o700);
    let dir = parent.path().join("daemon");
    IdentityKeys::init(&dir, NOW, TTL).unwrap();
    (parent, dir)
}

fn policy_layout(dir: &Path, policy: KeyStoragePolicy) -> IdentityLayout {
    IdentityLayout::single(dir).with_storage_policy(policy)
}

fn loose() -> KeyStoragePolicy {
    KeyStoragePolicy {
        refuse_group_or_other_access: true,
        ..Default::default()
    }
}

fn no_links() -> KeyStoragePolicy {
    KeyStoragePolicy {
        refuse_symlinks: true,
        ..Default::default()
    }
}

fn insecure_file(result: Result<IdentityKeys, KeyfileError>, expected: &Path) {
    match result {
        Err(KeyfileError::InsecureFile(found)) => assert_eq!(found, expected),
        Err(other) => panic!("expected InsecureFile, got error {other}"),
        Ok(_) => panic!("expected InsecureFile({expected:?}), but the identity loaded"),
    }
}

#[test]
fn a_0644_key_file_loads_by_default() {
    for name in [DEVICE_FILE, ROOT_FILE] {
        let (_parent, dir) = made();
        chmod(&dir.join(name), 0o644);
        IdentityKeys::load(&dir).unwrap();
        read_duo(&dir, name).unwrap();
    }
}

#[test]
fn a_0644_key_file_is_refused_with_the_flag() {
    for name in [DEVICE_FILE, ROOT_FILE] {
        let (_parent, dir) = made();
        let file = dir.join(name);
        chmod(&file, 0o644);
        insecure_file(IdentityKeys::load_at(&policy_layout(&dir, loose())), &file);
    }
}

#[test]
fn loose_public_file_in_private_dir_loads() {
    let (_parent, dir) = made();
    let before = read_principal_id(&dir).ok();
    // Create the optional public files when init did not write them.
    if !dir.join(ROTATIONS_FILE).exists() {
        write_rotations(&dir, &Default::default()).unwrap();
    }
    if !dir.join(HISTORY_FILE).exists() {
        write_history(&dir, &Default::default()).unwrap();
    }
    for name in [DELEGATION_FILE, ROTATIONS_FILE, HISTORY_FILE, AGENT_ID_FILE] {
        let file = dir.join(name);
        if file.exists() {
            chmod(&file, 0o644);
        }
    }
    let keys = IdentityKeys::load_verified(&dir).expect("loose public files must load");
    let _ = keys;
    assert_eq!(read_principal_id(&dir).ok(), before);
}

#[test]
fn a_0755_identity_dir_loads_by_default() {
    let (_parent, dir) = made();
    chmod(&dir, 0o755);
    IdentityKeys::load(&dir).unwrap();
    IdentityKeys::load_verified(&dir).unwrap();
}

#[test]
fn a_0755_identity_dir_is_refused_with_the_flag() {
    let (_parent, dir) = made();
    chmod(&dir, 0o755);
    match IdentityKeys::load_at(&policy_layout(&dir, loose())) {
        Err(KeyfileError::InsecureDir(found)) => assert_eq!(found, dir),
        Err(other) => panic!("expected InsecureDir, got error {other}"),
        Ok(_) => panic!("expected InsecureDir, but the identity loaded"),
    }
}

#[test]
fn a_symlinked_key_file_loads_by_default() {
    let (parent, dir) = made();
    let file = dir.join(DEVICE_FILE);
    let real = parent.path().join("elsewhere.jwk.json");
    fs::rename(&file, &real).unwrap();
    symlink(&real, &file).unwrap();
    IdentityKeys::load(&dir).unwrap();
}

#[test]
fn a_symlinked_key_file_is_refused_with_the_flag() {
    let (parent, dir) = made();
    let file = dir.join(DEVICE_FILE);
    let real = parent.path().join("elsewhere.jwk.json");
    fs::rename(&file, &real).unwrap();
    symlink(&real, &file).unwrap();
    insecure_file(
        IdentityKeys::load_at(&policy_layout(&dir, no_links())),
        &file,
    );
}

#[test]
fn a_symlinked_identity_dir_loads_by_default() {
    let (parent, dir) = made();
    let link = parent.path().join("linked");
    symlink(&dir, &link).unwrap();
    IdentityKeys::load(&link).unwrap();
    IdentityKeys::renew(&link, NOW + 1, TTL, false).unwrap();
    IdentityKeys::create_or_load(&link, NOW + 2, TTL).unwrap();
}

#[test]
fn a_write_over_a_symlinked_key_file_is_refused_under_any_policy() {
    for policy in [
        KeyStoragePolicy::default(),
        KeyStoragePolicy {
            refuse_symlinks: false,
            ..KeyStoragePolicy::all()
        },
    ] {
        let (parent, dir) = made();
        let file = dir.join(DEVICE_FILE);
        let real = parent.path().join("elsewhere.jwk.json");
        fs::rename(&file, &real).unwrap();
        symlink(&real, &file).unwrap();
        let layout = policy_layout(&dir, policy);
        let target_before = fs::read(&real).unwrap();
        let keys = IdentityKeys::load_at(&layout).unwrap();

        let refused = |r: Result<(), KeyfileError>, what: &str| {
            assert!(
                matches!(r, Err(KeyfileError::NotAFile(ref p)) if p == &file),
                "{what}: {r:?}"
            );
        };
        refused(
            IdentityKeys::rotate_device_at(&layout, NOW + 1, TTL).map(|_| ()),
            "rotate_device",
        );
        refused(keys.save_at(&layout), "save");
        // renew without a new device only re-signs the delegation: allowed.
        IdentityKeys::renew_at(&layout, NOW + 2, TTL, false).unwrap();

        assert!(fs::symlink_metadata(&file)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&file).unwrap(), real);
        assert_eq!(fs::read(&real).unwrap(), target_before);
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }
}

#[test]
fn oversize_delegation_refused() {
    let (_parent, dir) = made();
    let file = dir.join(DELEGATION_FILE);
    fs::write(&file, vec![b' '; MAX_PUBLIC_FILE_BYTES + 1]).unwrap();
    chmod(&file, 0o600);
    match IdentityKeys::load(&dir) {
        Err(KeyfileError::TooLarge { path, cap }) => {
            assert_eq!(path, file);
            assert_eq!(cap, MAX_PUBLIC_FILE_BYTES);
        }
        Err(other) => panic!("expected TooLarge, got error {other}"),
        Ok(_) => panic!("expected TooLarge, but the identity loaded"),
    }
}

#[test]
fn read_duo_reads_a_loose_file_by_default() {
    let (_parent, dir) = made();
    chmod(&dir.join(DEVICE_FILE), 0o644);
    read_duo(&dir, DEVICE_FILE).unwrap();
}
