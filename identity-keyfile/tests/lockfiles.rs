//! Lock files are refused when loose, symlinked or foreign: identity dirs and
//! the machine directory's `.lock`.

use identity_crypto::principal_id;
use identity_keyfile::*;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

const DAY: i64 = 86_400;
const NOW: i64 = 1_000_000;
const TTL: i64 = 30 * DAY;

fn parent() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn identity(p: &Path) -> std::path::PathBuf {
    let dir = p.join("id");
    IdentityKeys::init(&dir, NOW, TTL).unwrap();
    assert!(dir.join(LOCK_FILE).is_file());
    dir
}

/// Every operation that needs the lock must refuse, under `policy`.
fn all_refused(dir: &Path, policy: KeyStoragePolicy, expect: fn(&KeyfileError) -> bool) {
    let layout = IdentityLayout::single(dir).with_storage_policy(policy);
    let check = |r: Result<IdentityKeys, KeyfileError>, what: &str| match r {
        Err(e) if expect(&e) => {}
        other => panic!("{what}: {:?}", other.err()),
    };
    check(IdentityKeys::load_at(&layout), "load");
    check(
        IdentityKeys::create_or_load_at(&layout, NOW + DAY, TTL),
        "create_or_load",
    );
    check(
        IdentityKeys::renew_at(&layout, NOW + DAY, TTL, false),
        "renew",
    );
}

fn is_insecure_file(e: &KeyfileError) -> bool {
    matches!(e, KeyfileError::InsecureFile(_))
}

fn is_not_a_file(e: &KeyfileError) -> bool {
    matches!(e, KeyfileError::NotAFile(_))
}

fn loose() -> KeyStoragePolicy {
    KeyStoragePolicy {
        refuse_group_or_other_access: true,
        ..Default::default()
    }
}

#[test]
fn loose_lock_file_accepted_by_default() {
    let p = parent();
    let dir = identity(p.path());
    for mode in [0o644, 0o640, 0o604, 0o666] {
        fs::set_permissions(dir.join(LOCK_FILE), fs::Permissions::from_mode(mode)).unwrap();
        IdentityKeys::load(&dir).unwrap();
        IdentityKeys::renew(&dir, NOW + DAY, TTL, false).unwrap();
    }
}

#[test]
fn loose_lock_file_refused_with_the_flag() {
    let p = parent();
    let dir = identity(p.path());
    for mode in [0o644, 0o640, 0o604, 0o666] {
        fs::set_permissions(dir.join(LOCK_FILE), fs::Permissions::from_mode(mode)).unwrap();
        all_refused(&dir, loose(), is_insecure_file);
    }
    // Tightened again, everything works.
    fs::set_permissions(dir.join(LOCK_FILE), fs::Permissions::from_mode(0o600)).unwrap();
    let layout = IdentityLayout::single(&dir).with_storage_policy(loose());
    IdentityKeys::load_at(&layout).unwrap();
    IdentityKeys::create_or_load_at(&layout, NOW + DAY, TTL).unwrap();
}

#[test]
fn symlinked_lock_file_refused_under_any_policy() {
    let p = parent();
    let dir = identity(p.path());
    let target = p.path().join("real.lock");
    fs::write(&target, b"").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(dir.join(LOCK_FILE)).unwrap();
    symlink(&target, dir.join(LOCK_FILE)).unwrap();
    all_refused(&dir, KeyStoragePolicy::default(), is_not_a_file);
    all_refused(&dir, KeyStoragePolicy::all(), is_not_a_file);
}

#[test]
fn dangling_lock_symlink_target_is_not_created() {
    let p = parent();
    let dir = identity(p.path());
    let target = p.path().join("not-yet.lock");
    fs::remove_file(dir.join(LOCK_FILE)).unwrap();
    symlink(&target, dir.join(LOCK_FILE)).unwrap();
    all_refused(&dir, KeyStoragePolicy::default(), is_not_a_file);
    assert!(!target.exists(), "the dangling target was created");
    assert!(fs::symlink_metadata(dir.join(LOCK_FILE))
        .unwrap()
        .file_type()
        .is_symlink());
}

/// Needs root to chown; skipped (passes vacuously, says so) otherwise.
#[test]
fn foreign_owner_lock_file_refused() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("SKIPPED foreign_owner_lock_file_refused: needs root to chown");
        return;
    }
    let p = parent();
    let dir = identity(p.path());
    let lock = std::ffi::CString::new(dir.join(LOCK_FILE).to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::chown(lock.as_ptr(), 65534, u32::MAX) }, 0);
    IdentityKeys::load(&dir).unwrap();
    let layout = IdentityLayout::single(&dir).with_storage_policy(KeyStoragePolicy {
        refuse_other_owner: true,
        ..Default::default()
    });
    assert!(matches!(
        IdentityKeys::load_at(&layout),
        Err(KeyfileError::WrongOwner(_))
    ));
}

fn machine(p: &Path) -> MachineDir {
    let machine = MachineDir::at(p.join("machine"));
    machine.ensure().unwrap();
    machine
}

fn index_ops_refused(machine: &MachineDir, dir: &Path, expect: fn(&KeyfileError) -> bool) {
    assert!(
        matches!(EnrolmentIndex::read(machine), Err(ref e) if expect(e)),
        "read"
    );
    let entry = enrolment_for(dir, None).unwrap();
    let owner = principal_id(&generate());
    assert!(
        matches!(
            EnrolmentIndex::enrol(machine, "grorg", entry, &owner),
            Err(ref e) if expect(e)
        ),
        "enrol"
    );
}

#[test]
fn loose_machine_lock_file_accepted_by_default() {
    let p = parent();
    let dir = identity(p.path());
    let m = machine(p.path());
    let owner = principal_id(&generate());
    EnrolmentIndex::enrol(&m, "grorg", enrolment_for(&dir, None).unwrap(), &owner).unwrap();
    let lock = m.path().join(LOCK_FILE);
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o644)).unwrap();
    EnrolmentIndex::read(&m).unwrap();
}

#[test]
fn loose_machine_lock_file_refused_with_the_flag() {
    let p = parent();
    let dir = identity(p.path());
    let m = machine(p.path());
    let owner = principal_id(&generate());
    EnrolmentIndex::enrol(&m, "grorg", enrolment_for(&dir, None).unwrap(), &owner).unwrap();
    let lock = m.path().join(LOCK_FILE);
    assert!(lock.is_file());
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o644)).unwrap();
    index_ops_refused(&m.with_storage_policy(loose()), &dir, is_insecure_file);
}

#[test]
fn symlinked_machine_lock_file_refused_under_any_policy() {
    let p = parent();
    let dir = identity(p.path());
    let m = machine(p.path());
    let target = p.path().join("dangling-machine.lock");
    symlink(&target, m.path().join(LOCK_FILE)).unwrap();
    index_ops_refused(&m, &dir, is_not_a_file);
    assert!(!target.exists(), "the dangling target was created");
}
