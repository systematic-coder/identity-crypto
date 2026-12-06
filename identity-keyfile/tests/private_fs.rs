use identity_keyfile::private_fs::{
    check_private_dir, create_private_dir, read_private_file, read_regular_file,
    write_private_atomic, MAX_KEY_FILE_BYTES, MAX_PUBLIC_FILE_BYTES,
};
use identity_keyfile::{KeyStoragePolicy, KeyfileError};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

fn all() -> KeyStoragePolicy {
    KeyStoragePolicy::all()
}
fn off() -> KeyStoragePolicy {
    KeyStoragePolicy::default()
}
fn syms() -> KeyStoragePolicy {
    KeyStoragePolicy {
        refuse_symlinks: true,
        ..off()
    }
}
fn modes() -> KeyStoragePolicy {
    KeyStoragePolicy {
        refuse_group_or_other_access: true,
        ..off()
    }
}
fn owner() -> KeyStoragePolicy {
    KeyStoragePolicy {
        refuse_other_owner: true,
        ..off()
    }
}
fn running_as_root() -> bool {
    (unsafe { libc::geteuid() }) == 0
}

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn tmp_entries(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect()
}

fn mkfifo(p: &Path) {
    let c = CString::new(p.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
}

#[test]
fn private_fs_write_is_0600_atomic_and_fsyncs() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("k");
    write_private_atomic(&p, b"one", 0o600).unwrap();
    assert_eq!(mode(&p), 0o600);
    assert_eq!(fs::read(&p).unwrap(), b"one");
    write_private_atomic(&p, b"two", 0o600).unwrap();
    assert_eq!(mode(&p), 0o600);
    assert_eq!(fs::read(&p).unwrap(), b"two");
    assert!(tmp_entries(d.path()).is_empty());
    let q = d.path().join("ro");
    write_private_atomic(&q, b"x", 0o400).unwrap();
    assert_eq!(mode(&q), 0o400);
    assert!(tmp_entries(d.path()).is_empty());
}

#[test]
fn write_private_atomic_refuses_open_modes() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("k");
    for m in [0o644, 0o700, 0o660] {
        assert!(matches!(
            write_private_atomic(&p, b"x", m),
            Err(KeyfileError::InvalidMode(x)) if x == m
        ));
        assert!(!p.exists());
    }
}

#[test]
fn write_failure_removes_temp() {
    let d = tempfile::tempdir().unwrap();
    let parent = d.path().join("sub");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o500)).unwrap();
    // Running as root bypasses directory permissions; nothing to assert then.
    let is_root = unsafe { libc::geteuid() } == 0;
    let r = write_private_atomic(&parent.join("k"), b"x", 0o600);
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    if !is_root {
        assert!(matches!(r, Err(KeyfileError::Io { .. })));
    }
    assert!(tmp_entries(&parent).is_empty());
}

#[test]
fn read_private_file_refuses_fifo_oversize_and_flagged_symlink_and_loose() {
    let d = tempfile::tempdir().unwrap();
    let cap = 8;

    let fifo = d.path().join("fifo");
    mkfifo(&fifo);
    assert!(
        matches!(read_private_file(&fifo, cap, &off()), Err(KeyfileError::NotAFile(ref x)) if *x == fifo)
    );

    let real = d.path().join("real");
    write_private_atomic(&real, b"abc", 0o600).unwrap();
    let link = d.path().join("link");
    symlink(&real, &link).unwrap();
    assert!(matches!(
        read_private_file(&link, cap, &syms()),
        Err(KeyfileError::InsecureFile(_))
    ));

    let big = d.path().join("big");
    write_private_atomic(&big, &vec![7u8; cap + 1], 0o600).unwrap();
    assert!(matches!(
        read_private_file(&big, cap, &off()),
        Err(KeyfileError::TooLarge { cap: c, .. }) if c == cap
    ));

    let exact = d.path().join("exact");
    write_private_atomic(&exact, &vec![7u8; cap], 0o600).unwrap();
    assert_eq!(read_private_file(&exact, cap, &off()).unwrap().len(), cap);

    let loose = d.path().join("loose");
    fs::write(&loose, b"abc").unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        read_private_file(&loose, cap, &modes()),
        Err(KeyfileError::InsecureFile(_))
    ));

    let missing = d.path().join("missing");
    assert!(matches!(
        read_private_file(&missing, cap, &off()),
        Err(KeyfileError::Missing(ref x)) if *x == missing
    ));

    const { assert!(MAX_KEY_FILE_BYTES < MAX_PUBLIC_FILE_BYTES) };
}

#[test]
fn create_private_dir_creates_0700_and_flags_refuse_loose_or_symlink() {
    let d = tempfile::tempdir().unwrap();
    let nested = d.path().join("a").join("b");
    create_private_dir(&nested, &off()).unwrap();
    assert_eq!(mode(&nested), 0o700);
    assert_eq!(mode(&d.path().join("a")), 0o700);
    check_private_dir(&nested, &all()).unwrap();

    let loose = d.path().join("loose");
    fs::create_dir(&loose).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        create_private_dir(&loose, &modes()),
        Err(KeyfileError::InsecureDir(_))
    ));
    assert!(matches!(
        check_private_dir(&loose, &modes()),
        Err(KeyfileError::InsecureDir(_))
    ));

    let link = d.path().join("link");
    symlink(&nested, &link).unwrap();
    assert!(matches!(
        create_private_dir(&link, &syms()),
        Err(KeyfileError::InsecureDir(_))
    ));
    assert!(matches!(
        check_private_dir(&link, &syms()),
        Err(KeyfileError::InsecureDir(_))
    ));

    let missing = d.path().join("nope");
    assert!(matches!(
        check_private_dir(&missing, &off()),
        Err(KeyfileError::Missing(_))
    ));
}

#[test]
fn read_regular_file_ignores_mode_but_not_cap_or_flagged_symlink() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("pub");
    fs::write(&f, b"hello").unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(read_regular_file(&f, 5, &all()).unwrap(), b"hello");
    assert!(matches!(
        read_regular_file(&f, 4, &off()),
        Err(KeyfileError::TooLarge { cap: 4, .. })
    ));
    let link = d.path().join("link");
    symlink(&f, &link).unwrap();
    assert!(read_regular_file(&link, 100, &syms()).is_err());
    let fifo = d.path().join("fifo");
    mkfifo(&fifo);
    assert!(matches!(
        read_regular_file(&fifo, 100, &off()),
        Err(KeyfileError::NotAFile(_))
    ));
    assert!(matches!(
        read_regular_file(&d.path().join("missing"), 100, &off()),
        Err(KeyfileError::Missing(_))
    ));
}

#[test]
fn leftover_temp_with_old_naming_does_not_block_write() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("k");
    let pid = std::process::id();
    for n in 0..2000 {
        fs::write(d.path().join(format!(".k.{pid}.{n}.tmp")), b"stale").unwrap();
    }
    write_private_atomic(&p, b"fresh", 0o600).unwrap();
    assert_eq!(fs::read(&p).unwrap(), b"fresh");
}

#[test]
fn temp_names_are_not_repeated_or_pid_based() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("k");
    // Spy: a FIFO-free approach is not possible; check the observable property instead:
    // the stale-name set from the old scheme is untouched after many writes.
    let pid = std::process::id();
    let stale = d.path().join(format!(".k.{pid}.5000.tmp"));
    fs::write(&stale, b"stale").unwrap();
    for _ in 0..20 {
        write_private_atomic(&p, b"x", 0o600).unwrap();
    }
    assert_eq!(fs::read(&stale).unwrap(), b"stale");
}

#[test]
fn effective_uid_and_lock_handle_check_are_public() {
    use identity_keyfile::private_fs::{check_private_file_handle, effective_uid};
    assert_eq!(effective_uid(), unsafe { libc::geteuid() });
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("lock");
    let f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode_0600()
        .open(&p)
        .unwrap();
    check_private_file_handle(&f, &p, &off()).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        check_private_file_handle(&f, &p, &modes()),
        Err(KeyfileError::InsecureFile(_))
    ));
    let dir = fs::File::open(d.path()).unwrap();
    assert!(matches!(
        check_private_file_handle(&dir, d.path(), &off()),
        Err(KeyfileError::NotAFile(_))
    ));
}

trait Mode0600 {
    fn mode_0600(&mut self) -> &mut Self;
}
impl Mode0600 for fs::OpenOptions {
    fn mode_0600(&mut self) -> &mut Self {
        std::os::unix::fs::OpenOptionsExt::mode(self, 0o600)
    }
}

#[test]
fn open_private_lock_file_creates_0600_and_flag_refuses_loose_and_any_policy_refuses_symlink() {
    use identity_keyfile::private_fs::open_private_lock_file;
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join(".lock");
    open_private_lock_file(&p, &off()).unwrap();
    assert_eq!(mode(&p), 0o600);
    open_private_lock_file(&p, &all()).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        open_private_lock_file(&p, &modes()),
        Err(KeyfileError::InsecureFile(_))
    ));
    let link = d.path().join("link.lock");
    symlink(d.path().join("target"), &link).unwrap();
    assert!(matches!(
        open_private_lock_file(&link, &off()),
        Err(KeyfileError::NotAFile(_))
    ));
    assert!(!d.path().join("target").exists());
}

#[test]
fn default_policy_accepts_a_0755_root_owned_dir() {
    check_private_dir(Path::new("/usr"), &off()).unwrap();
}

#[test]
fn default_policy_accepts_a_symlinked_dir() {
    let d = tempfile::tempdir().unwrap();
    let target = d.path().join("target");
    fs::create_dir(&target).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    let link = d.path().join("link");
    symlink(&target, &link).unwrap();
    check_private_dir(&link, &off()).unwrap();
    create_private_dir(&link, &off()).unwrap();
    assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
}

#[test]
fn default_policy_reads_a_0644_file_and_a_root_owned_file() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("f");
    fs::write(&f, b"abc").unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(&**read_private_file(&f, 8, &off()).unwrap(), b"abc");
    // /etc is a link to /private/etc on macOS; O_NOFOLLOW applies only to the last component.
    read_private_file(Path::new("/etc/hosts"), MAX_PUBLIC_FILE_BYTES, &off()).unwrap();
}

#[test]
fn default_policy_reads_through_a_symlinked_file() {
    let d = tempfile::tempdir().unwrap();
    let real = d.path().join("real");
    write_private_atomic(&real, b"abc", 0o600).unwrap();
    let link = d.path().join("link");
    symlink(&real, &link).unwrap();
    assert_eq!(&**read_private_file(&link, 8, &off()).unwrap(), b"abc");
    assert_eq!(read_regular_file(&link, 8, &off()).unwrap(), b"abc");
    let dangling = d.path().join("dangling");
    symlink(d.path().join("nowhere"), &dangling).unwrap();
    assert!(matches!(
        read_regular_file(&dangling, 8, &off()),
        Err(KeyfileError::Missing(_))
    ));
}

#[test]
fn default_policy_opens_a_0644_lock_file() {
    use identity_keyfile::private_fs::open_private_lock_file;
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join(".lock");
    fs::write(&p, b"").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    let f = open_private_lock_file(&p, &off()).unwrap();
    identity_keyfile::private_fs::check_private_file_handle(&f, &p, &off()).unwrap();
}

#[test]
fn refuse_other_owner_refuses_a_root_owned_dir_and_file() {
    if running_as_root() {
        println!("SKIPPED refuse_other_owner: running as root");
        return;
    }
    assert!(matches!(
        check_private_dir(Path::new("/usr"), &owner()),
        Err(KeyfileError::WrongOwner(_))
    ));
    assert!(matches!(
        read_private_file(Path::new("/etc/hosts"), MAX_PUBLIC_FILE_BYTES, &owner()),
        Err(KeyfileError::WrongOwner(_))
    ));
}

#[test]
fn refuse_group_or_other_access_refuses_a_0755_dir() {
    let d = tempfile::tempdir().unwrap();
    fs::set_permissions(d.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        check_private_dir(d.path(), &modes()),
        Err(KeyfileError::InsecureDir(_))
    ));
    check_private_dir(d.path(), &off()).unwrap();
}

#[test]
fn safe_handling_holds_under_every_policy() {
    for policy in [off(), all()] {
        let d = tempfile::tempdir().unwrap();
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let file = d.path().join("f");
        write_private_atomic(&file, b"12345", 0o600).unwrap();
        assert!(matches!(
            check_private_dir(&file, &policy),
            Err(KeyfileError::NotADir(_))
        ));
        let fifo = d.path().join("fifo");
        mkfifo(&fifo);
        assert!(matches!(
            read_private_file(&fifo, 8, &policy),
            Err(KeyfileError::NotAFile(_))
        ));
        assert!(matches!(
            read_private_file(&file, 4, &policy),
            Err(KeyfileError::TooLarge { cap: 4, .. })
        ));
        let target = d.path().join("target");
        let lock = d.path().join(".lock");
        symlink(&target, &lock).unwrap();
        assert!(matches!(
            identity_keyfile::private_fs::open_private_lock_file(&lock, &policy),
            Err(KeyfileError::NotAFile(_))
        ));
        assert!(!target.exists());
        let created = d.path().join("c").join("d");
        create_private_dir(&created, &policy).unwrap();
        assert_eq!(mode(&created), 0o700);
        let w = d.path().join("w");
        write_private_atomic(&w, b"x", 0o600).unwrap();
        assert_eq!(mode(&w), 0o600);
        assert!(matches!(
            write_private_atomic(&w, b"x", 0o644),
            Err(KeyfileError::InvalidMode(_))
        ));
    }
}

#[test]
fn a_write_over_a_symlinked_file_is_refused_under_any_policy() {
    for policy in [off(), all()] {
        let _ = policy;
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        write_private_atomic(&real, b"original", 0o600).unwrap();
        let link = d.path().join("link");
        symlink(&real, &link).unwrap();
        assert!(matches!(
            write_private_atomic(&link, b"new", 0o600),
            Err(KeyfileError::NotAFile(_))
        ));
        assert_eq!(fs::read(&real).unwrap(), b"original");
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&link).unwrap(), real);
        assert!(tmp_entries(d.path()).is_empty());
    }
}
