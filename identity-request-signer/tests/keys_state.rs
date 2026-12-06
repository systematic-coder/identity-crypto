//! DeviceState key-level tests: load ok, refusals, delegation tracking and
//! expiry. Keys are always generated in temp dirs; no real key files are read.

mod common;

use common::*;
use identity_keyfile::KeyStoragePolicy;
use identity_request_auth::Clock;
use identity_request_signer::{DeviceState, SignerError, RENEWAL_MARGIN_DAYS};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::TempDir::new().expect("temp dir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("make temp dir private");
    dir
}

fn device_only_dir(now: i64, ttl: i64) -> tempfile::TempDir {
    let dir = private_dir();
    identity_keyfile::IdentityKeys::init(dir.path(), now, ttl).expect("init identity");
    std::fs::remove_file(dir.path().join(identity_keyfile::ROOT_FILE))
        .expect("make the dir device-only");
    dir
}

/// A device-only dir plus a full sibling dir holding the SAME identity's root,
/// so the keyfile renew API can re-sign the delegation for the same device.
struct RenewableDir {
    device_only: tempfile::TempDir,
    full: tempfile::TempDir,
}

impl RenewableDir {
    fn new(now: i64, ttl: i64) -> Self {
        let full = private_dir();
        identity_keyfile::IdentityKeys::init(full.path(), now, ttl).expect("init identity");
        let device_only = private_dir();
        for name in [
            identity_keyfile::DEVICE_FILE,
            identity_keyfile::DELEGATION_FILE,
            identity_keyfile::AGENT_ID_FILE,
            identity_keyfile::HISTORY_FILE,
            identity_keyfile::ROTATIONS_FILE,
        ] {
            std::fs::copy(full.path().join(name), device_only.path().join(name))
                .expect("copy device file");
        }
        Self { device_only, full }
    }

    fn renew(&self, now: i64, ttl: i64) {
        identity_keyfile::IdentityKeys::renew(self.full.path(), now, ttl, false).expect("renew");
        std::fs::copy(
            self.full.path().join(identity_keyfile::DELEGATION_FILE),
            self.device_only
                .path()
                .join(identity_keyfile::DELEGATION_FILE),
        )
        .expect("copy the renewed delegation");
    }
}

fn load_at(dir: &std::path::Path, clock: Arc<dyn Clock>) -> Result<DeviceState, SignerError> {
    let principal = principal_string(dir);
    DeviceState::load(
        dir,
        &principal,
        &[],
        &identity_keyfile::KeyStoragePolicy::default(),
        clock,
        LogSink::new().sink(),
    )
}

#[test]
fn load_ok_on_a_device_only_dir() {
    let dir = device_only_dir(T0, 86_400);
    let state = load_at(dir.path(), TestClock::new(T0)).expect("load");
    assert_eq!(state.principal(), principal_string(dir.path()));
}

#[test]
fn principal_mismatch_is_refused() {
    let dir = device_only_dir(T0, 86_400);
    let clock: Arc<dyn Clock> = TestClock::new(T0);
    let result = DeviceState::load(
        dir.path(),
        "p256:does-not-match",
        &[],
        &identity_keyfile::KeyStoragePolicy::default(),
        clock,
        LogSink::new().sink(),
    );
    assert!(matches!(result, Err(SignerError::PrincipalMismatch)));
}

#[test]
fn refused_principal_is_refused() {
    let dir = device_only_dir(T0, 86_400);
    let principal = principal_string(dir.path());
    let clock: Arc<dyn Clock> = TestClock::new(T0);
    let result = DeviceState::load(
        dir.path(),
        &principal,
        std::slice::from_ref(&principal),
        &identity_keyfile::KeyStoragePolicy::default(),
        clock,
        LogSink::new().sink(),
    );
    assert!(matches!(result, Err(SignerError::PrincipalRefused)));
}

#[test]
fn root_key_refused_by_key_comparison() {
    let dir = device_only_dir(T0, 86_400);
    let genesis = genesis_of(dir.path());
    let device = device_of(dir.path());
    assert!(matches!(
        DeviceState::refuse_root_key(&device, &device),
        Err(SignerError::RootKey)
    ));
    DeviceState::refuse_root_key(&device, &genesis).expect("a device key is not the root");
}

#[test]
fn status_days_left_and_renewal_due_follow_the_delegation() {
    let ttl = 91 * 86_400;
    let renewable = RenewableDir::new(T0, ttl);
    let dir = &renewable.device_only;
    let clock = TestClock::new(T0);
    let sink = LogSink::new();
    let principal = principal_string(dir.path());
    let state = DeviceState::load(
        dir.path(),
        &principal,
        &[],
        &identity_keyfile::KeyStoragePolicy::default(),
        clock.clone(),
        sink.sink(),
    )
    .expect("load");

    let status = state.status();
    assert_eq!(status.not_after, T0 + ttl);
    assert_eq!(status.days_left, 91);
    assert!(!status.renewal_due);
    assert_eq!(RENEWAL_MARGIN_DAYS, 21);

    let ttl2 = 10 * 86_400;
    renewable.renew(T0, ttl2);

    let status = state.status();
    assert_eq!(status.not_after, T0 + ttl2, "the changed file is picked up");
    assert_eq!(status.days_left, 10);
    assert!(status.renewal_due, "10 days is within the 21-day margin");
}

#[test]
fn many_signs_log_the_renewal_warning_once_and_days_left_change_logs_again() {
    let ttl = 10 * 86_400;
    let renewable = RenewableDir::new(T0, ttl);
    let dir = &renewable.device_only;
    let clock = TestClock::new(T0);
    let sink = LogSink::new();
    let principal = principal_string(dir.path());
    let state = DeviceState::load(
        dir.path(),
        &principal,
        &[],
        &identity_keyfile::KeyStoragePolicy::default(),
        clock.clone(),
        sink.sink(),
    )
    .expect("load");

    // The first status in the renewal window logs once.
    let status = state.status();
    assert!(status.renewal_due);
    assert_eq!(status.days_left, 10);

    // Many further calls (as signing.rs makes on every sign) log nothing.
    for _ in 0..5 {
        let _ = state.status();
    }
    let count = |sink: &LogSink| -> usize {
        sink.lines()
            .iter()
            .filter(|l| l.contains("renewal_due"))
            .count()
    };
    assert_eq!(
        count(&sink),
        1,
        "the warning is logged once, not per call: {:?}",
        sink.lines()
    );

    // A changed days_left logs again.
    renewable.renew(T0, 5 * 86_400);
    let status = state.status();
    assert_eq!(status.days_left, 5);
    assert_eq!(count(&sink), 2, "a changed pair logs again");

    // The same pair again: no more lines.
    let _ = state.status();
    assert_eq!(count(&sink), 2, "the same pair is not logged again");
}

#[test]
fn ensure_valid_is_expired_after_not_after() {
    let ttl = 100;
    let dir = device_only_dir(T0, ttl);
    let clock = TestClock::new(T0);
    let state = load_at(dir.path(), clock.clone()).expect("load");
    state.ensure_valid().expect("valid before expiry");
    clock.advance(ttl + 1);
    assert!(matches!(state.ensure_valid(), Err(SignerError::Expired)));
}

#[test]
fn delegation_returns_the_loaded_delegation_initially() {
    let dir = device_only_dir(T0, 86_400);
    let state = load_at(dir.path(), TestClock::new(T0)).expect("load");
    let loaded = identity_keyfile::read_delegation(dir.path()).expect("read delegation");
    assert_eq!(state.delegation(), loaded);
}

#[test]
fn delegation_returns_a_renewed_delegation_without_restart() {
    let ttl = 91 * 86_400;
    let renewable = RenewableDir::new(T0, ttl);
    let dir = &renewable.device_only;
    let state = load_at(dir.path(), TestClock::new(T0)).expect("load");

    let ttl2 = 10 * 86_400;
    renewable.renew(T0, ttl2);

    let delegation = state.delegation();
    let expected = identity_keyfile::read_delegation(dir.path()).expect("read delegation");
    assert_eq!(delegation, expected, "the renewed delegation is picked up");
    assert_eq!(delegation.not_after_unix_seconds, T0 + ttl2);
}

#[test]
fn a_delegation_for_a_different_device_is_ignored() {
    let dir = device_only_dir(T0, 86_400);
    let sink = LogSink::new();
    let state = DeviceState::load(
        dir.path(),
        &principal_string(dir.path()),
        &[],
        &identity_keyfile::KeyStoragePolicy::default(),
        TestClock::new(T0),
        sink.sink(),
    )
    .expect("load");
    let before = state.delegation();

    // Overwrite the delegation file with one naming a different device.
    let other = device_only_dir(T0, 86_400);
    let other_delegation =
        std::fs::read_to_string(other.path().join(identity_keyfile::DELEGATION_FILE))
            .expect("other delegation text");
    std::fs::write(
        dir.path().join(identity_keyfile::DELEGATION_FILE),
        other_delegation,
    )
    .expect("write foreign delegation");

    assert_eq!(
        state.delegation(),
        before,
        "the foreign delegation must not replace the loaded one"
    );
    assert_eq!(
        sink.lines().len(),
        1,
        "exactly one coded log line: {:?}",
        sink.lines()
    );
}

#[test]
fn an_unreadable_delegation_file_keeps_the_old_one() {
    let dir = device_only_dir(T0, 86_400);
    let state = load_at(dir.path(), TestClock::new(T0)).expect("load");
    let before = state.delegation();
    let path = dir.path().join(identity_keyfile::DELEGATION_FILE);
    std::fs::write(&path, "not toml at all [[[").expect("write garbage");
    assert_eq!(state.delegation(), before);
    std::fs::remove_file(&path).expect("remove delegation file");
    assert_eq!(state.delegation(), before);
}

#[test]
fn no_key_file_text_in_any_error_or_log_line() {
    let dir = device_only_dir(T0, 86_400);
    let principal = principal_string(dir.path());
    let samples = key_text_samples(dir.path());
    assert!(!samples.is_empty(), "the device key file must have content");
    let mut texts: Vec<String> = Vec::new();
    for result in [
        load_at(dir.path(), TestClock::new(T0)).map(|_| ()),
        DeviceState::load(
            dir.path(),
            "p256:other",
            std::slice::from_ref(&principal),
            &identity_keyfile::KeyStoragePolicy::default(),
            TestClock::new(T0),
            LogSink::new().sink(),
        )
        .map(|_| ()),
    ] {
        if let Err(e) = result {
            texts.push(format!("{e}"));
        }
    }
    let sink = LogSink::new();
    let _ = DeviceState::load(
        dir.path(),
        &principal,
        &[],
        &identity_keyfile::KeyStoragePolicy::default(),
        TestClock::new(T0),
        sink.sink(),
    );
    texts.extend(sink.lines());
    for text in &texts {
        for sample in &samples {
            assert!(
                !text.contains(sample.as_str()),
                "a sample of the device key file leaked into: {text}"
            );
        }
    }
}

fn load_with(
    dir: &std::path::Path,
    policy: &KeyStoragePolicy,
    sink: &LogSink,
) -> Result<DeviceState, SignerError> {
    DeviceState::load(
        dir,
        &principal_string(dir),
        &[],
        policy,
        TestClock::new(T0),
        sink.sink(),
    )
}

fn mode(dir: &std::path::Path, m: u32) {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(m)).expect("chmod");
}

#[test]
fn device_state_load_accepts_a_0755_identity_dir_by_default() {
    let dir = device_only_dir(T0, 86_400);
    mode(dir.path(), 0o755);
    load_with(dir.path(), &KeyStoragePolicy::default(), &LogSink::new()).expect("load");
}

#[test]
fn device_state_load_refuses_a_0755_identity_dir_with_the_flag() {
    let dir = device_only_dir(T0, 86_400);
    mode(dir.path(), 0o755);
    let policy = KeyStoragePolicy {
        refuse_group_or_other_access: true,
        ..Default::default()
    };
    let result = load_with(dir.path(), &policy, &LogSink::new());
    assert!(matches!(result, Err(SignerError::Keys(_))));
}

#[test]
fn refresh_follows_a_symlinked_delegation_by_default() {
    let ttl = 91 * 86_400;
    let renewable = RenewableDir::new(T0, ttl);
    let dir = renewable.device_only.path();
    let elsewhere = private_dir();
    let real = elsewhere.path().join("delegation.json");
    let link = dir.join(identity_keyfile::DELEGATION_FILE);
    std::fs::rename(&link, &real).expect("move the delegation away");
    std::os::unix::fs::symlink(&real, &link).expect("link it back");
    let state = load_with(dir, &KeyStoragePolicy::default(), &LogSink::new()).expect("load");
    assert_eq!(state.status().not_after, T0 + ttl);
    let ttl2 = 10 * 86_400;
    renewable.renew(T0, ttl2);
    assert_eq!(
        state.status().not_after,
        T0 + ttl2,
        "the renewed target is seen"
    );
    assert!(std::fs::symlink_metadata(&link)
        .expect("link")
        .file_type()
        .is_symlink());
}

#[test]
fn refresh_keeps_the_old_delegation_when_it_is_a_symlink_and_the_flag_is_on() {
    let ttl = 91 * 86_400;
    let renewable = RenewableDir::new(T0, ttl);
    let dir = renewable.device_only.path();
    let policy = KeyStoragePolicy {
        refuse_symlinks: true,
        ..Default::default()
    };
    let sink = LogSink::new();
    let state = load_with(dir, &policy, &sink).expect("load");
    assert_eq!(state.status().not_after, T0 + ttl);
    let link = dir.join(identity_keyfile::DELEGATION_FILE);
    let elsewhere = private_dir();
    let real = elsewhere.path().join("delegation.json");
    std::fs::rename(&link, &real).expect("move away");
    std::os::unix::fs::symlink(&real, &link).expect("link");
    assert_eq!(
        state.status().not_after,
        T0 + ttl,
        "the old delegation is kept"
    );
    let lines: Vec<_> = sink
        .lines()
        .into_iter()
        .filter(|l| l.contains("could not be read or parsed"))
        .collect();
    assert_eq!(lines.len(), 1, "{:?}", sink.lines());
}

#[test]
fn a_fifo_delegation_does_not_hang_refresh() {
    let renewable = RenewableDir::new(T0, 86_400);
    let dir = renewable.device_only.path();
    let sink = LogSink::new();
    let state = load_with(dir, &KeyStoragePolicy::default(), &sink).expect("load");
    let link = dir.join(identity_keyfile::DELEGATION_FILE);
    std::fs::remove_file(&link).expect("remove");
    let c = std::ffi::CString::new(link.to_str().expect("utf8")).expect("cstring");
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let _ = state.status();
    assert!(sink.contains("could not be read or parsed"));
}

#[test]
fn the_root_key_is_refused_under_any_policy() {
    let dir = device_only_dir(T0, 86_400);
    let device = device_of(dir.path());
    for _policy in [KeyStoragePolicy::default(), KeyStoragePolicy::all()] {
        assert!(matches!(
            DeviceState::refuse_root_key(&device, &device),
            Err(SignerError::RootKey)
        ));
    }
}
