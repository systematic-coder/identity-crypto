//! The `sign` command: one request line on stdin, one reply line on stdout,
//! the same handler code as the socket server, and nothing else opened.

mod common;

use common::*;
use identity_request_auth::{NonceCache, NonceCaps, TrustedDeviceSet};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Runs `sign --config <config>` with `stdin` piped in; returns
/// (exit code, stdout, stderr).
fn run_sign(config: &Path, stdin: &[u8]) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_identity-request-signer"))
        .arg("sign")
        .arg("--config")
        .arg(config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the binary");
    {
        let mut pipe = child.stdin.take().expect("stdin pipe");
        // On a start refusal the binary exits before it reads stdin, so a
        // broken pipe here is expected.
        let _ = pipe.write_all(stdin);
        let _ = pipe.flush();
    }
    let out = child.wait_with_output().expect("wait for the binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Writes `<tmp>/signer.toml` with the given mode (0600 normally).
fn write_config(text: &str, mode: u32) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::TempDir::new().expect("config temp dir");
    let path = tmp.path().join("signer.toml");
    std::fs::write(&path, text).expect("write config");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
        .expect("set config mode");
    (tmp, path)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs() as i64
}

fn config_text_for(dir: &Path, server_id: &str) -> String {
    format!(
        "identity_dir = {dir:?}\nexpected_principal = {:?}\nserver_id = {server_id:?}\n",
        principal_string(dir)
    )
}

/// The request line the `sign` command receives (no audience: built from
/// server_id and path).
fn sign_request_line() -> String {
    format!(
        "{{\"op\":\"sign_request\",\"method_path\":{PATH:?},\"body_type\":{BODY_TYPE:?},\"body_b64\":{:?}}}\n",
        encode_b64(BODY)
    )
}

#[test]
fn sign_signs_a_request_the_verifier_accepts() {
    let dir = DeviceOnlyDir::new(now(), 86_400);
    let text = config_text_for(dir.path(), SERVER);
    let (_tmp, config) = write_config(&text, 0o600);

    let (code, stdout, stderr) = run_sign(&config, sign_request_line().as_bytes());
    assert_eq!(code, 0, "exit code; stderr: {stderr}");
    assert!(
        stdout.ends_with('\n') && stdout.matches('\n').count() == 1,
        "stdout is exactly one line: {stdout:?}"
    );
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["ok"], true, "reply: {reply}");
    let header_b64 = reply["header_b64"].as_str().expect("header_b64 string");

    // The header verifies against the auth core, with the current time.
    let signed: identity_crypto::pb::SignedMessage =
        prost::Message::decode(decode_b64(header_b64).as_slice()).expect("decode");
    let audience = identity_request_auth::audience_for("acme.v1.Inventory", "AddItem", SERVER);
    let set = TrustedDeviceSet::new(genesis_of(dir.path()), vec![device_of(dir.path())]);
    let mut nonces = NonceCache::new(NonceCaps::default());
    identity_request_auth::open_signed_request(
        &signed,
        &audience,
        BODY_TYPE,
        BODY,
        Some(4_194_304),
        &set,
        &mut nonces,
        identity_request_auth::ClockTolerance::default(),
        now(),
    )
    .expect("a freshly signed header verifies");
}

#[test]
fn sign_answers_info() {
    let dir = DeviceOnlyDir::new(now(), 86_400);
    let text = config_text_for(dir.path(), SERVER);
    let (_tmp, config) = write_config(&text, 0o600);

    let (code, stdout, stderr) = run_sign(&config, b"{\"op\":\"info\"}\n");
    assert_eq!(code, 0, "exit code; stderr: {stderr}");
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["ok"], true, "reply: {reply}");
    assert_eq!(reply["principal"], principal_string(dir.path()));
}

#[test]
fn sign_opens_nothing_but_the_config_and_the_identity_dir() {
    let dir = DeviceOnlyDir::new(now(), 86_400);
    let tmp = tempfile::TempDir::new().expect("config temp dir");
    let socket = tmp.path().join("run.sock");
    let text = format!(
        "{}socket = {socket:?}\n",
        config_text_for(dir.path(), SERVER)
    );
    let config = tmp.path().join("signer.toml");
    std::fs::write(&config, &text).expect("write config");
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600))
        .expect("make the config 0600");
    let identity_before: Vec<String> = list(dir.path());
    let tmp_before: Vec<String> = list(tmp.path());

    let (code, stdout, stderr) = run_sign(&config, b"{\"op\":\"info\"}\n");
    assert_eq!(code, 0, "exit code; stderr: {stderr}");
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["ok"], true, "reply: {reply}");

    assert!(!socket.exists(), "no socket is created");
    assert_eq!(list(tmp.path()), tmp_before, "the config dir is untouched");
    assert_eq!(
        list(dir.path()),
        identity_before,
        "the identity dir is untouched"
    );
}

fn list(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn sign_refuses_at_start_with_the_code_on_stderr_and_the_error_line_on_stdout() {
    let now_secs = now();
    // Refused principal.
    let dir = DeviceOnlyDir::new(now_secs, 86_400);
    let principal = principal_string(dir.path());
    let (_tmp, config) = write_config(
        &format!(
            "{}refuse_principals = [{principal:?}]\n",
            config_text_for(dir.path(), SERVER)
        ),
        0o600,
    );
    let (code, stdout, stderr) = run_sign(&config, b"{\"op\":\"info\"}\n");
    assert_eq!(code, 1);
    assert_eq!(
        stderr.trim_end(),
        "start refused: identity.request_signer.principal_refused",
        "stderr: {stderr}"
    );
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["ok"], false, "reply: {reply}");
    assert_eq!(reply["code"], "identity.request_signer.principal_refused");

    // Principal mismatch: expected_principal from a second identity dir.
    let dir = DeviceOnlyDir::new(now_secs, 86_400);
    let other = DeviceOnlyDir::new(now_secs, 86_400);
    let text = format!(
        "identity_dir = {:?}\nexpected_principal = {:?}\nserver_id = {SERVER:?}\n",
        dir.path(),
        principal_string(other.path())
    );
    let (_tmp, config) = write_config(&text, 0o600);
    let (code, stdout, stderr) = run_sign(&config, b"{\"op\":\"info\"}\n");
    assert_eq!(code, 1);
    assert_eq!(
        stderr.trim_end(),
        "start refused: identity.request_signer.principal_mismatch"
    );
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["code"], "identity.request_signer.principal_mismatch");

    // Root key as the device key.
    let rooted = build_genesis_device_dir(now_secs);
    let text = format!(
        "identity_dir = {:?}\nexpected_principal = {:?}\nserver_id = {SERVER:?}\n",
        rooted.path(),
        principal_string(rooted.path())
    );
    let (_tmp, config) = write_config(&text, 0o600);
    let (code, stdout, stderr) = run_sign(&config, b"{\"op\":\"info\"}\n");
    assert_eq!(code, 1);
    assert_eq!(
        stderr.trim_end(),
        "start refused: identity.request_signer.root_key"
    );
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["code"], "identity.request_signer.root_key");

    // Symlinked config under refuse_symlinks.
    let dir = DeviceOnlyDir::new(now_secs, 86_400);
    let (tmp, config) = write_config(
        &format!(
            "{}\n[storage_policy]\nrefuse_symlinks = true\n",
            config_text_for(dir.path(), SERVER)
        ),
        0o600,
    );
    let link = tmp.path().join("link.toml");
    std::os::unix::fs::symlink(&config, &link).expect("symlink the config");
    let (code, stdout, stderr) = run_sign(&link, b"{\"op\":\"info\"}\n");
    assert_eq!(code, 1);
    assert_eq!(
        stderr.trim_end(),
        "start refused: identity.request_signer.config_invalid",
        "stderr: {stderr}"
    );
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["code"], "identity.request_signer.config_invalid");

    // Group/other readable config under the policy.
    let dir = DeviceOnlyDir::new(now_secs, 86_400);
    let text = format!(
        "{}\n[storage_policy]\nrefuse_group_or_other_access = true\n",
        config_text_for(dir.path(), SERVER)
    );
    let (_tmp, config) = write_config(&text, 0o644);
    let (code, stdout, stderr) = run_sign(&config, b"{\"op\":\"info\"}\n");
    assert_eq!(code, 1);
    assert_eq!(
        stderr.trim_end(),
        "start refused: identity.request_signer.config_invalid"
    );
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["code"], "identity.request_signer.config_invalid");
}

#[test]
fn sign_refuses_an_oversize_line() {
    let dir = DeviceOnlyDir::new(now(), 86_400);
    let text = format!(
        "{}max_body = 6\nmax_line_bytes = 8\n",
        config_text_for(dir.path(), SERVER)
    );
    let (_tmp, config) = write_config(&text, 0o600);

    let stdin: Vec<u8> = Vec::from_iter(std::iter::repeat_n(b'x', 20).chain(*b"\n"));
    let (code, stdout, _stderr) = run_sign(&config, &stdin);
    assert_eq!(code, 1);
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["ok"], false, "reply: {reply}");
    assert_eq!(reply["code"], "identity.request_signer.line_too_long");
}

#[test]
fn sign_refuses_a_malformed_request() {
    let dir = DeviceOnlyDir::new(now(), 86_400);
    let (_tmp, config) = write_config(&config_text_for(dir.path(), SERVER), 0o600);

    let (code, stdout, _stderr) = run_sign(&config, b"not json\n");
    assert_eq!(code, 1);
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["code"], "identity.request_signer.bad_request");
    assert_eq!(reply["message"], "malformed request: malformed json");

    let (code, stdout, _stderr) = run_sign(&config, b"{\"op\":\"nope\"}\n");
    assert_eq!(code, 1);
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["code"], "identity.request_signer.unknown_op");
}

#[test]
fn sign_refuses_more_than_one_line() {
    let dir = DeviceOnlyDir::new(now(), 86_400);
    let (_tmp, config) = write_config(&config_text_for(dir.path(), SERVER), 0o600);

    let (code, stdout, _stderr) = run_sign(&config, b"{\"op\":\"info\"}\n{\"op\":\"info\"}\n");
    assert_eq!(code, 1);
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["code"], "identity.request_signer.bad_request");
    assert_eq!(reply["message"], "malformed request: one request line only");
}

#[test]
fn sign_with_empty_stdin_is_a_malformed_request() {
    let dir = DeviceOnlyDir::new(now(), 86_400);
    let (_tmp, config) = write_config(&config_text_for(dir.path(), SERVER), 0o600);

    let (code, stdout, _stderr) = run_sign(&config, b"");
    assert_eq!(code, 1);
    let reply: serde_json::Value =
        serde_json::from_str(stdout.trim_end()).expect("the reply is JSON");
    assert_eq!(reply["code"], "identity.request_signer.bad_request");
}

#[test]
fn sign_without_config_is_a_usage_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_identity-request-signer"))
        .arg("sign")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn the binary");
    assert_eq!(out.status.code(), Some(2));
}
