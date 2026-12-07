//! Parity: the same request lines through the socket server and through
//! `sign` give byte-identical replies once the per-call parts (`header_b64`)
//! are masked, and start refusals are byte-identical too.

mod common;

use common::*;
use identity_request_auth::SystemClock;
use identity_request_signer::{error_json, handler_from_file};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Kill-on-drop guard: a panic in any assertion or the socket wait still
/// kills the child binary.
struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs() as i64
}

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

fn write_config(text: &str, mode: u32) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::TempDir::new().expect("config temp dir");
    let path = tmp.path().join("signer.toml");
    std::fs::write(&path, text).expect("write config");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
        .expect("set config mode");
    (tmp, path)
}

/// Masks the per-call parts of a reply: `header_b64` carries the nonce,
/// session and signature, which differ call to call.
fn mask(reply: &str) -> String {
    let mut value: serde_json::Value = serde_json::from_str(reply).expect("reply is JSON");
    if value.get("header_b64").is_some() {
        value["header_b64"] = serde_json::Value::String(String::from("<masked>"));
    }
    value.to_string()
}

/// The sign request line (no audience: built from server_id and path).
fn sign_request_line() -> String {
    format!(
        "{{\"op\":\"sign_request\",\"method_path\":{PATH:?},\"body_type\":{BODY_TYPE:?},\"body_b64\":{:?}}}",
        encode_b64(BODY)
    )
}

#[test]
fn per_request_replies_match_through_socket_and_sign() {
    let dir = DeviceOnlyDir::new(now(), 86_400);
    let config_tmp = tempfile::TempDir::new().expect("config temp dir");
    let socket = config_tmp.path().join("run.sock");
    let text = format!(
        "{}server_id = {SERVER:?}\nmax_body = 64\nmax_line_bytes = 512\n",
        config_text(dir.path(), &socket)
    );
    let config_path = config_tmp.path().join("signer.toml");
    std::fs::write(&config_path, &text).expect("write config");
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
        .expect("make the config 0600");

    let child = Command::new(env!("CARGO_BIN_EXE_identity-request-signer"))
        .arg("--config")
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the binary");
    let mut child = ChildGuard(child);

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match UnixStream::connect(&socket) {
            Ok(_) => break,
            Err(_) => {
                if let Ok(Some(status)) = child.0.try_wait() {
                    panic!("the binary exited before its socket appeared: {status}");
                }
                assert!(Instant::now() < deadline, "the socket appeared within 5 s");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    let exchange = |request: &str| -> String {
        let mut stream = UnixStream::connect(&socket).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set timeout");
        stream.write_all(request.as_bytes()).expect("write request");
        stream.write_all(b"\n").expect("write newline");
        let mut line = String::new();
        BufReader::new(stream.try_clone().expect("clone stream"))
            .read_line(&mut line)
            .expect("read reply");
        line
    };

    let oversize: String = "x".repeat(600);
    let lines: Vec<String> = vec![
        String::from("{\"op\":\"info\"}"),
        sign_request_line(),
        String::from("not json"),
        String::from("{}"),
        String::from("{\"op\":\"nope\"}"),
        String::from(
            "{\"op\":\"sign_request\",\"method_path\":\"/a.B/C\",\"body_type\":\"t\",\"body_b64\":\"!!\"}",
        ),
        oversize,
    ];

    for line in &lines {
        let socket_reply = exchange(line);
        let socket_reply = socket_reply.trim_end_matches('\n');
        let (code, sign_stdout, sign_stderr) =
            run_sign(&config_path, format!("{line}\n").as_bytes());
        let sign_reply = sign_stdout.trim_end_matches('\n');
        assert!(
            !sign_reply.is_empty(),
            "sign prints one reply line for {line}; exit {code}, stderr: {sign_stderr}"
        );
        let socket_value: serde_json::Value =
            serde_json::from_str(socket_reply).expect("socket reply is JSON");
        let sign_value: serde_json::Value =
            serde_json::from_str(sign_reply).expect("sign reply is JSON");
        if socket_value["ok"] == true {
            assert_eq!(
                mask(socket_reply),
                mask(sign_reply),
                "masked parity for {line}"
            );
            assert_eq!(
                socket_value["header_b64"].is_string(),
                sign_value["header_b64"].is_string(),
            );
        } else {
            assert_eq!(socket_reply, sign_reply, "exact parity for {line}");
        }
    }

    // The comparisons were not between two equal failures: the sign line
    // really succeeds and the oversize line really is line_too_long.
    let sign_reply = exchange(&sign_request_line());
    let value: serde_json::Value =
        serde_json::from_str(sign_reply.trim_end_matches('\n')).expect("JSON");
    assert_eq!(value["ok"], true, "sign reply: {value}");
    assert!(value["header_b64"].is_string());

    let oversize_reply = exchange(&"x".repeat(600));
    let value: serde_json::Value =
        serde_json::from_str(oversize_reply.trim_end_matches('\n')).expect("JSON");
    assert_eq!(value["ok"], false, "oversize reply: {value}");
    assert_eq!(value["code"], "identity.request_signer.line_too_long");

    drop(child);
}

#[test]
fn start_refusals_match_through_serve_and_sign() {
    let now_secs = now();

    // Refused own principal.
    let dir = DeviceOnlyDir::new(now_secs, 86_400);
    let principal = principal_string(dir.path());
    let tmp = tempfile::TempDir::new().expect("config temp dir");
    let (_t, config) = write_config(
        &format!(
            "{}refuse_principals = [{principal:?}]\n",
            config_text(dir.path(), &tmp.path().join("run.sock"))
        ),
        0o600,
    );
    check_refusal(&config);

    // Another dir's expected_principal.
    let dir = DeviceOnlyDir::new(now_secs, 86_400);
    let other = DeviceOnlyDir::new(now_secs, 86_400);
    let tmp = tempfile::TempDir::new().expect("socket temp dir");
    let (_t, config) = write_config(
        &format!(
            "identity_dir = {:?}\nexpected_principal = {:?}\nsocket = {:?}\nserver_id = {SERVER:?}\n",
            dir.path(),
            principal_string(other.path()),
            tmp.path().join("run.sock")
        ),
        0o600,
    );
    check_refusal(&config);

    // Root key as the device key.
    let rooted = build_genesis_device_dir(now_secs);
    let tmp = tempfile::TempDir::new().expect("socket temp dir");
    let (_t, config) = write_config(
        &format!(
            "identity_dir = {:?}\nexpected_principal = {:?}\nsocket = {:?}\nserver_id = {SERVER:?}\n",
            rooted.path(),
            principal_string(rooted.path()),
            tmp.path().join("run.sock")
        ),
        0o600,
    );
    check_refusal(&config);

    // Symlinked config under refuse_symlinks.
    let dir = DeviceOnlyDir::new(now_secs, 86_400);
    let (tmp, config) = write_config(
        &format!(
            "{}\n[storage_policy]\nrefuse_symlinks = true\n",
            config_text(dir.path(), &tmp.path().join("run.sock"))
        ),
        0o600,
    );
    let link = tmp.path().join("link.toml");
    std::os::unix::fs::symlink(&config, &link).expect("symlink the config");
    check_refusal(&link);

    // Group/other readable config under the policy.
    let dir = DeviceOnlyDir::new(now_secs, 86_400);
    let (_t, config) = write_config(
        &format!(
            "{}\n[storage_policy]\nrefuse_group_or_other_access = true\n",
            config_text(dir.path(), &tmp.path().join("run.sock"))
        ),
        0o644,
    );
    check_refusal(&config);
}

fn check_refusal(config: &Path) {
    // Serve mode refuses to start.
    let mut child = Command::new(env!("CARGO_BIN_EXE_identity-request-signer"))
        .arg("--config")
        .arg(config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the binary");
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => break status,
            None => {
                assert!(Instant::now() < deadline, "serve mode exits within 5 s");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    let serve_out = child.wait_with_output().expect("collect serve output");
    let serve_stderr = String::from_utf8_lossy(&serve_out.stderr).into_owned();
    assert_eq!(status.code(), Some(1), "serve stderr: {serve_stderr}");

    // Sign mode refuses the same way.
    let (code, sign_stdout, sign_stderr) = run_sign(config, b"{\"op\":\"info\"}\n");
    assert_eq!(code, 1, "sign stdout: {sign_stdout} stderr: {sign_stderr}");

    let serve_line = start_refused_line(&serve_stderr);
    let sign_line = start_refused_line(&sign_stderr);
    assert!(serve_line.is_some(), "serve stderr: {serve_stderr}");
    assert_eq!(serve_line, sign_line, "identical refusal lines");

    // The error line on stdout matches the library function both entrances
    // use, computed in this test process.
    let sink = LogSink::new();
    let err = handler_from_file(config, std::sync::Arc::new(SystemClock), sink.sink())
        .err()
        .expect("the config is refused");
    assert_eq!(
        sign_stdout.trim_end_matches('\n'),
        error_json(&err),
        "sign stdout matches error_json(handler_from_file)"
    );
}

/// The `start refused: ...` line of a stderr, if any.
fn start_refused_line(stderr: &str) -> Option<String> {
    stderr
        .lines()
        .find(|l| l.starts_with("start refused: "))
        .map(String::from)
}
