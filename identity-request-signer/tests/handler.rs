//! The public `Handler` built by `open_as`/`standard_handler`/`handler_from_file`.

mod common;

use common::*;
use identity_request_auth::{NonceCache, NonceCaps, TrustedDeviceSet};
use identity_request_signer::{coded_error, SignerError};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn sign_line() -> String {
    format!(
        "{{\"op\":\"sign_request\",\"method_path\":{PATH:?},\"body_type\":{BODY_TYPE:?},\"body_b64\":{:?}}}\n",
        encode_b64(BODY)
    )
}

fn verify(dir: &Path, header_b64: &str, max_body: usize) {
    let signed: identity_crypto::pb::SignedMessage =
        prost::Message::decode(decode_b64(header_b64).as_slice()).expect("decode");
    let audience = identity_request_auth::audience_for("acme.v1.Inventory", "AddItem", SERVER);
    let set = TrustedDeviceSet::new(genesis_of(dir), vec![device_of(dir)]);
    let mut nonces = NonceCache::new(NonceCaps::default());
    identity_request_auth::open_signed_request(
        &signed,
        &audience,
        BODY_TYPE,
        BODY,
        Some(max_body),
        &set,
        &mut nonces,
        identity_request_auth::ClockTolerance::default(),
        T0,
    )
    .expect("a freshly signed header verifies");
}

#[test]
fn standard_handler_answers_info_and_signs_a_request_the_verifier_accepts() {
    let dir = DeviceOnlyDir::new(T0, 3600);
    let socket = dir.path().join("unused.sock");
    let config = config_for(dir.path(), &socket, Some(SERVER));
    let max_body = config.max_body();
    let handler = identity_request_signer::standard_handler(
        config,
        TestClock::new(T0),
        LogSink::new().sink(),
    )
    .expect("standard handler");

    let info: serde_json::Value =
        serde_json::from_str(&handler.handle_line(b"{\"op\":\"info\"}\n")).expect("info json");
    assert_eq!(info["ok"], true);
    assert_eq!(info["principal"], principal_string(dir.path()));

    let reply: serde_json::Value =
        serde_json::from_str(&handler.handle_line(sign_line().as_bytes())).expect("sign json");
    assert_eq!(reply["ok"], true);
    verify(
        dir.path(),
        reply["header_b64"].as_str().expect("header_b64"),
        max_body,
    );
}

#[test]
fn open_as_registers_no_ops() {
    let dir = DeviceOnlyDir::new(T0, 3600);
    let socket = dir.path().join("unused.sock");
    let config = config_for(dir.path(), &socket, Some(SERVER));
    let handler =
        identity_request_signer::open_as(501, config, TestClock::new(T0), LogSink::new().sink())
            .expect("open_as");

    let reply: serde_json::Value =
        serde_json::from_str(&handler.handle_line(sign_line().as_bytes())).expect("sign json");
    assert_eq!(reply["ok"], false);
    assert_eq!(reply["code"], "identity.request_signer.unknown_op");

    let info: serde_json::Value =
        serde_json::from_str(&handler.handle_line(b"{\"op\":\"info\"}\n")).expect("info json");
    assert_eq!(info["ok"], true);
}

#[test]
fn open_as_root_is_refused_only_with_refuse_running_as_root() {
    let dir = DeviceOnlyDir::new(T0, 3600);
    let socket = dir.path().join("unused.sock");
    let text = format!(
        "{}server_id = \"server-1\"\n",
        config_text(dir.path(), &socket)
    );
    let config = identity_request_signer::Config::parse(&text).expect("parse config");
    assert!(
        identity_request_signer::open_as(0, config, TestClock::new(T0), LogSink::new().sink())
            .is_ok()
    );

    let text = format!("{text}\n[storage_policy]\nrefuse_running_as_root = true\n");
    let config = identity_request_signer::Config::parse(&text).expect("parse config");
    let result =
        identity_request_signer::open_as(0, config, TestClock::new(T0), LogSink::new().sink());
    assert!(matches!(result, Err(SignerError::RunningAsRoot)));
}

#[test]
fn handler_from_file_applies_the_config_files_own_policy() {
    let dir = DeviceOnlyDir::new(T0, 3600);
    let socket = dir.path().join("unused.sock");
    let text = format!(
        "{}server_id = \"server-1\"\n\n[storage_policy]\nrefuse_group_or_other_access = true\n",
        config_text(dir.path(), &socket)
    );
    let config_path = dir.path().join("signer.toml");
    std::fs::write(&config_path, &text).expect("write config");
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o644))
        .expect("chmod 0644");

    let err = identity_request_signer::handler_from_file(
        &config_path,
        TestClock::new(T0),
        LogSink::new().sink(),
    )
    .err()
    .expect("a loose config file is refused");
    assert_eq!(
        err.to_string(),
        "the configuration is invalid: config file must be readable only by its owner"
    );

    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600");
    let handler = identity_request_signer::handler_from_file(
        &config_path,
        TestClock::new(T0),
        LogSink::new().sink(),
    )
    .expect("a private config file opens");
    let reply: serde_json::Value =
        serde_json::from_str(&handler.handle_line(sign_line().as_bytes())).expect("sign json");
    assert_eq!(reply["ok"], true);
}

#[test]
fn error_json_carries_ok_code_and_message_only() {
    let cases: Vec<SignerError> = vec![
        SignerError::LineTooLong,
        SignerError::BadRequest(String::from("x")),
        SignerError::RunningAsRoot,
    ];
    for e in cases {
        let parsed: serde_json::Value =
            serde_json::from_str(&identity_request_signer::error_json(&e)).expect("error json");
        let obj = parsed.as_object().expect("object");
        assert_eq!(obj.len(), 3, "exactly ok, code, message: {obj:?}");
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["code"], coded_error::CodedError::code(&e));
        assert_eq!(parsed["message"], e.to_string());
    }
}
