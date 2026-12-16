//! Signing an assignment through the plain `Signing` API.

mod common;

use common::*;
use identity_request_auth::Clock;
use identity_request_signer::{AssignmentParams, DeviceState, SignerError, Signing};
use std::sync::Arc;

fn device_with(dir: &std::path::Path, clock: Arc<TestClock>) -> DeviceState {
    let socket = dir.join("unused.sock");
    let config = config_for(dir, &socket, Some(SERVER));
    DeviceState::load(
        dir,
        &config.expected_principal,
        &[],
        &identity_keyfile::KeyStoragePolicy::default(),
        clock as Arc<dyn Clock>,
        LogSink::new().sink(),
    )
    .expect("device state")
}

fn signing_with(dir: &std::path::Path, clock: Arc<TestClock>) -> Signing {
    let socket = dir.join("test.sock");
    let config = config_for(dir, &socket, Some(SERVER));
    Signing::new(&config, Arc::new(device_with(dir, clock))).expect("signing")
}

fn signing_without_configured_server(dir: &std::path::Path, clock: Arc<TestClock>) -> Signing {
    let socket = dir.join("test.sock");
    let config = config_for(dir, &socket, None);
    Signing::new(&config, Arc::new(device_with(dir, clock))).expect("signing")
}

fn params<'a>(
    server_id: Option<&'a str>,
    action_id: &'a str,
    name: &'a str,
    description: &'a str,
    assignee: &'a str,
) -> AssignmentParams<'a> {
    AssignmentParams {
        server_id,
        action_id,
        name,
        description,
        assignee,
        signed_at_unix_seconds: T0 + 10,
    }
}

fn assert_coded(
    result: Result<identity_request_signer::AssignmentOutcome, SignerError>,
    code: &str,
) {
    let err = match result {
        Ok(_) => panic!("expected a coded refusal"),
        Err(e) => e,
    };
    assert_eq!(coded_error::CodedError::code(&err), code);
}

#[allow(clippy::too_many_arguments)]
fn assignment<'a>(
    server_id: &'a str,
    signer: &'a identity_crypto::PrincipalId,
    signing_key: &'a identity_crypto::PublicKey,
    action_id: &'a str,
    name: &'a str,
    description: &'a str,
    assignee: &'a identity_crypto::PrincipalId,
    signed_at: i64,
) -> identity_crypto::ActionAssignmentInput<'a> {
    identity_crypto::ActionAssignmentInput {
        server_id,
        signer,
        signing_key,
        action_id,
        name,
        description,
        assignee,
        signed_at_unix_seconds: signed_at,
    }
}

#[test]
fn signs_what_the_verifier_accepts() {
    let dir = DeviceOnlyDir::new(T0, 3600);
    let signing = signing_with(dir.path(), TestClock::new(T0));
    let signer = identity_crypto::PrincipalId::from_genesis(genesis_of(dir.path()));
    let assignee = identity_crypto::PrincipalId::parse_canonical(&principal_string(dir.path()))
        .expect("canonical assignee");

    for description in ["some description", ""] {
        let outcome = signing
            .sign_assignment(&params(
                Some(SERVER),
                "action-1",
                "The action",
                description,
                &principal_string(dir.path()),
            ))
            .expect("sign the assignment");

        assert_eq!(outcome.public_key_hex, device_of(dir.path()).to_hex());
        assert_eq!(outcome.signature.len(), 64);
        identity_crypto::verify_assignment(
            &assignment(
                SERVER,
                &signer,
                &device_of(dir.path()),
                "action-1",
                "The action",
                description,
                &assignee,
                T0 + 10,
            ),
            &outcome.signature,
        )
        .expect("the signature verifies");
    }
}

#[test]
fn uses_the_given_server_id_else_the_configured_one() {
    let dir = DeviceOnlyDir::new(T0, 3600);
    let signing = signing_with(dir.path(), TestClock::new(T0));
    let signer = identity_crypto::PrincipalId::from_genesis(genesis_of(dir.path()));
    let assignee = identity_crypto::PrincipalId::parse_canonical(&principal_string(dir.path()))
        .expect("canonical assignee");
    let signing_key = device_of(dir.path());

    // A server id given in the params wins over the configured one.
    let outcome = signing
        .sign_assignment(&params(
            Some("other-server"),
            "action-1",
            "The action",
            "d",
            &principal_string(dir.path()),
        ))
        .expect("sign the assignment");
    identity_crypto::verify_assignment(
        &assignment(
            "other-server",
            &signer,
            &signing_key,
            "action-1",
            "The action",
            "d",
            &assignee,
            T0 + 10,
        ),
        &outcome.signature,
    )
    .expect("verifies under the given server id");
    assert!(identity_crypto::verify_assignment(
        &assignment(
            SERVER,
            &signer,
            &signing_key,
            "action-1",
            "The action",
            "d",
            &assignee,
            T0 + 10,
        ),
        &outcome.signature,
    )
    .is_err());

    // No server id given: the configured one is signed.
    let outcome = signing
        .sign_assignment(&params(
            None,
            "action-1",
            "The action",
            "d",
            &principal_string(dir.path()),
        ))
        .expect("sign the assignment");
    identity_crypto::verify_assignment(
        &assignment(
            SERVER,
            &signer,
            &signing_key,
            "action-1",
            "The action",
            "d",
            &assignee,
            T0 + 10,
        ),
        &outcome.signature,
    )
    .expect("verifies under the configured server id");
}

#[test]
fn refuses_bad_fields() {
    let dir = DeviceOnlyDir::new(T0, 3600);
    let signing = signing_with(dir.path(), TestClock::new(T0));

    assert_coded(
        signing.sign_assignment(&params(
            Some(""),
            "action-1",
            "The action",
            "d",
            &principal_string(dir.path()),
        )),
        "identity.request_signer.bad_request",
    );
    assert_coded(
        signing.sign_assignment(&params(
            Some(SERVER),
            "",
            "The action",
            "d",
            &principal_string(dir.path()),
        )),
        "identity.request_signer.bad_request",
    );
    assert_coded(
        signing.sign_assignment(&params(
            Some(SERVER),
            "action-1",
            "",
            "d",
            &principal_string(dir.path()),
        )),
        "identity.request_signer.bad_request",
    );
    assert_coded(
        signing_without_configured_server(dir.path(), TestClock::new(T0)).sign_assignment(&params(
            None,
            "action-1",
            "The action",
            "d",
            &principal_string(dir.path()),
        )),
        "identity.request_signer.bad_request",
    );
    assert_coded(
        signing.sign_assignment(&params(
            Some(SERVER),
            "action-1",
            "The action",
            "d",
            "not-a-principal",
        )),
        "identity.request_signer.bad_request",
    );
}

#[test]
fn the_op_replies_with_a_signature_that_verifies() {
    let dir = DeviceOnlyDir::new(T0, 3600);
    let socket = dir.path().join("test.sock");
    let config = config_for(dir.path(), &socket, Some(SERVER));
    let handler = identity_request_signer::standard_handler(
        config,
        TestClock::new(T0) as Arc<dyn Clock>,
        LogSink::new().sink(),
    )
    .expect("handler");
    let signer = identity_crypto::PrincipalId::from_genesis(genesis_of(dir.path()));
    let assignee = identity_crypto::PrincipalId::parse_canonical(&principal_string(dir.path()))
        .expect("canonical assignee");
    let signing_key = device_of(dir.path());
    let assignee_string = principal_string(dir.path());

    for server_id_value in [serde_json::Value::Null, serde_json::json!(SERVER)] {
        let request = serde_json::json!({
            "op": "sign_assignment",
            "server_id": server_id_value,
            "action_id": "action-1",
            "name": "The action",
            "description": "some description",
            "assignee": assignee_string,
            "signed_at_unix_seconds": T0 + 10,
        });
        let reply: serde_json::Value =
            serde_json::from_str(&handler.handle_line(request.to_string().as_bytes()))
                .expect("json reply");
        assert_eq!(reply["ok"], serde_json::Value::Bool(true));
        assert_eq!(
            reply["public_key"],
            serde_json::Value::String(signing_key.to_hex())
        );
        let signature = decode_b64(reply["signature_b64"].as_str().expect("signature"));
        let server_id = if server_id_value.is_null() {
            SERVER
        } else {
            server_id_value.as_str().expect("server id string")
        };
        identity_crypto::verify_assignment(
            &assignment(
                server_id,
                &signer,
                &signing_key,
                "action-1",
                "The action",
                "some description",
                &assignee,
                T0 + 10,
            ),
            &signature,
        )
        .expect("the signature verifies");
    }
}

#[test]
fn the_op_refuses_malformed_requests_without_echo() {
    let dir = DeviceOnlyDir::new(T0, 3600);
    let socket = dir.path().join("test.sock");
    let config = config_for(dir.path(), &socket, Some(SERVER));
    let handler = identity_request_signer::standard_handler(
        config,
        TestClock::new(T0) as Arc<dyn Clock>,
        LogSink::new().sink(),
    )
    .expect("handler");

    let base = serde_json::json!({
        "op": "sign_assignment",
        "server_id": SERVER,
        "action_id": "ZZACTIONZZ",
        "name": "ZZNAMEZZ",
        "description": "d",
        "assignee": principal_string(dir.path()),
        "signed_at_unix_seconds": T0 + 10,
    });
    let mut malformed = Vec::new();
    let mut without_description = base.clone();
    without_description
        .as_object_mut()
        .unwrap()
        .remove("description");
    malformed.push(without_description);
    let mut string_time = base.clone();
    string_time["signed_at_unix_seconds"] = serde_json::json!("not-a-number");
    malformed.push(string_time);
    let mut numeric_server = base.clone();
    numeric_server["server_id"] = serde_json::json!(17);
    malformed.push(numeric_server);
    let mut bad_assignee = base.clone();
    bad_assignee["assignee"] = serde_json::json!("not-a-principal");
    malformed.push(bad_assignee);

    for request in &malformed {
        let reply = handler.handle_line(request.to_string().as_bytes());
        let reply: serde_json::Value = serde_json::from_str(&reply).expect("json reply");
        assert_eq!(reply["ok"], serde_json::Value::Bool(false));
        assert_eq!(
            reply["code"],
            serde_json::Value::String(String::from("identity.request_signer.bad_request"))
        );
        for value in ["ZZACTIONZZ", "ZZNAMEZZ", SERVER, "not-a-principal"] {
            assert!(
                !reply.to_string().contains(value),
                "the reply echoes {value}: {reply}"
            );
        }
    }
}

#[test]
fn signs_nothing_after_the_delegation_expired() {
    let dir = DeviceOnlyDir::new(T0, 3600);
    let clock = TestClock::new(T0);
    let signing = signing_with(dir.path(), clock.clone());
    clock.advance(3601);
    assert_coded(
        signing.sign_assignment(&params(
            Some(SERVER),
            "action-1",
            "The action",
            "d",
            &principal_string(dir.path()),
        )),
        "identity.request_signer.delegation_expired",
    );
}
