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
