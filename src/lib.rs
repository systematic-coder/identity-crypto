//! P-256 key types, principal ids, canonical transcripts, the principal
//! registry and verification for a signed-identity design.
//! Pure: no I/O, no key storage; the only clock read is `now_unix`/`now_timestamp` in `clock.rs`. Every primitive comes from
//! `rust_jwk_duo` (re-exported as [`jwk_duo`]); this crate owns byte layouts,
//! validation and verification.
//!
//! Verified types have no public constructor, so code that needs one
//! cannot skip the check that produces it:
//!
//! ```compile_fail,E0451
//! fn forge(r: identity_crypto::Resolver) -> identity_crypto::Resolver { identity_crypto::Resolver { ..r } }
//! ```
//! ```compile_fail,E0451
//! fn forge(d: identity_crypto::VerifiedDocument) -> identity_crypto::VerifiedDocument { identity_crypto::VerifiedDocument { ..d } }
//! ```
//! ```compile_fail,E0451
//! fn forge(c: identity_crypto::VerifiedChain) -> identity_crypto::VerifiedChain { identity_crypto::VerifiedChain { ..c } }
//! ```
//! ```compile_fail,E0451
//! fn forge(p: identity_crypto::VerifiedPeerRevocation) -> identity_crypto::VerifiedPeerRevocation { identity_crypto::VerifiedPeerRevocation { ..p } }
//! ```
//! ```compile_fail,E0451
//! fn forge(a: identity_crypto::VerifiedApproval) -> identity_crypto::VerifiedApproval { identity_crypto::VerifiedApproval { ..a } }
//! ```
//! ```compile_fail,E0451
//! fn forge(e: identity_crypto::VerifiedEntry) -> identity_crypto::VerifiedEntry { identity_crypto::VerifiedEntry { ..e } }
//! ```

mod accepted;
mod authority;
mod clock;
mod document;
mod error;
mod keys;
mod principal;
mod public_key;
mod registry;
mod resolver;
mod session;
mod signature;
mod signer;
pub mod transcripts;
mod verify;
mod wkt;

/// Test fixtures with real keys and signatures. Compiled for this crate's
/// tests, or for consumers that enable the `testkit` feature in their
/// `[dev-dependencies]`. Never enable it in a normal dependency.
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

pub use accepted::AcceptedChains;
pub use authority::{verify_signed_document, AuthorityChain, VerifiedDocument};
pub use clock::{now_timestamp, now_unix};
pub use document::{check_document_time, document_id, sign_document, DocumentDraft};
pub use error::{Error, Result};
pub use keys::{
    assignment_signature, challenge_proof, delegate_device, device_delegation, encryption_public,
    principal_id, rename_proof, renewal_due, revocation, rotation, sign_key_delegation,
    signing_public, verify_assignment,
};
pub use principal::{PrincipalId, ShortId};
pub use public_key::{PublicKey, PublicKeyDuo};
pub use registry::{check_name, AllowedHost, PrincipalKind, VerifiedBinding, VerifiedEntry};
pub use resolver::{Resolver, VerifiedPeerRevocation};
pub use rust_jwk_duo as jwk_duo;
pub use session::{
    mint_hosted_session, mint_session, HostedAgent, HostedSessionCredential, HostingDaemon,
    SessionCredential,
};
pub use signature::{verify_p256, VerifiedSignature};
pub use signer::{verify_signature, Signature, Signer, SignerError};
pub use transcripts::{message_nonce, ActionAssignmentInput, MessageBody};
pub use verify::{
    verify_approval, verify_carried_message, verify_chain, verify_peer_revocation,
    verify_root_device_delegation, verify_signed_message, verify_signed_message_trusted_devices,
    AcceptedAt, AuthorDevices, CarriedMessage, Host, VerifiedApproval, VerifiedChain,
    VerifiedMessage, VerifiedTrustedMessage, When, DEFAULT_DELEGATION_SECONDS,
    DEFAULT_RENEW_MARGIN_SECONDS, MAX_DELEGATION_SECONDS, MAX_SESSION_SECONDS, SKEW_SECONDS,
};
pub use wkt::Timestamp;

/// The absolute path to this crate's `proto/` directory, resolved at this
/// crate's compile time so it is right for path and git dependencies alike.
/// A consumer importing `identitycrypto/v1/identity.proto` lists this crate
/// under `[build-dependencies]` and passes this to `compile_protos`.
pub fn proto_include_dir() -> &'static str {
    concat!(env!("CARGO_MANIFEST_DIR"), "/proto")
}

/// Generated from `proto/identitycrypto/v1/identity.proto`. Private: the
/// only public path to these types is [`pb`].
#[allow(clippy::useless_borrows_in_formatting, clippy::large_enum_variant)] // generated code
mod proto {
    pub mod identitycrypto {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/identitycrypto.v1.rs"));
            include!(concat!(env!("OUT_DIR"), "/identitycrypto.v1.serde.rs"));
        }
    }
}

/// The wire types. `PublicKey` at the crate root is the validated Rust type;
/// `pb::PublicKey` is the proto.
pub use proto::identitycrypto::v1 as pb;

#[cfg(test)]
mod proto_tests {
    use super::*;
    use prost::Message;

    fn key(b: u8) -> pb::PublicKey {
        pb::PublicKey {
            scheme: pb::KeyScheme::EcdsaP256 as i32,
            key: vec![b; 65],
        }
    }

    #[test]
    fn enum_discriminants_are_pinned() {
        assert_eq!(pb::KeyScheme::Unspecified as i32, 0);
        assert!(
            pb::KeyScheme::try_from(1).is_err() && pb::KeyScheme::try_from(2).is_err(),
            "1 and 2 are reserved"
        );
        assert_eq!(pb::KeyScheme::EcdsaP256 as i32, 3);
        assert_eq!(pb::KeyPurpose::Unspecified as i32, 0);
        assert_eq!(pb::KeyPurpose::Root as i32, 1);
        assert_eq!(pb::KeyPurpose::Device as i32, 2);
        assert_eq!(pb::KeyPurpose::Approval as i32, 3);
        assert_eq!(pb::KeyPurpose::Encryption as i32, 4);
        assert_eq!(pb::PrincipalKind::Unspecified as i32, 0);
        assert_eq!(pb::PrincipalKind::Human as i32, 1);
        assert_eq!(pb::PrincipalKind::Agent as i32, 2);
        assert_eq!(pb::PrincipalKind::Daemon as i32, 3);
        assert_eq!(pb::PrincipalKind::Service as i32, 4);
    }

    fn round_trip<M: Message + Default + PartialEq + std::fmt::Debug>(m: M) {
        let back = M::decode(m.encode_to_vec().as_slice()).unwrap();
        assert_eq!(back, m);
    }

    fn cert() -> pb::DelegationCert {
        pb::DelegationCert {
            not_before_unix_seconds: 1,
            not_after_unix_seconds: 2,
            signature: vec![9; 64],
            principal_genesis: Some(key(1)),
            mode: 1,
            device: Some(key(2)),
            session: Some(key(3)),
            host_genesis: Some(key(4)),
            subject: Some("3b6a27bcceb6a42d/i5".into()),
        }
    }

    fn delegation() -> pb::KeyDelegation {
        pb::KeyDelegation {
            principal_genesis: Some(key(1)),
            signing_root: Some(key(1)),
            purpose: pb::KeyPurpose::Device as i32,
            delegated: Some(key(2)),
            delegated_encryption: Some(key(3)),
            issued_at_unix_seconds: 5,
            not_after_unix_seconds: 6,
            signature: vec![7; 64],
        }
    }

    #[test]
    fn every_message_round_trips_through_protobuf() {
        round_trip(key(1));
        round_trip(cert());
        round_trip(pb::PublicKeyDuo {
            signing: Some(key(1)),
            encryption: Some(key(2)),
        });
        round_trip(delegation());
        round_trip(pb::RootRotation {
            principal_genesis: Some(key(1)),
            old_root: Some(key(1)),
            new_root: Some(key(2)),
            issued_at_unix_seconds: 3,
            signature: vec![1; 64],
        });
        round_trip(pb::KeyRevocation {
            principal_genesis: Some(key(1)),
            revoked: Some(key(2)),
            revoked_by: Some(key(1)),
            revoked_at_unix_seconds: 3,
            signature: vec![1; 64],
        });
        round_trip(pb::SignedMessage {
            signer: Some(pb::SignerChain {
                chain: Some(pb::signer_chain::Chain::SelfRooted(pb::SelfRooted {
                    device: Some(delegation()),
                    session: Some(cert()),
                })),
            }),
            audience: "structmux:3b6a27bcceb6a42d".into(),
            nonce: vec![1; 16],
            issued_at_unix_seconds: 4,
            in_reply_to_nonce: Some(vec![2; 16]),
            body_type: "type.googleapis.com/x.Y".into(),
            body: vec![1, 2, 3],
            signature: vec![3; 64],
        });
        round_trip(pb::SignerChain {
            chain: Some(pb::signer_chain::Chain::HostVouched(pb::HostVouched {
                host_device: Some(delegation()),
                session: Some(cert()),
            })),
        });
        round_trip(pb::SignedDocument {
            signer_genesis: Some(key(1)),
            signing: Some(key(1)),
            document_type: "t".into(),
            version: u64::MAX,
            issued_at_unix_seconds: 1,
            expires_at_unix_seconds: 7,
            body: vec![1],
            signature: vec![2; 64],
            signer_rotations: vec![],
        });
        round_trip(pb::Approval {
            principal_genesis: Some(key(1)),
            approval_key: Some(key(2)),
            device: Some(key(3)),
            audience: "a".into(),
            request_id: "r1".into(),
            request_digest: vec![0; 32],
            accept: true,
            issued_at_unix_seconds: 1,
            signature: vec![1; 64],
        });
        round_trip(pb::PeerRevocation {
            revoker_genesis: Some(key(1)),
            approval_key: Some(key(2)),
            target_genesis: Some(key(3)),
            revoked: None,
            issued_at_unix_seconds: 1,
            signature: vec![1; 64],
            document_id: vec![5; 32],
        });
        let entry = pb::RegistryEntry {
            principal_id: "p256:04".into(),
            kind: pb::PrincipalKind::Service as i32,
            name: Some("laptop".into()),
            frozen: true,
            current_root: Some(pb::PublicKeyDuo {
                signing: Some(key(1)),
                encryption: Some(key(2)),
            }),
            rotations: vec![],
            revocations: vec![],
            devices: vec![pb::DeviceBinding {
                device: Some(delegation()),
                approval: Some(delegation()),
                host_daemon_id: Some("p256:05".into()),
                name: None,
            }],
            allowed_hosts: vec!["*".into()],
            hosts_held_agents: true,
        };
        round_trip(pb::RegistryCarrier {
            registry: Some(pb::PrincipalRegistry {
                entries: vec![entry],
                allow_peer_revocation: true,
            }),
        });
        round_trip(pb::AcceptedChains {
            principals: vec![pb::AcceptedPrincipal {
                principal_id: "p256:04".into(),
                kind: 4,
                rotations: vec![],
            }],
        });
        let target = |r: bool| pb::Target {
            target: Some(if r {
                pb::target::Target::RoomId("design".into())
            } else {
                pb::target::Target::RecipientId("p256:04".into())
            }),
        };
        let message = pb::Message {
            message_id: "m-1".into(),
            to: vec![target(true), target(false)],
            reply_to: Some("m-0".into()),
            references: vec!["m-0".into()],
            mentions: vec!["p256:04".into()],
            authored_at: Some(Timestamp {
                seconds: 1,
                nanos: 2,
            }),
            body: "hi".into(),
            reply: pb::ReplyExpected::Needed as i32,
        };
        round_trip(message);
        let hosted = pb::DaemonHosted {
            host_device: Some(delegation()),
            agent_device: Some(delegation()),
            session: Some(cert()),
            agent_signature: vec![4; 64],
            agent_rotations: vec![],
        };
        round_trip(pb::SignerChain {
            chain: Some(pb::signer_chain::Chain::DaemonHosted(hosted)),
        });
        round_trip(pb::Delivery {
            delivery_id: "d-1".into(),
            recipient_id: "p256:04".into(),
            recipient_devices: vec![key(5)],
            sequence: u64::MAX,
            attested_at: Some(Timestamp {
                seconds: 1,
                nanos: 2,
            }),
            messages: vec![pb::SignedMessage::default()],
            via: vec![pb::Targets {
                targets: vec![target(true)],
            }],
            signer_device: Some(delegation()),
            signature: vec![1; 64],
            names: vec![pb::PrincipalName {
                principal_id: "p256:04".into(),
                name: "alice".into(),
            }],
        });
    }

    #[test]
    fn pbjson_round_trips_public_key_and_delegation_cert() {
        let k = key(1);
        let json = serde_json::to_string(&k).unwrap();
        assert_eq!(serde_json::from_str::<pb::PublicKey>(&json).unwrap(), k);
        let c = cert();
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(
            serde_json::from_str::<pb::DelegationCert>(&json).unwrap(),
            c
        );
    }

    #[test]
    fn a_message_keeps_whether_a_reply_is_needed() {
        let message = pb::Message {
            reply: pb::ReplyExpected::NotNeeded as i32,
            ..Default::default()
        };
        let read = pb::Message::decode(message.encode_to_vec().as_slice()).unwrap();
        assert_eq!(read.reply(), pb::ReplyExpected::NotNeeded);
        // An encoding without field 8 (only body = "hi") reads as unspecified.
        let old = pb::Message::decode(&[0x3a, 0x02, b'h', b'i'][..]).unwrap();
        assert_eq!(old.reply(), pb::ReplyExpected::Unspecified);
    }

    #[test]
    fn proto_include_dir_points_at_the_real_proto_file() {
        let path =
            std::path::Path::new(proto_include_dir()).join("identitycrypto/v1/identity.proto");
        assert!(path.exists(), "{} should exist", path.display());
    }
}
