//! Test fixtures: real P-256 keys and real signatures. Nothing here builds
//! a verified type by hand; tests reach those only through the public
//! verify functions.
#![allow(
    dead_code,
    clippy::items_after_test_module,
    reason = "fixtures are shared across test builds, so some are unused in each; helpers follow their tests"
)]

use crate::jwk_duo::{GenerationService, SigningKeyPair};
use crate::keys;
use crate::transcripts::*;
use crate::{pb, PrincipalId, PublicKey};
use prost::Message;

pub const T0: i64 = 1_700_000_000;
pub const DAY: i64 = 86_400;
pub const DOC_TYPE: &str = "type.googleapis.com/test.v1.RegistryDocument";

pub fn pk(k: &PublicKey) -> Option<pb::PublicKey> {
    Some(pb::PublicKey::from(k))
}

pub fn enc_key() -> PublicKey {
    PublicKey::from(GenerationService::generate_key_duo().encryption_key_pair())
}

pub struct TestKey(SigningKeyPair);

impl TestKey {
    #[allow(
        clippy::new_without_default,
        reason = "a test fixture constructor; a Default impl would add API nobody needs"
    )]
    pub fn new() -> Self {
        Self(SigningKeyPair::generate())
    }

    pub fn public(&self) -> PublicKey {
        PublicKey::from(&self.0)
    }

    pub fn key_pair(&self) -> &SigningKeyPair {
        &self.0
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.0.sign_bytes(msg).unwrap().to_vec()
    }
}

/// A self-rooted principal: `roots[0]` is the genesis key, the last is current.
pub struct Principal {
    roots: Vec<TestKey>,
    root_enc: PublicKey,
    pub rotations: Vec<pb::RootRotation>,
}

impl Principal {
    #[allow(
        clippy::new_without_default,
        reason = "a test fixture constructor; a Default impl would add API nobody needs"
    )]
    pub fn new() -> Self {
        Self {
            roots: vec![TestKey::new()],
            root_enc: enc_key(),
            rotations: vec![],
        }
    }

    pub fn genesis(&self) -> PublicKey {
        self.roots[0].public()
    }

    pub fn id(&self) -> PrincipalId {
        PrincipalId::from_genesis(self.genesis())
    }

    pub fn root(&self) -> &TestKey {
        self.roots.last().unwrap()
    }

    pub fn root_at(&self, i: usize) -> &TestKey {
        &self.roots[i]
    }

    pub fn rotate(&mut self, at: i64) {
        let new = TestKey::new();
        let mut rotation = pb::RootRotation {
            principal_genesis: pk(&self.genesis()),
            old_root: pk(&self.root().public()),
            new_root: pk(&new.public()),
            issued_at_unix_seconds: at,
            signature: vec![],
        };
        rotation.signature = self
            .root()
            .sign(&root_rotation_transcript(&rotation).unwrap());
        self.rotations.push(rotation);
        self.roots.push(new);
    }

    pub fn current_root(&self) -> pb::PublicKeyDuo {
        pb::PublicKeyDuo {
            signing: pk(&self.root().public()),
            encryption: pk(&self.root_enc),
        }
    }

    /// Signs `delegation` with the current root. Uncapped, like the real
    /// `keys::sign_key_delegation` it calls.
    pub fn sign_delegation(&self, delegation: &mut pb::KeyDelegation) {
        keys::sign_key_delegation(self.root(), delegation).unwrap();
    }

    /// A DEVICE delegation of a fresh duo, signed by the current root. Uncapped
    /// (the `i64::MAX` fixtures need that); the capped path is `keys::delegate_device`.
    pub fn delegate_device(&self, issued_at: i64, not_after: i64) -> (TestKey, pb::KeyDelegation) {
        let device = TestKey::new();
        let mut delegation = keys::device_delegation(
            &self.id(),
            &self.root().public(),
            &device.public(),
            &enc_key(),
            issued_at,
            not_after,
        );
        self.sign_delegation(&mut delegation);
        (device, delegation)
    }

    /// An APPROVAL delegation of a fresh key, signed by the current root. It is
    /// the device builder with the purpose changed and no encryption half.
    pub fn delegate_approval(
        &self,
        issued_at: i64,
        not_after: i64,
    ) -> (TestKey, pb::KeyDelegation) {
        let key = TestKey::new();
        let mut delegation = keys::device_delegation(
            &self.id(),
            &self.root().public(),
            &key.public(),
            &enc_key(),
            issued_at,
            not_after,
        );
        delegation.purpose = pb::KeyPurpose::Approval as i32;
        delegation.delegated_encryption = None;
        self.sign_delegation(&mut delegation);
        (key, delegation)
    }

    /// A revocation of `revoked` signed by the current root.
    pub fn revoke(&self, revoked: &PublicKey, at: i64) -> pb::KeyRevocation {
        let mut revocation = pb::KeyRevocation {
            principal_genesis: pk(&self.genesis()),
            revoked: pk(revoked),
            revoked_by: pk(&self.root().public()),
            revoked_at_unix_seconds: at,
            signature: vec![],
        };
        revocation.signature = self
            .root()
            .sign(&key_revocation_transcript(&revocation).unwrap());
        revocation
    }
}

/// A registry entry for a self-rooted principal, carrying its rotations.
pub fn entry(p: &Principal, kind: pb::PrincipalKind) -> pb::RegistryEntry {
    pb::RegistryEntry {
        principal_id: p.id().to_string(),
        kind: kind as i32,
        current_root: Some(p.current_root()),
        rotations: p.rotations.clone(),
        ..Default::default()
    }
}

pub fn carrier_body(reg: &pb::PrincipalRegistry) -> Vec<u8> {
    pb::RegistryCarrier {
        registry: Some(reg.clone()),
    }
    .encode_to_vec()
}

/// A document signed by `authority`'s current root, carrying its rotations.
pub fn sign_test_document(
    authority: &Principal,
    version: u64,
    body: Vec<u8>,
) -> pb::SignedDocument {
    let chain = AuthorityChain::from_rotations(authority.genesis(), &authority.rotations)
        .expect("fixture rotations are valid");
    let draft = DocumentDraft {
        document_type: DOC_TYPE,
        version,
        issued_at: T0,
        expires_at: T0 + 90 * DAY,
        body: &body,
    };
    crate::sign_document(authority.root(), &chain, draft).expect("fixture signing succeeds")
}

pub fn resign_document(authority: &Principal, document: &mut pb::SignedDocument) {
    document.signature = authority
        .root()
        .sign(&signed_document_transcript(document).unwrap());
}

/// A session cert under `device` for `principal`, signed by `device`.
pub fn session_cert(
    device: &TestKey,
    principal: &PublicKey,
    host: Option<&PublicKey>,
    subject: Option<&str>,
    not_before: i64,
    not_after: i64,
) -> (TestKey, pb::DelegationCert) {
    let session = TestKey::new();
    let mut cert = pb::DelegationCert {
        not_before_unix_seconds: not_before,
        not_after_unix_seconds: not_after,
        signature: vec![],
        principal_genesis: pk(principal),
        mode: u32::from(host.is_some()),
        device: pk(&device.public()),
        session: pk(&session.public()),
        host_genesis: host.and_then(pk),
        subject: subject.map(str::to_string),
    };
    sign_cert(device, &mut cert);
    (session, cert)
}

pub fn sign_cert(device: &TestKey, cert: &mut pb::DelegationCert) {
    cert.signature = device.sign(&session_delegation_transcript(cert).unwrap());
}

use crate::{verify_signed_document, AuthorityChain, DocumentDraft, Resolver, Result};

/// The standard registry: the authority (owner) with a laptop binding
/// (device + presence key, hosted on `daemon`), the daemon, and a
/// host-vouched agent allowed on the daemon.
pub struct Fleet {
    pub owner: Principal,
    pub laptop: TestKey,
    pub laptop_deleg: pb::KeyDelegation,
    pub presence: TestKey,
    pub presence_deleg: pb::KeyDelegation,
    pub daemon: Principal,
    pub agent: TestKey,
    pub allow_peer_revocation: bool,
    pub owner_revocations: Vec<pb::KeyRevocation>,
    pub daemon_revocations: Vec<pb::KeyRevocation>,
    pub extra: Vec<pb::RegistryEntry>,
    pub daemon_grant: bool,
}

impl Fleet {
    #[allow(
        clippy::new_without_default,
        reason = "a test fixture constructor; a Default impl would add API nobody needs"
    )]
    pub fn new() -> Self {
        let owner = Principal::new();
        let (laptop, laptop_deleg) = owner.delegate_device(T0, i64::MAX);
        let (presence, presence_deleg) = owner.delegate_approval(T0, i64::MAX);
        Self {
            owner,
            laptop,
            laptop_deleg,
            presence,
            presence_deleg,
            daemon: Principal::new(),
            agent: TestKey::new(),
            allow_peer_revocation: true,
            owner_revocations: vec![],
            daemon_revocations: vec![],
            extra: vec![],
            daemon_grant: false,
        }
    }

    pub fn agent_id(&self) -> PrincipalId {
        PrincipalId::from_genesis(self.agent.public())
    }

    pub fn registry(&self) -> pb::PrincipalRegistry {
        let mut owner = entry(&self.owner, pb::PrincipalKind::Human);
        owner.rotations.clear();
        owner.revocations = self.owner_revocations.clone();
        owner.devices = vec![pb::DeviceBinding {
            device: Some(self.laptop_deleg.clone()),
            approval: Some(self.presence_deleg.clone()),
            host_daemon_id: Some(self.daemon.id().to_string()),
            name: None,
        }];
        let mut daemon = entry(&self.daemon, pb::PrincipalKind::Daemon);
        daemon.revocations = self.daemon_revocations.clone();
        daemon.hosts_held_agents = self.daemon_grant;
        let agent = pb::RegistryEntry {
            principal_id: self.agent_id().to_string(),
            kind: pb::PrincipalKind::Agent as i32,
            allowed_hosts: vec![self.daemon.id().to_string()],
            ..Default::default()
        };
        let mut entries = vec![owner, daemon, agent];
        entries.extend(self.extra.clone());
        pb::PrincipalRegistry {
            entries,
            allow_peer_revocation: self.allow_peer_revocation,
        }
    }

    pub fn document(&self, version: u64) -> pb::SignedDocument {
        sign_test_document(&self.owner, version, carrier_body(&self.registry()))
    }

    pub fn try_resolver(&self) -> Result<Resolver> {
        resolver_for(&self.owner, self.registry())
    }

    pub fn resolver(&self) -> Resolver {
        self.try_resolver().unwrap()
    }
}

/// Signs `reg` as `authority`'s version 1 and builds a resolver from it.
pub fn resolver_for(authority: &Principal, reg: pb::PrincipalRegistry) -> Result<Resolver> {
    let doc = sign_test_document(authority, 1, carrier_body(&reg));
    let verified = verify_signed_document(
        &doc,
        DOC_TYPE,
        &AuthorityChain::genesis(authority.genesis()),
    )?;
    Resolver::from_document(&verified, DOC_TYPE)
}

/// Asserts `r` failed with `InvalidRegistry` for `field`.
#[track_caller]
pub fn invalid(r: Result<Resolver>, field: &str) {
    match r {
        Err(crate::Error::InvalidRegistry { field: got, .. }) => assert_eq!(got, field),
        other => panic!("expected InvalidRegistry({field}), got {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify_p256;

    #[test]
    fn fixtures_sign_for_real() {
        let mut principal = Principal::new();
        principal.rotate(T0);
        let (_, delegation) = principal.delegate_device(T0, T0 + DAY);
        assert!(verify_p256(
            &principal.root().public(),
            &key_delegation_transcript(&delegation).unwrap(),
            &delegation.signature
        )
        .is_ok());
        let document = sign_test_document(&principal, 1, vec![1]);
        assert!(verify_p256(
            &principal.root().public(),
            &signed_document_transcript(&document).unwrap(),
            &document.signature
        )
        .is_ok());
        assert_eq!(document.signer_rotations.len(), 1);
    }
}

use crate::{AcceptedAt, When};

pub const LIVE: When = When::Live { now: T0 + 60 };

pub fn accepted(at: i64) -> When {
    When::Accepted(AcceptedAt::from_receiver_record(at))
}

/// The owner's laptop session: self-rooted, mode 0.
pub fn owner_chain(f: &Fleet, nb: i64, na: i64) -> (TestKey, pb::SignerChain) {
    let (session, cert) = session_cert(&f.laptop, &f.owner.genesis(), None, None, nb, na);
    let chain = pb::signer_chain::Chain::SelfRooted(pb::SelfRooted {
        device: Some(f.laptop_deleg.clone()),
        session: Some(cert),
    });
    (session, pb::SignerChain { chain: Some(chain) })
}

/// A daemon's own session under a fresh device delegation.
pub fn daemon_chain(
    d: &Principal,
    issued_at: i64,
    not_after: i64,
    nb: i64,
    na: i64,
) -> (TestKey, pb::SignerChain) {
    let (dev, deleg) = d.delegate_device(issued_at, not_after);
    let (session, cert) = session_cert(&dev, &d.genesis(), None, None, nb, na);
    let chain = pb::signer_chain::Chain::SelfRooted(pb::SelfRooted {
        device: Some(deleg),
        session: Some(cert),
    });
    (session, pb::SignerChain { chain: Some(chain) })
}

/// An agent session vouched by the fleet's daemon (30-day device delegation).
pub fn agent_chain(f: &Fleet, subject: &str, nb: i64, na: i64) -> (TestKey, pb::SignerChain) {
    let (dev, deleg) = f.daemon.delegate_device(T0, T0 + 30 * DAY);
    let (session, cert) = session_cert(
        &dev,
        &f.agent.public(),
        Some(&f.daemon.genesis()),
        Some(subject),
        nb,
        na,
    );
    let chain = pb::signer_chain::Chain::HostVouched(pb::HostVouched {
        host_device: Some(deleg),
        session: Some(cert),
    });
    (session, pb::SignerChain { chain: Some(chain) })
}

/// A daemon-hosted agent session: fresh 30-day device delegations for both
/// principals, carrying `agent.rotations`, co-signed by the agent device.
pub fn hosted_chain(
    daemon: &Principal,
    agent: &Principal,
    subject: &str,
    nb: i64,
    na: i64,
) -> (TestKey, pb::SignerChain) {
    let (host_dev, host_deleg) = daemon.delegate_device(T0, T0 + 30 * DAY);
    let (agent_dev, agent_deleg) = agent.delegate_device(T0, T0 + 30 * DAY);
    let (session, cert) = session_cert(
        &host_dev,
        &agent.genesis(),
        Some(&daemon.genesis()),
        Some(subject),
        nb,
        na,
    );
    let chain = pb::signer_chain::Chain::DaemonHosted(pb::DaemonHosted {
        host_device: Some(host_deleg),
        agent_device: Some(agent_deleg),
        agent_signature: agent_dev.sign(&hosted_session_transcript(&cert).unwrap()),
        session: Some(cert),
        agent_rotations: agent.rotations.clone(),
    });
    (session, pb::SignerChain { chain: Some(chain) })
}

pub fn signed_message(
    session: &TestKey,
    chain: pb::SignerChain,
    audience: &str,
    issued_at: i64,
) -> pb::SignedMessage {
    let mut m = pb::SignedMessage {
        signer: Some(chain),
        audience: audience.into(),
        nonce: vec![7; 16],
        issued_at_unix_seconds: issued_at,
        in_reply_to_nonce: None,
        body_type: "type.googleapis.com/test.v1.Body".into(),
        body: vec![1, 2],
        signature: vec![],
    };
    m.signature = session.sign(&signed_message_transcript(&m, MessageBody::Carried).unwrap());
    m
}

/// The daemon's subject prefix: `<short id>/`.
pub fn subject_on(d: &Principal, local: &str) -> String {
    format!("{}/{local}", d.id().short_id())
}

pub fn approval(
    signer: &TestKey,
    principal: &PublicKey,
    device: &PublicKey,
    audience: &str,
    request_id: &str,
    digest: [u8; 32],
    issued_at: i64,
) -> pb::Approval {
    let mut approval = pb::Approval {
        principal_genesis: pk(principal),
        approval_key: pk(&signer.public()),
        device: pk(device),
        audience: audience.into(),
        request_id: request_id.into(),
        request_digest: digest.to_vec(),
        accept: true,
        issued_at_unix_seconds: issued_at,
        signature: vec![],
    };
    approval.signature = signer.sign(&approval_transcript(&approval).unwrap());
    approval
}

/// A peer revocation by the fleet owner's presence key against `r`'s document.
pub fn peer_revocation(
    f: &Fleet,
    r: &Resolver,
    target: &PublicKey,
    revoked: Option<&PublicKey>,
    issued_at: i64,
) -> pb::PeerRevocation {
    let mut revocation = pb::PeerRevocation {
        revoker_genesis: pk(&f.owner.genesis()),
        approval_key: pk(&f.presence.public()),
        target_genesis: pk(target),
        revoked: revoked.and_then(pk),
        issued_at_unix_seconds: issued_at,
        signature: vec![],
        document_id: r.document_id().to_vec(),
    };
    revocation.signature = f
        .presence
        .sign(&peer_revocation_transcript(&revocation).unwrap());
    revocation
}

impl crate::Signer for TestKey {
    fn public_key(&self) -> PublicKey {
        self.public()
    }

    fn sign(&self, message: &[u8]) -> std::result::Result<crate::Signature, crate::SignerError> {
        crate::Signer::sign(&self.0, message)
    }
}
