# Changelog

## Unreleased

- identity-crypto 0.16.0 (wire addition): `DeviceBinding` gains `optional string name = 5`, a remote's name (field 3 stays reserved). Computers keep `RegistryEntry.name`. New `check_name` is the one rule editors use for names: not empty, not 16 hex characters, at most 64 bytes, printable ASCII, no leading or trailing space. Verification checks remote names with it and keeps the old computer-name rules (not empty, not 16 hex, unique among live entries), so existing lists still verify. Names are unique across live computers and live remotes, exact and case-sensitive. New reads on `Resolver`: `computer_name(computer, at)` and `remote_name(device, at)`, which return `None` for frozen or revoked entries and keys. `VerifiedBinding::stored_name()` is for editors only.
  - Older verifiers ignore field 5 and do not see remote names.
  - Older editors silently DROP remote names when they rewrite a list. Every daemon and editor must update before the first remote is named.
  - Consumers: show names only through `computer_name` and `remote_name`, never `stored_name`. Rust code that writes a `pb::DeviceBinding` literal must set `name` (`name: None` for no name). Re-pin the signed list.

- identity-crypto 0.15.0 (wire addition): `Message` gains `ReplyExpected reply = 8` (needed / not needed). A message without it decodes as unspecified, which readers treat as needed. Rust code that writes a `pb::Message` literal must set the field. Consumers move all identity-crypto crates to this one sha.

- identity-request-auth 0.3.1: a server-streaming call carries `grpc::SessionEnded` in its request extensions. It is set when the layer ends the stream because the caller's session expired, before the closing trailers go out, so a handler can tell that ending from a caller that left. Additive.

- identity-crypto 0.14.0, identity-request-auth 0.3.0, identity-request-signer 0.5.0 (wire change, approved by gp 2026-12-19): signed requests are no longer capped by the HTTP header limit. A request's whole `SignedMessage`, body included, used to travel in the `x-request-bin` header, so a body near 16 KiB failed with HTTP 431 (`header_list_way_too_large`).
  - New transcript `identitycrypto.signed-message.v2`: as v1, with `len(body)` replaced by `sha256(body)` (32 raw bytes, no length). `signed-message.v1` is gone: v1 signatures no longer verify, and there is no dual-read. Every signer and verifier moves together. `delivery.v2` keeps its tag; its entries now embed v2 transcripts, which carry their own tag.
  - New `MessageBody { Carried, Detached(&[u8]) }`, the one rule for which bytes are the body: `Carried` is the message's own `body` field (message-attestation, `Delivery`); `Detached(b)` is a body travelling beside the message (a request frame), and the message's `body` must then be empty (`InvalidField { field: "body" }`). `signed_message_transcript(m, body)`, `verify_signed_message(msg, body, ..)` and `verify_signed_message_trusted_devices(msg, body, ..)` take it; `verify_carried_message` always uses `Carried`. `body()` of the verified result is the hashed bytes in both forms. Signing (`SessionCredential::sign_message`, `HostedSessionCredential::sign_message`) is unchanged and returns a carried message.
  - `Carried(B)` and `Detached(B)` give the same transcript, as the body did in v1: a carried message could be presented as a request only if its audience and body type are a method's, and the nonce cache still applies.
  - identity-request-auth: `seal_request` returns the header form (empty `body`). The server hashes the bytes inside the gRPC frame (prefix stripped, before any decode). `SignerVerifier::verify(msg, received_body, audience, when)` gains the received body. `precheck_request` refuses a header that carries a body with the new `AuthError::BodyInHeader` (`identity.request_auth.body_in_header`), before the device lookup. The body-equality check is gone and `AuthError::BodyMismatch` (`identity.request_auth.body_mismatch`) is deleted: a changed body now fails the signature, `Verify(BadSignature)` (`identity.request_auth.verify`).
  - identity-request-signer: `sign_request`'s `header_b64` decodes to a message with an empty `body`; send the body as the request itself.
  - Consumers: re-pin all of identity-crypto, identity-request-auth and identity-request-signer at once; pass a `MessageBody` to the verify functions (`Carried` where the body is in the message); expect `identity.request_auth.verify` where `body_mismatch` was expected; regenerate any independent transcript vectors (signed-message.v2 and the delivery entries that embed it).

- identity-request-signer 0.4.0: the op `sign_assignment` signs an Action's
  assignment with the device key. `sign_request` is unchanged.

- identity-crypto 0.13.0: the action-assignment.v1 transcript,
  `assignment_signature` and `verify_assignment`. Nothing existing changes.

- identity-request-signer 0.3.0: `Config.socket` is `Option<PathBuf>`. A config without `socket` is valid; an empty one is still refused; `Server::bind` refuses a config without one with `config_invalid` ("serve mode needs a socket"). Old configs keep working.

- identity-request-signer: new public `Handler` (one request line in, one reply line out) built by `open`, `open_as`, `standard_handler` or `handler_from_file`; `error_json` is public; `Server::from_handler`. `Server::new`/`new_as` are unchanged.

- identity-keyfile 0.13.0, identity-request-signer 0.2.0 (identity-crypto, identity-request-auth unchanged): the libraries no longer have opinions about OS users and key storage. By default they accept a key directory or file owned by another user, with group or other access (0755, 0644), or reached through a symlink, and the signer starts as root. Each of these checks is now a flag in `KeyStoragePolicy`, all off by default. To keep the 0.12 behaviour, pass `KeyStoragePolicy::all()`.

  Still refused under every policy: files over the size caps, a non-regular file where a file belongs, a non-directory where a directory belongs, creating a lock file through a symlink, writing over a symlinked key or public file (a write would replace the link; `NotAFile`), creating a new identity through a symlinked directory, and signing with the principal's root key. Files and directories the libraries create are still created private (0700 / 0600, the signer socket 0600).

  - `private_fs`: `check_private_dir`, `create_private_dir`, `read_private_file`, `check_private_file_handle`, `open_private_lock_file` and `read_regular_file` take `&KeyStoragePolicy` as their last argument. Pass `&KeyStoragePolicy::default()` for the new behaviour.
  - `IdentityLayout::with_storage_policy`, `MachineDir::with_storage_policy` and `DocumentLoader::storage_policy` set a policy; functions that take a bare path use the default. New `DeviceKeys::load_at(layout)`. `KeyStoragePolicy::refusal`, `EntryFacts` and `Refusal` are public (the signer uses the same decision).
  - New error `NotADir`. A symlinked or non-regular lock file is now `NotAFile` (was `InsecureFile`); an enrolment path that is not a directory is `DirMissing` (was `DirInsecure`); `create_or_load` refuses to create a new identity through a symlinked directory with `InvalidLayout`.
  - `KeysHome::devices` lists symlinked device directories (a dangling one is skipped).
  - Signer: optional `[storage_policy]` table in the config (`refuse_symlinks`, `refuse_group_or_other_access`, `refuse_other_owner`, `refuse_running_as_root`); absent means all off. `read_private_toml`, `prepare_socket_dir` and `DeviceState::load` take the policy. The config is opened non-blocking and must be a regular file.
  - Signer error texts changed. Socket directory: "the socket parent directory must exist, be a real directory, be owned by the running uid and be private (0700)" is replaced by "the socket parent directory is refused by the storage policy" (policy refusal), "the socket path has no parent", "the socket parent is not a directory", and "a file that is not a socket is at the socket path". Config file: new refusals "config must not be a symlink", "config file must be readable only by its owner" and "config file must be owned by the running user", each only when its flag is on; a config path swapped between the symlink check and the open is refused with "config file changed while it was being opened".
  - Consumers: add `&KeyStoragePolicy::default()` at each `private_fs` call, and delete or flip tests that expected a loose, foreign or symlinked path to be refused.

- identity-request-auth: `SignedClient::from_device_keys` is implemented (it now builds the signed channel itself, sharing one code path with `from_identity_dir`), and both reject an empty server id (`ChannelError::EmptyServerId`) — a `Fixed` empty id before connecting, an empty discovery result after discovery.

- identity-crypto 0.12.0, identity-keyfile 0.12.0, identity-request-auth 0.2.0 (unchanged API): device keys now last 90 days in general (decision of 2026-11-20). `DEFAULT_DELEGATION_SECONDS` is 90 days (7 776 000 s, was 30 days), `MAX_DELEGATION_SECONDS` is 91 days (7 862 400 s, was 31 days) and `DEFAULT_RENEW_MARGIN_SECONDS` is 21 days (1 814 400 s, was 7 days; the same 7/30 of the lifetime). **Every verifier must be on this version before anyone issues a delegation longer than 31 days:** older verifiers refuse such delegations (`device.not_after_unix_seconds` must be within 31 days after issued_at). Re-pin all consumers first, then raise TTLs.

- identity-request-auth: `SignedClient::principal()` returns the principal of the identity directory a client was built from (`from_identity_dir`); `None` for a client built from the plain `SignRequests` layer.
- identity-keyfile: new `identity-enrol` binary (`identity-enrol enrol --machine-dir D --key K --dir X`, library module `enrol_cli`), idempotent, coded errors, uses `EnrolmentIndex::enrol` only.
- identity-keyfile: `renew_if_due` confirmed to write `delegation.json` atomically under the identity lock; a concurrent-renewal test was added.

## identity-crypto 0.11.0, identity-keyfile 0.11.0, identity-request-auth 0.2.0

This release changes the three crates together and has no backward
compatibility: there are no shims, no re-exports at old paths and no
deprecated aliases. Re-pin all three crates to the same pushed commit.

Breaking changes, grouped by consumer:

### Every consumer

- Re-pin `identity-crypto`, `identity-keyfile` and `identity-request-auth` to
  the pushed SHA.
- `MAX_UNLISTED_DELEGATION_SECONDS` is now `MAX_DELEGATION_SECONDS`.
- Delete your own TTL, margin and `now_unix`/`unix_now` helpers. Use
  `DEFAULT_DELEGATION_SECONDS`, `DEFAULT_RENEW_MARGIN_SECONDS` and
  `identity_crypto::now_unix`. This applies to new delegations only.
- `delegate_device(root, id, &PublicKeyDuo::from(&device), ..)`: the device is a
  `PublicKeyDuo`.
- `rotation(old, id, &signing_public(&new_root), at)`.
- Signing failures are `Error::Signer(SignerError)`, not `InvalidKey`.
- Add `_ =>` arms when matching `KeyfileError`, `VerifyCheck`, `LookupError`
  and `AuthError`. These enums are `#[non_exhaustive]`.
- `impl Clock` requires `fn now(&self) -> Timestamp`. Calls become
  `clock.now().seconds`.
- `LookupError` lives at `identity_request_auth::LookupError`.
- `AuthError::SessionExpired` is class `Transient` (was `Logical`). Its code
  `identity.request_auth.session_expired`, its trailers and its gRPC status
  `UNAUTHENTICATED` are unchanged. A watch that follows with `op-listen` now
  reconnects after the client renews its certificate instead of ending.
- Testkit renames: `testkit::Signer` becomes `TestKey`;
  `testkit::sign_document` becomes `sign_test_document`; `FakeClock` gains
  `set_at`.
- A `0644`, symlinked or other-uid key file or identity directory is now
  refused. Survey mode and owner uid before upgrading.

### grorg

- `agent_keys.rs`:
  - The local `adopt_root` and `only_root_present` become
    `IdentityKeys::adopt_root(dir, now, ttl, refuse)`. It is called only behind
    the new `agent key ensure --adopt-root` flag; without the flag a root-only
    directory is `OrphanRoot`. `refuse` comes from `GRORG_OWNER_PRINCIPAL` when
    set. The real guard is server-side: `agent register` refuses a root equal to
    the owner.
  - `is_device_only` and `only_root_present` keep their semantics
    (`device_only_client.rs` pins "device-only dir never written").
  - `register-gp.sh` (`agent ensure --name gp` on the owner key) calls
    `IdentityKeys::adopt_owner_root(dir, now, ttl, &owner, &MachineDir::locate()?)`.
    A missing machine directory is an error with a clear message.
  - The local `is_device_only` becomes the library's.
- `DEFAULT_VALIDITY_SECONDS` becomes 30 days.
- `grorg-server/src/signing.rs` `AgentKeyDevices` maps rows to `KeyRecord` and
  returns `live_devices(&records, at)`. A retired agent gives an empty slice,
  hence `Unknown`.
- Drop `CloneableAuth` (use `RequestAuthLayer: Clone`), `CallerLayer` (use
  `caller_extension` and `caller()`) and `reject_auth` (use codes; keep
  `on_reject` only for grorg's own codes).
- `grorg-client` `SigningChannel` becomes `SignedChannel::from_identity_dir`,
  with `AudienceSource::Discover` (or `Fixed` when an audience is configured)
  and `endpoint_defaults`.
- `device_only_client.rs` `FakeClock` becomes `now()`.
- `grorg-ops` takes the constant rename.
- Its identity directory comes from
  `service_identity_dir(GRORG_IDENTITY_DIR, &machine, "grorg")`, and it is
  enrolled as `grorg`.
- The signed policy goes through `DocumentLoader`, with the tighten-only
  `structure` hook and a configurable state path.

### multimatrix

- `PolicyLoader` becomes `DocumentLoader<Grants>`:
  - decode is `PolicyDocument::decode` plus `Grants::from_document`;
  - a new state path setting;
  - `ISSUED_SKEW_SECONDS` is deleted (use `check_document_time`);
  - `current(now)` replaces the `grants()` expiry logic.
- `key_source.rs` gets `KeyRecord`, `live_devices` and the `LookupError` path.
- `BodySizeGuard` is deleted (use the layer's `max_body`; the refusal code is
  `identity.request_auth.body_too_large`).
- `multimatrix-client` `CONNECT_TIMEOUT` and `KEEPALIVE_*` become
  `endpoint_defaults`.
- `signer.rs` uses `DeviceCredentials::new(keys.device, ..)`.
- The device renew margin moves from 1 day to 7 days.
- The service key is read via `private_fs::read_private_file`.
- `mint_session(&duo, ..)` may pass the duo directly.
- Use `RecordDevices` and `StaticDevices` with `FakeClock`.
- The service principal is unchanged (its existing directory is enrolled).

### structmux

- The `write_private` copies in `structmux-identity`, `structmux-approval-key`,
  `client-flows` and `client-state` are deleted. Use
  `private_fs::write_private_atomic(path, bytes, 0o600)`. Read with
  `read_private_file`, which zeroizes.
- The owner tool reads with `read_duo_file`.
- `ROOT_FILE` and `check_private_dir` are used as the library's.
- Document primitives: `sign_document`, `document_id`, `check_document_time`.
  Successor, lifetime and structure checks stay structmux's (as hooks or its own
  state machine). `SETTINGS_LIFETIME_SECONDS` stays separate.
- `HostingDaemon.device` and `HostedAgent.device` are `&dyn Signer`. Literals
  with `&SigningKeyPair` still coerce.
- `IdentityKeys` fields stay public.
- `DaemonIdentity::create_or_load` on a directory with an orphan root now
  returns `OrphanRoot`.
- Daemon directories are recorded with
  `enrol(machine, "structmux/<short_id>", enrolment_for(dir, None)?, &owner)`,
  without moving them. structmux passes its explicit daemon state directory as
  the service override (never the default under the machine directory) and
  checks short ids against the key grammar (lowercase `^[a-z0-9]...`).
- Loose daemon identity or replay directories or files are refused, not
  tightened. The Wave D migration fixes modes first; the survey covers the
  docker bind-mount uid question.
- The client device key and delegation go in the machine directory.
- The margin moves from 15 days to 7 days.

### gait

- `_` arm in `gait-identity`'s `from_keyfile`.
- `RENEW_MARGIN_SECS` (15 days) and `DELEGATION_TTL_SECS` are deleted. Use the
  library's 7-day margin and 30-day delegation.
- `unix_now` becomes `now_unix`.
- `mint_or_load`: `create_or_load_at` on a split layout no longer adopts an
  orphan `identity-root/root.jwk.json`. It returns `OrphanRoot(root_dir)`, which
  gait maps to a coded `IdentityError` with recovery text. Check fixtures that
  relied on adoption.
- The hand sandbox deny list adds `MachineDir::locate()?.path()`.
- Test fixtures with loose key files now fail.

### archegraph

- `DELEGATION_TTL_SECONDS` (31 days) becomes `DEFAULT_DELEGATION_SECONDS`
  (30 days).
- `load_or_init` becomes `IdentityKeys::create_or_load`. Existing expired
  31-day directories load unmodified. Then `renew_if_due_at` renews (root
  present), and a device-only directory fails loudly with `DeviceOnly`.
- An `OrphanRoot` from `init_daemon` is a loud error to the caller, while
  telemetry still starts (new test case).
- Loose old development directories are refused with a clear error (fixed by the
  Wave D migration where live).
- `service_identity_dir(Some(ARCHEGRAPH_IDENTITY_DIR), _, "archegraph")` keeps
  the environment override; the 30-day constant replaces 31 days.

### catuskoti

No identity API in use; nothing to absorb.

### message-attestation

Consumes exactly:

- `identity_crypto::{Signer, Signature, SignerError, verify_signature}`.
- `KeyDuo` and `SigningKeyPair` implement `Signer`.
- `identity_keyfile::private_fs::{create_private_dir, write_private_atomic(path,
  bytes, 0o600), read_private_file(path, cap) -> Zeroizing<Vec<u8>>}`.
- A missing file is `KeyfileError::Missing(path)`; a FIFO or non-file is
  `NotAFile`; an oversize file is `TooLarge`.
- `SignerError` is `Clone + PartialEq + Eq + 'static`, so
  `downcast_ref::<SignerError>() == Some(&SignerError::Cancelled)` works.
