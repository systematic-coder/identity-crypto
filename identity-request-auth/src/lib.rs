//! Per-request signing and verification over `identity_crypto`.
//!
//! Each request carries one `identity_crypto` `SignedMessage` (`signed-message.v2`)
//! signed by a short-lived session key. The signature covers the audience
//! (`"<service>:<method>@<server id>"`), the body type, the SHA-256 of the exact
//! request bytes and a 16-byte nonce. The message travels without its body
//! (`MessageBody::Detached`): the body is the request itself. A replay cache
//! refuses a nonce seen twice inside the skew window.
//!
//! The crate has two layers:
//!
//! * a transport-free, synchronous core (this module and its submodules):
//!   [`NonceCache`], [`RequestSigner`] / [`seal_request`], and
//!   [`open_signed_request`] over any [`SignerVerifier`] (identity-crypto's
//!   `Resolver`, or a [`TrustedDeviceSet`]). No async, no `Send`/`Sync`
//!   requirement, no lock, no tonic, tower or tokio.
//! * the `tonic` feature ([`grpc`]), built only from the core: the async,
//!   TTL-cached `TrustedDevices` source and the tower layers.
//!
//! Nothing here names a service. Callers pass their audience strings and
//! their body types.

mod audience;
mod clock;
mod error;
mod liveness;
mod nonce;
mod sign;
mod verify;

#[cfg(feature = "tonic")]
pub mod grpc;

#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

#[cfg(test)]
mod tests;

pub use audience::{audience_for, split_path};
pub use clock::{Clock, ClockTolerance, SystemClock};
pub use error::{AuthError, LookupError};
pub use liveness::{live_devices, KeyRecord};
pub use nonce::{Insert, NonceCache, NonceCaps, PURGE_GRACE, SKEW_SECONDS};
pub use sign::{seal_request, CredentialSource, DeviceCredentials, RequestSigner, SESSION_SECONDS};
pub use verify::{
    check_request, claimed_genesis, open_signed_request, precheck_request, Checked, SignerVerifier,
    TrustedDeviceSet, VerifiedCaller, VerifiedSigner, MAX_BODY_BYTES,
};
