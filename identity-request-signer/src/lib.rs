//! A local signing helper: holds a device key and signs requests over a unix
//! socket. A plain signer: the caller says what to sign; the signer signs it.

pub mod cli;
pub mod config;
pub mod error;
pub mod keys;
pub mod line;
pub mod server;
pub mod signing;

pub use coded_error;
pub use config::read_private_toml;
pub use config::Config;
pub use error::SignerError;
pub use keys::{DelegationStatus, DeviceState, RENEWAL_MARGIN_DAYS};
pub use line::read_request_line;
pub use server::{
    check_not_root, error_json, handler_from_file, open, open_as, prepare_socket_dir,
    standard_handler, BoundServer, Handler, Op, OpContext, Running, Server, SignAssignmentOp,
    SignRequestOp,
};
pub use signing::{AssignmentOutcome, AssignmentParams, Info, SignOutcome, SignParams, Signing};
