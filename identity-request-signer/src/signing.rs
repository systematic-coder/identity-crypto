//! Signing: the plain "sign what the caller gives" API.

use crate::config::Config;
use crate::error::SignerError;
use crate::keys::DeviceState;
use serde::Serialize;
use std::sync::Arc;

/// What to sign. The signer signs exactly this; it names no service.
pub struct SignParams<'a> {
    pub method_path: &'a str,
    pub body_type: &'a str,
    pub body: &'a [u8],
    pub audience: Option<&'a str>,
}

/// One signed request: the base64 header and how long the delegation lives.
pub struct SignOutcome {
    pub header_b64: String,
    pub days_left: i64,
}

#[derive(Serialize)]
pub struct Info {
    pub principal: String,
    pub version: String,
    pub days_left: i64,
    pub renewal_due: bool,
}

/// The assignment to sign. The signer and its key are this helper's own
/// identity.
pub struct AssignmentParams<'a> {
    /// The server id the assignment names. None: the configured one.
    pub server_id: Option<&'a str>,
    pub action_id: &'a str,
    pub name: &'a str,
    /// May be empty.
    pub description: &'a str,
    /// A canonical principal id.
    pub assignee: &'a str,
    /// Used as given; the service judges it.
    pub signed_at_unix_seconds: i64,
}

/// A signed assignment.
pub struct AssignmentOutcome {
    pub public_key_hex: String,
    pub signature: Vec<u8>,
    pub days_left: i64,
}

pub struct Signing {
    config: Config,
    device: Arc<DeviceState>,
}

impl Signing {
    pub fn new(config: &Config, device: Arc<DeviceState>) -> Result<Signing, SignerError> {
        config.validate()?;
        Ok(Signing {
            config: config.clone(),
            device,
        })
    }

    pub fn sign_request(&self, params: &SignParams) -> Result<SignOutcome, SignerError> {
        if params.method_path.is_empty() || params.body_type.is_empty() {
            return Err(SignerError::BadRequest(String::from(
                "the method path and body type must not be empty",
            )));
        }
        if let Some(audience) = params.audience {
            if audience.is_empty() {
                return Err(SignerError::BadRequest(String::from(
                    "the audience must not be empty",
                )));
            }
        }
        if params.body.len() > self.config.max_body() {
            return Err(SignerError::BodyTooLarge);
        }
        // The path is validated always, not only when it is used to build an
        // audience: the header records it verbatim.
        identity_request_auth::split_path(params.method_path)
            .ok_or_else(|| SignerError::BadRequest(String::from("the method path is malformed")))?;
        self.device.ensure_valid()?;
        let audience = match params.audience {
            Some(audience) => audience.to_string(),
            None => {
                let (service, method) = identity_request_auth::split_path(params.method_path)
                    .ok_or_else(|| {
                        SignerError::BadRequest(String::from("the method path is malformed"))
                    })?;
                let server_id = self.config.server_id.as_deref().ok_or_else(|| {
                    SignerError::BadRequest(String::from(
                        "no audience supplied and no server id configured",
                    ))
                })?;
                identity_request_auth::audience_for(service, method, server_id)
            }
        };
        let signed = identity_request_auth::seal_request(
            self.device.request_signer(),
            &audience,
            params.body_type,
            params.body,
        )
        .map_err(|_| SignerError::Internal(String::from("the request could not be signed")))?;
        let bytes = prost::Message::encode_to_vec(&signed);
        use base64::Engine;
        Ok(SignOutcome {
            header_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
            days_left: self.device.status().days_left,
        })
    }

    /// Signs the assignment with the device key, under the delegation.
    pub fn sign_assignment(
        &self,
        params: &AssignmentParams<'_>,
    ) -> Result<AssignmentOutcome, SignerError> {
        if params.server_id == Some("") {
            return Err(SignerError::BadRequest(String::from(
                "the server id must not be empty",
            )));
        }
        if params.action_id.is_empty() {
            return Err(SignerError::BadRequest(String::from(
                "the action id must not be empty",
            )));
        }
        if params.name.is_empty() {
            return Err(SignerError::BadRequest(String::from(
                "the action name must not be empty",
            )));
        }
        let server_id = match params.server_id {
            Some(server_id) => server_id,
            None => self.config.server_id.as_deref().ok_or_else(|| {
                SignerError::BadRequest(String::from("no server id supplied and none configured"))
            })?,
        };
        let assignee =
            identity_crypto::PrincipalId::parse_canonical(params.assignee).map_err(|_| {
                SignerError::BadRequest(String::from(
                    "the assignee is not a canonical principal id",
                ))
            })?;
        self.device.ensure_valid()?;
        let input = identity_crypto::ActionAssignmentInput {
            server_id,
            signer: self.device.principal_id(),
            signing_key: self.device.device_signing_key(),
            action_id: params.action_id,
            name: params.name,
            description: params.description,
            assignee: &assignee,
            signed_at_unix_seconds: params.signed_at_unix_seconds,
        };
        let signature = identity_crypto::assignment_signature(self.device.device_signer(), &input)
            .map_err(|_| {
                SignerError::Internal(String::from("the assignment could not be signed"))
            })?;
        Ok(AssignmentOutcome {
            public_key_hex: self.device.device_signing_key().to_hex(),
            signature,
            days_left: self.device.status().days_left,
        })
    }

    pub fn info(&self) -> Info {
        let status = self.device.status();
        Info {
            principal: self.device.principal(),
            version: String::from(env!("CARGO_PKG_VERSION")),
            days_left: status.days_left,
            renewal_due: status.renewal_due,
        }
    }
}
