use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

use serde::Deserialize;

use super::{AgentId, AgentIdentity, Role};

/// A store of agent credentials.
///
/// It maps an opaque bearer token to the authenticated identity (agent id +
/// roles) that the token proves. This is the trust boundary for identity:
/// roles come from here, never from the incoming request. A request that
/// cannot present a known token has no authenticated identity and must be
/// refused (fail-closed).
///
/// Prototype limitation — tokens are stored in plaintext in a local JSON
/// file. A production broker would use hashed/rotated secrets from a secret
/// manager (see v0.5 credential broker).
pub struct CredentialStore {
    by_token: HashMap<String, AgentIdentity>,
}

impl CredentialStore {
    /// Loads a credential store from a JSON file.
    pub fn load_file(path: impl AsRef<Path>) -> Result<Self, CredentialError> {
        let contents = fs::read_to_string(path)?;
        Self::parse(&contents)
    }

    /// Parses and validates a credential store from JSON text.
    pub fn parse(contents: &str) -> Result<Self, CredentialError> {
        let config: CredentialFileConfig = serde_json::from_str(contents)?;

        let mut by_token = HashMap::new();

        for (index, entry) in config.credentials.into_iter().enumerate() {
            let position = index + 1;
            let token = entry.token.trim().to_owned();

            if token.is_empty() {
                return Err(CredentialError::EmptyToken { position });
            }
            if by_token.contains_key(&token) {
                return Err(CredentialError::DuplicateToken { position });
            }

            let agent_id = AgentId::new(entry.agent_id)
                .map_err(|error| CredentialError::InvalidIdentity {
                    position,
                    reason: format!("{error:?}"),
                })?;

            let mut roles = Vec::with_capacity(entry.roles.len());
            for role in entry.roles {
                roles.push(Role::new(role).map_err(|error| CredentialError::InvalidIdentity {
                    position,
                    reason: format!("{error:?}"),
                })?);
            }

            let identity = AgentIdentity::new(agent_id, roles).map_err(|error| {
                CredentialError::InvalidIdentity {
                    position,
                    reason: format!("{error:?}"),
                }
            })?;

            by_token.insert(token, identity);
        }

        if by_token.is_empty() {
            return Err(CredentialError::NoCredentials);
        }

        Ok(Self { by_token })
    }

    /// Authenticates a bearer token and returns the identity it proves.
    ///
    /// An empty token is a missing credential; an unrecognized token is a
    /// failed authentication. Neither yields an identity — the caller must
    /// refuse the request.
    pub fn authenticate(&self, token: &str) -> Result<AgentIdentity, AuthError> {
        let token = token.trim();

        if token.is_empty() {
            return Err(AuthError::MissingToken);
        }

        self.by_token
            .get(token)
            .cloned()
            .ok_or(AuthError::UnknownToken)
    }

    /// Returns the number of credentials in the store.
    pub fn len(&self) -> usize {
        self.by_token.len()
    }

    /// Checks whether the store contains no credentials.
    pub fn is_empty(&self) -> bool {
        self.by_token.is_empty()
    }
}

/// Errors produced while loading a credential store.
#[derive(Debug)]
pub enum CredentialError {
    Io(io::Error),
    Json(serde_json::Error),
    EmptyToken { position: usize },
    DuplicateToken { position: usize },
    InvalidIdentity { position: usize, reason: String },
    NoCredentials,
}

impl From<io::Error> for CredentialError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for CredentialError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

/// Why authenticating a token failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// No token was presented.
    MissingToken,
    /// The token does not match any known credential.
    UnknownToken,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialFileConfig {
    credentials: Vec<CredentialConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialConfig {
    token: String,
    agent_id: String,
    roles: Vec<String>,
}
