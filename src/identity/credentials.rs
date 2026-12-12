use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

use serde::Deserialize;

use super::{AgentId, AgentIdentity, Role, UserId, UserIdentity};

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

        let users = parse_users(config.users)?;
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

            let mut identity = AgentIdentity::new(agent_id, roles).map_err(|error| {
                CredentialError::InvalidIdentity {
                    position,
                    reason: format!("{error:?}"),
                }
            })?;

            if let Some(user_id) = entry.on_behalf_of {
                identity = delegate(identity, &user_id, &users, position)?;
            }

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

/// Parses the human users, rejecting invalid or duplicate entries.
fn parse_users(configs: Vec<UserConfig>) -> Result<HashMap<String, UserIdentity>, CredentialError> {
    let mut users = HashMap::new();

    for (index, config) in configs.into_iter().enumerate() {
        let position = index + 1;
        let invalid = |error| CredentialError::InvalidUser {
            position,
            reason: format!("{error:?}"),
        };

        let id = UserId::new(config.user_id).map_err(invalid)?;
        let mut roles = Vec::with_capacity(config.roles.len());
        for role in config.roles {
            roles.push(Role::new(role).map_err(invalid)?);
        }
        let user = UserIdentity::new(id, roles).map_err(invalid)?;

        let key = user.id().as_str().to_owned();
        if users.contains_key(&key) {
            return Err(CredentialError::DuplicateUser { position });
        }
        users.insert(key, user);
    }

    Ok(users)
}

/// Binds an agent identity to the human user it acts for.
///
/// No escalation through delegation: every role the agent holds must also be
/// held by the user. A credential granting the agent more than its user is a
/// configuration error, so the store refuses to load (fail-closed).
fn delegate(
    identity: AgentIdentity,
    user_id: &str,
    users: &HashMap<String, UserIdentity>,
    position: usize,
) -> Result<AgentIdentity, CredentialError> {
    let user = users
        .get(user_id.trim())
        .ok_or_else(|| CredentialError::UnknownUser {
            position,
            user_id: user_id.to_owned(),
        })?;

    if let Some(role) = identity.roles().iter().find(|role| !user.has_role(role)) {
        return Err(CredentialError::DelegationExceedsUser {
            position,
            role: role.as_str().to_owned(),
        });
    }

    Ok(identity.acting_for(user.id().clone()))
}

/// Errors produced while loading a credential store.
#[derive(Debug)]
pub enum CredentialError {
    Io(io::Error),
    Json(serde_json::Error),
    EmptyToken { position: usize },
    DuplicateToken { position: usize },
    InvalidIdentity { position: usize, reason: String },
    InvalidUser { position: usize, reason: String },
    DuplicateUser { position: usize },
    /// A credential delegates to a user that is not declared.
    UnknownUser { position: usize, user_id: String },
    /// A delegated agent would hold a role its user does not have.
    DelegationExceedsUser { position: usize, role: String },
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
    #[serde(default)]
    users: Vec<UserConfig>,
    credentials: Vec<CredentialConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserConfig {
    user_id: String,
    roles: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialConfig {
    token: String,
    agent_id: String,
    roles: Vec<String>,
    /// Human user this agent acts for (delegation). Absent = the agent acts
    /// on its own behalf (service agent).
    #[serde(default)]
    on_behalf_of: Option<String>,
}
