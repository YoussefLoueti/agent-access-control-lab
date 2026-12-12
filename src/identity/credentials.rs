use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

use serde::Deserialize;

use crate::digest::sha256_hex;

use super::{AgentId, AgentIdentity, Role, UserId, UserIdentity};

/// A store of agent credentials.
///
/// It maps an opaque bearer token to the authenticated identity (agent id +
/// roles) that the token proves. This is the trust boundary for identity:
/// roles come from here, never from the incoming request. A request that
/// cannot present a known token has no authenticated identity and must be
/// refused (fail-closed).
///
/// No secret is stored: the file and the memory only hold the SHA-256 of
/// each token (`token_sha256`). A leaked `credentials.json` does not reveal
/// any usable token. Tokens are long random values, so an unsalted fast
/// hash is enough (a password would need a slow, salted hash instead).
pub struct CredentialStore {
    by_hash: HashMap<String, AgentIdentity>,
}

impl CredentialStore {
    /// Loads a credential store from a JSON file.
    pub fn load_file(path: impl AsRef<Path>) -> Result<Self, CredentialError> {
        let contents = fs::read_to_string(path)?;
        Self::parse(&contents)
    }

    /// Parses and validates a credential store from JSON text.
    ///
    /// Time-limited credentials (`ttl_seconds`) are issued now: they expire
    /// `ttl_seconds` after the store is loaded.
    pub fn parse(contents: &str) -> Result<Self, CredentialError> {
        let config: CredentialFileConfig = serde_json::from_str(contents)?;
        let issued_at = SystemTime::now();

        let users = parse_users(config.users)?;
        let mut by_hash = HashMap::new();
        let mut ids = std::collections::HashSet::new();

        for (index, entry) in config.credentials.into_iter().enumerate() {
            let position = index + 1;
            let hash = entry.token_sha256.trim().to_ascii_lowercase();

            if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(CredentialError::InvalidTokenHash { position });
            }
            if by_hash.contains_key(&hash) {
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

            if let Some(id) = entry.id {
                let id = id.trim().to_owned();
                if id.is_empty() || !ids.insert(id.clone()) {
                    return Err(CredentialError::InvalidCredentialId { position });
                }
                identity = identity.with_credential_id(id);
            }

            if let Some(user_id) = entry.on_behalf_of {
                identity = delegate(identity, &user_id, &users, position)?;
            }

            if let Some(task) = entry.task {
                let task = task.trim().to_owned();
                if task.is_empty() {
                    return Err(CredentialError::EmptyTask { position });
                }
                identity = identity.for_task(task);
            }

            if let Some(scope) = entry.scope {
                identity = identity.with_scope(parse_scope(scope, position)?);
            }

            if let Some(ttl) = entry.ttl_seconds {
                // Zero would issue an already-expired credential; an absurd
                // value would overflow the clock. Both are config errors.
                let deadline = issued_at
                    .checked_add(Duration::from_secs(ttl))
                    .filter(|_| ttl > 0)
                    .ok_or(CredentialError::InvalidTtl { position })?;
                identity = identity.expiring_at(deadline);
            }

            by_hash.insert(hash, identity);
        }

        if by_hash.is_empty() {
            return Err(CredentialError::NoCredentials);
        }

        Ok(Self { by_hash })
    }

    /// Authenticates a bearer token and returns the identity it proves.
    ///
    /// An empty token is a missing credential; an unrecognized token is a
    /// failed authentication. Neither yields an identity — the caller must
    /// refuse the request.
    pub fn authenticate(&self, token: &str) -> Result<AgentIdentity, AuthError> {
        self.authenticate_at(token, SystemTime::now())
    }

    /// Same as `authenticate`, with an explicit clock (used by tests).
    ///
    /// An expired credential is refused exactly like an unknown one: no
    /// identity is returned, so nothing downstream can use it.
    pub fn authenticate_at(&self, token: &str, now: SystemTime) -> Result<AgentIdentity, AuthError> {
        let token = token.trim();

        if token.is_empty() {
            return Err(AuthError::MissingToken);
        }

        let identity = self
            .by_hash
            .get(&sha256_hex(token.as_bytes()))
            .ok_or(AuthError::UnknownToken)?;

        if identity.is_expired_at(now) {
            return Err(AuthError::ExpiredToken);
        }

        Ok(identity.clone())
    }

    /// Returns the number of credentials in the store.
    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    /// Checks whether the store contains no credentials.
    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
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

/// Validates a scope: a non-empty list of `tool.operation` entries.
pub(super) fn parse_scope(entries: Vec<String>, position: usize) -> Result<Vec<String>, CredentialError> {
    if entries.is_empty() {
        return Err(CredentialError::InvalidScope {
            position,
            entry: String::new(),
        });
    }

    entries
        .into_iter()
        .map(|entry| {
            let entry = entry.trim().to_owned();
            match entry.split_once('.') {
                Some((tool, operation))
                    if !tool.is_empty() && !operation.is_empty() && !operation.contains('.') =>
                {
                    Ok(entry)
                }
                _ => Err(CredentialError::InvalidScope { position, entry }),
            }
        })
        .collect()
}

/// Errors produced while loading a credential store.
#[derive(Debug)]
pub enum CredentialError {
    Io(io::Error),
    Json(serde_json::Error),
    /// `token_sha256` must be 64 hex characters.
    InvalidTokenHash { position: usize },
    DuplicateToken { position: usize },
    InvalidIdentity { position: usize, reason: String },
    InvalidUser { position: usize, reason: String },
    DuplicateUser { position: usize },
    /// A credential delegates to a user that is not declared.
    UnknownUser { position: usize, user_id: String },
    /// A delegated agent would hold a role its user does not have.
    DelegationExceedsUser { position: usize, role: String },
    /// `ttl_seconds` must be greater than zero.
    InvalidTtl { position: usize },
    /// A scope must be a non-empty list of `tool.operation` entries.
    InvalidScope { position: usize, entry: String },
    EmptyTask { position: usize },
    /// A credential id must be non-empty and unique.
    InvalidCredentialId { position: usize },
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
    /// The token was valid but its lifetime is over.
    ExpiredToken,
    /// The credential, its agent or its delegation has been revoked.
    RevokedToken,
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
    /// Stable, non-secret id used to revoke this credential and in the audit.
    #[serde(default)]
    id: Option<String>,
    /// SHA-256 (hex) of the bearer token. The token itself is never stored.
    token_sha256: String,
    agent_id: String,
    roles: Vec<String>,
    /// Human user this agent acts for (delegation). Absent = the agent acts
    /// on its own behalf (service agent).
    #[serde(default)]
    on_behalf_of: Option<String>,
    /// Task this credential was issued for (audit label).
    #[serde(default)]
    task: Option<String>,
    /// Only these `tool.operation` pairs may be requested with it.
    #[serde(default)]
    scope: Option<Vec<String>>,
    /// Lifetime, counted from when the store is loaded.
    #[serde(default)]
    ttl_seconds: Option<u64>,
}
