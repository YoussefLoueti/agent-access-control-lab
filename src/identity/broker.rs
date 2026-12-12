use std::collections::HashMap;
use std::sync::{RwLock, RwLockWriteGuard};
use std::time::{Duration, SystemTime};

use crate::digest::sha256_hex;

use super::credentials::parse_scope;
use super::{AgentIdentity, AuthError};

/// Prefix of broker-issued tokens (lets a secret scanner recognise a leak).
const TOKEN_PREFIX: &str = "brk_";

/// The credential broker: issues short-lived, task-scoped credentials on
/// demand, derived from an already-authenticated parent credential.
///
/// Guarantees:
/// - **No escalation**: same agent, same roles, same delegation as the
///   parent; the scope can only shrink; the expiry can never pass the
///   parent's.
/// - **No stored secret**: the token is random (256 bits), handed to the
///   caller once, and only its SHA-256 is kept — in memory, so a restart
///   invalidates every issued credential (fail-safe).
/// - **Revocable through the parent**: revoking the parent credential, its
///   agent or its user also cuts every credential issued from it.
/// - **Bounded**: at most `max_live` live credentials, `max_ttl` each.
pub struct CredentialBroker {
    issued: RwLock<HashMap<String, AgentIdentity>>,
    max_ttl: Duration,
    max_live: usize,
}

/// What a caller asks the broker for.
pub struct IssueRequest {
    pub task: String,
    pub scope: Vec<String>,
    pub ttl_seconds: u64,
}

/// A freshly issued credential. `token` is the only copy of the secret:
/// it must be returned to the caller and never logged.
pub struct IssuedCredential {
    pub token: String,
    pub identity: AgentIdentity,
}

/// Why the broker refused to issue or rotate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerError {
    EmptyTask,
    InvalidScope(String),
    /// The requested scope is wider than the parent's.
    ScopeExceedsParent(String),
    /// `ttl_seconds` is zero or above the broker's maximum.
    InvalidTtl { max: u64 },
    /// Issued credentials cannot issue further ones (keeps revocation one level deep).
    IssuedCredentialCannotIssue,
    /// The parent has no credential id, so it could not be revoked as a whole.
    ParentWithoutId,
    TooManyLiveCredentials,
    /// The operating system could not provide randomness.
    Randomness,
    /// Only broker-issued credentials can be rotated.
    NotRotatable,
    Auth(AuthError),
}

impl CredentialBroker {
    pub fn new(max_ttl: Duration, max_live: usize) -> Self {
        Self {
            issued: RwLock::new(HashMap::new()),
            max_ttl,
            max_live,
        }
    }

    /// Issues a credential derived from `parent` (which the caller has
    /// already authenticated and checked against the revocation list).
    pub fn issue(&self, parent: &AgentIdentity, request: IssueRequest) -> Result<IssuedCredential, BrokerError> {
        self.issue_at(parent, request, SystemTime::now())
    }

    pub fn issue_at(
        &self,
        parent: &AgentIdentity,
        request: IssueRequest,
        now: SystemTime,
    ) -> Result<IssuedCredential, BrokerError> {
        if parent.issued_from().is_some() {
            return Err(BrokerError::IssuedCredentialCannotIssue);
        }
        let parent_id = parent.credential_id().ok_or(BrokerError::ParentWithoutId)?;

        let task = request.task.trim().to_owned();
        if task.is_empty() {
            return Err(BrokerError::EmptyTask);
        }

        let scope = parse_scope(request.scope, 1).map_err(|_| BrokerError::InvalidScope(String::new()))?;
        if let Some(wider) = scope.iter().find(|entry| {
            let (tool, operation) = entry.split_once('.').unwrap_or_default();
            !parent.permits(tool, operation)
        }) {
            return Err(BrokerError::ScopeExceedsParent(wider.clone()));
        }

        let max = self.max_ttl.as_secs();
        if request.ttl_seconds == 0 || request.ttl_seconds > max {
            return Err(BrokerError::InvalidTtl { max });
        }
        // Absolute expiry, never beyond the parent's.
        let mut deadline = now + Duration::from_secs(request.ttl_seconds);
        if let Some(parent_deadline) = parent.expires_at() {
            deadline = deadline.min(parent_deadline);
        }

        let mut issued = self.write();
        issued.retain(|_, identity| !identity.is_expired_at(now));
        if issued.len() >= self.max_live {
            return Err(BrokerError::TooManyLiveCredentials);
        }

        let suffix = random_hex(4)?;
        let identity = parent
            .clone()
            .with_credential_id(format!("brk-{suffix}"))
            .issued_from_credential(parent_id)
            .for_task(task)
            .with_scope(scope)
            .expiring_at(deadline);

        let token = format!("{TOKEN_PREFIX}{}", random_hex(32)?);
        issued.insert(sha256_hex(token.as_bytes()), identity.clone());

        Ok(IssuedCredential { token, identity })
    }

    /// Authenticates a broker-issued token.
    pub fn authenticate(&self, token: &str) -> Result<AgentIdentity, AuthError> {
        self.authenticate_at(token, SystemTime::now())
    }

    pub fn authenticate_at(&self, token: &str, now: SystemTime) -> Result<AgentIdentity, AuthError> {
        let token = token.trim();
        if token.is_empty() {
            return Err(AuthError::MissingToken);
        }
        let hash = sha256_hex(token.as_bytes());

        let mut issued = self.write();
        let identity = issued.get(&hash).cloned().ok_or(AuthError::UnknownToken)?;
        if identity.is_expired_at(now) {
            issued.remove(&hash);
            return Err(AuthError::ExpiredToken);
        }
        Ok(identity)
    }

    /// Rotation: swaps a live broker token for a new one with the same grant
    /// (same credential id, scope and absolute expiry). The old token stops
    /// working at once. The caller must check revocation before rotating.
    pub fn rotate(&self, token: &str) -> Result<IssuedCredential, BrokerError> {
        self.rotate_at(token, SystemTime::now())
    }

    pub fn rotate_at(&self, token: &str, now: SystemTime) -> Result<IssuedCredential, BrokerError> {
        let identity = self.authenticate_at(token, now).map_err(|error| match error {
            AuthError::UnknownToken => BrokerError::NotRotatable,
            other => BrokerError::Auth(other),
        })?;

        let new_token = format!("{TOKEN_PREFIX}{}", random_hex(32)?);
        let mut issued = self.write();
        // Re-check under the write lock: a concurrent rotation may have won.
        if issued.remove(&sha256_hex(token.trim().as_bytes())).is_none() {
            return Err(BrokerError::NotRotatable);
        }
        issued.insert(sha256_hex(new_token.as_bytes()), identity.clone());

        Ok(IssuedCredential { token: new_token, identity })
    }

    /// Live (non-expired) issued credentials — identities only, no secret.
    pub fn live(&self) -> Vec<AgentIdentity> {
        let now = SystemTime::now();
        let mut issued = self.write();
        issued.retain(|_, identity| !identity.is_expired_at(now));
        issued.values().cloned().collect()
    }

    fn write(&self) -> RwLockWriteGuard<'_, HashMap<String, AgentIdentity>> {
        // A poisoned lock only means a writer panicked; the map is still a
        // consistent set of hashes. Refusing service here would be fail-open
        // for nothing — every entry is still checked on use.
        self.issued.write().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// `bytes` random bytes from the OS CSPRNG, hex-encoded.
fn random_hex(bytes: usize) -> Result<String, BrokerError> {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).map_err(|_| BrokerError::Randomness)?;
    Ok(buffer.iter().map(|byte| format!("{byte:02x}")).collect())
}
