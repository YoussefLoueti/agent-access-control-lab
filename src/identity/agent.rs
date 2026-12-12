use std::collections::HashSet;
use std::time::SystemTime;

use super::UserId;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Role(String);

impl Role {
    pub fn new(name: impl Into<String>) -> Result<Self, IdentityError> {
        let name = name.into();

        if name.trim().is_empty() {
            return Err(IdentityError::EmptyRoleName);
        }

        Ok(Self(name.trim().to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AgentId(String);

impl AgentId {
    pub fn new(id: impl Into<String>) -> Result<Self, IdentityError> {
        let id = id.into();

        if id.trim().is_empty() {
            return Err(IdentityError::EmptyAgentId);
        }

        Ok(Self(id.trim().to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// This is an identity representation, not proof of authentication.
///
/// `on_behalf_of` is set when the agent acts for a human user (delegation).
/// The credential store guarantees the agent's roles never exceed that user's.
///
/// A credential can also be bound to a task: a `task` label, a `scope` (the
/// only `tool.operation` pairs it may be used for) and an `expires_at`
/// deadline. `None` means "not restricted" for each of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    id: AgentId,
    roles: Vec<Role>,
    on_behalf_of: Option<UserId>,
    task: Option<String>,
    scope: Option<Vec<String>>,
    expires_at: Option<SystemTime>,
    credential_id: Option<String>,
    issued_from: Option<String>,
}

impl AgentIdentity {
    pub fn new(id: AgentId, roles: Vec<Role>) -> Result<Self, IdentityError> {
        let mut seen = HashSet::new();

        for role in &roles {
            if !seen.insert(role) {
                return Err(IdentityError::DuplicateRole(role.as_str().to_owned()));
            }
        }

        Ok(Self {
            id,
            roles,
            on_behalf_of: None,
            task: None,
            scope: None,
            expires_at: None,
            credential_id: None,
            issued_from: None,
        })
    }

    /// Records which credential proved this identity (so it can be revoked
    /// precisely, and traced in the audit).
    pub fn with_credential_id(mut self, id: impl Into<String>) -> Self {
        self.credential_id = Some(id.into());
        self
    }

    pub fn credential_id(&self) -> Option<&str> {
        self.credential_id.as_deref()
    }

    /// Records the parent credential a broker-issued credential derives from,
    /// so that revoking the parent also cuts every credential issued from it.
    pub fn issued_from_credential(mut self, parent_id: impl Into<String>) -> Self {
        self.issued_from = Some(parent_id.into());
        self
    }

    /// The parent credential id, for broker-issued credentials.
    pub fn issued_from(&self) -> Option<&str> {
        self.issued_from.as_deref()
    }

    /// Labels the task this identity was issued for (audit traceability).
    pub fn for_task(mut self, task: impl Into<String>) -> Self {
        self.task = Some(task.into());
        self
    }

    /// Restricts this identity to the given `tool.operation` pairs.
    pub fn with_scope(mut self, scope: Vec<String>) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Sets the instant after which this identity is no longer valid.
    pub fn expiring_at(mut self, deadline: SystemTime) -> Self {
        self.expires_at = Some(deadline);
        self
    }

    pub fn task(&self) -> Option<&str> {
        self.task.as_deref()
    }

    pub fn scope(&self) -> Option<&[String]> {
        self.scope.as_deref()
    }

    pub fn expires_at(&self) -> Option<SystemTime> {
        self.expires_at
    }

    /// Whether this identity has expired at `now` (the deadline itself counts as expired).
    pub fn is_expired_at(&self, now: SystemTime) -> bool {
        self.expires_at.is_some_and(|deadline| now >= deadline)
    }

    /// Whether the scope allows `tool.operation`. An unscoped identity is
    /// not restricted here — the policy still decides.
    pub fn permits(&self, tool: &str, operation: &str) -> bool {
        match &self.scope {
            None => true,
            Some(scope) => scope
                .iter()
                .any(|entry| entry.split_once('.') == Some((tool, operation))),
        }
    }

    /// Marks this identity as acting on behalf of a human user.
    pub fn acting_for(mut self, user: UserId) -> Self {
        self.on_behalf_of = Some(user);
        self
    }

    /// The human user this agent acts for, if it was delegated.
    pub fn on_behalf_of(&self) -> Option<&UserId> {
        self.on_behalf_of.as_ref()
    }

    pub fn id(&self) -> &AgentId {
        &self.id
    }

    pub fn roles(&self) -> &[Role] {
        &self.roles
    }

    pub fn has_role(&self, role: &Role) -> bool {
        self.roles.contains(role)
    }

    pub fn remove_role(&mut self, role: &Role) -> bool {
        let original_len = self.roles.len();

        self.roles.retain(|existing| existing != role);

        self.roles.len() != original_len
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    EmptyRoleName,
    EmptyAgentId,
    EmptyUserId,
    DuplicateRole(String),
}
