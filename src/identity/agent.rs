use std::collections::HashSet;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    id: AgentId,
    roles: Vec<Role>,
    on_behalf_of: Option<UserId>,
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
        })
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
