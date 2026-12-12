use std::collections::HashSet;

use super::{IdentityError, Role};

/// Identifier of a human user (the principal an agent can act for).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UserId(String);

impl UserId {
    pub fn new(id: impl Into<String>) -> Result<Self, IdentityError> {
        let id = id.into();

        if id.trim().is_empty() {
            return Err(IdentityError::EmptyUserId);
        }

        Ok(Self(id.trim().to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A human user and the roles they hold.
///
/// A user never calls tools directly here: they delegate to an agent. Their
/// roles are the ceiling for any agent acting on their behalf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserIdentity {
    id: UserId,
    roles: Vec<Role>,
}

impl UserIdentity {
    pub fn new(id: UserId, roles: Vec<Role>) -> Result<Self, IdentityError> {
        let mut seen = HashSet::new();

        for role in &roles {
            if !seen.insert(role) {
                return Err(IdentityError::DuplicateRole(role.as_str().to_owned()));
            }
        }

        Ok(Self { id, roles })
    }

    pub fn id(&self) -> &UserId {
        &self.id
    }

    pub fn roles(&self) -> &[Role] {
        &self.roles
    }

    pub fn has_role(&self, role: &Role) -> bool {
        self.roles.contains(role)
    }
}
