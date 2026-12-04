use crate::authz::{Effect, Operation, RuleId, Tool};
use crate::identity::Role;

/// A single authorization rule.
///
/// It defines what effect applies when a specific role
/// requests a specific operation on a specific tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    id: RuleId,
    role: Role,
    tool: Tool,
    operation: Operation,
    effect: Effect,
}

impl Rule {
    /// Creates a new authorization rule.
    pub fn new(id: RuleId, role: Role, tool: Tool, operation: Operation, effect: Effect) -> Self {
        Self {
            id,
            role,
            tool,
            operation,
            effect,
        }
    }

    pub fn id(&self) -> &RuleId {
        &self.id
    }

    pub fn role(&self) -> &Role {
        &self.role
    }

    pub fn tool(&self) -> &Tool {
        &self.tool
    }

    pub fn operation(&self) -> &Operation {
        &self.operation
    }

    pub fn effect(&self) -> Effect {
        self.effect
    }

    /// Checks whether this rule applies to the given role,
    /// tool, and operation.
    pub fn matches(&self, role: &Role, tool: &Tool, operation: &Operation) -> bool {
        self.role == *role && self.tool == *tool && self.operation == *operation
    }
}
