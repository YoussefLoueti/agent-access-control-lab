use std::collections::{HashMap, HashSet};

use crate::authz::{Operation, Tool};

/// Errors produced during tool registration.
#[derive(Debug, PartialEq, Eq)]
pub enum RegistryError {
    NoOperationsProvided,
}

/// Errors produced when validating a tool and operation.
#[derive(Debug, PartialEq, Eq)]
pub enum RegistryLookupError {
    UnknownTool,
    UnknownOperation,
}

/// Stores registered tools and the operations each tool supports.
#[derive(Debug, Default)]
pub struct ToolRegistry {
    tools: HashMap<Tool, HashSet<Operation>>,
}

impl ToolRegistry {
    /// Creates an empty tool registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a tool and merges its supported operations with existing ones.
    pub fn register(
        &mut self,
        tool: Tool,
        operations: impl IntoIterator<Item = Operation>,
    ) -> Result<(), RegistryError> {
        let operations: HashSet<Operation> = operations.into_iter().collect();

        if operations.is_empty() {
            return Err(RegistryError::NoOperationsProvided);
        }

        self.tools.entry(tool).or_default().extend(operations);

        Ok(())
    }

    /// Checks whether a tool is registered.
    pub fn contains_tool(&self, tool: &Tool) -> bool {
        self.tools.contains_key(tool)
    }

    /// Checks whether a registered tool supports an operation.
    pub fn supports_operation(&self, tool: &Tool, operation: &Operation) -> bool {
        self.tools
            .get(tool)
            .is_some_and(|operations| operations.contains(operation))
    }

    /// Validates whether a tool and operation are registered.
    pub fn validate(&self, tool: &Tool, operation: &Operation) -> Result<(), RegistryLookupError> {
        let operations = self
            .tools
            .get(tool)
            .ok_or(RegistryLookupError::UnknownTool)?;

        if !operations.contains(operation) {
            return Err(RegistryLookupError::UnknownOperation);
        }

        Ok(())
    }
}
