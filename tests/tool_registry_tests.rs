use agent_access_control_lab::{
    authz::{Operation, Tool},
    tools::{RegistryError, RegistryLookupError, ToolRegistry},
};

#[test]
fn registers_new_tool() {
    let mut registry = ToolRegistry::new();

    let tool = Tool::new("database").unwrap();
    let operation = Operation::new("read").unwrap();

    registry.register(tool.clone(), [operation]).unwrap();

    assert!(registry.contains_tool(&tool));
}

#[test]
fn registers_supported_operation() {
    let mut registry = ToolRegistry::new();

    let tool = Tool::new("database").unwrap();
    let operation = Operation::new("read").unwrap();

    registry
        .register(tool.clone(), [operation.clone()])
        .unwrap();

    assert!(registry.supports_operation(&tool, &operation));
}

#[test]
fn merges_operations_when_registering_same_tool_twice() {
    let mut registry = ToolRegistry::new();

    let tool = Tool::new("database").unwrap();
    let read = Operation::new("read").unwrap();
    let write = Operation::new("write").unwrap();

    registry.register(tool.clone(), [read.clone()]).unwrap();
    registry.register(tool.clone(), [write.clone()]).unwrap();

    assert!(registry.contains_tool(&tool));
    assert!(registry.supports_operation(&tool, &read));
    assert!(registry.supports_operation(&tool, &write));
}

#[test]
fn duplicate_operation_registration_is_handled() {
    let mut registry = ToolRegistry::new();

    let tool = Tool::new("database").unwrap();
    let read = Operation::new("read").unwrap();

    registry
        .register(tool.clone(), [read.clone(), read.clone()])
        .unwrap();

    assert!(registry.supports_operation(&tool, &read));
}

#[test]
fn rejects_registration_without_operations() {
    let mut registry = ToolRegistry::new();

    let tool = Tool::new("database").unwrap();

    let result = registry.register(tool.clone(), []);

    assert_eq!(result, Err(RegistryError::NoOperationsProvided));
    assert!(!registry.contains_tool(&tool));
}

#[test]
fn returns_false_for_unknown_tool() {
    let registry = ToolRegistry::new();

    let tool = Tool::new("unknown").unwrap();
    let operation = Operation::new("read").unwrap();

    assert!(!registry.contains_tool(&tool));
    assert!(!registry.supports_operation(&tool, &operation));
}

#[test]
fn validate_returns_unknown_tool_for_unregistered_tool() {
    let registry = ToolRegistry::new();

    let tool = Tool::new("unknown").unwrap();
    let operation = Operation::new("read").unwrap();

    assert_eq!(
        registry.validate(&tool, &operation),
        Err(RegistryLookupError::UnknownTool)
    );
}

#[test]
fn validate_returns_unknown_operation_for_unsupported_operation() {
    let mut registry = ToolRegistry::new();

    let tool = Tool::new("database").unwrap();
    let read = Operation::new("read").unwrap();
    let delete = Operation::new("delete").unwrap();

    registry.register(tool.clone(), [read]).unwrap();

    assert_eq!(
        registry.validate(&tool, &delete),
        Err(RegistryLookupError::UnknownOperation)
    );
}
