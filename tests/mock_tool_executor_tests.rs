use std::time::SystemTime;

use agent_access_control_lab::authz::{Operation, RequestId, Tool, ToolRequest};
use agent_access_control_lab::identity::{AgentId, AgentIdentity, Role};
use agent_access_control_lab::tools::{ExecutionError, MockToolExecutor, ToolExecutor};
use serde_json::json;

fn make_request(tool: &str, operation: &str, arguments: serde_json::Value) -> ToolRequest {
    let agent_id = AgentId::new("test-agent").unwrap();
    let role = Role::new("analyst").unwrap();
    let identity = AgentIdentity::new(agent_id, vec![role]).unwrap();

    let request_id = RequestId::new("request-001").unwrap();
    let tool = Tool::new(tool).unwrap();
    let operation = Operation::new(operation).unwrap();

    ToolRequest::new(
        request_id,
        SystemTime::UNIX_EPOCH,
        identity,
        tool,
        operation,
        arguments,
    )
}

#[test]
fn executes_valid_database_read_request() {
    let executor = MockToolExecutor::new();
    let request = make_request("database", "read", json!({"table": "users"}));

    let result = executor.execute(&request).unwrap();

    assert_eq!(result.request_id().as_str(), "request-001");
    assert_eq!(result.tool().as_str(), "database");
    assert_eq!(result.operation().as_str(), "read");
    assert_eq!(result.output()["table"], "users");
    assert_eq!(result.output()["message"], "Mock database read completed");
}

#[test]
fn rejects_arguments_that_are_not_an_object() {
    let executor = MockToolExecutor::new();
    let request = make_request("database", "read", json!(["users"]));

    let result = executor.execute(&request);

    assert_eq!(result.unwrap_err(), ExecutionError::ExpectedObjectArguments);
}

#[test]
fn rejects_missing_table_argument() {
    let executor = MockToolExecutor::new();
    let request = make_request("database", "read", json!({}));

    let result = executor.execute(&request);

    assert_eq!(result.unwrap_err(), ExecutionError::MissingTableArgument);
}

#[test]
fn rejects_table_argument_with_invalid_type() {
    let executor = MockToolExecutor::new();
    let request = make_request("database", "read", json!({"table": 123}));

    let result = executor.execute(&request);

    assert_eq!(result.unwrap_err(), ExecutionError::InvalidTableArgument);
}

#[test]
fn rejects_empty_table_argument() {
    let executor = MockToolExecutor::new();
    let request = make_request("database", "read", json!({"table": "   "}));

    let result = executor.execute(&request);

    assert_eq!(result.unwrap_err(), ExecutionError::InvalidTableArgument);
}

#[test]
fn rejects_unsupported_operation() {
    let executor = MockToolExecutor::new();
    let request = make_request("database", "delete", json!({"table": "users"}));

    let result = executor.execute(&request);

    assert_eq!(result.unwrap_err(), ExecutionError::UnsupportedOperation);
}

#[test]
fn rejects_unsupported_tool() {
    let executor = MockToolExecutor::new();
    let request = make_request("filesystem", "read", json!({"path": "notes.txt"}));

    let result = executor.execute(&request);

    assert_eq!(result.unwrap_err(), ExecutionError::UnsupportedTool);
}
