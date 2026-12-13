use serde_json::{Value, json};

use crate::authz::{Operation, RequestId, Tool, ToolRequest};

/// Represents the result of a mock tool execution.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutionResult {
    request_id: RequestId,
    tool: Tool,
    operation: Operation,
    output: Value,
}

impl ExecutionResult {
    fn new(request: &ToolRequest, output: Value) -> Self {
        Self {
            request_id: request.request_id().clone(),
            tool: request.tool().clone(),
            operation: request.operation().clone(),
            output,
        }
    }

    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    pub fn tool(&self) -> &Tool {
        &self.tool
    }

    pub fn operation(&self) -> &Operation {
        &self.operation
    }

    pub fn output(&self) -> &Value {
        &self.output
    }
}

/// Errors produced during mock tool execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionError {
    UnsupportedTool,
    UnsupportedOperation,
    ExpectedObjectArguments,
    MissingTableArgument,
    InvalidTableArgument,
}

/// Simulates the execution of registered tools.
#[derive(Debug, Default)]
pub struct MockToolExecutor;

impl MockToolExecutor {
    /// Creates a new mock executor.
    pub fn new() -> Self {
        Self
    }

    /// Executes a supported mock operation.
    ///
    /// Authorization and registry validation must happen before
    /// this method is called by the trusted orchestration layer.
    pub fn execute(&self, request: &ToolRequest) -> Result<ExecutionResult, ExecutionError> {
        match (request.tool().as_str(), request.operation().as_str()) {
            ("database", "read") => self.execute_database_read(request),
            ("database", _) => Err(ExecutionError::UnsupportedOperation),
            _ => Err(ExecutionError::UnsupportedTool),
        }
    }

    fn execute_database_read(
        &self,
        request: &ToolRequest,
    ) -> Result<ExecutionResult, ExecutionError> {
        let arguments = request
            .arguments()
            .as_object()
            .ok_or(ExecutionError::ExpectedObjectArguments)?;

        let table = arguments
            .get("table")
            .ok_or(ExecutionError::MissingTableArgument)?
            .as_str()
            .ok_or(ExecutionError::InvalidTableArgument)?;

        if table.trim().is_empty() {
            return Err(ExecutionError::InvalidTableArgument);
        }

        // This is simulated data. No real database is accessed.
        let output = json!({
            "table": table,
            "rows": [
                {
                    "id": 1,
                    "name": "Mock record"
                }
            ],
            "message": "Mock database read completed"
        });

        Ok(ExecutionResult::new(request, output))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    use crate::identity::{AgentId, AgentIdentity, Role};
    use serde_json::json;

    fn make_request(tool: &str, operation: &str, arguments: Value) -> ToolRequest {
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
}
