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
