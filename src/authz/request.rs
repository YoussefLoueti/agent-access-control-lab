use serde_json::Value;
use std::time::SystemTime;

use crate::identity::AgentIdentity;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tool(String);

impl Tool {
    pub fn new(name: impl Into<String>) -> Result<Self, RequestError> {
        let name = name.into();

        if name.trim().is_empty() {
            return Err(RequestError::EmptyToolName);
        }

        Ok(Self(name.trim().to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Operation(String);

impl Operation {
    pub fn new(name: impl Into<String>) -> Result<Self, RequestError> {
        let name = name.into();

        if name.trim().is_empty() {
            return Err(RequestError::EmptyOperationName);
        }

        Ok(Self(name.trim().to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RequestId(String);

impl RequestId {
    pub fn new(id: impl Into<String>) -> Result<Self, RequestError> {
        let id = id.into();

        if id.trim().is_empty() {
            return Err(RequestError::EmptyRequestId);
        }

        Ok(Self(id.trim().to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Represents untrusted input received from an agent.
///
/// It contains only the operation the agent wants to perform.
/// Trusted identity and request metadata are added by the Gateway.
#[derive(Debug, Clone, PartialEq)]
pub struct IncomingToolRequest {
    tool: Tool,
    operation: Operation,
    arguments: Value,
}

impl IncomingToolRequest {
    pub fn new(tool: Tool, operation: Operation, arguments: Value) -> Self {
        Self {
            tool,
            operation,
            arguments,
        }
    }

    pub fn tool(&self) -> &Tool {
        &self.tool
    }

    pub fn operation(&self) -> &Operation {
        &self.operation
    }

    pub fn arguments(&self) -> &Value {
        &self.arguments
    }
}

/// Represents an enriched request created by the Gateway.
///
/// Unlike `IncomingToolRequest`, this structure contains trusted
/// request metadata, including the identity assigned by the
/// trusted application and the request ID and timestamp.
///
/// It is used internally by the authorization, audit, approval,
/// and execution components.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolRequest {
    request_id: RequestId,
    timestamp: SystemTime,
    identity: AgentIdentity,
    tool: Tool,
    operation: Operation,
    arguments: Value,
}

impl ToolRequest {
    pub fn new(
        request_id: RequestId,
        timestamp: SystemTime,
        identity: AgentIdentity,
        tool: Tool,
        operation: Operation,
        arguments: Value,
    ) -> Self {
        Self {
            request_id,
            timestamp,
            identity,
            tool,
            operation,
            arguments,
        }
    }

    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    pub fn timestamp(&self) -> SystemTime {
        self.timestamp
    }

    pub fn identity(&self) -> &AgentIdentity {
        &self.identity
    }

    pub fn tool(&self) -> &Tool {
        &self.tool
    }

    pub fn operation(&self) -> &Operation {
        &self.operation
    }

    pub fn arguments(&self) -> &Value {
        &self.arguments
    }
}

/// Errors produced while constructing request-related types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    EmptyToolName,
    EmptyOperationName,
    EmptyRequestId,
}
