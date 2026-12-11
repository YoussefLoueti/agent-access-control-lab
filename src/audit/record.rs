use std::time::SystemTime;

use crate::authz::{Decision, Operation, RequestId, Tool, ToolRequest};
use crate::identity::AgentIdentity;

/// A snapshot of an authorization decision for auditing.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditRecord {
    request_id: RequestId,
    timestamp: SystemTime,
    identity: AgentIdentity,
    tool: Tool,
    operation: Operation,
    decision: Decision,
}

impl AuditRecord {
    /// Creates an audit record from a request and its authorization decision.
    pub fn from_decision(request: &ToolRequest, decision: &Decision) -> Self {
        Self {
            request_id: request.request_id().clone(),
            timestamp: request.timestamp(),
            identity: request.identity().clone(),
            tool: request.tool().clone(),
            operation: request.operation().clone(),
            decision: decision.clone(),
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

    pub fn decision(&self) -> &Decision {
        &self.decision
    }
}

/// Status of a tool execution attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionStatus {
    Success,
    Failure,
}

/// A snapshot of a tool execution outcome for auditing.
///
/// Recorded separately from the authorization decision (see `AuditRecord`),
/// so that an execution failure never erases the decision that preceded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionAuditRecord {
    request_id: RequestId,
    timestamp: SystemTime,
    tool: Tool,
    operation: Operation,
    status: ExecutionStatus,
    detail: String,
}

impl ExecutionAuditRecord {
    /// Creates an execution audit record for a request and its outcome.
    ///
    /// The timestamp is reused from the originating `ToolRequest` (D-013) so
    /// the authorization and execution records of one request correlate on
    /// both request ID and timestamp.
    pub fn new(request: &ToolRequest, status: ExecutionStatus, detail: impl Into<String>) -> Self {
        Self {
            request_id: request.request_id().clone(),
            timestamp: request.timestamp(),
            tool: request.tool().clone(),
            operation: request.operation().clone(),
            status,
            detail: detail.into(),
        }
    }

    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    pub fn timestamp(&self) -> SystemTime {
        self.timestamp
    }

    pub fn tool(&self) -> &Tool {
        &self.tool
    }

    pub fn operation(&self) -> &Operation {
        &self.operation
    }

    pub fn status(&self) -> ExecutionStatus {
        self.status
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }
}
