use std::time::SystemTime;

use crate::approval::ApprovalReview;
use crate::authz::{Decision, Operation, RequestId, Tool, ToolRequest};
use crate::identity::AgentIdentity;

use super::{AuditOutcome, ExecutionStatus, RegistryRejectionReason};

/// A snapshot of an authorization decision for auditing.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditRecord {
    request_id: RequestId,
    timestamp: SystemTime,
    identity: AgentIdentity,
    tool: Tool,
    operation: Operation,
    outcome: AuditOutcome,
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
            outcome: AuditOutcome::AuthorizationDecision(decision.clone()),
        }
    }

    /// Creates an audit record from a request rejected by the tool registry.
    pub fn from_registry_rejection(request: &ToolRequest, reason: RegistryRejectionReason) -> Self {
        Self {
            request_id: request.request_id().clone(),
            timestamp: request.timestamp(),
            identity: request.identity().clone(),
            tool: request.tool().clone(),
            operation: request.operation().clone(),
            outcome: AuditOutcome::RegistryRejection(reason),
        }
    }

    /// Creates an audit record from a human review.
    pub fn from_human_review(request: &ToolRequest, review: &ApprovalReview) -> Self {
        Self {
            request_id: request.request_id().clone(),
            timestamp: request.timestamp(),
            identity: request.identity().clone(),
            tool: request.tool().clone(),
            operation: request.operation().clone(),
            outcome: AuditOutcome::HumanReview(review.clone()),
        }
    }

    pub fn from_execution(request: &ToolRequest, status: ExecutionStatus) -> Self {
        Self {
            request_id: request.request_id().clone(),
            timestamp: request.timestamp(),
            identity: request.identity().clone(),
            tool: request.tool().clone(),
            operation: request.operation().clone(),
            outcome: AuditOutcome::Execution(status),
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

    pub fn outcome(&self) -> &AuditOutcome {
        &self.outcome
    }
}
