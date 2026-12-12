use crate::approval::ApprovalReview;
use crate::authz::Decision;

/// Identifies why a request was rejected by the tool registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryRejectionReason {
    UnknownTool,
    UnknownOperation,
}

/// Represents the outcome recorded for a tool request.
#[derive(Debug, Clone, PartialEq)]
pub enum AuditOutcome {
    AuthorizationDecision(Decision),
    RegistryRejection(RegistryRejectionReason),
    HumanReview(ApprovalReview),
    Execution(ExecutionStatus),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionStatus {
    Succeeded,
    Failed,
}
