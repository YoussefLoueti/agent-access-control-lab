/// Represents the lifecycle state of a human approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalStatus {
    /// Waiting for a human reviewer.
    Pending,

    /// A reviewer is currently processing a decision.
    DecisionInProgress,

    /// The approval decision was successfully audited.
    Approved,

    /// The rejection decision was successfully audited.
    Rejected,

    /// The audit write failed and the decision outcome is uncertain.
    DecisionAuditUncertain,

    /// The approved request has been claimed for execution.
    ExecutionInProgress,

    /// The approved request was executed successfully.
    Executed,

    /// Execution was attempted but failed.
    ExecutionFailed,
}
