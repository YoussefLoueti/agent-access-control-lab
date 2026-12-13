use crate::authz::ToolRequest;

use super::{ApprovalDecision, ApprovalReview, ApprovalStatus};

/// Represents a tool request awaiting or undergoing human approval.
#[derive(Debug)]
pub(crate) struct PendingApproval {
    request: ToolRequest,
    status: ApprovalStatus,
    review: Option<ApprovalReview>,
}

/// Errors produced during approval state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApprovalTransitionError {
    NotPending,
    NoReview,
    ReviewAlreadyExists,
    InvalidTransition,
}

impl PendingApproval {
    /// Creates a pending approval from the original tool request.
    pub fn new(request: ToolRequest) -> Self {
        Self {
            request,
            status: ApprovalStatus::Pending,
            review: None,
        }
    }

    /// Returns the original tool request.
    pub fn request(&self) -> &ToolRequest {
        &self.request
    }

    /// Returns the current approval status.
    #[cfg(test)]
    pub(crate) fn status(&self) -> ApprovalStatus {
        self.status
    }

    /// Returns the human review, if one has been submitted.
    pub fn review(&self) -> Option<&ApprovalReview> {
        self.review.as_ref()
    }

    /// Claims the pending request for a human review.
    pub(crate) fn begin_review(
        &mut self,
        review: ApprovalReview,
    ) -> Result<(), ApprovalTransitionError> {
        if self.status != ApprovalStatus::Pending {
            return Err(ApprovalTransitionError::NotPending);
        }

        if self.review.is_some() {
            return Err(ApprovalTransitionError::ReviewAlreadyExists);
        }

        self.review = Some(review);
        self.status = ApprovalStatus::DecisionInProgress;

        Ok(())
    }

    /// Commits the review after its audit record is successfully written.
    pub(crate) fn commit_review(&mut self) -> Result<(), ApprovalTransitionError> {
        if self.status != ApprovalStatus::DecisionInProgress {
            return Err(ApprovalTransitionError::InvalidTransition);
        }

        let review = self
            .review
            .as_ref()
            .ok_or(ApprovalTransitionError::NoReview)?;

        self.status = match review.decision() {
            ApprovalDecision::Approve => ApprovalStatus::Approved,
            ApprovalDecision::Reject => ApprovalStatus::Rejected,
        };

        Ok(())
    }

    /// Locks the request when the review audit outcome is uncertain.
    pub(crate) fn mark_audit_uncertain(&mut self) -> Result<(), ApprovalTransitionError> {
        if self.status != ApprovalStatus::DecisionInProgress {
            return Err(ApprovalTransitionError::InvalidTransition);
        }

        if self.review.is_none() {
            return Err(ApprovalTransitionError::NoReview);
        }

        self.status = ApprovalStatus::DecisionAuditUncertain;

        Ok(())
    }
    /// Claims an approved request for one-time execution.
    pub(crate) fn begin_execution(&mut self) -> Result<(), ApprovalTransitionError> {
        if self.status != ApprovalStatus::Approved {
            return Err(ApprovalTransitionError::InvalidTransition);
        }

        self.status = ApprovalStatus::ExecutionInProgress;

        Ok(())
    }
    /// Marks the request as successfully executed.
    pub(crate) fn mark_executed(&mut self) -> Result<(), ApprovalTransitionError> {
        if self.status != ApprovalStatus::ExecutionInProgress {
            return Err(ApprovalTransitionError::InvalidTransition);
        }

        self.status = ApprovalStatus::Executed;

        Ok(())
    }

    /// Marks the request when execution fails.
    pub(crate) fn mark_execution_failed(&mut self) -> Result<(), ApprovalTransitionError> {
        if self.status != ApprovalStatus::ExecutionInProgress {
            return Err(ApprovalTransitionError::InvalidTransition);
        }

        self.status = ApprovalStatus::ExecutionFailed;

        Ok(())
    }
}
