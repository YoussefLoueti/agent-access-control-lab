use super::{ApprovalDecision, ReviewReason, ReviewerId};

/// Records the human review of a pending tool request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalReview {
    reviewer_id: ReviewerId,
    decision: ApprovalDecision,
    reason: ReviewReason,
}

impl ApprovalReview {
    /// Creates a human review record.
    pub fn new(reviewer_id: ReviewerId, decision: ApprovalDecision, reason: ReviewReason) -> Self {
        Self {
            reviewer_id,
            decision,
            reason,
        }
    }

    pub fn reviewer_id(&self) -> &ReviewerId {
        &self.reviewer_id
    }

    pub fn decision(&self) -> ApprovalDecision {
        self.decision
    }

    pub fn reason(&self) -> &ReviewReason {
        &self.reason
    }
}
