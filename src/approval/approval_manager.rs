use std::collections::HashMap;

use crate::authz::RequestId;

use super::{ApprovalReview, ApprovalTransitionError, PendingApproval};

/// Manages pending and completed human approval requests.
#[derive(Debug, Default)]
pub struct ApprovalManager {
    pending_requests: HashMap<RequestId, PendingApproval>,
}

/// Errors produced when managing approval requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalManagerError {
    DuplicateRequestId,
    RequestNotFound,
    RequestNotPending,
}

impl ApprovalManager {
    /// Registers a request awaiting human approval.
    pub fn add_pending_request(
        &mut self,
        request: crate::authz::ToolRequest,
    ) -> Result<(), ApprovalManagerError> {
        let request_id = request.request_id().clone();

        if self.pending_requests.contains_key(&request_id) {
            return Err(ApprovalManagerError::DuplicateRequestId);
        }

        self.pending_requests
            .insert(request_id, PendingApproval::new(request));

        Ok(())
    }

    /// Begins reviewing a pending request.
    pub(crate) fn begin_review(
        &mut self,
        request_id: &RequestId,
        review: ApprovalReview,
    ) -> Result<(), ApprovalManagerError> {
        let pending = self
            .pending_requests
            .get_mut(request_id)
            .ok_or(ApprovalManagerError::RequestNotFound)?;

        pending.begin_review(review).map_err(|error| match error {
            ApprovalTransitionError::NotPending | ApprovalTransitionError::ReviewAlreadyExists => {
                ApprovalManagerError::RequestNotPending
            }
            ApprovalTransitionError::NoReview | ApprovalTransitionError::InvalidTransition => {
                ApprovalManagerError::RequestNotPending
            }
        })
    }

    /// Commits a review after its audit record has been written successfully.
    pub(crate) fn commit_review(
        &mut self,
        request_id: &RequestId,
    ) -> Result<(), ApprovalManagerError> {
        let pending = self
            .pending_requests
            .get_mut(request_id)
            .ok_or(ApprovalManagerError::RequestNotFound)?;

        pending
            .commit_review()
            .map_err(|_| ApprovalManagerError::RequestNotPending)
    }

    /// Locks a review when its audit write fails and the outcome is uncertain.
    pub(crate) fn mark_audit_uncertain(
        &mut self,
        request_id: &RequestId,
    ) -> Result<(), ApprovalManagerError> {
        let pending = self
            .pending_requests
            .get_mut(request_id)
            .ok_or(ApprovalManagerError::RequestNotFound)?;

        pending
            .mark_audit_uncertain()
            .map_err(|_| ApprovalManagerError::RequestNotPending)
    }

    /// Returns an approval request by its ID, if it exists.
    pub fn get_request(&self, request_id: &RequestId) -> Option<&PendingApproval> {
        self.pending_requests.get(request_id)
    }
    /// Claims an approved request for one-time execution.
    pub(crate) fn begin_execution(
        &mut self,
        request_id: &RequestId,
    ) -> Result<(), ApprovalManagerError> {
        let pending = self
            .pending_requests
            .get_mut(request_id)
            .ok_or(ApprovalManagerError::RequestNotFound)?;

        pending
            .begin_execution()
            .map_err(|_| ApprovalManagerError::RequestNotPending)
    }

    /// Marks an approved request as successfully executed.
    pub(crate) fn mark_executed(
        &mut self,
        request_id: &RequestId,
    ) -> Result<(), ApprovalManagerError> {
        let pending = self
            .pending_requests
            .get_mut(request_id)
            .ok_or(ApprovalManagerError::RequestNotFound)?;

        pending
            .mark_executed()
            .map_err(|_| ApprovalManagerError::RequestNotPending)
    }

    /// Marks an approved request when execution fails.
    pub(crate) fn mark_execution_failed(
        &mut self,
        request_id: &RequestId,
    ) -> Result<(), ApprovalManagerError> {
        let pending = self
            .pending_requests
            .get_mut(request_id)
            .ok_or(ApprovalManagerError::RequestNotFound)?;

        pending
            .mark_execution_failed()
            .map_err(|_| ApprovalManagerError::RequestNotPending)
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use crate::approval::{
        ApprovalDecision, ApprovalReview, ApprovalStatus, ReviewReason, ReviewerId,
    };
    use crate::authz::{Operation, RequestId, Tool, ToolRequest};
    use crate::identity::{AgentId, AgentIdentity, Role};

    use super::{ApprovalManager, ApprovalManagerError};

    fn create_test_request() -> ToolRequest {
        let identity = AgentIdentity::new(
            AgentId::new("agent-01").unwrap(),
            vec![Role::new("analyst").unwrap()],
        )
        .unwrap();

        ToolRequest::new(
            RequestId::new("request-01").unwrap(),
            SystemTime::now(),
            identity,
            Tool::new("database").unwrap(),
            Operation::new("read").unwrap(),
            serde_json::json!({"table": "customers"}),
        )
    }

    fn create_approved_manager() -> (ApprovalManager, RequestId) {
        let request = create_test_request();
        let request_id = request.request_id().clone();

        let mut manager = ApprovalManager::default();
        manager.add_pending_request(request).unwrap();

        let review = ApprovalReview::new(
            ReviewerId::new("reviewer-01").unwrap(),
            ApprovalDecision::Approve,
            ReviewReason::new("Approved for testing").unwrap(),
        );

        manager.begin_review(&request_id, review).unwrap();
        manager.commit_review(&request_id).unwrap();

        (manager, request_id)
    }

    #[test]
    fn cannot_begin_execution_while_request_is_pending() {
        let request = create_test_request();
        let request_id = request.request_id().clone();

        let mut manager = ApprovalManager::default();
        manager.add_pending_request(request).unwrap();

        assert_eq!(
            manager.begin_execution(&request_id),
            Err(ApprovalManagerError::RequestNotPending)
        );
    }

    #[test]
    fn approved_request_can_begin_execution_only_once() {
        let (mut manager, request_id) = create_approved_manager();

        manager.begin_execution(&request_id).unwrap();

        assert_eq!(
            manager.begin_execution(&request_id),
            Err(ApprovalManagerError::RequestNotPending)
        );

        assert_eq!(
            manager.get_request(&request_id).unwrap().status(),
            ApprovalStatus::ExecutionInProgress
        );
    }

    #[test]
    fn successful_execution_reaches_executed_state() {
        let (mut manager, request_id) = create_approved_manager();

        manager.begin_execution(&request_id).unwrap();
        manager.mark_executed(&request_id).unwrap();

        assert_eq!(
            manager.get_request(&request_id).unwrap().status(),
            ApprovalStatus::Executed
        );

        assert_eq!(
            manager.begin_execution(&request_id),
            Err(ApprovalManagerError::RequestNotPending)
        );
    }

    #[test]
    fn failed_execution_cannot_be_retried() {
        let (mut manager, request_id) = create_approved_manager();

        manager.begin_execution(&request_id).unwrap();
        manager.mark_execution_failed(&request_id).unwrap();

        assert_eq!(
            manager.get_request(&request_id).unwrap().status(),
            ApprovalStatus::ExecutionFailed
        );

        assert_eq!(
            manager.begin_execution(&request_id),
            Err(ApprovalManagerError::RequestNotPending)
        );
    }

    #[test]
    fn rejected_request_cannot_begin_execution() {
        let request = create_test_request();
        let request_id = request.request_id().clone();

        let mut manager = ApprovalManager::default();
        manager.add_pending_request(request).unwrap();

        let review = ApprovalReview::new(
            ReviewerId::new("reviewer-01").unwrap(),
            ApprovalDecision::Reject,
            ReviewReason::new("Request not justified").unwrap(),
        );

        manager.begin_review(&request_id, review).unwrap();
        manager.commit_review(&request_id).unwrap();

        assert_eq!(
            manager.get_request(&request_id).unwrap().status(),
            ApprovalStatus::Rejected
        );

        assert_eq!(
            manager.begin_execution(&request_id),
            Err(ApprovalManagerError::RequestNotPending)
        );
    }
}
