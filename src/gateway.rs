use std::io;
use std::time::SystemTime;

use crate::approval::{ApprovalDecision, ApprovalManager, ApprovalManagerError, ApprovalReview};
use crate::audit::{AuditLogger, AuditRecord, ExecutionStatus, RegistryRejectionReason};
use crate::authz::{Decision, DecisionError, Effect, IncomingToolRequest, RequestId, ToolRequest};
use crate::identity::AgentIdentity;
use crate::policy::{LoadedPolicy, PolicyEngine};
use crate::tools::{
    ExecutionError, ExecutionResult, MockToolExecutor, RegistryLookupError, ToolRegistry,
};

/// Errors produced while processing a gateway request.
#[derive(Debug)]
pub enum GatewayError {
    RegistryRejected(RegistryRejectionReason),
    Audit(io::Error),
    Policy(DecisionError),
    Approval(ApprovalManagerError),
    Execution(ExecutionError),
    ExecutionAudit {
        execution_succeeded: bool,
        source: io::Error,
    },
}
/// Coordinates authorization, auditing, approval, and tool execution.
pub struct Gateway {
    registry: ToolRegistry,
    policy: LoadedPolicy,
    audit_logger: AuditLogger,
    executor: MockToolExecutor,
    approval_manager: ApprovalManager,
}

impl Gateway {
    /// Creates a gateway with its required security components.
    pub fn new(registry: ToolRegistry, policy: LoadedPolicy, audit_logger: AuditLogger) -> Self {
        Self {
            registry,
            policy,
            audit_logger,
            executor: MockToolExecutor::new(),
            approval_manager: ApprovalManager::default(),
        }
    }
    /// Validates a request against the trusted tool registry.
    ///
    /// Registry rejections are audited before being returned.
    fn validate_registry(&self, request: &ToolRequest) -> Result<(), GatewayError> {
        let rejection_reason = match self.registry.validate(request.tool(), request.operation()) {
            Ok(()) => return Ok(()),

            Err(RegistryLookupError::UnknownTool) => RegistryRejectionReason::UnknownTool,

            Err(RegistryLookupError::UnknownOperation) => RegistryRejectionReason::UnknownOperation,
        };

        let record = AuditRecord::from_registry_rejection(request, rejection_reason);

        self.audit_logger
            .append(&record)
            .map_err(GatewayError::Audit)?;

        Err(GatewayError::RegistryRejected(rejection_reason))
    }
    /// Evaluates a registry-validated request against the loaded policy.
    fn evaluate_policy(&self, request: &ToolRequest) -> Result<Decision, GatewayError> {
        PolicyEngine::evaluate(request, self.policy.policy()).map_err(GatewayError::Policy)
    }
    /// Records the authorization decision before any further action.
    fn audit_decision(
        &self,
        request: &ToolRequest,
        decision: &Decision,
    ) -> Result<(), GatewayError> {
        let record = AuditRecord::from_decision(request, decision);

        self.audit_logger
            .append(&record)
            .map_err(GatewayError::Audit)
    }
    /// Routes a successfully audited authorization decision.
    fn route_decision(
        &mut self,
        request: &ToolRequest,
        decision: &Decision,
    ) -> Result<DecisionRoute, GatewayError> {
        match decision.effect() {
            Effect::Allow => Ok(DecisionRoute::Execute),
            Effect::Deny => Ok(DecisionRoute::Denied),
            Effect::RequireApproval => {
                self.approval_manager
                    .add_pending_request(request.clone())
                    .map_err(GatewayError::Approval)?;

                Ok(DecisionRoute::AwaitingApproval)
            }
        }
    }

    /// Processes untrusted input using a trusted agent identity.
    /// authorization, auditing, and decision routing.
    pub fn process_request(
        &mut self,
        incoming_request: IncomingToolRequest,
        trusted_identity: AgentIdentity,
    ) -> Result<GatewayResponse, GatewayError> {
        // Generate trusted request metadata.
        let request_id = RequestId::new(uuid::Uuid::new_v4().to_string())
            .expect("UUID v4 must produce a non-empty request ID");

        let timestamp = SystemTime::now();

        // Construct the internal trusted request.
        let request = ToolRequest::new(
            request_id.clone(),
            timestamp,
            trusted_identity,
            incoming_request.tool().clone(),
            incoming_request.operation().clone(),
            incoming_request.arguments().clone(),
        );

        self.validate_registry(&request)?;

        let decision = self.evaluate_policy(&request)?;
        self.audit_decision(&request, &decision)?;

        let outcome = match self.route_decision(&request, &decision)? {
            DecisionRoute::Execute => {
                let result = self.execute_and_audit(&request)?;
                GatewayOutcome::Executed(result)
            }
            DecisionRoute::Denied => GatewayOutcome::Denied,
            DecisionRoute::AwaitingApproval => GatewayOutcome::AwaitingApproval,
        };

        Ok(GatewayResponse {
            request_id,
            outcome,
        })
    }

    /// Executes an authorized request and audits its outcome.
    fn execute_and_audit(&self, request: &ToolRequest) -> Result<ExecutionResult, GatewayError> {
        match self.executor.execute(request) {
            Ok(result) => {
                let record = AuditRecord::from_execution(request, ExecutionStatus::Succeeded);

                self.audit_logger.append(&record).map_err(|source| {
                    GatewayError::ExecutionAudit {
                        execution_succeeded: true,
                        source,
                    }
                })?;

                Ok(result)
            }

            Err(error) => {
                let record = AuditRecord::from_execution(request, ExecutionStatus::Failed);

                self.audit_logger.append(&record).map_err(|source| {
                    GatewayError::ExecutionAudit {
                        execution_succeeded: false,
                        source,
                    }
                })?;

                Err(GatewayError::Execution(error))
            }
        }
    }
    pub fn review_request(
        &mut self,
        request_id: &RequestId,
        review: ApprovalReview,
    ) -> Result<GatewayResponse, GatewayError> {
        self.approval_manager
            .begin_review(request_id, review)
            .map_err(GatewayError::Approval)?;

        let (request, review) = {
            let pending =
                self.approval_manager
                    .get_request(request_id)
                    .ok_or(GatewayError::Approval(
                        ApprovalManagerError::RequestNotFound,
                    ))?;

            let review = pending
                .review()
                .expect("review must exist after begin_review");

            (pending.request().clone(), review.clone())
        };

        let record = AuditRecord::from_human_review(&request, &review);

        if let Err(error) = self.audit_logger.append(&record) {
            self.approval_manager
                .mark_audit_uncertain(request_id)
                .map_err(GatewayError::Approval)?;

            return Err(GatewayError::Audit(error));
        }

        self.approval_manager
            .commit_review(request_id)
            .map_err(GatewayError::Approval)?;

        match review.decision() {
            ApprovalDecision::Reject => Ok(GatewayResponse {
                request_id: request_id.clone(),
                outcome: GatewayOutcome::Denied,
            }),
            ApprovalDecision::Approve => {
                self.approval_manager
                    .begin_execution(request_id)
                    .map_err(GatewayError::Approval)?;

                let result = self.execute_and_audit(&request);

                match result {
                    Ok(result) => {
                        self.approval_manager
                            .mark_executed(request_id)
                            .map_err(GatewayError::Approval)?;

                        Ok(GatewayResponse {
                            request_id: request_id.clone(),
                            outcome: GatewayOutcome::Executed(result),
                        })
                    }
                    Err(error) => {
                        let execution_succeeded = match &error {
                            GatewayError::ExecutionAudit {
                                execution_succeeded,
                                ..
                            } => *execution_succeeded,

                            GatewayError::Execution(_) => false,

                            _ => return Err(error),
                        };

                        if execution_succeeded {
                            self.approval_manager
                                .mark_executed(request_id)
                                .map_err(GatewayError::Approval)?;
                        } else {
                            self.approval_manager
                                .mark_execution_failed(request_id)
                                .map_err(GatewayError::Approval)?;
                        }

                        Err(error)
                    }
                }
            }
        }
    }
}

/// Describes what the Gateway decided to do with a request.
#[derive(Debug, Clone, PartialEq)]
pub enum GatewayOutcome {
    Executed(ExecutionResult),
    Denied,
    AwaitingApproval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecisionRoute {
    Execute,
    Denied,
    AwaitingApproval,
}

pub struct GatewayResponse {
    request_id: RequestId,
    outcome: GatewayOutcome,
}

impl GatewayResponse {
    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    pub fn outcome(&self) -> &GatewayOutcome {
        &self.outcome
    }
}
