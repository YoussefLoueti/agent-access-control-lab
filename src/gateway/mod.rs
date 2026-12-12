//! Gateway orchestration.
//!
//! This is the trusted layer that connects an identity-bearing tool request
//! to registry validation, deterministic policy evaluation, auditing,
//! optional human approval, and controlled (mock) execution.
//!
//! Security invariants enforced here:
//! - Unknown tools or operations are denied and never executed (D-006).
//! - A task-scoped credential cannot reach an operation outside its scope,
//!   whatever its roles allow (scope narrows, the policy still decides).
//! - A denied request never reaches the executor.
//! - The authorization decision is audited *before* execution. If auditing
//!   fails, the request is not executed (fail-closed; architecture design
//!   principles 5 and 7).

use std::io;

use crate::audit::{AuditLogger, AuditRecord, ExecutionAuditRecord, ExecutionStatus};
use crate::authz::{Decision, DecisionError, DenialReason, Effect, ToolRequest};
use crate::policy::{Policy, PolicyEngine};
use crate::tools::{
    ExecutionError, ExecutionResult, RegistryLookupError, ToolExecutor, ToolRegistry,
};

/// A human approver's answer for a `RequireApproval` decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalResponse {
    Approved,
    Rejected,
}

/// The outcome of handling a single tool request end to end.
#[derive(Debug)]
pub enum GatewayOutcome {
    /// Authorized (directly or after approval) and executed.
    Executed {
        decision: Decision,
        result: ExecutionResult,
    },
    /// Blocked: default deny, explicit deny, unknown tool/operation, or a
    /// rejected approval. The decision was recorded; the executor was not
    /// invoked.
    Blocked { decision: Decision },
}

/// Errors that abort request handling without producing a normal outcome.
#[derive(Debug)]
pub enum GatewayError {
    /// A decision could not be constructed (invariant violation).
    Decision(DecisionError),
    /// Auditing the decision failed; execution was therefore skipped.
    Audit(io::Error),
    /// Mock execution failed after the request was authorized.
    Execution(ExecutionError),
}

impl From<DecisionError> for GatewayError {
    fn from(error: DecisionError) -> Self {
        Self::Decision(error)
    }
}

/// Orchestrates a single tool request through the security mediation layer.
///
/// `approve` is invoked only when the policy decision is `RequireApproval`,
/// and only after the decision has been recorded in the audit trail.
pub fn handle_request(
    request: &ToolRequest,
    registry: &ToolRegistry,
    policy: &Policy,
    executor: &impl ToolExecutor,
    logger: &AuditLogger,
    approve: impl FnOnce(&ToolRequest, &Decision) -> ApprovalResponse,
) -> Result<GatewayOutcome, GatewayError> {
    // 1. Registry validation. Unknown tools/operations are denied and never
    //    forwarded (D-006). The denial is still recorded.
    if let Err(lookup_error) = registry.validate(request.tool(), request.operation()) {
        let (reason, denial) = match lookup_error {
            RegistryLookupError::UnknownTool => (
                "The requested tool is not registered.",
                DenialReason::UnknownTool,
            ),
            RegistryLookupError::UnknownOperation => (
                "The requested operation is not supported by this tool.",
                DenialReason::UnknownOperation,
            ),
        };

        let decision = Decision::new(Effect::Deny, reason.to_owned(), None, Some(denial))?;
        audit(logger, request, &decision)?;
        return Ok(GatewayOutcome::Blocked { decision });
    }

    // 1b. Task scope. A credential issued for a task may only be used for the
    //     operations listed in its scope. Checked before the policy so that
    //     roles can never widen it; the denial is still recorded.
    if !request
        .identity()
        .permits(request.tool().as_str(), request.operation().as_str())
    {
        let decision = Decision::new(
            Effect::Deny,
            "The credential is scoped to a task that does not include this operation.".to_owned(),
            None,
            Some(DenialReason::OutOfScope),
        )?;
        audit(logger, request, &decision)?;
        return Ok(GatewayOutcome::Blocked { decision });
    }

    // 2. Authorization: deterministic policy evaluation.
    let decision = PolicyEngine::evaluate(request, policy)?;

    // 3. Audit the decision BEFORE any execution. Fail closed: if the
    //    decision cannot be recorded, the request is not executed.
    audit(logger, request, &decision)?;

    // 4. Decision handling. A denied request never reaches the executor.
    match decision.effect() {
        Effect::Deny => Ok(GatewayOutcome::Blocked { decision }),
        Effect::Allow => execute(executor, request, decision, logger),
        Effect::RequireApproval => match approve(request, &decision) {
            ApprovalResponse::Approved => execute(executor, request, decision, logger),
            ApprovalResponse::Rejected => Ok(GatewayOutcome::Blocked { decision }),
        },
    }
}

fn audit(
    logger: &AuditLogger,
    request: &ToolRequest,
    decision: &Decision,
) -> Result<(), GatewayError> {
    let record = AuditRecord::from_decision(request, decision);
    logger.append(&record).map_err(GatewayError::Audit)
}

/// Executes the request and records the execution outcome in the audit trail,
/// whether it succeeds or fails.
fn execute(
    executor: &impl ToolExecutor,
    request: &ToolRequest,
    decision: Decision,
    logger: &AuditLogger,
) -> Result<GatewayOutcome, GatewayError> {
    match executor.execute(request) {
        Ok(result) => {
            let detail = result
                .output()
                .get("message")
                .and_then(|value| value.as_str())
                .unwrap_or("mock execution completed")
                .to_owned();

            let record = ExecutionAuditRecord::new(request, ExecutionStatus::Success, detail);
            logger
                .append_execution(&record)
                .map_err(GatewayError::Audit)?;

            Ok(GatewayOutcome::Executed { decision, result })
        }
        Err(error) => {
            let record =
                ExecutionAuditRecord::new(request, ExecutionStatus::Failure, format!("{error:?}"));
            logger
                .append_execution(&record)
                .map_err(GatewayError::Audit)?;

            Err(GatewayError::Execution(error))
        }
    }
}
