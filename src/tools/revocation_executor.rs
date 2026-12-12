use std::sync::Arc;

use serde_json::json;

use crate::authz::ToolRequest;
use crate::identity::{RevocationList, RevocationTarget};

use super::{ExecutionError, ExecutionResult, ToolExecutor};

/// Executes `credentials.revoke`.
///
/// Revoking is itself a tool call: it only runs after the gateway has
/// authenticated the caller, checked the registry and the policy, and
/// audited the decision. Arguments: `{ "kind": "credential" | "agent" | "user",
/// "target": "<id>" }`.
pub struct RevocationExecutor {
    revocations: Arc<RevocationList>,
}

impl RevocationExecutor {
    pub fn new(revocations: Arc<RevocationList>) -> Self {
        Self { revocations }
    }
}

impl ToolExecutor for RevocationExecutor {
    fn execute(&self, request: &ToolRequest) -> Result<ExecutionResult, ExecutionError> {
        if request.operation().as_str() != "revoke" {
            return Err(ExecutionError::UnsupportedOperation);
        }

        let arguments = request
            .arguments()
            .as_object()
            .ok_or(ExecutionError::ExpectedObjectArguments)?;
        let kind = arguments.get("kind").and_then(|value| value.as_str()).unwrap_or("");
        let target_id = arguments.get("target").and_then(|value| value.as_str()).unwrap_or("");
        let target = RevocationTarget::parse(kind, target_id).ok_or(ExecutionError::InvalidArgument)?;

        let identity = request.identity();
        let revoked_by = match identity.on_behalf_of() {
            Some(user) => format!("{} for {}", identity.id().as_str(), user.as_str()),
            None => identity.id().as_str().to_owned(),
        };

        let newly_revoked = self
            .revocations
            .revoke(target, &revoked_by)
            .map_err(|_| ExecutionError::PersistenceFailed)?;

        Ok(ExecutionResult::new(
            request,
            json!({
                "kind": kind.trim(),
                "target": target_id.trim(),
                "revoked": true,
                "already_revoked": !newly_revoked,
                "message": if newly_revoked { "Revocation recorded" } else { "Already revoked" },
            }),
        ))
    }
}
