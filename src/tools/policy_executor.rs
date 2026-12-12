use std::sync::Arc;

use serde_json::json;

use crate::authz::ToolRequest;
use crate::policy::{PolicyStore, PolicyStoreError, ReloadOutcome};

use super::{ExecutionError, ExecutionResult, ToolExecutor};

/// Executes `policy.reload`: re-reads `policy.json` and applies it if it is
/// a valid, strictly newer revision.
///
/// Like revocation, changing the policy is itself a mediated tool call: the
/// caller is authenticated, the *current* policy must allow it, and both the
/// decision and the outcome land in the audit trail.
pub struct PolicyReloadExecutor {
    store: Arc<PolicyStore>,
}

impl PolicyReloadExecutor {
    pub fn new(store: Arc<PolicyStore>) -> Self {
        Self { store }
    }
}

impl ToolExecutor for PolicyReloadExecutor {
    fn execute(&self, request: &ToolRequest) -> Result<ExecutionResult, ExecutionError> {
        if request.operation().as_str() != "reload" {
            return Err(ExecutionError::UnsupportedOperation);
        }

        let identity = request.identity();
        let loaded_by = match identity.on_behalf_of() {
            Some(user) => format!("{} for {}", identity.id().as_str(), user.as_str()),
            None => identity.id().as_str().to_owned(),
        };

        let output = match self.store.reload(&loaded_by) {
            Ok(ReloadOutcome::Reloaded { from, to }) => json!({
                "reloaded": true, "from_revision": from, "to_revision": to,
                "message": format!("Policy revision {to} is now in force (was {from})"),
            }),
            Ok(ReloadOutcome::Unchanged { revision }) => json!({
                "reloaded": false, "from_revision": revision, "to_revision": revision,
                "message": format!("Policy unchanged (revision {revision})"),
            }),
            Err(error) => return Err(ExecutionError::Refused(refusal(&error))),
        };

        Ok(ExecutionResult::new(request, output))
    }
}

/// A one-line reason, safe to show and to audit (no file contents).
fn refusal(error: &PolicyStoreError) -> String {
    match error {
        PolicyStoreError::RevisionWentBackwards { current, proposed } => {
            format!("revision went backwards ({proposed} < {current}); current policy kept")
        }
        PolicyStoreError::ContentChangedWithoutRevision { revision } => {
            format!("content changed but revision is still {revision}; bump the revision")
        }
        PolicyStoreError::PolicyIdChanged { current, proposed } => {
            format!("policy_id changed ({current} -> {proposed}); current policy kept")
        }
        PolicyStoreError::Load(load) => format!("invalid policy file ({load:?}); current policy kept"),
        PolicyStoreError::Io(_) | PolicyStoreError::MalformedHistory { .. } => {
            "policy file or history unreadable; current policy kept".to_owned()
        }
    }
}
