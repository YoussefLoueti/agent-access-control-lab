use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use super::{AuditRecord, ExecutionAuditRecord, ExecutionStatus};
use crate::authz::{DenialReason, Effect};
use crate::identity::AgentIdentity;

/// Appends authorization and execution audit records to a JSONL file.
pub struct AuditLogger {
    path: PathBuf,
}

impl AuditLogger {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Appends one authorization decision record.
    pub fn append(&self, record: &AuditRecord) -> io::Result<()> {
        let timestamp = timestamp_value(record.timestamp())?;

        let entry = json!({
            "record_type": "authorization",
            "request_id": record.request_id().as_str(),
            "timestamp": timestamp,
            "identity": identity_value(record.identity()),
            "tool": record.tool().as_str(),
            "operation": record.operation().as_str(),
            "decision": {
                "effect": match record.decision().effect() {
                    Effect::Allow => "allow",
                    Effect::Deny => "deny",
                    Effect::RequireApproval => "require_approval",
                },
                "reason": record.decision().reason(),
                "matched_rule_id": record
                    .decision()
                    .matched_rule_id()
                    .map(|id| id.as_str()),
                "denial_reason": record
                    .decision()
                    .denial_reason()
                    .map(|reason| match reason {
                        DenialReason::UnknownTool => "unknown_tool",
                        DenialReason::UnknownOperation => "unknown_operation",
                        DenialReason::NoMatchingRule => "no_matching_rule",
                        DenialReason::ExplicitDeny => "explicit_deny",
                        DenialReason::OutOfScope => "out_of_scope",
                    })
            }
        });

        self.write_entry(&entry)
    }

    /// Appends one execution outcome record.
    ///
    /// Written separately from the authorization record so an execution
    /// failure cannot erase the decision that authorized it.
    pub fn append_execution(&self, record: &ExecutionAuditRecord) -> io::Result<()> {
        let timestamp = timestamp_value(record.timestamp())?;

        let entry = json!({
            "record_type": "execution",
            "request_id": record.request_id().as_str(),
            "timestamp": timestamp,
            "tool": record.tool().as_str(),
            "operation": record.operation().as_str(),
            "execution": {
                "status": match record.status() {
                    ExecutionStatus::Success => "success",
                    ExecutionStatus::Failure => "failure",
                },
                "detail": record.detail(),
            }
        });

        self.write_entry(&entry)
    }

    /// Appends one failed-authentication record.
    ///
    /// A refused credential is a security signal (forged or leaked token,
    /// brute force), so it must be traceable even though no identity — and
    /// therefore no `ToolRequest` — exists. Tool and operation are the
    /// caller's unverified claims; JSON serialization keeps them on one line.
    pub fn append_auth_failure(&self, tool: &str, operation: &str, reason: &str) -> io::Result<()> {
        let timestamp = timestamp_value(SystemTime::now())?;

        let entry = json!({
            "record_type": "authentication",
            "timestamp": timestamp,
            "tool": tool,
            "operation": operation,
            "authentication": {
                "status": "failure",
                "reason": reason,
            }
        });

        self.write_entry(&entry)
    }

    /// Appends one credential-broker event (`issued` or `rotated`).
    ///
    /// Records the non-secret credential id, its parent, task, scope and
    /// expiry — never the token itself.
    pub fn append_credential_event(&self, event: &str, identity: &AgentIdentity) -> io::Result<()> {
        let entry = json!({
            "record_type": "credential",
            "timestamp": timestamp_value(SystemTime::now())?,
            "event": event,
            "identity": identity_value(identity),
        });

        self.write_entry(&entry)
    }

    /// Serializes one JSON entry and appends it as a single line.
    fn write_entry(&self, entry: &Value) -> io::Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let mut line = Vec::new();

        serde_json::to_writer(&mut line, entry)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

        line.push(b'\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;

        file.write_all(&line)?;
        file.flush()?;

        Ok(())
    }
}

/// The audited view of an identity. Contains no secret.
fn identity_value(identity: &AgentIdentity) -> Value {
    json!({
        "agent_id": identity.id().as_str(),
        "roles": identity.roles().iter().map(|role| role.as_str()).collect::<Vec<_>>(),
        "credential_id": identity.credential_id(),
        // Parent credential of a broker-issued credential (null otherwise).
        "issued_from": identity.issued_from(),
        // The human user the agent acted for (null = acting on its own).
        "on_behalf_of": identity.on_behalf_of().map(|user| user.as_str()),
        // Task binding of the credential (null = not task-bound).
        "task": identity.task(),
        "scope": identity.scope(),
        "expires_at": identity.expires_at().and_then(unix_seconds)
    })
}

/// Seconds since the Unix epoch, or `None` for a pre-epoch instant.
fn unix_seconds(instant: SystemTime) -> Option<u64> {
    instant.duration_since(UNIX_EPOCH).ok().map(|elapsed| elapsed.as_secs())
}

/// Converts a timestamp into a `{ unix_seconds, subsec_nanos }` JSON object.
fn timestamp_value(timestamp: SystemTime) -> io::Result<Value> {
    let elapsed = timestamp
        .duration_since(UNIX_EPOCH)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

    Ok(json!({
        "unix_seconds": elapsed.as_secs(),
        "subsec_nanos": elapsed.subsec_nanos()
    }))
}
