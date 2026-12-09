use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::UNIX_EPOCH;

use serde_json::json;

use super::AuditRecord;
use crate::authz::{DenialReason, Effect};

/// Appends authorization audit records to a JSONL file.
pub struct AuditLogger {
    path: PathBuf,
}

impl AuditLogger {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Appends one audit record as a JSON object followed by a newline.
    pub fn append(&self, record: &AuditRecord) -> io::Result<()> {
        let timestamp = record
            .timestamp()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

        let entry = json!({
            "request_id": record.request_id().as_str(),
            "timestamp": {
                "unix_seconds": timestamp.as_secs(),
                "subsec_nanos": timestamp.subsec_nanos()
            },
            "identity": {
                "agent_id": record.identity().id().as_str(),
                "roles": record.identity()
                    .roles()
                    .iter()
                    .map(|role| role.as_str())
                    .collect::<Vec<_>>()
            },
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
                    })
            }
        });

        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let mut line = Vec::new();

        serde_json::to_writer(&mut line, &entry)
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
