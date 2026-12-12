use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

use agent_access_control_lab::audit::AuditLogger;
use agent_access_control_lab::authz::{
    Decision, DenialReason, Effect, Operation, RequestId, RuleId, Tool, ToolRequest,
};
use agent_access_control_lab::gateway::{
    ApprovalResponse, GatewayError, GatewayOutcome, handle_request,
};
use agent_access_control_lab::identity::{AgentId, AgentIdentity, Role};
use agent_access_control_lab::policy::{Policy, Rule};
use agent_access_control_lab::tools::{
    ExecutionError, ExecutionResult, MockToolExecutor, ToolExecutor, ToolRegistry,
};

// --------------------------------------------------
// TEST HELPERS
// --------------------------------------------------

/// Registry knowing a `database` tool with `read` and `delete` operations.
fn registry() -> ToolRegistry {
    let mut registry = ToolRegistry::new();
    registry
        .register(
            Tool::new("database").unwrap(),
            [Operation::new("read").unwrap(), Operation::new("delete").unwrap()],
        )
        .unwrap();
    registry
}

fn rule(id: &str, role: &str, tool: &str, operation: &str, effect: Effect) -> Rule {
    Rule::new(
        RuleId::new(id).unwrap(),
        Role::new(role).unwrap(),
        Tool::new(tool).unwrap(),
        Operation::new(operation).unwrap(),
        effect,
    )
}

fn request(roles: &[&str], tool: &str, operation: &str) -> ToolRequest {
    let identity = AgentIdentity::new(
        AgentId::new("agent-x").unwrap(),
        roles.iter().map(|role| Role::new(*role).unwrap()).collect(),
    )
    .unwrap();

    ToolRequest::new(
        RequestId::new("req-x").unwrap(),
        SystemTime::now(),
        identity,
        Tool::new(tool).unwrap(),
        Operation::new(operation).unwrap(),
        json!({ "table": "alerts" }),
    )
}

/// A unique temp audit path so tests do not interfere with each other.
fn temp_log() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("aacl-audit-{nanos}.jsonl"))
}

/// A stand-in executor that succeeds for any request. Proves the gateway
/// depends only on the `ToolExecutor` trait, not on the mock.
struct AlwaysOkExecutor;

impl ToolExecutor for AlwaysOkExecutor {
    fn execute(&self, request: &ToolRequest) -> Result<ExecutionResult, ExecutionError> {
        Ok(ExecutionResult::new(request, json!({ "status": "ok" })))
    }
}

fn approve_all(_: &ToolRequest, _: &Decision) -> ApprovalResponse {
    ApprovalResponse::Approved
}

fn reject_all(_: &ToolRequest, _: &Decision) -> ApprovalResponse {
    ApprovalResponse::Rejected
}

// --------------------------------------------------
// TESTS
// --------------------------------------------------

#[test]
fn allow_is_executed() {
    let log = temp_log();
    let policy =
        Policy::from_rules(vec![rule("r1", "analyst", "database", "read", Effect::Allow)]).unwrap();

    let outcome = handle_request(
        &request(&["analyst"], "database", "read"),
        &registry(),
        &policy,
        &MockToolExecutor::new(),
        &AuditLogger::new(&log),
        approve_all,
    )
    .unwrap();

    assert!(matches!(outcome, GatewayOutcome::Executed { .. }));
    let _ = std::fs::remove_file(&log);
}

#[test]
fn deny_never_reaches_the_executor() {
    let log = temp_log();
    // database/read IS executable, but the policy denies it, so it must be
    // blocked rather than executed.
    let policy =
        Policy::from_rules(vec![rule("r1", "analyst", "database", "read", Effect::Deny)]).unwrap();

    let outcome = handle_request(
        &request(&["analyst"], "database", "read"),
        &registry(),
        &policy,
        &MockToolExecutor::new(),
        &AuditLogger::new(&log),
        approve_all,
    )
    .unwrap();

    assert!(matches!(outcome, GatewayOutcome::Blocked { .. }));
    let _ = std::fs::remove_file(&log);
}

#[test]
fn default_deny_blocks_when_no_rule_matches() {
    let log = temp_log();
    let policy = Policy::new();

    let outcome = handle_request(
        &request(&["analyst"], "database", "read"),
        &registry(),
        &policy,
        &MockToolExecutor::new(),
        &AuditLogger::new(&log),
        approve_all,
    )
    .unwrap();

    assert!(matches!(outcome, GatewayOutcome::Blocked { .. }));
    let _ = std::fs::remove_file(&log);
}

#[test]
fn unknown_tool_is_blocked_and_recorded_as_such() {
    let log = temp_log();
    let policy = Policy::new();

    let outcome = handle_request(
        &request(&["analyst"], "payments", "transfer"),
        &registry(),
        &policy,
        &MockToolExecutor::new(),
        &AuditLogger::new(&log),
        approve_all,
    )
    .unwrap();

    match outcome {
        GatewayOutcome::Blocked { decision } => {
            assert_eq!(decision.effect(), Effect::Deny);
            assert_eq!(decision.denial_reason(), Some(DenialReason::UnknownTool));
        }
        other => panic!("expected a blocked unknown tool, got {other:?}"),
    }
    let _ = std::fs::remove_file(&log);
}

#[test]
fn unknown_operation_on_known_tool_is_blocked() {
    let log = temp_log();
    let policy = Policy::new();

    // "database" is registered, but "drop" is not a registered operation.
    let outcome = handle_request(
        &request(&["analyst"], "database", "drop"),
        &registry(),
        &policy,
        &MockToolExecutor::new(),
        &AuditLogger::new(&log),
        approve_all,
    )
    .unwrap();

    match outcome {
        GatewayOutcome::Blocked { decision } => {
            assert_eq!(decision.denial_reason(), Some(DenialReason::UnknownOperation));
        }
        other => panic!("expected a blocked unknown operation, got {other:?}"),
    }
    let _ = std::fs::remove_file(&log);
}

#[test]
fn approval_approved_is_executed() {
    let log = temp_log();
    let policy = Policy::from_rules(vec![rule(
        "r1",
        "administrator",
        "database",
        "read",
        Effect::RequireApproval,
    )])
    .unwrap();

    let outcome = handle_request(
        &request(&["administrator"], "database", "read"),
        &registry(),
        &policy,
        &MockToolExecutor::new(),
        &AuditLogger::new(&log),
        approve_all,
    )
    .unwrap();

    assert!(matches!(outcome, GatewayOutcome::Executed { .. }));
    let _ = std::fs::remove_file(&log);
}

#[test]
fn approval_rejected_is_blocked() {
    let log = temp_log();
    let policy = Policy::from_rules(vec![rule(
        "r1",
        "administrator",
        "database",
        "read",
        Effect::RequireApproval,
    )])
    .unwrap();

    let outcome = handle_request(
        &request(&["administrator"], "database", "read"),
        &registry(),
        &policy,
        &MockToolExecutor::new(),
        &AuditLogger::new(&log),
        reject_all,
    )
    .unwrap();

    assert!(matches!(outcome, GatewayOutcome::Blocked { .. }));
    let _ = std::fs::remove_file(&log);
}

#[test]
fn decision_is_audited_before_execution() {
    let log = temp_log();
    let policy =
        Policy::from_rules(vec![rule("r1", "analyst", "database", "read", Effect::Allow)]).unwrap();

    handle_request(
        &request(&["analyst"], "database", "read"),
        &registry(),
        &policy,
        &MockToolExecutor::new(),
        &AuditLogger::new(&log),
        approve_all,
    )
    .unwrap();

    let contents = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = contents.lines().collect();

    // An executed request yields two records in order: the authorization
    // decision first, then the execution outcome.
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"record_type\":\"authorization\""));
    assert!(lines[0].contains("\"effect\":\"allow\""));
    assert!(lines[1].contains("\"record_type\":\"execution\""));
    assert!(lines[1].contains("\"status\":\"success\""));
    let _ = std::fs::remove_file(&log);
}

#[test]
fn execution_failure_is_audited() {
    let log = temp_log();
    // database/delete is registered, and the policy allows it, but the mock
    // executor does not support it: execution fails and must be recorded.
    let policy = Policy::from_rules(vec![rule(
        "r1",
        "analyst",
        "database",
        "delete",
        Effect::Allow,
    )])
    .unwrap();

    let result = handle_request(
        &request(&["analyst"], "database", "delete"),
        &registry(),
        &policy,
        &MockToolExecutor::new(),
        &AuditLogger::new(&log),
        approve_all,
    );

    assert!(matches!(result, Err(GatewayError::Execution(_))));

    let contents = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = contents.lines().collect();

    // Authorization (allow) recorded, then the execution failure.
    assert_eq!(lines.len(), 2);
    assert!(lines[1].contains("\"record_type\":\"execution\""));
    assert!(lines[1].contains("\"status\":\"failure\""));
    let _ = std::fs::remove_file(&log);
}

#[test]
fn gateway_works_with_any_executor() {
    let log = temp_log();
    // database/delete is unsupported by the mock executor, but an Allow
    // decision with a different executor must still execute: the gateway
    // depends only on the ToolExecutor trait.
    let policy = Policy::from_rules(vec![rule(
        "r1",
        "analyst",
        "database",
        "delete",
        Effect::Allow,
    )])
    .unwrap();

    let outcome = handle_request(
        &request(&["analyst"], "database", "delete"),
        &registry(),
        &policy,
        &AlwaysOkExecutor,
        &AuditLogger::new(&log),
        approve_all,
    )
    .unwrap();

    assert!(matches!(outcome, GatewayOutcome::Executed { .. }));
    let _ = std::fs::remove_file(&log);
}

// --------------------------------------------------
// TASK SCOPE
// --------------------------------------------------

fn scoped_request(roles: &[&str], scope: &[&str], tool: &str, operation: &str) -> ToolRequest {
    let identity = AgentIdentity::new(
        AgentId::new("agent-x").unwrap(),
        roles.iter().map(|role| Role::new(*role).unwrap()).collect(),
    )
    .unwrap()
    .for_task("triage-42")
    .with_scope(scope.iter().map(|entry| entry.to_string()).collect());

    ToolRequest::new(
        RequestId::new("req-scope").unwrap(),
        SystemTime::now(),
        identity,
        Tool::new(tool).unwrap(),
        Operation::new(operation).unwrap(),
        json!({ "table": "alerts" }),
    )
}

#[test]
fn out_of_scope_is_blocked_and_audited_even_if_roles_allow_it() {
    let log = temp_log();
    // The policy would let an administrator delete...
    let policy = Policy::from_rules(vec![rule("r1", "administrator", "database", "delete", Effect::Allow)])
        .unwrap();

    // ...but this credential was issued for a read-only task.
    let outcome = handle_request(
        &scoped_request(&["administrator"], &["database.read"], "database", "delete"),
        &registry(),
        &policy,
        &AlwaysOkExecutor,
        &AuditLogger::new(&log),
        approve_all,
    )
    .unwrap();

    match outcome {
        GatewayOutcome::Blocked { decision } => {
            assert_eq!(decision.denial_reason(), Some(DenialReason::OutOfScope));
            assert!(decision.matched_rule_id().is_none());
        }
        other => panic!("expected Blocked, got {other:?}"),
    }

    let audit = std::fs::read_to_string(&log).unwrap();
    assert!(audit.contains("\"out_of_scope\""));
    assert!(audit.contains("\"task\":\"triage-42\""));
    let _ = std::fs::remove_file(&log);
}

#[test]
fn in_scope_still_needs_the_policy() {
    let log = temp_log();
    // In scope, but no rule allows it: scope narrows, it never grants.
    let outcome = handle_request(
        &scoped_request(&["analyst"], &["database.read", "database.delete"], "database", "delete"),
        &registry(),
        &Policy::new(),
        &AlwaysOkExecutor,
        &AuditLogger::new(&log),
        approve_all,
    )
    .unwrap();

    match outcome {
        GatewayOutcome::Blocked { decision } => {
            assert_eq!(decision.denial_reason(), Some(DenialReason::NoMatchingRule));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
    let _ = std::fs::remove_file(&log);
}

#[test]
fn in_scope_and_allowed_is_executed() {
    let log = temp_log();
    let policy =
        Policy::from_rules(vec![rule("r1", "analyst", "database", "read", Effect::Allow)]).unwrap();

    let outcome = handle_request(
        &scoped_request(&["analyst"], &["database.read"], "database", "read"),
        &registry(),
        &policy,
        &AlwaysOkExecutor,
        &AuditLogger::new(&log),
        approve_all,
    )
    .unwrap();

    assert!(matches!(outcome, GatewayOutcome::Executed { .. }));
    let _ = std::fs::remove_file(&log);
}
