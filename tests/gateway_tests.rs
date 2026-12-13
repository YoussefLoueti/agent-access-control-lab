use std::fs;
use std::path::PathBuf;

use agent_access_control_lab::audit::AuditLogger;
use agent_access_control_lab::authz::{IncomingToolRequest, Operation, Tool};
use agent_access_control_lab::gateway::{Gateway, GatewayOutcome};
use agent_access_control_lab::identity::{AgentId, AgentIdentity, Role};
use agent_access_control_lab::policy::PolicyLoader;
use agent_access_control_lab::tools::ToolRegistry;
use serde_json::json;

// --------------------------------------------------
// TEST HELPERS
// --------------------------------------------------

fn create_request() -> IncomingToolRequest {
    IncomingToolRequest::new(
        Tool::new("database").expect("Valid tool"),
        Operation::new("read").expect("Valid operation"),
        json!({"table": "users"}),
    )
}

fn create_trusted_identity() -> AgentIdentity {
    AgentIdentity::new(
        AgentId::new("test-agent").expect("Valid agent ID"),
        vec![Role::new("analyst").expect("Valid role")],
    )
    .expect("Valid identity")
}

fn create_policy() -> agent_access_control_lab::policy::LoadedPolicy {
    let contents = r#"
    {
        "schema_version": "1.0",
        "metadata": {
            "policy_id": "gateway-test-policy",
            "name": "Gateway Integration Test Policy",
            "description": null,
            "revision": 1
        },
        "default_effect": "deny",
        "rules": [
            {
                "id": "gateway-allow-read",
                "role": "analyst",
                "tool": "database",
                "operation": "read",
                "effect": "allow"
            }
        ]
    }
    "#;

    PolicyLoader::parse(contents).expect("Test policy should load")
}

fn temporary_audit_path() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    std::env::temp_dir().join(format!(
        "agent-access-control-gateway-test-{}-{}.jsonl",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed),
    ))
}

fn create_gateway(audit_path: &PathBuf) -> Gateway {
    let mut registry = ToolRegistry::new();

    registry
        .register(
            Tool::new("database").expect("Valid tool"),
            vec![Operation::new("read").expect("Valid operation")],
        )
        .expect("Tool registration should succeed");

    let policy = create_policy();
    let audit_logger = AuditLogger::new(audit_path);

    Gateway::new(registry, policy, audit_logger)
}

// --------------------------------------------------
// DIRECT EXECUTION TESTS
// --------------------------------------------------

#[test]
fn allow_decision_executes_tool_and_records_audit() {
    let audit_path = temporary_audit_path();
    let _ = fs::remove_file(&audit_path);

    let mut gateway = create_gateway(&audit_path);
    let request = create_request();

    let response = gateway
        .process_request(request, create_trusted_identity())
        .expect("Gateway processing should succeed");

    let result = match response.outcome() {
        GatewayOutcome::Executed(result) => result,
        other => panic!("Expected Executed outcome, got {other:?}"),
    };

    // Verify execution metadata.
    assert_eq!(result.request_id().as_str(), response.request_id().as_str());
    assert_eq!(result.tool().as_str(), "database");
    assert_eq!(result.operation().as_str(), "read");

    // Verify the mock executor returned its expected output.
    assert_eq!(result.output()["table"], "users");
    assert_eq!(result.output()["message"], "Mock database read completed");

    // Verify both authorization and execution were audited.
    let contents = fs::read_to_string(&audit_path).expect("Audit log should exist");

    let entries: Vec<serde_json::Value> = contents
        .lines()
        .map(|line| serde_json::from_str(line).expect("Each audit line should contain valid JSON"))
        .collect();

    assert_eq!(entries.len(), 2);

    assert_eq!(entries[0]["outcome"]["type"], "authorization_decision");
    assert_eq!(entries[0]["outcome"]["effect"], "allow");

    assert_eq!(entries[1]["outcome"]["type"], "execution");
    assert_eq!(entries[1]["outcome"]["status"], "succeeded");

    // Both records must refer to the same request.
    for entry in &entries {
        assert_eq!(
            entry["request_id"].as_str(),
            Some(response.request_id().as_str())
        );
    }

    fs::remove_file(audit_path).expect("Test audit file should be removable");
}

fn create_request_for_unknown_tool() -> IncomingToolRequest {
    IncomingToolRequest::new(
        Tool::new("unknown_tool").expect("Valid tool"),
        Operation::new("read").expect("Valid operation"),
        json!({"table": "users"}),
    )
}

fn create_policy_with_effect(effect: &str) -> agent_access_control_lab::policy::LoadedPolicy {
    let contents = format!(
        r#"
        {{
            "schema_version": "1.0",
            "metadata": {{
                "policy_id": "gateway-test-policy",
                "name": "Gateway Integration Test Policy",
                "description": null,
                "revision": 1
            }},
            "default_effect": "deny",
            "rules": [
                {{
                    "id": "gateway-test-rule",
                    "role": "analyst",
                    "tool": "database",
                    "operation": "read",
                    "effect": "{effect}"
                }}
            ]
        }}
        "#
    );

    PolicyLoader::parse(&contents).expect("Test policy should load")
}

fn create_gateway_with_policy(
    audit_path: &PathBuf,
    policy: agent_access_control_lab::policy::LoadedPolicy,
) -> Gateway {
    let mut registry = ToolRegistry::new();

    registry
        .register(
            Tool::new("database").expect("Valid tool"),
            vec![Operation::new("read").expect("Valid operation")],
        )
        .expect("Tool registration should succeed");

    Gateway::new(registry, policy, AuditLogger::new(audit_path))
}

fn create_test_review(
    decision: agent_access_control_lab::approval::ApprovalDecision,
) -> agent_access_control_lab::approval::ApprovalReview {
    use agent_access_control_lab::approval::{ApprovalReview, ReviewReason, ReviewerId};

    ApprovalReview::new(
        ReviewerId::new("human-reviewer-001").expect("Valid reviewer ID"),
        decision,
        ReviewReason::new("Integration test review").expect("Valid review reason"),
    )
}

#[test]
fn deny_decision_does_not_execute_tool() {
    let audit_path = temporary_audit_path();
    let _ = fs::remove_file(&audit_path);

    let policy = create_policy_with_effect("deny");
    let mut gateway = create_gateway_with_policy(&audit_path, policy);

    let request = create_request();

    let response = gateway
        .process_request(request, create_trusted_identity())
        .expect("Gateway processing should succeed");

    assert!(matches!(response.outcome(), GatewayOutcome::Denied));

    let contents = fs::read_to_string(&audit_path).expect("Audit log should exist");

    let entries: Vec<serde_json::Value> = contents
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["outcome"]["type"], "authorization_decision");
    assert_eq!(entries[0]["outcome"]["effect"], "deny");

    fs::remove_file(audit_path).unwrap();
}

#[test]
fn unknown_tool_is_rejected_before_policy_evaluation() {
    use agent_access_control_lab::audit::RegistryRejectionReason;
    use agent_access_control_lab::gateway::GatewayError;

    let audit_path = temporary_audit_path();
    let _ = fs::remove_file(&audit_path);

    let mut gateway = create_gateway(&audit_path);
    let request = create_request_for_unknown_tool();

    let result = gateway.process_request(request, create_trusted_identity());
    assert!(matches!(
        result,
        Err(GatewayError::RegistryRejected(
            RegistryRejectionReason::UnknownTool
        ))
    ));

    let contents = fs::read_to_string(&audit_path).expect("Registry rejection should be audited");

    let entries: Vec<serde_json::Value> = contents
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();

    assert_eq!(entries.len(), 1);

    fs::remove_file(audit_path).unwrap();
}

#[test]
fn require_approval_does_not_execute_immediately() {
    let audit_path = temporary_audit_path();
    let _ = fs::remove_file(&audit_path);

    let policy = create_policy_with_effect("require_approval");
    let mut gateway = create_gateway_with_policy(&audit_path, policy);

    let request = create_request();

    let response = gateway
        .process_request(request, create_trusted_identity())
        .expect("Gateway processing should succeed");

    assert!(matches!(
        response.outcome(),
        GatewayOutcome::AwaitingApproval
    ));

    let contents =
        fs::read_to_string(&audit_path).expect("Authorization decision should be audited");

    let entries: Vec<serde_json::Value> = contents
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();

    // Only the authorization decision exists.
    // No execution has occurred.
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["outcome"]["effect"], "require_approval");

    fs::remove_file(audit_path).unwrap();
}

#[test]
fn human_rejection_prevents_execution() {
    use agent_access_control_lab::approval::ApprovalDecision;

    let audit_path = temporary_audit_path();
    let _ = fs::remove_file(&audit_path);

    let policy = create_policy_with_effect("require_approval");
    let mut gateway = create_gateway_with_policy(&audit_path, policy);

    let request = create_request();
    let response = gateway
        .process_request(request, create_trusted_identity())
        .expect("Request should await approval");
    let request_id = response.request_id().clone();

    assert!(matches!(
        response.outcome(),
        GatewayOutcome::AwaitingApproval
    ));
    let review = create_test_review(ApprovalDecision::Reject);

    let outcome = gateway
        .review_request(&request_id, review)
        .expect("Human rejection should be processed");

    assert_eq!(outcome.request_id(), &request_id);
    assert_eq!(outcome.outcome(), &GatewayOutcome::Denied);
    let contents = fs::read_to_string(&audit_path).expect("Audit log should exist");

    let entries: Vec<serde_json::Value> = contents
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();

    // Authorization decision + human review.
    // No execution record.
    assert_eq!(entries.len(), 2);

    assert!(
        !entries
            .iter()
            .any(|entry| { entry["outcome"]["type"] == "execution" })
    );

    fs::remove_file(audit_path).unwrap();
}

#[test]
fn human_approval_executes_and_audits_tool() {
    use agent_access_control_lab::approval::ApprovalDecision;

    let audit_path = temporary_audit_path();
    let _ = fs::remove_file(&audit_path);

    let policy = create_policy_with_effect("require_approval");
    let mut gateway = create_gateway_with_policy(&audit_path, policy);

    let request = create_request();
    let response = gateway
        .process_request(request, create_trusted_identity())
        .expect("Request should await approval");
    let request_id = response.request_id().clone();

    assert!(matches!(
        response.outcome(),
        GatewayOutcome::AwaitingApproval
    ));

    let review = create_test_review(ApprovalDecision::Approve);

    let outcome = gateway
        .review_request(&request_id, review)
        .expect("Approved request should execute");

    assert_eq!(outcome.request_id(), &request_id);

    let result = match outcome.outcome() {
        GatewayOutcome::Executed(result) => result,
        other => panic!("Expected Executed outcome, got {other:?}"),
    };

    assert_eq!(result.request_id().as_str(), request_id.as_str());
    let contents = fs::read_to_string(&audit_path).expect("Audit log should exist");

    let entries: Vec<serde_json::Value> = contents
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();

    // Authorization decision + human review + execution.
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[2]["outcome"]["type"], "execution");
    assert_eq!(entries[2]["outcome"]["status"], "succeeded");

    fs::remove_file(audit_path).unwrap();
}

fn create_request_with_invalid_arguments() -> IncomingToolRequest {
    IncomingToolRequest::new(
        Tool::new("database").expect("Valid tool"),
        Operation::new("read").expect("Valid operation"),
        json!({"table": 42}),
    )
}

fn read_audit_entries(path: &PathBuf) -> Vec<serde_json::Value> {
    fs::read_to_string(path)
        .expect("Audit log should exist")
        .lines()
        .map(|line| serde_json::from_str(line).expect("Audit entry should be valid JSON"))
        .collect()
}

#[test]
fn authorization_audit_failure_blocks_execution() {
    use agent_access_control_lab::gateway::GatewayError;

    let audit_path = temporary_audit_path();

    fs::create_dir(&audit_path).expect("Should create directory at audit destination");

    let mut gateway = create_gateway(&audit_path);

    let result = gateway.process_request(create_request(), create_trusted_identity());
    // Failure must happen during authorization auditing,
    // before the executor is reached.
    assert!(matches!(result, Err(GatewayError::Audit(_))));

    fs::remove_dir_all(audit_path).expect("Test directory should be removable");
}

#[test]
fn human_review_audit_failure_locks_request() {
    use agent_access_control_lab::approval::{ApprovalDecision, ApprovalManagerError};
    use agent_access_control_lab::gateway::GatewayError;

    let audit_path = temporary_audit_path();

    let policy = create_policy_with_effect("require_approval");
    let mut gateway = create_gateway_with_policy(&audit_path, policy);

    let response = gateway
        .process_request(create_request(), create_trusted_identity())
        .expect("Request should await approval");

    let request_id = response.request_id().clone();

    assert!(matches!(
        response.outcome(),
        GatewayOutcome::AwaitingApproval
    ));
    // Confirm the authorization decision was recorded.
    let entries = read_audit_entries(&audit_path);
    assert_eq!(entries.len(), 1);

    // Make subsequent audit appends fail.
    fs::remove_file(&audit_path).unwrap();
    fs::create_dir(&audit_path).unwrap();

    let review = create_test_review(ApprovalDecision::Approve);

    let result = gateway.review_request(&request_id, review);

    assert!(matches!(result, Err(GatewayError::Audit(_))));

    // A second review must be rejected because the first
    // review's audit outcome is uncertain.
    let second_review = create_test_review(ApprovalDecision::Reject);

    let second_result = gateway.review_request(&request_id, second_review);

    assert!(matches!(
        second_result,
        Err(GatewayError::Approval(
            ApprovalManagerError::RequestNotPending
        ))
    ));

    fs::remove_dir_all(audit_path).unwrap();
}

#[test]
fn approved_request_execution_failure_is_audited() {
    use agent_access_control_lab::approval::ApprovalDecision;
    use agent_access_control_lab::gateway::GatewayError;
    use agent_access_control_lab::tools::ExecutionError;

    let audit_path = temporary_audit_path();

    let policy = create_policy_with_effect("require_approval");
    let mut gateway = create_gateway_with_policy(&audit_path, policy);

    let request = create_request_with_invalid_arguments();

    let response = gateway
        .process_request(request, create_trusted_identity())
        .expect("Request should await approval");

    let request_id = response.request_id().clone();

    assert!(matches!(
        response.outcome(),
        GatewayOutcome::AwaitingApproval
    ));

    let review = create_test_review(ApprovalDecision::Approve);

    let result = gateway.review_request(&request_id, review);

    assert!(matches!(
        result,
        Err(GatewayError::Execution(
            ExecutionError::InvalidTableArgument
        ))
    ));

    let entries = read_audit_entries(&audit_path);

    // Authorization + human review + execution failure.
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[1]["outcome"]["type"], "human_review");

    assert_eq!(entries[1]["outcome"]["decision"], "approve");

    assert_eq!(entries[2]["outcome"]["type"], "execution");

    assert_eq!(entries[2]["outcome"]["status"], "failed");

    // A completed failed execution must not be reviewed or
    // executed again.
    let second_review = create_test_review(ApprovalDecision::Approve);

    assert!(matches!(
        gateway.review_request(&request_id, second_review),
        Err(GatewayError::Approval(
            agent_access_control_lab::approval::ApprovalManagerError::RequestNotPending
        ))
    ));

    fs::remove_file(audit_path).unwrap();
}

#[test]
fn completed_approval_cannot_be_reviewed_or_executed_again() {
    use agent_access_control_lab::approval::{ApprovalDecision, ApprovalManagerError};
    use agent_access_control_lab::gateway::GatewayError;

    let audit_path = temporary_audit_path();

    let policy = create_policy_with_effect("require_approval");
    let mut gateway = create_gateway_with_policy(&audit_path, policy);

    let response = gateway
        .process_request(create_request(), create_trusted_identity())
        .expect("Request should await approval");

    let request_id = response.request_id().clone();

    assert!(matches!(
        response.outcome(),
        GatewayOutcome::AwaitingApproval
    ));

    let first_review = create_test_review(ApprovalDecision::Approve);

    let outcome = gateway
        .review_request(&request_id, first_review)
        .expect("First approval should execute successfully");

    assert!(matches!(outcome.outcome(), GatewayOutcome::Executed(_)));
    // Try submitting another review for the completed request.
    let second_review = create_test_review(ApprovalDecision::Reject);

    let result = gateway.review_request(&request_id, second_review);

    assert!(matches!(
        result,
        Err(GatewayError::Approval(
            ApprovalManagerError::RequestNotPending
        ))
    ));

    // There must still be exactly one execution record.
    let entries = read_audit_entries(&audit_path);

    assert_eq!(entries.len(), 3);

    let execution_count = entries
        .iter()
        .filter(|entry| entry["outcome"]["type"] == "execution")
        .count();

    assert_eq!(execution_count, 1);

    fs::remove_file(audit_path).unwrap();
}
