use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

use agent_access_control_lab::audit::AuditLogger;
use agent_access_control_lab::authz::{Operation, RequestId, Tool, ToolRequest};
use agent_access_control_lab::gateway::{Gateway, GatewayOutcome};
use agent_access_control_lab::identity::{AgentId, AgentIdentity, Role};
use agent_access_control_lab::policy::PolicyLoader;
use agent_access_control_lab::tools::ToolRegistry;
use serde_json::json;

// --------------------------------------------------
// TEST HELPERS
// --------------------------------------------------

fn create_request() -> ToolRequest {
    let identity = AgentIdentity::new(
        AgentId::new("test-agent").expect("Valid agent ID"),
        vec![Role::new("analyst").expect("Valid role")],
    )
    .expect("Valid identity");

    ToolRequest::new(
        RequestId::new("gateway-request-001").expect("Valid request ID"),
        SystemTime::now(),
        identity,
        Tool::new("database").expect("Valid tool"),
        Operation::new("read").expect("Valid operation"),
        json!({"table": "users"}),
    )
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

    let outcome = gateway
        .process_request(request)
        .expect("Gateway processing should succeed");

    // Verify the gateway returned an execution result.
    let result = match outcome {
        GatewayOutcome::Executed(result) => result,
        other => panic!("Expected Executed outcome, got {other:?}"),
    };

    // Verify execution metadata.
    assert_eq!(result.request_id().as_str(), "gateway-request-001");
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
        assert_eq!(entry["request_id"], "gateway-request-001");
    }

    fs::remove_file(audit_path).expect("Test audit file should be removable");
}

///
/*
fn create_request_with_role(role_name: &str) -> ToolRequest {
    let identity = AgentIdentity::new(
        AgentId::new("test-agent").expect("Valid agent ID"),
        vec![Role::new(role_name).expect("Valid role")],
    )
    .expect("Valid identity");

    ToolRequest::new(
        RequestId::new("gateway-request-002").expect("Valid request ID"),
        SystemTime::now(),
        identity,
        Tool::new("database").expect("Valid tool"),
        Operation::new("read").expect("Valid operation"),
        json!({"table": "users"}),
    )
}*/

fn create_request_for_unknown_tool() -> ToolRequest {
    let identity = AgentIdentity::new(
        AgentId::new("test-agent").expect("Valid agent ID"),
        vec![Role::new("analyst").expect("Valid role")],
    )
    .expect("Valid identity");

    ToolRequest::new(
        RequestId::new("gateway-request-003").expect("Valid request ID"),
        SystemTime::now(),
        identity,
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

    let outcome = gateway
        .process_request(request)
        .expect("Gateway processing should succeed");

    assert_eq!(outcome, GatewayOutcome::Denied);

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

    let result = gateway.process_request(request);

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

    let outcome = gateway
        .process_request(request)
        .expect("Gateway processing should succeed");

    assert_eq!(outcome, GatewayOutcome::AwaitingApproval);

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
    let request_id = request.request_id().clone();

    let outcome = gateway
        .process_request(request)
        .expect("Request should await approval");

    assert_eq!(outcome, GatewayOutcome::AwaitingApproval);

    let review = create_test_review(ApprovalDecision::Reject);

    let outcome = gateway
        .review_request(&request_id, review)
        .expect("Human rejection should be processed");

    assert_eq!(outcome, GatewayOutcome::Denied);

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
    let request_id = request.request_id().clone();

    let outcome = gateway
        .process_request(request)
        .expect("Request should await approval");

    assert_eq!(outcome, GatewayOutcome::AwaitingApproval);

    let review = create_test_review(ApprovalDecision::Approve);

    let outcome = gateway
        .review_request(&request_id, review)
        .expect("Approved request should execute");

    let result = match outcome {
        GatewayOutcome::Executed(result) => result,
        other => panic!("Expected Executed outcome, got {other:?}"),
    };

    assert_eq!(result.request_id().as_str(), "gateway-request-001");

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
