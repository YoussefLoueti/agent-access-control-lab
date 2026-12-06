use agent_access_control_lab::authz::{
    Decision, Effect, Operation, RequestId, RuleId, Tool, ToolRequest,
};
use agent_access_control_lab::identity::{AgentId, AgentIdentity, Role};
use agent_access_control_lab::policy::{Policy, PolicyEngine, Rule};

use std::time::SystemTime;

// --------------------------------------------------
// TEST HELPERS
// --------------------------------------------------

fn create_role(name: &str) -> Role {
    Role::new(name).expect("Valid role")
}

fn create_tool(name: &str) -> Tool {
    Tool::new(name).expect("Valid tool")
}

fn create_operation(name: &str) -> Operation {
    Operation::new(name).expect("Valid operation")
}

fn create_rule(id: &str, role: &str, tool: &str, operation: &str, effect: Effect) -> Rule {
    Rule::new(
        RuleId::new(id).expect("Valid rule ID"),
        create_role(role),
        create_tool(tool),
        create_operation(operation),
        effect,
    )
}

fn create_request(roles: &[&str], tool: &str, operation: &str) -> ToolRequest {
    let agent_id = AgentId::new("agent-001").expect("Valid agent ID");

    let agent_roles = roles.iter().map(|role| create_role(role)).collect();

    let identity = AgentIdentity::new(agent_id, agent_roles).expect("Valid identity");

    ToolRequest::new(
        RequestId::new("request-001").expect("Valid request ID"),
        SystemTime::now(),
        identity,
        create_tool(tool),
        create_operation(operation),
        serde_json::json!({}),
    )
}

fn create_policy(rules: Vec<Rule>) -> Policy {
    Policy::from_rules(rules).expect("Valid policy")
}

fn evaluate(request: &ToolRequest, policy: &Policy) -> Decision {
    PolicyEngine::evaluate(request, policy).expect("Evaluation should succeed")
}

// --------------------------------------------------
// BASIC AUTHORIZATION TESTS
// --------------------------------------------------

#[test]
fn matching_allow_rule_returns_allow() {
    let request = create_request(&["monitoring"], "wazuh", "read_alerts");

    let policy = create_policy(vec![create_rule(
        "rule-001",
        "monitoring",
        "wazuh",
        "read_alerts",
        Effect::Allow,
    )]);

    let decision = evaluate(&request, &policy);

    assert_eq!(decision.effect(), Effect::Allow);
}

#[test]
fn matching_deny_rule_returns_deny() {
    let request = create_request(&["monitoring"], "wazuh", "delete_alerts");

    let policy = create_policy(vec![create_rule(
        "rule-002",
        "monitoring",
        "wazuh",
        "delete_alerts",
        Effect::Deny,
    )]);

    let decision = evaluate(&request, &policy);

    assert_eq!(decision.effect(), Effect::Deny);
}

#[test]
fn no_matching_rule_returns_default_deny() {
    let request = create_request(&["monitoring"], "wazuh", "delete_alerts");

    let policy = create_policy(vec![create_rule(
        "rule-003",
        "monitoring",
        "wazuh",
        "read_alerts",
        Effect::Allow,
    )]);

    let decision = evaluate(&request, &policy);

    assert_eq!(decision.effect(), Effect::Deny);
}

// --------------------------------------------------
// ROLE TESTS
// --------------------------------------------------

#[test]
fn one_matching_role_is_enough_for_allow() {
    let request = create_request(&["monitoring", "operator"], "wazuh", "read_alerts");

    let policy = create_policy(vec![create_rule(
        "rule-004",
        "monitoring",
        "wazuh",
        "read_alerts",
        Effect::Allow,
    )]);

    let decision = evaluate(&request, &policy);

    assert_eq!(decision.effect(), Effect::Allow);
}

#[test]
fn deny_from_any_matching_role_overrides_allow() {
    let request = create_request(&["monitoring", "operator"], "wazuh", "read_alerts");

    let policy = create_policy(vec![
        create_rule(
            "rule-005",
            "monitoring",
            "wazuh",
            "read_alerts",
            Effect::Allow,
        ),
        create_rule("rule-006", "operator", "wazuh", "read_alerts", Effect::Deny),
    ]);

    let decision = evaluate(&request, &policy);

    assert_eq!(decision.effect(), Effect::Deny);
}

// --------------------------------------------------
// CONFLICT RESOLUTION TESTS
// --------------------------------------------------

#[test]
fn deny_overrides_allow() {
    let request = create_request(&["monitoring"], "wazuh", "read_alerts");

    let policy = create_policy(vec![
        create_rule(
            "rule-007",
            "monitoring",
            "wazuh",
            "read_alerts",
            Effect::Allow,
        ),
        create_rule(
            "rule-008",
            "monitoring",
            "wazuh",
            "read_alerts",
            Effect::Deny,
        ),
    ]);

    let decision = evaluate(&request, &policy);

    assert_eq!(decision.effect(), Effect::Deny);
}

#[test]
fn require_approval_overrides_allow() {
    let request = create_request(&["operator"], "cloud", "restart_instance");

    let policy = create_policy(vec![
        create_rule(
            "rule-009",
            "operator",
            "cloud",
            "restart_instance",
            Effect::Allow,
        ),
        create_rule(
            "rule-010",
            "operator",
            "cloud",
            "restart_instance",
            Effect::RequireApproval,
        ),
    ]);

    let decision = evaluate(&request, &policy);

    assert_eq!(decision.effect(), Effect::RequireApproval);
}

#[test]
fn deny_overrides_require_approval() {
    let request = create_request(&["operator"], "cloud", "restart_instance");

    let policy = create_policy(vec![
        create_rule(
            "rule-011",
            "operator",
            "cloud",
            "restart_instance",
            Effect::RequireApproval,
        ),
        create_rule(
            "rule-012",
            "operator",
            "cloud",
            "restart_instance",
            Effect::Deny,
        ),
    ]);

    let decision = evaluate(&request, &policy);

    assert_eq!(decision.effect(), Effect::Deny);
}

// --------------------------------------------------
// EXACT MATCHING TESTS
// --------------------------------------------------

#[test]
fn wrong_tool_returns_deny() {
    let request = create_request(&["monitoring"], "github", "read_alerts");

    let policy = create_policy(vec![create_rule(
        "rule-013",
        "monitoring",
        "wazuh",
        "read_alerts",
        Effect::Allow,
    )]);

    let decision = evaluate(&request, &policy);

    assert_eq!(decision.effect(), Effect::Deny);
}

#[test]
fn wrong_operation_returns_deny() {
    let request = create_request(&["monitoring"], "wazuh", "delete_alerts");

    let policy = create_policy(vec![create_rule(
        "rule-014",
        "monitoring",
        "wazuh",
        "read_alerts",
        Effect::Allow,
    )]);

    let decision = evaluate(&request, &policy);

    assert_eq!(decision.effect(), Effect::Deny);
}

#[test]
fn wrong_role_returns_deny() {
    let request = create_request(&["viewer"], "wazuh", "read_alerts");

    let policy = create_policy(vec![create_rule(
        "rule-015",
        "monitoring",
        "wazuh",
        "read_alerts",
        Effect::Allow,
    )]);

    let decision = evaluate(&request, &policy);

    assert_eq!(decision.effect(), Effect::Deny);
}

// --------------------------------------------------
// POLICY TESTS
// --------------------------------------------------

#[test]
fn empty_policy_returns_default_deny() {
    let request = create_request(&["monitoring"], "wazuh", "read_alerts");

    let policy = Policy::new();

    let decision = evaluate(&request, &policy);

    assert_eq!(decision.effect(), Effect::Deny);
}

#[test]
fn policy_rejects_duplicate_rule_ids() {
    let first = create_rule(
        "duplicate-id",
        "monitoring",
        "wazuh",
        "read_alerts",
        Effect::Allow,
    );

    let second = create_rule(
        "duplicate-id",
        "operator",
        "cloud",
        "restart_instance",
        Effect::Deny,
    );

    let result = Policy::from_rules(vec![first, second]);

    assert!(result.is_err());
}
