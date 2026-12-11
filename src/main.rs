use std::time::SystemTime;

use serde_json::{Value, json};

use agent_access_control_lab::audit::AuditLogger;
use agent_access_control_lab::authz::{Decision, Operation, RequestId, Tool, ToolRequest};
use agent_access_control_lab::gateway::{
    ApprovalResponse, GatewayError, GatewayOutcome, handle_request,
};
use agent_access_control_lab::identity::{AgentId, AgentIdentity, Role};
use agent_access_control_lab::policy::PolicyLoader;
use agent_access_control_lab::tools::{MockToolExecutor, ToolRegistry};

const POLICY_PATH: &str = "policy.json";
const AUDIT_PATH: &str = "audit/demo.jsonl";

fn main() {
    let loaded = PolicyLoader::load_file(POLICY_PATH)
        .unwrap_or_else(|error| panic!("failed to load {POLICY_PATH}: {error:?}"));
    let policy = loaded.policy();

    let mut registry = ToolRegistry::new();
    registry
        .register(
            Tool::new("database").unwrap(),
            [
                Operation::new("read").unwrap(),
                Operation::new("delete").unwrap(),
            ],
        )
        .expect("database registration should succeed");

    let executor = MockToolExecutor::new();
    let logger = AuditLogger::new(AUDIT_PATH);

    println!("Agent Access Control Lab - gateway demo");
    println!(
        "Policy: {} (revision {})\n",
        loaded.metadata().name(),
        loaded.metadata().revision()
    );

    let scenarios = [
        (
            "analyst reads the database",
            make_request("req-1", &["analyst"], "database", "read", json!({ "table": "alerts" })),
        ),
        (
            "analyst deletes from the database",
            make_request("req-2", &["analyst"], "database", "delete", json!({ "table": "alerts" })),
        ),
        (
            "administrator deletes from the database",
            make_request("req-3", &["administrator"], "database", "delete", json!({ "table": "alerts" })),
        ),
        (
            "agent calls an unregistered tool",
            make_request("req-4", &["analyst"], "payments", "transfer", json!({})),
        ),
    ];

    for (label, request) in &scenarios {
        let outcome = handle_request(request, &registry, policy, &executor, &logger, demo_approver);
        print_outcome(label, &outcome);
    }

    println!("\nAudit trail appended to {AUDIT_PATH}");
}

/// Demo approval gate. A real workflow would present the exact operation and
/// arguments to a human. With no human available, it fails closed (rejects).
fn demo_approver(request: &ToolRequest, decision: &Decision) -> ApprovalResponse {
    println!(
        "    [approval required] {} on {} -> {}",
        request.operation().as_str(),
        request.tool().as_str(),
        decision.reason()
    );
    println!("    [approval] no human available, failing closed -> rejected");
    ApprovalResponse::Rejected
}

fn print_outcome(label: &str, outcome: &Result<GatewayOutcome, GatewayError>) {
    match outcome {
        Ok(GatewayOutcome::Executed { decision, .. }) => {
            let rule = decision.matched_rule_id().map(|id| id.as_str()).unwrap_or("-");
            println!("[{label}] EXECUTED (rule: {rule})");
        }
        Ok(GatewayOutcome::Blocked { decision }) => {
            println!(
                "[{label}] BLOCKED ({:?}) - {}",
                decision.effect(),
                decision.reason()
            );
        }
        Err(error) => {
            println!("[{label}] ERROR: {error:?}");
        }
    }
}

fn make_request(
    id: &str,
    roles: &[&str],
    tool: &str,
    operation: &str,
    arguments: Value,
) -> ToolRequest {
    let agent_id = AgentId::new("demo-agent").unwrap();
    let roles = roles.iter().map(|role| Role::new(*role).unwrap()).collect();
    let identity = AgentIdentity::new(agent_id, roles).unwrap();

    ToolRequest::new(
        RequestId::new(id).unwrap(),
        SystemTime::now(),
        identity,
        Tool::new(tool).unwrap(),
        Operation::new(operation).unwrap(),
        arguments,
    )
}
