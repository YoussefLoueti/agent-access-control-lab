use std::fs;
use std::time::SystemTime;

use agent_access_control_lab::audit::{AuditLogger, AuditRecord, RegistryRejectionReason};
use agent_access_control_lab::authz::{Decision, Effect, Operation, RequestId, Tool, ToolRequest};
use agent_access_control_lab::identity::{AgentId, AgentIdentity, Role};

fn create_test_request() -> ToolRequest {
    let identity = AgentIdentity::new(
        AgentId::new("agent-01").unwrap(),
        vec![
            Role::new("analyst").unwrap(),
            Role::new("report_reader").unwrap(),
        ],
    )
    .unwrap();

    ToolRequest::new(
        RequestId::new("req-001").unwrap(),
        SystemTime::now(),
        identity,
        Tool::new("database").unwrap(),
        Operation::new("read").unwrap(),
        serde_json::json!({}),
    )
}

fn create_test_record() -> AuditRecord {
    let request = create_test_request();

    let decision = Decision::new(
        Effect::Deny,
        "No matching authorization rule was found.".to_string(),
        None,
        Some(agent_access_control_lab::authz::DenialReason::NoMatchingRule),
    )
    .unwrap();

    AuditRecord::from_decision(&request, &decision)
}

fn create_registry_rejection_record() -> AuditRecord {
    let request = create_test_request();

    AuditRecord::from_registry_rejection(&request, RegistryRejectionReason::UnknownTool)
}

fn temporary_file(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "agent-access-control-lab-{name}-{}.jsonl",
        std::process::id()
    ))
}

#[test]
fn writes_authorization_decision_to_jsonl_file() {
    let path = temporary_file("authorization-decision");
    let logger = AuditLogger::new(&path);
    let record = create_test_record();

    logger.append(&record).unwrap();

    let contents = fs::read_to_string(&path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();

    assert_eq!(parsed["request_id"], "req-001");
    assert_eq!(parsed["identity"]["agent_id"], "agent-01");
    assert_eq!(parsed["tool"], "database");
    assert_eq!(parsed["operation"], "read");
    assert_eq!(parsed["outcome"]["type"], "authorization_decision");
    assert_eq!(parsed["outcome"]["effect"], "deny");
    assert_eq!(parsed["outcome"]["denial_reason"], "no_matching_rule");

    fs::remove_file(path).unwrap();
}

#[test]
fn writes_registry_rejection_to_jsonl_file() {
    let path = temporary_file("registry-rejection");
    let logger = AuditLogger::new(&path);
    let record = create_registry_rejection_record();

    logger.append(&record).unwrap();

    let contents = fs::read_to_string(&path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();

    assert_eq!(parsed["request_id"], "req-001");
    assert_eq!(parsed["outcome"]["type"], "registry_rejection");
    assert_eq!(parsed["outcome"]["reason"], "unknown_tool");

    assert!(parsed.get("decision").is_none());

    fs::remove_file(path).unwrap();
}

#[test]
fn appends_multiple_records_without_overwriting() {
    let path = temporary_file("multiple-records");
    let logger = AuditLogger::new(&path);

    let first_record = create_test_record();
    let second_record = create_registry_rejection_record();

    logger.append(&first_record).unwrap();
    logger.append(&second_record).unwrap();

    let contents = fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = contents.lines().collect();

    assert_eq!(lines.len(), 2);

    let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();

    assert_eq!(first["outcome"]["type"], "authorization_decision");
    assert_eq!(second["outcome"]["type"], "registry_rejection");

    fs::remove_file(path).unwrap();
}

#[test]
fn creates_parent_directory_if_it_does_not_exist() {
    let directory = std::env::temp_dir()
        .join(format!(
            "agent-access-control-lab-test-{}",
            std::process::id()
        ))
        .join("nested");

    let path = directory.join("audit.jsonl");

    // Ensure the directory does not exist before the test.
    let root = directory.parent().unwrap();
    let _ = fs::remove_dir_all(root);

    let logger = AuditLogger::new(&path);
    let record = create_test_record();

    logger.append(&record).unwrap();

    assert!(path.exists());

    let contents = fs::read_to_string(&path).unwrap();
    assert_eq!(contents.lines().count(), 1);

    fs::remove_dir_all(root).unwrap();
}
