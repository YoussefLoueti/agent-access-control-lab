use std::fs;
use std::time::SystemTime;

use agent_access_control_lab::audit::{AuditLogger, AuditRecord};
use agent_access_control_lab::authz::DenialReason;
use agent_access_control_lab::authz::{Decision, Effect, Operation, RequestId, Tool, ToolRequest};
use agent_access_control_lab::identity::{AgentId, AgentIdentity, Role, UserId};

fn create_test_record() -> AuditRecord {
    let identity = AgentIdentity::new(
        AgentId::new("agent-01").unwrap(),
        vec![
            Role::new("analyst").unwrap(),
            Role::new("report_reader").unwrap(),
        ],
    )
    .unwrap();

    let request = ToolRequest::new(
        RequestId::new("req-001").unwrap(),
        SystemTime::now(),
        identity,
        Tool::new("database").unwrap(),
        Operation::new("read").unwrap(),
        serde_json::json!({}),
    );

    let decision = Decision::new(
        Effect::Deny,
        "Explicit Deny rule matched.".to_string(),
        None,
        Some(DenialReason::NoMatchingRule),
    )
    .unwrap();

    AuditRecord::from_decision(&request, &decision)
}

fn temporary_file(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "agent-access-control-lab-{name}-{}.jsonl",
        std::process::id()
    ))
}

#[test]
fn writes_audit_record_to_jsonl_file() {
    let path = temporary_file("single-record");
    let logger = AuditLogger::new(&path);
    let record = create_test_record();

    logger.append(&record).unwrap();

    let contents = fs::read_to_string(&path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();

    assert_eq!(parsed["request_id"], "req-001");
    assert_eq!(parsed["identity"]["agent_id"], "agent-01");
    assert_eq!(parsed["tool"], "database");
    assert_eq!(parsed["operation"], "read");
    assert_eq!(parsed["decision"]["effect"], "deny");

    fs::remove_file(path).unwrap();
}

#[test]
fn appends_multiple_records_without_overwriting() {
    let path = temporary_file("multiple-records");
    let logger = AuditLogger::new(&path);

    let first_record = create_test_record();
    let second_record = create_test_record();

    logger.append(&first_record).unwrap();
    logger.append(&second_record).unwrap();

    let contents = fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = contents.lines().collect();

    assert_eq!(lines.len(), 2);

    for line in &lines {
        let parsed: serde_json::Value = serde_json::from_str(line).unwrap();

        assert_eq!(parsed["request_id"], "req-001");
    }

    fs::remove_file(path).unwrap();
}

#[test]
fn records_failed_authentication_on_a_single_line() {
    let path = temporary_file("auth-failure");
    let logger = AuditLogger::new(&path);

    // A hostile caller tries to break the JSONL framing with a newline.
    logger
        .append_auth_failure("database\n{\"forged\":true}", "read", "unknown_token")
        .unwrap();

    let contents = fs::read_to_string(&path).unwrap();
    assert_eq!(contents.lines().count(), 1);

    let parsed: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
    assert_eq!(parsed["record_type"], "authentication");
    assert_eq!(parsed["authentication"]["status"], "failure");
    assert_eq!(parsed["authentication"]["reason"], "unknown_token");
    assert_eq!(parsed["tool"], "database\n{\"forged\":true}");

    fs::remove_file(path).unwrap();
}

#[test]
fn records_the_delegating_user() {
    let path = temporary_file("delegation");
    let logger = AuditLogger::new(&path);

    let identity = AgentIdentity::new(
        AgentId::new("admin-agent").unwrap(),
        vec![Role::new("analyst").unwrap()],
    )
    .unwrap()
    .acting_for(UserId::new("alice").unwrap());

    let request = ToolRequest::new(
        RequestId::new("req-delegated").unwrap(),
        SystemTime::now(),
        identity,
        Tool::new("database").unwrap(),
        Operation::new("read").unwrap(),
        serde_json::json!({}),
    );
    let decision = Decision::new(Effect::Allow, "ok".to_string(), None, None).unwrap();

    logger.append(&AuditRecord::from_decision(&request, &decision)).unwrap();

    let parsed: serde_json::Value =
        serde_json::from_str(fs::read_to_string(&path).unwrap().trim()).unwrap();
    assert_eq!(parsed["identity"]["agent_id"], "admin-agent");
    assert_eq!(parsed["identity"]["on_behalf_of"], "alice");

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
