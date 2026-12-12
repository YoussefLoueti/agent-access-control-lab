use std::time::SystemTime;

use agent_access_control_lab::approval::{ApprovalManager, ApprovalManagerError, ApprovalStatus};
use agent_access_control_lab::authz::{Operation, RequestId, Tool, ToolRequest};
use agent_access_control_lab::identity::{AgentId, AgentIdentity, Role};

fn create_test_request(request_id: &str, tool_name: &str) -> ToolRequest {
    let identity = AgentIdentity::new(
        AgentId::new("agent-01").unwrap(),
        vec![Role::new("analyst").unwrap()],
    )
    .unwrap();

    ToolRequest::new(
        RequestId::new(request_id).unwrap(),
        SystemTime::now(),
        identity,
        Tool::new(tool_name).unwrap(),
        Operation::new("read").unwrap(),
        serde_json::json!({"table": "customers"}),
    )
}

#[test]
fn registers_pending_request_successfully() {
    let mut manager = ApprovalManager::default();
    let request = create_test_request("req-001", "database");
    let request_id = request.request_id().clone();

    let result = manager.add_pending_request(request);

    assert_eq!(result, Ok(()));
    assert!(manager.get_request(&request_id).is_some());

    let pending = manager.get_request(&request_id).unwrap();

    assert_eq!(pending.status(), ApprovalStatus::Pending);
    assert_eq!(pending.request().request_id(), &request_id);
}

#[test]
fn rejects_duplicate_request_id_without_overwriting_original() {
    let mut manager = ApprovalManager::default();

    let original = create_test_request("req-001", "database");
    let duplicate = create_test_request("req-001", "filesystem");

    manager.add_pending_request(original).unwrap();

    let result = manager.add_pending_request(duplicate);

    assert_eq!(result, Err(ApprovalManagerError::DuplicateRequestId));

    let stored = manager
        .get_request(&RequestId::new("req-001").unwrap())
        .unwrap();

    assert_eq!(stored.request().tool().as_str(), "database");
}

#[test]
fn returns_none_for_unknown_request_id() {
    let manager = ApprovalManager::default();
    let unknown_id = RequestId::new("req-unknown").unwrap();

    assert!(manager.get_request(&unknown_id).is_none());
}

#[test]
fn retains_registered_request_in_manager() {
    let mut manager = ApprovalManager::default();
    let request = create_test_request("req-002", "database");
    let request_id = request.request_id().clone();

    manager.add_pending_request(request).unwrap();

    let stored = manager.get_request(&request_id).unwrap();

    assert_eq!(stored.request().tool().as_str(), "database");
    assert_eq!(stored.request().operation().as_str(), "read");
    assert_eq!(stored.status(), ApprovalStatus::Pending);
}
