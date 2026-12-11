use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

use agent_access_control_lab::authz::{Operation, RequestId, Tool, ToolRequest};
use agent_access_control_lab::identity::{AgentId, AgentIdentity, Role};
use agent_access_control_lab::tools::{ExecutionError, FileToolExecutor, ToolExecutor};

fn temp_data(contents: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("aacl-data-{nanos}.json"));
    std::fs::write(&path, contents).unwrap();
    path
}

fn request(operation: &str, table: &str) -> ToolRequest {
    let identity = AgentIdentity::new(
        AgentId::new("agent-x").unwrap(),
        vec![Role::new("analyst").unwrap()],
    )
    .unwrap();

    ToolRequest::new(
        RequestId::new("req-x").unwrap(),
        SystemTime::now(),
        identity,
        Tool::new("database").unwrap(),
        Operation::new(operation).unwrap(),
        json!({ "table": table }),
    )
}

const SEED: &str = r#"{ "alerts": [ { "id": 1 }, { "id": 2 } ], "users": [ { "id": 1 } ] }"#;

#[test]
fn read_returns_real_rows() {
    let path = temp_data(SEED);
    let executor = FileToolExecutor::new(&path);

    let result = executor.execute(&request("read", "alerts")).unwrap();

    assert_eq!(result.output()["count"], 2);
    assert_eq!(result.output()["rows"][0]["id"], 1);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn delete_removes_the_table_and_persists() {
    let path = temp_data(SEED);
    let executor = FileToolExecutor::new(&path);

    let result = executor.execute(&request("delete", "alerts")).unwrap();
    assert_eq!(result.output()["removed"], true);
    assert_eq!(result.output()["rows_removed"], 2);

    // The table is really gone: a subsequent read fails.
    let after = executor.execute(&request("read", "alerts"));
    assert_eq!(after.unwrap_err(), ExecutionError::TableNotFound);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn read_unknown_table_is_table_not_found() {
    let path = temp_data(SEED);
    let executor = FileToolExecutor::new(&path);

    let result = executor.execute(&request("read", "ghosts"));
    assert_eq!(result.unwrap_err(), ExecutionError::TableNotFound);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn missing_data_file_is_data_store_unavailable() {
    let executor = FileToolExecutor::new("does/not/exist.json");

    let result = executor.execute(&request("read", "alerts"));
    assert_eq!(result.unwrap_err(), ExecutionError::DataStoreUnavailable);
}
