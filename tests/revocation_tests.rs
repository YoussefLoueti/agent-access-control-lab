use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

use agent_access_control_lab::audit::AuditLogger;
use agent_access_control_lab::authz::{
    Decision, DenialReason, Effect, Operation, RequestId, RuleId, Tool, ToolRequest,
};
use agent_access_control_lab::gateway::{ApprovalResponse, GatewayOutcome, handle_request};
use agent_access_control_lab::identity::{
    AgentId, AgentIdentity, AuthError, CredentialStore, RevocationError, RevocationList,
    RevocationTarget, Role, UserId,
};
use agent_access_control_lab::policy::{Policy, Rule};
use agent_access_control_lab::tools::{ExecutionError, RevocationExecutor, ToolRegistry};

fn temp(name: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    std::env::temp_dir().join(format!("aacl-{name}-{nanos}.jsonl"))
}

fn identity(agent: &str, credential: &str, user: Option<&str>) -> AgentIdentity {
    let identity = AgentIdentity::new(AgentId::new(agent).unwrap(), vec![Role::new("analyst").unwrap()])
        .unwrap()
        .with_credential_id(credential);
    match user {
        Some(user) => identity.acting_for(UserId::new(user).unwrap()),
        None => identity,
    }
}

fn target(kind: &str, id: &str) -> RevocationTarget {
    RevocationTarget::parse(kind, id).unwrap()
}

// --------------------------------------------------
// The revocation list
// --------------------------------------------------

#[test]
fn missing_file_means_nothing_revoked() {
    let list = RevocationList::load(temp("missing")).unwrap();
    assert!(list.list().is_empty());
    assert!(list.check(&identity("a", "cred-a", None)).is_ok());
}

#[test]
fn revoking_a_credential_blocks_only_that_credential() {
    let path = temp("credential");
    let list = RevocationList::load(&path).unwrap();

    assert!(list.revoke(target("credential", "cred-leaked"), "admin").unwrap());

    assert_eq!(
        list.check(&identity("agent", "cred-leaked", None)).unwrap_err(),
        AuthError::RevokedToken
    );
    assert!(list.check(&identity("agent", "cred-other", None)).is_ok());
    let _ = std::fs::remove_file(path);
}

#[test]
fn revoking_a_user_blocks_every_delegation_for_that_user() {
    let path = temp("user");
    let list = RevocationList::load(&path).unwrap();

    list.revoke(target("user", "alice"), "admin").unwrap();

    assert!(list.check(&identity("agent-1", "c1", Some("alice"))).is_err());
    assert!(list.check(&identity("agent-2", "c2", Some("alice"))).is_err());
    // The same agents still work for someone else, or on their own.
    assert!(list.check(&identity("agent-1", "c3", Some("bob"))).is_ok());
    assert!(list.check(&identity("agent-1", "c4", None)).is_ok());
    let _ = std::fs::remove_file(path);
}

#[test]
fn revoking_an_agent_blocks_all_its_credentials() {
    let path = temp("agent");
    let list = RevocationList::load(&path).unwrap();

    list.revoke(target("agent", "compromised-agent"), "admin").unwrap();

    assert!(list.check(&identity("compromised-agent", "c1", None)).is_err());
    assert!(list.check(&identity("compromised-agent", "c2", Some("bob"))).is_err());
    assert!(list.check(&identity("healthy-agent", "c3", None)).is_ok());
    let _ = std::fs::remove_file(path);
}

#[test]
fn revocations_survive_a_restart() {
    let path = temp("restart");
    {
        let list = RevocationList::load(&path).unwrap();
        list.revoke(target("credential", "cred-x"), "admin-agent for bob").unwrap();
    }

    // A new process loads the same file: the revocation is still there.
    let reloaded = RevocationList::load(&path).unwrap();
    assert!(reloaded.check(&identity("a", "cred-x", None)).is_err());
    assert_eq!(reloaded.list()[0].revoked_by, "admin-agent for bob");
    let _ = std::fs::remove_file(path);
}

#[test]
fn revoking_twice_records_once() {
    let path = temp("twice");
    let list = RevocationList::load(&path).unwrap();

    assert!(list.revoke(target("agent", "a"), "admin").unwrap());
    assert!(!list.revoke(target("agent", "a"), "admin").unwrap());

    assert_eq!(list.list().len(), 1);
    assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
    let _ = std::fs::remove_file(path);
}

#[test]
fn corrupt_file_is_a_load_error() {
    let path = temp("corrupt");
    std::fs::write(&path, "{\"kind\":\"credential\",\"target\":\"x\",\"revoked_at\":1,\"revoked_by\":\"a\"}\nnot json\n").unwrap();

    assert!(matches!(
        RevocationList::load(&path),
        Err(RevocationError::Malformed { line: 2, .. })
    ));
    let _ = std::fs::remove_file(path);
}

#[test]
fn target_parsing_rejects_unknown_kinds_and_blank_targets() {
    assert!(RevocationTarget::parse("token", "x").is_none());
    assert!(RevocationTarget::parse("user", "  ").is_none());
    assert!(RevocationTarget::parse("user", "alice").is_some());
}

// --------------------------------------------------
// Credential ids
// --------------------------------------------------

#[test]
fn credential_id_is_carried_and_must_be_unique() {
    let store = CredentialStore::parse(
        r#"{ "credentials": [ { "id": "cred-1", "token": "t", "agent_id": "a", "roles": [] } ] }"#,
    )
    .unwrap();
    assert_eq!(store.authenticate("t").unwrap().credential_id(), Some("cred-1"));

    let duplicate = r#"{ "credentials": [
        { "id": "same", "token": "t1", "agent_id": "a", "roles": [] },
        { "id": "same", "token": "t2", "agent_id": "a", "roles": [] } ] }"#;
    assert!(CredentialStore::parse(duplicate).is_err());
}

#[test]
fn every_shipped_credential_has_an_id() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/credentials.json");
    let store = CredentialStore::load_file(path).unwrap();
    for token in ["tok-analyst", "tok-admin", "tok-admin-for-alice", "tok-admin-for-bob", "tok-bob-triage", "tok-bob-quick"] {
        assert!(store.authenticate(token).unwrap().credential_id().is_some(), "{token} has no id");
    }
}

// --------------------------------------------------
// Revocation as a mediated tool call
// --------------------------------------------------

fn revoke_request(roles: &[&str], kind: &str, id: &str) -> ToolRequest {
    let identity = AgentIdentity::new(
        AgentId::new("caller").unwrap(),
        roles.iter().map(|role| Role::new(*role).unwrap()).collect(),
    )
    .unwrap();
    ToolRequest::new(
        RequestId::new("req-revoke").unwrap(),
        SystemTime::now(),
        identity,
        Tool::new("credentials").unwrap(),
        Operation::new("revoke").unwrap(),
        json!({ "kind": kind, "target": id }),
    )
}

fn revoke_setup() -> (ToolRegistry, Policy) {
    let mut registry = ToolRegistry::new();
    registry
        .register(Tool::new("credentials").unwrap(), [Operation::new("revoke").unwrap()])
        .unwrap();
    let policy = Policy::from_rules(vec![Rule::new(
        RuleId::new("rule-004").unwrap(),
        Role::new("administrator").unwrap(),
        Tool::new("credentials").unwrap(),
        Operation::new("revoke").unwrap(),
        Effect::Allow,
    )])
    .unwrap();
    (registry, policy)
}

fn approve(_: &ToolRequest, _: &Decision) -> ApprovalResponse {
    ApprovalResponse::Approved
}

#[test]
fn an_administrator_can_revoke_through_the_gateway() {
    let (registry, policy) = revoke_setup();
    let list = Arc::new(RevocationList::load(temp("gw-admin")).unwrap());
    let log = temp("gw-admin-audit");

    let outcome = handle_request(
        &revoke_request(&["administrator"], "user", "alice"),
        &registry,
        &policy,
        &RevocationExecutor::new(Arc::clone(&list)),
        &AuditLogger::new(&log),
        approve,
    )
    .unwrap();

    assert!(matches!(outcome, GatewayOutcome::Executed { .. }));
    assert!(list.check(&identity("agent", "c", Some("alice"))).is_err());
    let _ = std::fs::remove_file(log);
}

#[test]
fn a_non_administrator_cannot_revoke() {
    let (registry, policy) = revoke_setup();
    let list = Arc::new(RevocationList::load(temp("gw-analyst")).unwrap());
    let log = temp("gw-analyst-audit");

    let outcome = handle_request(
        &revoke_request(&["analyst"], "user", "alice"),
        &registry,
        &policy,
        &RevocationExecutor::new(Arc::clone(&list)),
        &AuditLogger::new(&log),
        approve,
    )
    .unwrap();

    match outcome {
        GatewayOutcome::Blocked { decision } => {
            assert_eq!(decision.denial_reason(), Some(DenialReason::NoMatchingRule));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
    // Nothing was revoked, and the attempt is in the audit trail.
    assert!(list.list().is_empty());
    assert!(std::fs::read_to_string(&log).unwrap().contains("\"revoke\""));
    let _ = std::fs::remove_file(log);
}

#[test]
fn invalid_revoke_arguments_fail_execution() {
    let (registry, policy) = revoke_setup();
    let list = Arc::new(RevocationList::load(temp("gw-bad")).unwrap());
    let log = temp("gw-bad-audit");

    let result = handle_request(
        &revoke_request(&["administrator"], "token", "tok-admin"),
        &registry,
        &policy,
        &RevocationExecutor::new(Arc::clone(&list)),
        &AuditLogger::new(&log),
        approve,
    );

    assert!(matches!(
        result,
        Err(agent_access_control_lab::gateway::GatewayError::Execution(ExecutionError::InvalidArgument))
    ));
    assert!(list.list().is_empty());
    let _ = std::fs::remove_file(log);
}
