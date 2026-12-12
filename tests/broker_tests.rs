use std::time::{Duration, SystemTime};

use agent_access_control_lab::identity::{
    AgentId, AgentIdentity, AuthError, BrokerError, CredentialBroker, IssueRequest, RevocationList,
    RevocationTarget, Role, UserId,
};

fn parent() -> AgentIdentity {
    AgentIdentity::new(
        AgentId::new("soc-admin-agent").unwrap(),
        vec![Role::new("administrator").unwrap(), Role::new("analyst").unwrap()],
    )
    .unwrap()
    .with_credential_id("cred-parent")
    .acting_for(UserId::new("bob").unwrap())
}

fn broker() -> CredentialBroker {
    CredentialBroker::new(Duration::from_secs(3600), 3)
}

fn ask(scope: &[&str], ttl_seconds: u64) -> IssueRequest {
    IssueRequest {
        task: "triage-42".to_owned(),
        scope: scope.iter().map(|entry| entry.to_string()).collect(),
        ttl_seconds,
    }
}

#[test]
fn issued_token_authenticates_with_a_narrowed_derived_identity() {
    let broker = broker();
    let issued = broker.issue(&parent(), ask(&["database.read"], 600)).unwrap();

    assert!(issued.token.starts_with("brk_"));
    assert_eq!(issued.token.len(), 4 + 64, "256-bit random token");

    let identity = broker.authenticate(&issued.token).unwrap();
    assert_eq!(identity.id().as_str(), "soc-admin-agent");
    assert_eq!(identity.roles(), parent().roles(), "same roles: no escalation");
    assert_eq!(identity.on_behalf_of().map(|user| user.as_str()), Some("bob"));
    assert_eq!(identity.issued_from(), Some("cred-parent"));
    assert!(identity.credential_id().unwrap().starts_with("brk-"));
    assert!(identity.permits("database", "read"));
    assert!(!identity.permits("database", "delete"));
}

#[test]
fn two_issuances_give_different_tokens() {
    let broker = broker();
    let first = broker.issue(&parent(), ask(&["database.read"], 60)).unwrap();
    let second = broker.issue(&parent(), ask(&["database.read"], 60)).unwrap();
    assert_ne!(first.token, second.token);
    assert_ne!(first.identity.credential_id(), second.identity.credential_id());
}

#[test]
fn scope_cannot_exceed_the_parent_scope() {
    let scoped_parent = parent().with_scope(vec!["database.read".to_owned()]);
    let result = broker().issue(&scoped_parent, ask(&["database.delete"], 60));
    assert_eq!(result.err(), Some(BrokerError::ScopeExceedsParent("database.delete".to_owned())));
}

#[test]
fn expiry_never_passes_the_parent_expiry() {
    let now = SystemTime::now();
    let parent_deadline = now + Duration::from_secs(30);
    let short_parent = parent().expiring_at(parent_deadline);

    let issued = broker().issue_at(&short_parent, ask(&["database.read"], 3600), now).unwrap();
    assert_eq!(issued.identity.expires_at(), Some(parent_deadline));
}

#[test]
fn issued_token_expires_at_its_absolute_deadline() {
    let broker = broker();
    let now = SystemTime::now();
    let issued = broker.issue_at(&parent(), ask(&["database.read"], 60), now).unwrap();

    assert!(broker.authenticate_at(&issued.token, now + Duration::from_secs(59)).is_ok());
    assert_eq!(
        broker.authenticate_at(&issued.token, now + Duration::from_secs(60)).unwrap_err(),
        AuthError::ExpiredToken
    );
}

#[test]
fn invalid_requests_are_refused() {
    let broker = broker();
    let too_long = Some(BrokerError::InvalidTtl { max: 3600 });
    assert_eq!(broker.issue(&parent(), ask(&["database.read"], 0)).err(), too_long);
    assert_eq!(broker.issue(&parent(), ask(&["database.read"], 3601)).err(), too_long);
    assert!(matches!(broker.issue(&parent(), ask(&[], 60)), Err(BrokerError::InvalidScope(_))));
    assert!(matches!(broker.issue(&parent(), ask(&["database"], 60)), Err(BrokerError::InvalidScope(_))));

    let mut blank_task = ask(&["database.read"], 60);
    blank_task.task = "  ".to_owned();
    assert_eq!(broker.issue(&parent(), blank_task).err(), Some(BrokerError::EmptyTask));
}

#[test]
fn an_issued_credential_cannot_issue_another() {
    let broker = broker();
    let issued = broker.issue(&parent(), ask(&["database.read"], 60)).unwrap();
    let result = broker.issue(&issued.identity, ask(&["database.read"], 60));
    assert_eq!(result.err(), Some(BrokerError::IssuedCredentialCannotIssue));
}

#[test]
fn parent_without_credential_id_cannot_issue() {
    let anonymous = AgentIdentity::new(AgentId::new("a").unwrap(), vec![]).unwrap();
    assert_eq!(
        broker().issue(&anonymous, ask(&["database.read"], 60)).err(),
        Some(BrokerError::ParentWithoutId)
    );
}

#[test]
fn live_credentials_are_capped() {
    let broker = broker(); // max 3
    for _ in 0..3 {
        broker.issue(&parent(), ask(&["database.read"], 60)).unwrap();
    }
    assert_eq!(
        broker.issue(&parent(), ask(&["database.read"], 60)).err(),
        Some(BrokerError::TooManyLiveCredentials)
    );
}

#[test]
fn rotation_replaces_the_token_and_keeps_the_grant() {
    let broker = broker();
    let issued = broker.issue(&parent(), ask(&["database.read"], 600)).unwrap();
    let rotated = broker.rotate(&issued.token).unwrap();

    assert_ne!(rotated.token, issued.token);
    assert_eq!(
        broker.authenticate(&issued.token).unwrap_err(),
        AuthError::UnknownToken,
        "old token dead at once"
    );
    let identity = broker.authenticate(&rotated.token).unwrap();
    assert_eq!(identity, issued.identity, "same id, scope and absolute expiry");
}

#[test]
fn unknown_tokens_cannot_be_rotated() {
    assert_eq!(broker().rotate("tok-admin").err(), Some(BrokerError::NotRotatable));
}

#[test]
fn revoking_the_parent_credential_cuts_issued_credentials() {
    let nanos = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos();
    let path = std::env::temp_dir().join(format!("aacl-broker-{nanos}.jsonl"));
    let revocations = RevocationList::load(&path).unwrap();
    let broker = broker();
    let issued = broker.issue(&parent(), ask(&["database.read"], 600)).unwrap();
    let identity = broker.authenticate(&issued.token).unwrap();
    assert!(revocations.check(&identity).is_ok());

    revocations
        .revoke(RevocationTarget::Credential("cred-parent".to_owned()), "test")
        .unwrap();
    assert_eq!(revocations.check(&identity).unwrap_err(), AuthError::RevokedToken);
    let _ = std::fs::remove_file(path);
}
