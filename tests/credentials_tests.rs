mod support;

use agent_access_control_lab::identity::{AuthError, CredentialError, CredentialStore, Role};

const STORE: &str = r#"{
  "credentials": [
    { "token": "tok-analyst", "agent_id": "analyst-agent", "roles": ["analyst"] },
    { "token": "tok-admin", "agent_id": "admin-agent", "roles": ["administrator", "analyst"] }
  ]
}"#;

#[test]
fn valid_token_yields_identity_from_the_store() {
    let store = support::parse(STORE).unwrap();

    let identity = store.authenticate("tok-admin").unwrap();

    assert_eq!(identity.id().as_str(), "admin-agent");
    // Roles come from the trusted store, not from anything the caller claims.
    assert!(identity.has_role(&Role::new("administrator").unwrap()));
    assert!(identity.has_role(&Role::new("analyst").unwrap()));
}

#[test]
fn token_is_trimmed_before_lookup() {
    let store = support::parse(STORE).unwrap();
    assert!(store.authenticate("  tok-analyst  ").is_ok());
}

#[test]
fn unknown_token_is_rejected() {
    let store = support::parse(STORE).unwrap();
    assert_eq!(store.authenticate("tok-forged").unwrap_err(), AuthError::UnknownToken);
}

#[test]
fn missing_token_is_rejected() {
    let store = support::parse(STORE).unwrap();
    assert_eq!(store.authenticate("").unwrap_err(), AuthError::MissingToken);
    assert_eq!(store.authenticate("   ").unwrap_err(), AuthError::MissingToken);
}

#[test]
fn duplicate_token_is_a_load_error() {
    let json = r#"{ "credentials": [
        { "token": "same", "agent_id": "a", "roles": ["analyst"] },
        { "token": "same", "agent_id": "b", "roles": ["analyst"] }
    ] }"#;
    assert!(matches!(
        support::parse(json),
        Err(CredentialError::DuplicateToken { position: 2 })
    ));
}

#[test]
fn malformed_token_hash_is_a_load_error() {
    for hash in ["", "not-hex", "abc123", &"g".repeat(64)] {
        let json = format!(
            r#"{{ "credentials": [ {{ "token_sha256": "{hash}", "agent_id": "a", "roles": ["analyst"] }} ] }}"#
        );
        assert!(
            matches!(CredentialStore::parse(&json), Err(CredentialError::InvalidTokenHash { position: 1 })),
            "hash {hash:?} must be refused"
        );
    }
}

#[test]
fn plaintext_token_field_is_refused() {
    // The old format stored secrets in clear; it must no longer load.
    let json = r#"{ "credentials": [ { "token": "tok", "agent_id": "a", "roles": ["analyst"] } ] }"#;
    assert!(matches!(CredentialStore::parse(json), Err(CredentialError::Json(_))));
}

#[test]
fn shipped_credentials_file_holds_no_plaintext_token() {
    let contents = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/credentials.json")).unwrap();
    assert!(!contents.contains("tok-"), "credentials.json must only contain hashes");
    let store = CredentialStore::parse(&contents).unwrap();
    assert!(store.authenticate("tok-analyst").is_ok());
}

#[test]
fn invalid_identity_is_a_load_error() {
    let json = r#"{ "credentials": [ { "token": "t", "agent_id": "", "roles": ["analyst"] } ] }"#;
    assert!(matches!(
        support::parse(json),
        Err(CredentialError::InvalidIdentity { position: 1, .. })
    ));
}

#[test]
fn empty_store_is_a_load_error() {
    let json = r#"{ "credentials": [] }"#;
    assert!(matches!(support::parse(json), Err(CredentialError::NoCredentials)));
}

#[test]
fn unknown_fields_are_rejected() {
    let json = r#"{ "credentials": [ { "token": "t", "agent_id": "a", "roles": [], "is_admin": true } ] }"#;
    assert!(matches!(support::parse(json), Err(CredentialError::Json(_))));
}

#[test]
fn shipped_credentials_file_loads() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/credentials.json");
    let store = CredentialStore::load_file(path).unwrap();
    assert!(!store.is_empty());
    assert!(store.authenticate("tok-analyst").is_ok());
}

// ---------------------------------------------------------------------------
// Delegation (user -> agent)
// ---------------------------------------------------------------------------

const DELEGATION: &str = r#"{
  "users": [
    { "user_id": "alice", "roles": ["analyst"] },
    { "user_id": "bob", "roles": ["administrator", "analyst"] }
  ],
  "credentials": [
    { "token": "tok-own", "agent_id": "admin-agent", "roles": ["administrator"] },
    { "token": "tok-for-alice", "agent_id": "admin-agent", "roles": ["analyst"], "on_behalf_of": "alice" }
  ]
}"#;

#[test]
fn delegated_token_carries_the_user() {
    let store = support::parse(DELEGATION).unwrap();

    let identity = store.authenticate("tok-for-alice").unwrap();

    assert_eq!(identity.on_behalf_of().map(|user| user.as_str()), Some("alice"));
    assert_eq!(identity.id().as_str(), "admin-agent");
}

#[test]
fn same_agent_has_less_power_when_acting_for_a_weaker_user() {
    let store = support::parse(DELEGATION).unwrap();
    let admin = Role::new("administrator").unwrap();

    // On its own the agent is an administrator...
    assert!(store.authenticate("tok-own").unwrap().has_role(&admin));
    // ...but acting for Alice it only has what Alice has.
    assert!(!store.authenticate("tok-for-alice").unwrap().has_role(&admin));
}

#[test]
fn undelegated_token_has_no_user() {
    let store = support::parse(DELEGATION).unwrap();
    assert!(store.authenticate("tok-own").unwrap().on_behalf_of().is_none());
}

#[test]
fn delegation_cannot_exceed_the_user() {
    // Escalation attempt: an agent acting for Alice (analyst) asks for administrator.
    let json = r#"{
      "users": [ { "user_id": "alice", "roles": ["analyst"] } ],
      "credentials": [
        { "token": "t", "agent_id": "a", "roles": ["administrator"], "on_behalf_of": "alice" }
      ]
    }"#;

    match support::parse(json) {
        Err(CredentialError::DelegationExceedsUser { position: 1, role }) => {
            assert_eq!(role, "administrator");
        }
        // CredentialStore deliberately has no Debug impl (it would print tokens).
        Err(other) => panic!("expected DelegationExceedsUser, got {other:?}"),
        Ok(_) => panic!("an escalating delegation must not load"),
    }
}

#[test]
fn delegation_to_an_unknown_user_is_a_load_error() {
    let json = r#"{
      "users": [],
      "credentials": [ { "token": "t", "agent_id": "a", "roles": [], "on_behalf_of": "mallory" } ]
    }"#;
    assert!(matches!(
        support::parse(json),
        Err(CredentialError::UnknownUser { position: 1, .. })
    ));
}

#[test]
fn duplicate_user_is_a_load_error() {
    let json = r#"{
      "users": [ { "user_id": "alice", "roles": [] }, { "user_id": "alice", "roles": [] } ],
      "credentials": [ { "token": "t", "agent_id": "a", "roles": [] } ]
    }"#;
    assert!(matches!(
        support::parse(json),
        Err(CredentialError::DuplicateUser { position: 2 })
    ));
}

#[test]
fn shipped_file_delegates_with_least_privilege() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/credentials.json");
    let store = CredentialStore::load_file(path).unwrap();

    let for_alice = store.authenticate("tok-admin-for-alice").unwrap();
    assert_eq!(for_alice.on_behalf_of().map(|user| user.as_str()), Some("alice"));
    assert!(!for_alice.has_role(&Role::new("administrator").unwrap()));
}

// ---------------------------------------------------------------------------
// Task-scoped and expiring credentials
// ---------------------------------------------------------------------------

use std::time::{Duration, SystemTime};

const TASK: &str = r#"{
  "credentials": [
    { "token": "tok-task", "agent_id": "a", "roles": ["analyst"],
      "task": "triage-42", "scope": ["database.read"], "ttl_seconds": 60 }
  ]
}"#;

#[test]
fn task_credential_carries_task_scope_and_deadline() {
    let store = support::parse(TASK).unwrap();
    let identity = store.authenticate("tok-task").unwrap();

    assert_eq!(identity.task(), Some("triage-42"));
    assert_eq!(identity.scope(), Some(&["database.read".to_owned()][..]));
    assert!(identity.permits("database", "read"));
    assert!(!identity.permits("database", "delete"));
    assert!(identity.expires_at().is_some());
}

#[test]
fn credential_is_valid_before_its_deadline_and_refused_after() {
    let store = support::parse(TASK).unwrap();
    let now = SystemTime::now();

    assert!(store.authenticate_at("tok-task", now + Duration::from_secs(30)).is_ok());
    assert_eq!(
        store
            .authenticate_at("tok-task", now + Duration::from_secs(61))
            .unwrap_err(),
        AuthError::ExpiredToken
    );
}

#[test]
fn unscoped_credential_never_expires_and_is_not_restricted() {
    let store = support::parse(STORE).unwrap();
    let far_future = SystemTime::now() + Duration::from_secs(10 * 365 * 24 * 3600);

    let identity = store.authenticate_at("tok-analyst", far_future).unwrap();
    assert!(identity.permits("anything", "goes"));
    assert!(identity.task().is_none());
}

#[test]
fn zero_ttl_is_a_load_error() {
    let json = r#"{ "credentials": [ { "token": "t", "agent_id": "a", "roles": [], "ttl_seconds": 0 } ] }"#;
    assert!(matches!(
        support::parse(json),
        Err(CredentialError::InvalidTtl { position: 1 })
    ));
}

#[test]
fn absurd_ttl_is_a_load_error_not_a_panic() {
    let json = r#"{ "credentials": [ { "token": "t", "agent_id": "a", "roles": [], "ttl_seconds": 18446744073709551615 } ] }"#;
    assert!(matches!(
        support::parse(json),
        Err(CredentialError::InvalidTtl { position: 1 })
    ));
}

#[test]
fn malformed_scope_entries_are_load_errors() {
    for scope in [r#"[]"#, r#"["database"]"#, r#"[".read"]"#, r#"["database."]"#, r#"["a.b.c"]"#] {
        let json = format!(
            r#"{{ "credentials": [ {{ "token": "t", "agent_id": "a", "roles": [], "scope": {scope} }} ] }}"#
        );
        assert!(
            matches!(support::parse(&json), Err(CredentialError::InvalidScope { position: 1, .. })),
            "scope {scope} should be rejected"
        );
    }
}

#[test]
fn blank_task_is_a_load_error() {
    let json = r#"{ "credentials": [ { "token": "t", "agent_id": "a", "roles": [], "task": "  " } ] }"#;
    assert!(matches!(
        support::parse(json),
        Err(CredentialError::EmptyTask { position: 1 })
    ));
}

#[test]
fn shipped_task_token_is_read_only_for_bob() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/credentials.json");
    let store = CredentialStore::load_file(path).unwrap();

    let triage = store.authenticate("tok-bob-triage").unwrap();
    assert_eq!(triage.on_behalf_of().map(|user| user.as_str()), Some("bob"));
    assert!(triage.permits("database", "read"));
    assert!(!triage.permits("database", "delete"));
}
