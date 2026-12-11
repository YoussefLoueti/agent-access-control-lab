use agent_access_control_lab::identity::{AuthError, CredentialError, CredentialStore, Role};

const STORE: &str = r#"{
  "credentials": [
    { "token": "tok-analyst", "agent_id": "analyst-agent", "roles": ["analyst"] },
    { "token": "tok-admin", "agent_id": "admin-agent", "roles": ["administrator", "analyst"] }
  ]
}"#;

#[test]
fn valid_token_yields_identity_from_the_store() {
    let store = CredentialStore::parse(STORE).unwrap();

    let identity = store.authenticate("tok-admin").unwrap();

    assert_eq!(identity.id().as_str(), "admin-agent");
    // Roles come from the trusted store, not from anything the caller claims.
    assert!(identity.has_role(&Role::new("administrator").unwrap()));
    assert!(identity.has_role(&Role::new("analyst").unwrap()));
}

#[test]
fn token_is_trimmed_before_lookup() {
    let store = CredentialStore::parse(STORE).unwrap();
    assert!(store.authenticate("  tok-analyst  ").is_ok());
}

#[test]
fn unknown_token_is_rejected() {
    let store = CredentialStore::parse(STORE).unwrap();
    assert_eq!(store.authenticate("tok-forged").unwrap_err(), AuthError::UnknownToken);
}

#[test]
fn missing_token_is_rejected() {
    let store = CredentialStore::parse(STORE).unwrap();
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
        CredentialStore::parse(json),
        Err(CredentialError::DuplicateToken { position: 2 })
    ));
}

#[test]
fn empty_token_is_a_load_error() {
    let json = r#"{ "credentials": [ { "token": " ", "agent_id": "a", "roles": ["analyst"] } ] }"#;
    assert!(matches!(
        CredentialStore::parse(json),
        Err(CredentialError::EmptyToken { position: 1 })
    ));
}

#[test]
fn invalid_identity_is_a_load_error() {
    let json = r#"{ "credentials": [ { "token": "t", "agent_id": "", "roles": ["analyst"] } ] }"#;
    assert!(matches!(
        CredentialStore::parse(json),
        Err(CredentialError::InvalidIdentity { position: 1, .. })
    ));
}

#[test]
fn empty_store_is_a_load_error() {
    let json = r#"{ "credentials": [] }"#;
    assert!(matches!(CredentialStore::parse(json), Err(CredentialError::NoCredentials)));
}

#[test]
fn unknown_fields_are_rejected() {
    let json = r#"{ "credentials": [ { "token": "t", "agent_id": "a", "roles": [], "is_admin": true } ] }"#;
    assert!(matches!(CredentialStore::parse(json), Err(CredentialError::Json(_))));
}

#[test]
fn shipped_credentials_file_loads() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/credentials.json");
    let store = CredentialStore::load_file(path).unwrap();
    assert!(!store.is_empty());
    assert!(store.authenticate("tok-analyst").is_ok());
}
