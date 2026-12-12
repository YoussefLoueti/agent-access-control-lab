use agent_access_control_lab::authz::Effect;
use agent_access_control_lab::policy::{PolicyError, PolicyLoadError, PolicyLoader};

#[test]
fn loads_valid_policy_configuration() {
    let contents = r#"
    {
        "schema_version": "1.0",
        "metadata": {
            "policy_id": "enterprise-agent-access",
            "name": "Enterprise Agent Access Policy",
            "description": "Controls AI agent access to enterprise tools",
            "revision": 1
        },
        "default_effect": "deny",
        "rules": [
            {
                "id": "rule-001",
                "role": "analyst",
                "tool": "database",
                "operation": "read",
                "effect": "allow"
            },
            {
                "id": "rule-002",
                "role": "analyst",
                "tool": "database",
                "operation": "delete",
                "effect": "deny"
            }
        ]
    }
    "#;

    let loaded = PolicyLoader::parse(contents).expect("valid policy configuration should load");

    assert_eq!(loaded.metadata().policy_id(), "enterprise-agent-access");

    assert_eq!(loaded.metadata().name(), "Enterprise Agent Access Policy");

    assert_eq!(loaded.metadata().revision(), 1);

    assert_eq!(
        loaded.metadata().description(),
        Some("Controls AI agent access to enterprise tools")
    );
}

#[test]
fn rejects_unsupported_schema_version() {
    let contents = r#"
    {
        "schema_version": "2.0",
        "metadata": {
            "policy_id": "enterprise-agent-access",
            "name": "Enterprise Agent Access Policy",
            "description": null,
            "revision": 1
        },
        "default_effect": "deny",
        "rules": []
    }
    "#;

    let result = PolicyLoader::parse(contents);

    assert!(result.is_err());
}

#[test]
fn rejects_empty_policy_id() {
    let contents = r#"
    {
        "schema_version": "1.0",
        "metadata": {
            "policy_id": "   ",
            "name": "Enterprise Agent Access Policy",
            "description": null,
            "revision": 1
        },
        "default_effect": "deny",
        "rules": []
    }
    "#;

    let result = PolicyLoader::parse(contents);

    assert!(result.is_err());
}

#[test]
fn rejects_zero_policy_revision() {
    let contents = r#"
    {
        "schema_version": "1.0",
        "metadata": {
            "policy_id": "enterprise-agent-access",
            "name": "Enterprise Agent Access Policy",
            "description": null,
            "revision": 0
        },
        "default_effect": "deny",
        "rules": []
    }
    "#;

    let result = PolicyLoader::parse(contents);

    assert!(result.is_err());
}

#[test]
fn rejects_empty_policy_name() {
    let contents = r#"
    {
        "schema_version": "1.0",
        "metadata": {
            "policy_id": "enterprise-agent-access",
            "name": "   ",
            "description": null,
            "revision": 1
        },
        "default_effect": "deny",
        "rules": []
    }
    "#;

    assert!(PolicyLoader::parse(contents).is_err());
}

#[test]
fn rejects_invalid_rule_id() {
    let contents = r#"
    {
        "schema_version": "1.0",
        "metadata": {
            "policy_id": "enterprise-agent-access",
            "name": "Enterprise Agent Access Policy",
            "description": null,
            "revision": 1
        },
        "default_effect": "deny",
        "rules": [
            {
                "id": "   ",
                "role": "analyst",
                "tool": "database",
                "operation": "read",
                "effect": "allow"
            }
        ]
    }
    "#;

    assert!(PolicyLoader::parse(contents).is_err());
}

#[test]
fn rejects_malformed_json() {
    let contents = r#"
    {
        "schema_version": "1.0",
        "metadata": {
            "policy_id": "enterprise-agent-access",
            "name": "Enterprise Agent Access Policy",
            "revision": 1
        },
        "default_effect": "deny",
        "rules": [
    "#;

    assert!(PolicyLoader::parse(contents).is_err());
}

#[test]
fn rejects_unknown_fields() {
    let contents = r#"
    {
        "schema_version": "1.0",
        "unexpected_field": "not_allowed",
        "metadata": {
            "policy_id": "enterprise-agent-access",
            "name": "Enterprise Agent Access Policy",
            "description": null,
            "revision": 1
        },
        "default_effect": "deny",
        "rules": []
    }
    "#;

    assert!(PolicyLoader::parse(contents).is_err());
}

#[test]
fn loads_expected_rules_and_effects() {
    let contents = include_str!("../policy.json");

    let loaded = PolicyLoader::parse(contents).expect("policy should load");

    let policy = loaded.policy();

    assert_eq!(policy.len(), 5);

    let rules = policy.rules();

    assert_eq!(rules[0].id().as_str(), "rule-001");
    assert_eq!(rules[0].role().as_str(), "analyst");
    assert_eq!(rules[0].tool().as_str(), "database");
    assert_eq!(rules[0].operation().as_str(), "read");
    assert_eq!(rules[0].effect(), Effect::Allow);

    assert_eq!(rules[1].id().as_str(), "rule-002");
    assert_eq!(rules[1].effect(), Effect::Deny);

    assert_eq!(rules[2].id().as_str(), "rule-003");
    assert_eq!(rules[2].role().as_str(), "administrator");
    assert_eq!(rules[2].effect(), Effect::RequireApproval);

    // v0.5: only administrators may revoke credentials.
    assert_eq!(rules[3].id().as_str(), "rule-004");
    assert_eq!(rules[3].role().as_str(), "administrator");
    assert_eq!(rules[3].tool().as_str(), "credentials");
    assert_eq!(rules[3].operation().as_str(), "revoke");
    assert_eq!(rules[3].effect(), Effect::Allow);

    // v0.5: only administrators may reload the policy.
    assert_eq!(rules[4].id().as_str(), "rule-005");
    assert_eq!(rules[4].role().as_str(), "administrator");
    assert_eq!(rules[4].tool().as_str(), "policy");
    assert_eq!(rules[4].operation().as_str(), "reload");
    assert_eq!(rules[4].effect(), Effect::Allow);
}

#[test]
fn rejects_duplicate_rule_ids() {
    let contents = r#"
    {
        "schema_version": "1.0",
        "metadata": {
            "policy_id": "enterprise-agent-access",
            "name": "Enterprise Agent Access Policy",
            "description": null,
            "revision": 1
        },
        "default_effect": "deny",
        "rules": [
            {
                "id": "rule-001",
                "role": "analyst",
                "tool": "database",
                "operation": "read",
                "effect": "allow"
            },
            {
                "id": "rule-001",
                "role": "administrator",
                "tool": "database",
                "operation": "delete",
                "effect": "deny"
            }
        ]
    }
    "#;

    let result = PolicyLoader::parse(contents);

    assert!(matches!(
        result,
        Err(PolicyLoadError::InvalidPolicy(
            PolicyError::DuplicateRuleId(_)
        ))
    ));
}

#[test]
fn loads_policy_from_json_file() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("policy.json");

    let loaded = PolicyLoader::load_file(&path).expect("policy.json should load successfully");

    assert_eq!(loaded.metadata().policy_id(), "enterprise-agent-access");
    assert_eq!(loaded.policy().len(), 5);
    assert_eq!(loaded.metadata().revision(), 3);
}
