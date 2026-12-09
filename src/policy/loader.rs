use std::fs;
use std::io;
use std::path::Path;

use serde::Deserialize;

use crate::authz::{Effect, Operation, RuleId, Tool};
use crate::identity::Role;

use super::{Policy, PolicyError, Rule};

/// Reads and validates policy configuration files.
pub struct PolicyLoader;

/// A successfully loaded policy and its metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedPolicy {
    metadata: PolicyMetadata,
    policy: Policy,
}

impl LoadedPolicy {
    pub fn metadata(&self) -> &PolicyMetadata {
        &self.metadata
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }
}

/// Descriptive information about a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyMetadata {
    policy_id: String,
    name: String,
    description: Option<String>,
    revision: u64,
}

impl PolicyMetadata {
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }
}

impl PolicyLoader {
    /// Loads a policy from a JSON file.
    pub fn load_file(path: impl AsRef<Path>) -> Result<LoadedPolicy, PolicyLoadError> {
        let contents = fs::read_to_string(path)?;
        Self::parse(&contents)
    }

    /// Parses and validates a policy from JSON text.
    pub fn parse(contents: &str) -> Result<LoadedPolicy, PolicyLoadError> {
        let config: PolicyFileConfig = serde_json::from_str(contents)?;

        match config.default_effect {
            DefaultEffect::Deny => {}
        }

        if config.schema_version != "1.0" {
            return Err(PolicyLoadError::UnsupportedSchemaVersion(
                config.schema_version,
            ));
        }

        validate_metadata(&config.metadata)?;

        let mut rules = Vec::with_capacity(config.rules.len());

        for (index, rule_config) in config.rules.into_iter().enumerate() {
            let rule_id =
                RuleId::new(rule_config.id).map_err(|error| invalid_rule(index, error))?;

            let role = Role::new(rule_config.role).map_err(|error| invalid_rule(index, error))?;

            let tool = Tool::new(rule_config.tool).map_err(|error| invalid_rule(index, error))?;

            let operation = Operation::new(rule_config.operation)
                .map_err(|error| invalid_rule(index, error))?;

            let effect = match rule_config.effect {
                RuleEffect::Allow => Effect::Allow,
                RuleEffect::Deny => Effect::Deny,
                RuleEffect::RequireApproval => Effect::RequireApproval,
            };

            rules.push(Rule::new(rule_id, role, tool, operation, effect));
        }

        let policy = Policy::from_rules(rules).map_err(PolicyLoadError::InvalidPolicy)?;

        let metadata = PolicyMetadata {
            policy_id: config.metadata.policy_id.trim().to_owned(),
            name: config.metadata.name.trim().to_owned(),
            description: config
                .metadata
                .description
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty()),
            revision: config.metadata.revision,
        };

        Ok(LoadedPolicy { metadata, policy })
    }
}

fn validate_metadata(metadata: &MetadataConfig) -> Result<(), PolicyLoadError> {
    if metadata.policy_id.trim().is_empty() {
        return Err(PolicyLoadError::InvalidMetadata(
            "Policy ID cannot be empty",
        ));
    }

    if metadata.name.trim().is_empty() {
        return Err(PolicyLoadError::InvalidMetadata(
            "Policy name cannot be empty",
        ));
    }

    if metadata.revision == 0 {
        return Err(PolicyLoadError::InvalidMetadata(
            "Policy revision must be greater than zero",
        ));
    }

    Ok(())
}

fn invalid_rule(index: usize, error: impl std::fmt::Debug) -> PolicyLoadError {
    PolicyLoadError::InvalidRule {
        index: index + 1,
        reason: format!("{error:?}"),
    }
}

/// Errors produced while loading a policy.
#[derive(Debug)]
pub enum PolicyLoadError {
    Io(io::Error),
    Json(serde_json::Error),
    UnsupportedSchemaVersion(String),
    InvalidMetadata(&'static str),
    InvalidRule { index: usize, reason: String },
    InvalidPolicy(PolicyError),
}

impl From<io::Error> for PolicyLoadError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for PolicyLoadError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

/// Internal JSON configuration structures.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFileConfig {
    schema_version: String,
    metadata: MetadataConfig,
    default_effect: DefaultEffect,
    rules: Vec<RuleConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MetadataConfig {
    policy_id: String,
    name: String,
    description: Option<String>,
    revision: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum DefaultEffect {
    Deny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleConfig {
    id: String,
    role: String,
    tool: String,
    operation: String,
    effect: RuleEffect,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RuleEffect {
    Allow,
    Deny,
    RequireApproval,
}
