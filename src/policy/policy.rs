use super::Rule;
use crate::authz::RuleId;

/// A collection of authorization rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    rules: Vec<Rule>,
}

impl Policy {
    /// Creates an empty policy.
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Creates a policy containing the provided rules.
    pub fn from_rules(rules: Vec<Rule>) -> Result<Self, PolicyError> {
        let mut policy = Self::new();

        for rule in rules {
            policy.add_rule(rule)?;
        }

        Ok(policy)
    }

    /// Adds a rule if its ID is not already present.
    pub fn add_rule(&mut self, rule: Rule) -> Result<(), PolicyError> {
        if self.rules.iter().any(|existing| existing.id() == rule.id()) {
            return Err(PolicyError::DuplicateRuleId(rule.id().as_str().to_owned()));
        }

        self.rules.push(rule);
        Ok(())
    }

    /// Returns all rules in this policy.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Finds a rule by its ID.
    pub fn find_rule(&self, id: &RuleId) -> Option<&Rule> {
        self.rules.iter().find(|rule| rule.id() == id)
    }

    /// Returns the number of rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Checks whether the policy contains no rules.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    DuplicateRuleId(String),
}
