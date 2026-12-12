/// The outcome of evaluating an authorization request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
    RequireApproval,
}

/// Identifies a policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RuleId(String);

impl RuleId {
    pub fn new(id: impl Into<String>) -> Result<Self, DecisionError> {
        let id = id.into();

        if id.trim().is_empty() {
            return Err(DecisionError::EmptyRuleId);
        }

        Ok(Self(id.trim().to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Explains why an authorization request was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialReason {
    UnknownTool,
    UnknownOperation,
    NoMatchingRule,
    ExplicitDeny,
    /// The credential is bound to a task whose scope excludes this operation.
    OutOfScope,
}

/// The result returned by the authorization engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    effect: Effect,
    reason: String,
    matched_rule_id: Option<RuleId>,
    denial_reason: Option<DenialReason>,
}

impl Decision {
    pub fn new(
        effect: Effect,
        reason: String,
        matched_rule_id: Option<RuleId>,
        denial_reason: Option<DenialReason>,
    ) -> Result<Self, DecisionError> {
        if reason.trim().is_empty() {
            return Err(DecisionError::EmptyReason);
        }

        match (effect, &denial_reason) {
            (Effect::Deny, None) => {
                return Err(DecisionError::MissingDenialReason);
            }
            (Effect::Allow | Effect::RequireApproval, Some(_)) => {
                return Err(DecisionError::UnexpectedDenialReason);
            }
            _ => {}
        }

        Ok(Self {
            effect,
            reason,
            matched_rule_id,
            denial_reason,
        })
    }

    pub fn effect(&self) -> Effect {
        self.effect
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn matched_rule_id(&self) -> Option<&RuleId> {
        self.matched_rule_id.as_ref()
    }

    pub fn denial_reason(&self) -> Option<DenialReason> {
        self.denial_reason
    }
}

/// Errors produced while constructing authorization decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionError {
    EmptyRuleId,
    EmptyReason,
    MissingDenialReason,
    UnexpectedDenialReason,
}
