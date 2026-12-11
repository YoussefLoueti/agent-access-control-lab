use crate::authz::{Decision, DecisionError, DenialReason, Effect, ToolRequest};

use super::{Policy, Rule};

/// Evaluates tool requests against an authorization policy.
///
/// The engine is deterministic:
/// the same request and policy produce the same decision.
pub struct PolicyEngine;

impl PolicyEngine {
    pub fn evaluate(request: &ToolRequest, policy: &Policy) -> Result<Decision, DecisionError> {
        // Find every rule that matches at least one of the
        // roles assigned to the requesting agent.
        let matching_rules: Vec<&Rule> = policy
            .rules()
            .iter()
            .filter(|rule| {
                request
                    .identity()
                    .roles()
                    .iter()
                    .any(|role| rule.matches(role, request.tool(), request.operation()))
            })
            .collect();

        // No matching rule means default deny.
        if matching_rules.is_empty() {
            return Decision::new(
                Effect::Deny,
                "No matching authorization rule was found.".to_owned(),
                None,
                Some(DenialReason::NoMatchingRule),
            );
        }

        // An explicit Deny always takes precedence.
        if let Some(rule) = matching_rules
            .iter()
            .find(|rule| rule.effect() == Effect::Deny)
        {
            return Decision::new(
                Effect::Deny,
                "An explicit Deny rule matched this request.".to_owned(),
                Some(rule.id().clone()),
                Some(DenialReason::ExplicitDeny),
            );
        }

        // Approval is required if no Deny matched and at least
        // one matching rule requires human approval.
        if let Some(rule) = matching_rules
            .iter()
            .find(|rule| rule.effect() == Effect::RequireApproval)
        {
            return Decision::new(
                Effect::RequireApproval,
                "A matching rule requires human approval.".to_owned(),
                Some(rule.id().clone()),
                None,
            );
        }

        // At this point, at least one matching rule exists,
        // and none of them were Deny or RequireApproval.
        // Therefore, at least one Allow rule matched.
        let rule = matching_rules
            .iter()
            .find(|rule| rule.effect() == Effect::Allow)
            .expect("A matching rule must have an effect");

        Decision::new(
            Effect::Allow,
            "An Allow rule matched this request.".to_owned(),
            Some(rule.id().clone()),
            None,
        )
    }
}
