# Design Decisions

Each entry records the context, the choice and the consequence.

## D-001 Effective permissions are an intersection

**Decision:** An agent acting for a user may perform only operations permitted by both the user's delegated authority and the agent's own capabilities, narrowed by task scope.

$$P_{\text{effective}} = P_{\text{user delegated}} \cap P_{\text{agent}} \cap P_{\text{task}}$$

**Rationale:** Delegation must not amplify authority. Starting an agent must not become a way to bypass the user's permissions.

**Consequence:** Modeled conceptually now. Full delegation, `UserIdentity` and `DelegationContext` are deferred beyond v0.1.

## D-002 Rules use separate fields

**Decision:** A rule has separate `role`, `tool` and `operation` fields instead of a combined string.

**Rationale:** Explicit model, no string parsing, each dimension validated and extended independently.

## D-003 Deny overrides Allow

**Decision:** When several rules match, an explicit Deny wins. With no matching rule, the request is denied.

**Rationale:** A broad Allow must not override a restrictive rule.

## D-004 No wildcards in v0.1

**Decision:** Exact matching only.

**Rationale:** A wildcard can silently widen a permission when new roles, tools or operations appear. Wildcards may be reconsidered with defined semantics and dedicated security tests.

## D-005 Identity is supplied by the trusted test harness in v0.1

**Decision:** The simulated agent cannot provide or modify its own identity or roles.

**Rationale:** There is no authentication in v0.1. This is a controlled testing assumption, not a security mechanism. Future versions introduce authenticated identity resolution.

## D-006 Unknown tools are denied and audited

**Decision:** Requests for unregistered tools are denied, recorded, and never forwarded. The reason (`UNKNOWN_TOOL`) is distinct from an unauthorized operation on a known tool.

**Rationale:** The engine cannot authorize something it does not understand (default deny, fail closed).

## D-007 Revocation takes effect immediately

**Decision:** If a user's access is revoked while a delegation is active, the next operation is denied. The delegation does not remain valid until its original expiry.

**Rationale:** A delegation cannot outlive the authority it derives from. Waiting for expiry leaves a window of unwanted risk.

**Consequence:** Delegation validity is checked at request time, not cached at grant time. For high-impact or production-affecting operations, an alert or human approval is recorded in the audit log. Applies when delegation is implemented.

## D-008 Identity and request types are validated at construction

**Decision:** All identifier types (`AgentId`, `Role`, `Tool`, `Operation`, `RequestId`, `RuleId`) reject empty values and are normalized the same way. Fields are private. An `AgentIdentity` rejects duplicate roles.

**Rationale:** Invalid values cannot exist, so downstream code never re-checks them. Exact-match rules make inconsistent normalization a silent authorization bug.

**Consequence:** Whitespace is trimmed on all identifiers. Case sensitivity: <decide: case-sensitive / lowercased>.

## D-009 Effect precedence: Deny, then RequireApproval, then Allow

**Decision:** When several rules match, the most restrictive effect wins. Matching considers all roles of the caller, so a Deny from any role overrides an Allow from another.

**Rationale:** Extends D-003. Combining roles must never widen access.

## D-010 The engine is stateless and receives the policy per call

**Decision:** `PolicyEngine::evaluate(request, policy)` holds no state. The policy is passed in on each call.

**Rationale:** Deterministic and easy to test. Compatible with immutable policy snapshots later.

## D-011 Duplicate rule IDs are rejected

**Decision:** A `Policy` cannot contain two rules with the same ID.

**Rationale:** The matched rule ID in a decision and in the audit log must identify exactly one rule.

---

# Research Directions

Open questions not scheduled for implementation.

## R-001 Identity state and authorization state separation

**Question:** Should an agent's in-memory identity be the source of truth for its permissions?

**Observation:** Updating an agent's local role collection does not guarantee that all authorization instances have received a revocation.

**Research direction:** Separate identity representation from effective authorization state. Investigate permission versioning, revocation propagation, cache invalidation and request-time authorization.

**Security requirement:** Once a revocation is effective, subsequent authorization decisions must not rely on stale permissions.

Related: D-007. See also [future-work.md](future-work.md)
