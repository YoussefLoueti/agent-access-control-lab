# Design Decisions

This document records the architectural and security decisions behind the project. Each decision distinguishes the chosen design from its current implementation status.

## D-001 Effective permissions must not exceed delegated authority

**Decision:** An agent acting on behalf of a user should only perform operations permitted by the user's delegated authority, the agent's capabilities, and the task scope.

\[
P_{\text{effective}} =
P_{\text{user delegated}}
\cap P_{\text{agent}}
\cap P_{\text{task}}
\]

**Rationale:** Delegation must never amplify the user's authority.

**Status:** Conceptual design only. User identity, delegation context, and effective-permission intersection are deferred.

## D-002 Authorization rules use separate fields

**Decision:** Each rule defines its role, tool, operation, and effect separately.

**Rationale:** Explicit fields avoid fragile string parsing and allow each dimension to evolve independently.

## D-003 Authorization uses restrictive effect precedence

**Decision:** When multiple rules match, the most restrictive effect wins:

1. Deny
2. RequireApproval
3. Allow

If no rule matches, the request is denied.

All matching rules across the caller's roles are considered before applying this precedence. A Deny from any matching role overrides an Allow or RequireApproval from another.

**Rationale:** Combining roles or adding permissions must never silently override a restrictive rule.

**Status:** Implemented in the policy engine, with exact matching and deterministic evaluation.

## D-004 Wildcards are excluded from the initial policy model

**Decision:** Roles, tools, and operations use exact matching.

**Rationale:** Wildcards can unintentionally widen access when new roles, tools, or operations are introduced.

**Future consideration:** Wildcards may be reconsidered only with clearly defined semantics and dedicated security tests.

## D-005 Identity comes from a trusted application boundary

**Decision:** The Gateway receives `AgentIdentity` from its trusted caller. The agent's incoming request does not determine its own identity or roles.

**Rationale:** Untrusted input must not be allowed to assign its own permissions.

**Status:** The trust boundary is implemented, but authentication and identity verification are not. The application integrating the Gateway is responsible for providing a verified identity.

## D-006 Unknown tools and unsupported operations are rejected

**Decision:** A request must reference a registered tool and a supported operation. Invalid requests are rejected before policy evaluation or execution and recorded in the audit log.

**Rationale:** The system must never forward requests for capabilities it does not recognize.

**Status:** Implemented through the tool registry and Gateway validation.

## D-007 Revocation must affect subsequent authorization decisions

**Decision:** When delegated authority is revoked, subsequent requests must not continue relying on stale permissions.

**Rationale:** A delegation must not outlive the authority from which it was derived.

**Status:** Deferred with the delegation model. The current prototype evaluates each request independently but does not revalidate already-authorized in-flight operations.

**Future consideration:** High-impact operations may require execution-time revalidation, synchronization, or other controls.

## D-008 Identifiers are validated at construction

**Decision:** Core identifier types reject empty values and normalize surrounding whitespace. Their internal values remain private. `AgentIdentity` also rejects duplicate roles.

**Rationale:** Invalid identifiers should not enter the authorization model. Consistent normalization is particularly important when authorization relies on exact matching.

**Consequence:** Identifiers remain case-sensitive. For example, `Admin` and `admin` are distinct values.

## D-009 Policy evaluation is stateless

**Decision:** `PolicyEngine::evaluate` receives the policy for each evaluation instead of maintaining its own mutable policy state.

**Rationale:** This keeps evaluation deterministic, easier to test, and compatible with immutable policy snapshots.

## D-010 Policy rule identifiers must be unique

**Decision:** A policy cannot contain multiple rules with the same identifier.

**Rationale:** A matched rule ID must identify exactly one rule, including when referenced by an audit record.

**Status:** Enforced during policy construction and JSON policy loading.

## D-011 JSON is the initial policy configuration format

**Decision:** JSON is used for external policy configuration, with `serde_json` and schema version `1.0`.

**Rationale:** JSON provides a straightforward way to configure roles, tools, operations, and rules without recompiling the application.

**Consequence:** Configuration loading remains separate from policy evaluation. Alternative formats, such as YAML or Cedar integration, can be explored later.

Rich policy conditions involving time, resource sensitivity, task context, or additional approval requirements are deferred.

## D-012 The tool registry is separate from authorization

**Decision:** The registry describes available tools and their supported operations. It does not determine whether an agent is authorized to use them.

Only trusted application code manages registry entries. Agents cannot register or modify tools.

Duplicate trusted registrations merge their supported operations.

**Rationale:** Knowing that a capability exists must not imply permission to use it. Separating discovery from authorization keeps responsibilities clear.

**Status:** Implemented as an in-memory registry owned by the Gateway.

## D-013 The executor does not make authorization decisions

**Decision:** Tool execution happens only after the Gateway has validated the request and completed the required authorization and approval routing.

The executor is responsible for execution, not permission evaluation.

**Rationale:** Execution components should not become alternative authorization paths.

**Status:** Implemented with a mock executor supporting simulated database reads. No real database or external tool is connected.

## D-014 Approval is tied to the original request

**Decision:** A human review applies to the original pending request, identified by its `RequestId`. Approval cannot be reused to execute another request.

The approval manager controls the request lifecycle and prevents repeated execution through explicit state transitions.

Approval decisions are committed through an explicit lifecycle. Requests cannot return to a pending state or be automatically re-executed after reaching a terminal or uncertain state.

**Rationale:** Approval must not become a reusable permission or an opportunity to substitute different request arguments.

**Status:** Implemented with in-memory approval state. Reviewer authentication remains the responsibility of the trusted application integrating the Gateway.

## D-015 Required audit failures must fail closed

**Decision:** The Gateway must not proceed with an action when the required pre-execution audit record cannot be written.

If an audit failure occurs during an approval decision, the request enters an uncertain state and cannot proceed automatically.

A failure to record an execution outcome is different: the operation may already have completed and cannot be undone by an audit failure. The Gateway reports the audit-related error and preserves the execution outcome in its internal lifecycle state.

**Rationale:** Authorization and approval decisions must remain accountable. Continuing without the required pre-execution audit record would weaken that guarantee. However, an audit failure after execution cannot reverse an external side effect.

**Consequence:** The current implementation does not provide automatic recovery from uncertain audit writes. A failed write may have partially reached the file, so blindly retrying could create ambiguity.

## D-016 Audit records reuse the request timestamp

**Decision:** An `AuditRecord` uses the timestamp captured in its originating `ToolRequest`. The logger does not generate another timestamp.

**Rationale:** All events associated with a request should share a consistent request-entry timestamp.

**Consequence:** The timestamp represents request creation or entry time, not the time the record reaches disk.

The current logger appends local JSONL records. This does not provide tamper-resistant, centralized, or guaranteed durable audit storage.

## D-017 The Gateway owns the request lifecycle

**Decision:** The Gateway coordinates registry validation, policy evaluation, audit recording, approval, and execution. Internal managers and components are not exposed as independent authorization entry points.

**Rationale:** Centralizing orchestration makes it harder for integrations to bypass required security checks.

**Status:** Implemented for the current in-process prototype.

---

# Research Directions

These are open questions, not commitments or claims about implemented functionality.

## R-001 Identity state and authorization state separation

**Question:** Should an agent's identity representation also be the source of truth for its effective permissions?

**Observation:** Updating an agent's local roles does not guarantee that every authorization instance has received a revocation.

**Research direction:** Investigate permission versioning, revocation propagation, cache invalidation, and request-time authorization.

**Security requirement:** Once a revocation becomes effective, subsequent authorization decisions must not rely on stale permissions.

Related: D-001, D-005, D-007.
