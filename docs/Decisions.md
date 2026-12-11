# Design Decisions

Each entry records the context, the choice, and its consequences. Decisions describe the project's intended behavior and clarify which parts are currently implemented.

## D-001 Effective permissions are an intersection

**Decision:** An agent acting for a user may perform only operations permitted by both the user's delegated authority and the agent's own capabilities, narrowed by task scope.

\[
P_{\text{effective}} =
P_{\text{user delegated}}
\cap P_{\text{agent}}
\cap P_{\text{task}}
\]

**Rationale:** Delegation must not amplify authority. Starting an agent must not become a way to bypass the user's permissions.

**Consequence:** Modeled conceptually. Full delegation, `UserIdentity`, and `DelegationContext` are deferred beyond v0.2.

## D-002 Rules use separate fields

**Decision:** A rule has separate `role`, `tool`, and `operation` fields instead of a combined string.

**Rationale:** This provides an explicit model without string parsing. Each dimension can be validated and extended independently.

## D-003 Deny overrides Allow

**Decision:** When several rules match, an explicit `Deny` wins. With no matching rule, the request is denied.

**Rationale:** A broad `Allow` must not override a restrictive rule.

## D-004 No wildcards in v0.1

**Decision:** Exact matching only.

**Rationale:** A wildcard can silently widen a permission when new roles, tools, or operations appear. Wildcards may be reconsidered with defined semantics and dedicated security tests.

## D-005 Identity is supplied by the trusted test harness

**Decision:** In the current prototype, the simulated agent cannot provide or modify its own identity or roles. Identity is supplied by the trusted test harness.

**Rationale:** There is no authentication in the current implementation. This is a controlled testing assumption, not a production security mechanism.

**Consequence:** Authenticated identity resolution is deferred to a later milestone.

## D-006 Unknown tools are denied

**Decision:** Requests for unregistered tools must be denied, recorded, and never forwarded. The reason (`UnknownTool`) is distinct from an unauthorized operation on a known tool.

**Rationale:** The system must not authorize or forward requests for tools it does not recognize. This follows default-deny and fail-closed principles.

**Consequence:** `UnknownTool` is represented in the authorization model. A complete tool registry and gateway enforcement are not yet implemented.

## D-007 Revocation must take effect on subsequent authorization checks

**Decision:** When a user's access is revoked, subsequent operations using a delegation derived from that authority must not continue relying on the revoked permissions.

**Rationale:** A delegation cannot outlive the authority it derives from. Waiting for the original expiry can leave an unwanted access window.

**Consequence:** Delegation validity must be checked against current authorization state when a request is evaluated. Full delegation and revocation handling are not implemented yet. The current prototype makes one authorization decision per request; it does not revalidate already-authorized in-flight operations.

For high-impact operations, stronger guarantees may require revalidation, synchronization, or other execution-time controls.

## D-008 Identity and request identifiers are validated at construction

**Decision:** Identifier types (`AgentId`, `Role`, `Tool`, `Operation`, `RequestId`, and `RuleId`) reject empty values and trim surrounding whitespace. Fields are private. An `AgentIdentity` rejects duplicate roles.

**Rationale:** Invalid values should not enter the core model. Exact-match rules make inconsistent normalization a potential authorization bug.

**Consequence:** Identifiers are trimmed but remain case-sensitive. For example, `Admin` and `admin` are distinct identifiers. No automatic lowercasing is performed.

## D-009 Effect precedence: Deny, then RequireApproval, then Allow

**Decision:** When several rules match, the most restrictive effect wins. Matching considers all roles of the caller, so a `Deny` from any role overrides an `Allow` from another.

**Rationale:** Combining roles must never silently widen access.

**Consequence:** The policy engine evaluates all matching rules and applies this precedence deterministically.

## D-010 The engine is stateless and receives the policy per call

**Decision:** `PolicyEngine::evaluate` holds no policy state. The policy is passed into each evaluation call.

**Rationale:** This makes evaluation deterministic and easy to test. It is also compatible with immutable policy snapshots later.

## D-011 Duplicate rule IDs are rejected

**Decision:** A `Policy` cannot contain two rules with the same ID.

**Rationale:** The matched rule ID in a decision and its audit record must identify exactly one rule.

**Consequence:** Duplicate rule IDs are rejected when constructing a policy, including policies loaded from JSON configuration.

## D-012 JSON is the initial policy configuration format

**Decision:** JSON is the initial external policy configuration format, using `serde_json` and schema version `1.0`.

**Rationale:** JSON is straightforward to parse, validate, inspect, and edit. It provides configuration flexibility without requiring changes to the authorization engine.

**Consequence:** The loader is kept separate from policy evaluation. This allows alternative configuration formats, such as YAML or Cedar-based integration, to be explored later without redesigning the authorization engine.

The initial priority is making roles, tools, operations, and rules configurable without recompilation. Richer policy-language conditions, such as time restrictions, resource sensitivity, task context, and approval conditions, are deferred.

## D-013 Audit records reuse the request timestamp

**Decision:** An `AuditRecord` uses the timestamp already captured in its originating `ToolRequest`. The audit logger does not generate a second timestamp.

**Rationale:** A request should have one consistent timestamp across authorization and auditing. Generating another timestamp during logging could create ambiguity about when the request entered the system.

**Consequence:** The audit timestamp represents request creation or entry time, not the time the record is written to disk.

The current logger appends JSONL records locally. This does not by itself provide tamper-resistant or centralized audit storage.

---

# Research Directions

Open questions and areas for further investigation. These are not commitments to implement in the current milestone.

## R-001 Identity state and authorization state separation

**Question:** Should an agent's in-memory identity be the source of truth for its permissions?

**Observation:** Updating an agent's local role collection does not guarantee that all authorization instances have received a revocation.

**Research direction:** Separate identity representation from effective authorization state. Investigate permission versioning, revocation propagation, cache invalidation, and request-time authorization.

**Security requirement:** Once a revocation is effective, subsequent authorization decisions must not rely on stale permissions.

Related: D-007. See also [Future Work](future-work.md).
