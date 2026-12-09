# Future Work

This document describes capabilities that are not fully implemented in the current prototype. Some have initial foundations introduced in v0.2; others remain research directions for future versions.

These items are potential improvements, not commitments to implement every feature.

## 1. Advanced Authorization

- **Task-scoped permissions:** Restrict an agent's permissions to the specific task it was delegated to perform.
- **Delegated authorization:** Calculate effective permissions using the intersection of user permissions, agent permissions, and task scope.
- **Argument-aware authorization:** Evaluate actual tool arguments, not just the tool and operation. For example, allow access to staging resources but deny access to production resources.
- **Wildcard policies:** Support controlled wildcards for roles, tools, and operations, with safeguards against unintended permission expansion.
- **Policy conditions:** Support contextual rules based on resource attributes, environment, time, or other trusted context.
- **Policy version tracking:** Identify which policy revision produced each authorization decision.

## 2. Identity and Permission Management

- **Real identity verification:** Replace test identities with trusted authentication mechanisms such as OAuth, mTLS, or signed identity assertions.
- **User identity:** Introduce a verified human identity associated with each agent.
- **Delegation lifecycle:** Create, expire, revoke, and inspect delegation grants.
- **Permission revocation:** Ensure permission changes propagate to authorization checks.
- **Permission versioning:** Track changes to identities, roles, and permissions to detect stale authorization state.

## 3. Revocation and In-Flight Operations

- Define how revocation affects operations that have already passed authorization but have not yet executed.
- Explore risk-dependent revalidation for sensitive operations.
- Investigate time-of-check/time-of-use (TOCTOU) vulnerabilities.
- Explore execution reservations, permission-version checks, and synchronization mechanisms for stronger guarantees.
- Evaluate how permission revocation works across multiple gateway instances.

## 4. Policy Management

**Implemented foundation (v0.2):**

- JSON policy configuration using schema version `1.0`.
- Policy metadata, including policy ID, name, description, and revision.
- Policy loading and validation before producing a `LoadedPolicy`.
- Rejection of malformed configurations, unsupported schema versions, invalid metadata, unknown fields, and duplicate rule IDs.

**Future extensions:**

- Support alternative policy formats, such as YAML, or explore Cedar integration.
- Add policy validation before activation in a running gateway.
- Support policy updates without restarting the gateway.
- Explore immutable policy snapshots for efficient concurrent authorization.
- Implement atomic policy activation and safe rollback.
- Define safe behavior for unavailable, malformed, or inconsistent policy configurations.
- Add policy change history, signing, and review mechanisms.
- Ensure policy revisions are associated with authorization decisions.

## 5. Audit and Observability

**Implemented foundation (v0.2):**

- Create structured `AuditRecord` snapshots for authorization decisions.
- Record request identity, tool, operation, decision, matched rule information, and timestamp.
- Append records to a local JSONL file.
- Reuse the timestamp captured in the original `ToolRequest`.

**Future extensions:**

- Integrate audit logging into the complete gateway request lifecycle.
- Record execution outcomes separately from authorization decisions.
- Investigate durable audit persistence and fail-closed behavior when audit storage is unavailable.
- Explore tamper-evident audit logs using hash chaining or digital signatures.
- Add centralized audit collection and protected storage.
- Include policy revision information in audit records.
- Add correlation IDs and traceability across agent, gateway, and tool execution.

## 6. Human Approval

- Implement an approval workflow for `RequireApproval`.
- Display the exact operation and relevant arguments to the reviewer.
- Bind approval to the specific request so it cannot be reused for a different operation.
- Add approval expiration and rejection handling.
- Revalidate authorization before execution after approval.
- Record approval decisions and reviewer identity in the audit trail.

## 7. Tool Registry and MCP Integration

- Implement a trusted tool registry.
- Distinguish unknown tools from known tools with unauthorized operations.
- Validate tool operations against registered schemas.
- Implement a mock tool executor before connecting to external systems.
- Implement an MCP gateway using JSON-RPC.
- Integrate with actual MCP servers and APIs.
- Ensure the gateway controls execution rather than merely returning authorization decisions.
- Define safe behavior when downstream tools fail or return unexpected results.

## 8. Advanced Security and Scalability

- Multi-tenant isolation.
- Rate limits and per-agent execution budgets.
- Credential brokering so agents do not directly handle enterprise secrets.
- Concurrency and performance testing.
- Distributed authorization and revocation consistency.
- Security testing against malformed requests, privilege escalation, policy conflicts, and unexpected failures.
- Resilience testing for policy-loading, audit-storage, and downstream execution failures.

## 9. Security Governance Extension

Investigate a complementary governance component that checks security consistency across agent configuration artifacts.

Potential capabilities:

- Inventory prompts, skills, hooks, MCP configurations, and authorization policies.
- Detect changes that introduce new capabilities or widen permissions.
- Detect missing coordinated updates between related configuration files.
- Identify disabled security hooks or removed guardrails.
- Validate security contracts in CI/CD pipelines.
- Track configuration changes and their security implications over time.

This is a separate governance concern from runtime authorization. It should be explored after the core gateway is functional, rather than expanding the current prototype prematurely.

---

**Scope rule:** These items are research and development opportunities, not promises of production capabilities. Each should be evaluated, prioritized, and supported by a clear security requirement before implementation.
