# Future Work

The following features are intentionally excluded from v0.1 to keep the initial implementation focused on a working authorization engine. They represent potential improvements for future versions.

## 1. Advanced Authorization

- **Task-scoped permissions:** Restrict an agent's permissions to the specific task it was delegated to perform.
- **Delegated authorization:** Calculate effective permissions using the intersection of user permissions, agent permissions, and task scope.
- **Argument-aware authorization:** Evaluate actual tool arguments, not just the tool and operation. For example, allow access to staging resources but deny access to production resources.
- **Wildcard policies:** Support controlled wildcards for roles, tools, and operations, with safeguards against unintended permission expansion.
- **Policy conditions:** Support contextual rules based on resource attributes, environment, time, or other trusted context.
- **Policy versioning:** Identify which policy version produced each authorization decision.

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

- Load policies from protected configuration files instead of constructing them only in code.
- Add policy validation before activation.
- Support policy updates without restarting the gateway.
- Explore immutable policy snapshots for efficient concurrent authorization.
- Define safe behavior for malformed, unavailable, or inconsistent policy configurations.
- Add policy change history and review mechanisms.

## 5. Audit and Observability

- Implement structured audit records for both allowed and denied requests.
- Record request identity, tool, operation, decision, matched rule ID, timestamp, and policy version.
- Record execution outcomes separately from authorization decisions.
- Investigate durable audit persistence and fail-closed behavior when audit storage is unavailable.
- Explore tamper-evident audit logs using hash chaining or digital signatures.
- Add correlation IDs and traceability across agent, gateway, and tool execution.

## 6. Human Approval

- Implement an approval workflow for `RequireApproval`.
- Display the exact operation and arguments to the reviewer.
- Bind approval to the specific request so it cannot be reused for a different operation.
- Add approval expiration and rejection handling.
- Revalidate authorization before execution after approval.

## 7. Tool Registry and MCP Integration

- Implement a trusted tool registry.
- Distinguish unknown tools from known tools with unauthorized operations.
- Validate tool operations against registered schemas.
- Implement a real MCP gateway using JSON-RPC.
- Integrate with actual MCP servers and APIs.
- Ensure the gateway controls execution rather than merely returning authorization decisions.

## 8. Advanced Security and Scalability

- Multi-tenant isolation.
- Rate limits and per-agent execution budgets.
- Credential brokering so agents do not directly handle enterprise secrets.
- Concurrency and performance testing.
- Distributed authorization and revocation consistency.
- Security testing against malformed requests, privilege escalation, policy conflicts, and unexpected failures.

## 9. Security Governance Extension

Investigate a complementary governance component that checks security consistency across agent configuration artifacts.

Potential capabilities:

- Inventory prompts, skills, hooks, MCP configurations, and authorization policies.
- Detect changes that introduce new capabilities or widen permissions.
- Detect missing coordinated updates between related configuration files.
- Identify disabled security hooks or removed guardrails.
- Validate security contracts in CI/CD pipelines.

This is a separate governance concern from runtime authorization and should be explored after the core gateway is functional.

---

**Scope rule:** These items are research and development opportunities, not promises of production capabilities. Each should be evaluated and prioritized before implementation in a future version.
