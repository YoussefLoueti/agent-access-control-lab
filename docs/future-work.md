# Future Work

This document describes possible improvements beyond the current v0.3 prototype. These are research directions, not commitments to implement every feature.

The current prototype establishes the core authorization and request lifecycle. Future work should strengthen its security guarantees before expanding its integrations.

## 1. Identity and Delegated Authorization

The Gateway currently receives an `AgentIdentity` from trusted application code. It does not authenticate agents or represent the human users behind them.

Potential improvements:

- Integrate trusted identity verification, such as OAuth, mTLS, or signed identity assertions.
- Introduce a verified human user identity.
- Model explicit user-to-agent delegation.
- Restrict permissions by task scope and expiration.
- Support delegation revocation and permission-change propagation.
- Prevent stale permissions from being used by subsequent authorization decisions.

**Research question:** How can an enterprise ensure that an agent's effective permissions never exceed the authority delegated by its user?

## 2. Policy Management and Advanced Authorization

The prototype supports exact-match policies loaded from versioned JSON configuration. More advanced policy capabilities could be introduced carefully.

Potential improvements:

- Add argument-aware authorization for resource-level restrictions.
- Explore contextual conditions based on trusted attributes, environment, and time.
- Associate policy revisions with authorization decisions.
- Support controlled policy updates, validation, and rollback.
- Explore alternative policy formats, such as YAML or Cedar.
- Investigate immutable policy snapshots and safe concurrent policy updates.

**Research question:** How can policies evolve without introducing unexpected permission expansion or inconsistent authorization decisions?

## 3. Audit Integrity and Operational Reliability

The current audit logger writes JSONL records locally. It records request events, but does not guarantee tamper resistance, centralized collection, or recovery after uncertain writes.

Potential improvements:

- Add tamper-evident records using hash chaining or digital signatures.
- Introduce protected, centralized audit storage.
- Improve audit durability and recovery behavior.
- Associate policy revisions and correlation identifiers with audit events.
- Define safe recovery procedures for uncertain audit and execution outcomes.
- Test failures across the complete request lifecycle.

**Research question:** How can the system provide reliable accountability when audit storage or downstream execution becomes unavailable?

## 4. Real Tool Integration and Execution Security

The current Gateway uses an in-memory registry and a mock executor. It does not communicate with real MCP servers, APIs, or enterprise services.

Potential improvements:

- Implement MCP / JSON-RPC and HTTP transport integration.
- Connect real tool servers and APIs through the Gateway.
- Validate tool arguments against trusted operation schemas.
- Introduce secure credential brokering.
- Add execution-time authorization revalidation for sensitive operations.
- Define idempotency and recovery behavior for operations with ambiguous outcomes.
- Test isolation and failure handling across multiple Gateway instances.

**Research question:** How can the Gateway remain the enforcement point when agents interact with real enterprise tools and distributed services?

## 5. Advanced Security and Governance

Beyond runtime authorization, additional controls could help organizations manage the security of increasingly complex agent environments.

Potential improvements:

- Per-agent rate limits and execution budgets.
- Multi-tenant isolation.
- Concurrency and performance testing.
- Security evaluation against privilege escalation, malformed requests, and policy conflicts.
- Controlled registry updates with integrity verification.
- Approval expiration and authenticated reviewer identity.

### Configuration governance — exploratory direction

A complementary governance component could inspect agent configuration artifacts, such as prompts, skills, hooks, MCP configurations, and authorization policies.

It could investigate:

- Detecting changes that introduce new capabilities or widen permissions.
- Identifying removed guardrails or disabled security controls.
- Checking consistency between related configuration files.
- Validating security requirements in CI/CD pipelines.
- Tracking configuration changes and their security implications.

This is distinct from runtime authorization: the Gateway controls what an agent can do, while configuration governance examines whether the agent's surrounding security configuration remains trustworthy.

---

## Scope principle

Future capabilities should be introduced only when they address a clear security requirement and can be validated through tests or measurable security evaluations.

The priority is not to add as many features as possible. It is to strengthen the guarantees of the existing security boundary before expanding its responsibilities.
