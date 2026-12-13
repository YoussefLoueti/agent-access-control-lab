# Roadmap

## v0.1 — Core Authorization Engine

- [x] Identity model (`Role`, `AgentId`, `AgentIdentity`)
- [x] Request and authorization types
- [x] Policy model (`Rule`, `Policy`, `Effect`)
- [x] Deterministic policy evaluation
- [x] Exact matching, deny-overrides, and default deny
- [x] Core authorization tests

## v0.2 — Policy Configuration and Audit Logging

- [x] JSON policy configuration (schema version 1.0)
- [x] Policy metadata and configuration validation
- [x] Duplicate rule ID and invalid configuration checks
- [x] Local JSONL audit logger
- [x] Reuse the original request timestamp
- [x] Audit and policy-loading tests

## v0.3 — Gateway, Registry, Execution, and Approval

- [x] Tool registry with tool and operation validation
- [x] Mock tool executor
- [x] Gateway request orchestration
- [x] Registry validation before authorization
- [x] Policy evaluation and decision routing
- [x] Audit authorization decisions and registry rejections
- [x] Human approval workflow for `RequireApproval`
- [x] Request-bound approval lifecycle
- [x] Audit human reviews and execution outcomes
- [x] Fail-closed handling for required pre-execution audit failures
- [x] Gateway and component tests

**Current status:** Core Gateway orchestration is implemented. Execution is simulated through a mock executor; no real external tools or services are connected.

## v0.4 — MCP and HTTP Integration

- [ ] MCP / JSON-RPC request handling
- [ ] HTTP transport integration
- [ ] Connect external agent requests to the Gateway
- [ ] Forward approved requests to real tool integrations
- [ ] Define transport-level authentication and error handling
- [ ] Test authorization boundaries across real request flows

## v0.5 — Identity, Delegation, and Enterprise Controls

- [ ] Authenticated agent identity integration
- [ ] Human user identity model
- [ ] User-to-agent delegation
- [ ] Task-scoped and expiring permissions
- [ ] Delegation revocation and permission propagation
- [ ] Authenticated reviewer identity
- [ ] Secure credential handling
- [ ] Policy versioning and controlled updates

---

## Current prototype boundaries

The current implementation is an in-process prototype, not a production deployment.

- **Identity:** The Gateway receives an identity from trusted application code. Authentication is not implemented.
- **Registry:** In-memory and managed by trusted application code.
- **Execution:** Simulated database reads through a mock executor.
- **Approval:** Implemented as an in-memory workflow. Reviewer authentication is not implemented.
- **Audit:** Local JSONL records without tamper protection, centralized collection, or guaranteed durable storage.
- **State:** Approval and request lifecycle state are not persistent across restarts.
- **Integration:** No real MCP servers, HTTP transport, databases, or enterprise tools are connected.

These boundaries are deliberate. The prototype establishes the authorization and orchestration model before introducing external integrations and production infrastructure.

## Future research directions

- Context-aware policies using resource sensitivity, task scope, and time restrictions.
- YAML or Cedar policy configuration.
- Tamper-evident and centralized audit logging.
- Policy signing and integrity verification.
- Execution-time authorization revalidation and TOCTOU mitigation.
- Rate limits and usage budgets per agent.
- Safe recovery from uncertain audit or execution outcomes.
- Security evaluation using measurable attack scenarios.

## Milestone completion criteria

A milestone is complete when:

1. Its planned functionality is implemented.
2. Relevant tests pass.
3. Formatting and lint checks pass.
4. Documentation reflects the actual implementation.
5. Changes are committed and pushed.

An independently implemented component does not count as an integrated capability until it is connected to the intended request lifecycle.
