# Roadmap

## Versions

- [x] **v0.1 — Core Authorization Engine**
  - [x] Identity types (`Role`, `AgentId`, `AgentIdentity`)
  - [x] Authorization types (`ToolRequest`, `Decision`)
  - [x] Policy model (`Rule`, `Policy`, `Effect`)
  - [x] `PolicyEngine::evaluate` with deterministic rule evaluation
  - [x] Exact-match rules, deny-overrides, and default-deny behavior
  - [x] Integration tests covering core policy scenarios (13 passing)
  - [x] Demo runner in `main.rs`

- [x] **v0.2 — Audit Logging and Policy Configuration**
  - [x] `AuditRecord` creation from a request and its authorization decision
  - [x] Local JSONL audit logger
  - [x] Reuse the original `ToolRequest` timestamp
  - [x] JSON policy configuration format (schema version 1.0)
  - [x] Policy metadata (`policy_id`, name, description, revision)
  - [x] Policy loader with configuration validation
  - [x] Validation for malformed JSON, unsupported schema versions, invalid metadata, invalid identifiers, unknown fields, and duplicate rule IDs
  - [x] Tests for policy loading and audit logging
  - [x] Integrate policy loading and audit logging into a running gateway

- [x] **v0.3 — Tool Registry, Execution, and Approval**
  - [x] Mock tool registry
  - [x] Tool and operation registration and validation
  - [x] Mock tool executor
  - [x] Connect authorization decisions to execution behavior
  - [x] Human approval workflow for `RequireApproval` (prototype gate)
  - [x] Record execution outcomes in the audit trail

- [x] **v0.4 — Gateway and MCP Integration**
  - [x] Gateway orchestration
  - [x] MCP / JSON-RPC request handling (tools/list, tools/call; rmcp SDK + handshake are future work)
  - [x] HTTP transport integration
  - [x] Connect agent requests to authorization, audit, and tool execution
  - [x] Enforce authorization before forwarding requests
  - [x] Define failure behavior for audit and policy-loading errors (fail-closed)

- [x] **v0.5 — Identity, Delegation, and Production-Oriented Controls**
  - [x] Authenticated identity integration (bearer token → credential store; roles never taken from the request; failed authentication audited)
  - [x] Human user identity model (`UserId`, `UserIdentity`; a user's roles cap any agent acting for them)
  - [x] User-to-agent delegation model (`on_behalf_of` in credentials; no escalation beyond the user, checked at load; delegating user audited)
  - [x] Task-scoped and expiring permissions (`task`, `scope`, `ttl_seconds` per credential; out-of-scope denied and audited by the gateway; expired tokens refused at authentication)
  - [x] Delegation revocation handling (revoke a credential, an agent or a user's delegations via the mediated `credentials.revoke` tool; immediate, persisted, audited; checked at authentication)
  - [x] Credential broker and secure credential handling (only SHA-256 token hashes stored; on-demand, task-scoped, 256-bit broker tokens derived from an authenticated parent with no escalation, absolute expiry capped by the parent, rotation, cascade revocation; issuance audited without the secret)
  - [x] Policy versioning and controlled policy updates (hot reload via the mediated `policy.reload` tool; strictly increasing revisions, same `policy_id`, content change requires a new revision; invalid files keep the current policy; SHA-256-stamped JSONL history; startup refuses a rolled-back revision)

## Out of scope for the current prototype

- Production authentication and identity-provider integration
- Production MCP and HTTP deployment
- Production human approval workflow
- Credential broker and enterprise secret management
- Centralized, tamper-resistant audit storage
- Multi-tenant or distributed deployment
- Atomic policy reload and production policy distribution

## Future directions

- Argument-aware policies (environment, resource sensitivity, operation limits)
- Contextual policy conditions (task context, time restrictions, approval conditions)
- YAML or Cedar-based policy configuration
- Tamper-evident audit logging using hash-chained records
- Centralized audit collection and integrity verification
- Rate limits and budgets per agent
- Approval requests displaying the exact operation and relevant arguments
- Execution-time revalidation for sensitive operations and TOCTOU mitigation
- Evaluation suite of attack scenarios with measurable results
- Policy signing, versioning, and controlled activation
- Permission revocation propagation and consistency guarantees (R-001)

## Milestone completion criteria

A milestone is considered complete when:

1. Its planned components are implemented.
2. Relevant tests pass.
3. Formatting and lint checks pass.
4. Documentation reflects the actual implementation.
5. The milestone is committed and pushed to the repository.

A component being implemented independently does not imply that it is already integrated into the end-to-end gateway.
