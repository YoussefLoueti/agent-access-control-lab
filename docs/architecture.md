# Architecture

## Overview

Agent Access Control Lab is a security enforcement and mediation layer designed to control AI agent access to enterprise tools.

The agent requests an operation; deterministic code evaluates whether it is permitted. The agent cannot decide or modify its own permissions.

The project separates identity representation, authorization, policy management and auditing into independent components. This keeps the security decision core small, predictable and independently testable.

## System context

```text
User
  requests an outcome, not a specific agent
    |
    v
General-purpose agent / harness
  plans the task, loads skills, chooses tools, evaluates results
  (untrusted)
    |
==================== trust boundary ====================
    |
    v
Security mediation layer (this project)
  Identity            user, agent and delegated identity
  Authorization       RBAC, policies, least privilege
  Policy management   external policy configuration
  Credential broker   secrets stay outside the agent (planned)
  Governance          approvals, limits, audit
    |
    v
Enterprise MCP servers and APIs
  GitHub, databases, cloud, monitoring, internal systems
```

The system context describes the intended architecture. Not all components are implemented in the current version.

## Request flow

The intended end-to-end request flow is:

```text
1. Agent sends a tool request (untrusted input).
2. Gateway assigns a request ID and timestamp.
3. Identity: caller is resolved by the gateway, never claimed by the agent.
4. Tool lookup: is the tool registered? Is the operation known?
5. Authorization: policy evaluation produces a Decision.
6. Audit: authorization decision is recorded before execution.
7. Decision handling:
     Allow             -> forward to the tool and return the result.
     RequireApproval   -> pause for a human decision (planned).
     Deny              -> block and return a refusal.
8. Audit: execution outcome is recorded.
```

The intended architecture records the authorization decision before execution so that a failure during a tool call does not erase the decision. Denied requests must also be recorded.

**Current implementation boundary:** v0.2 provides an `AuditRecord` and an `AuditLogger` that appends records to a JSONL file. It also provides policy loading from JSON configuration. These components are independently usable, but the complete gateway orchestration and audit-before-execution pipeline are not yet implemented.

## Components

| Module     | Responsible for                                                             | Not responsible for                           |
| ---------- | --------------------------------------------------------------------------- | --------------------------------------------- |
| `identity` | Representing who is calling                                                 | Authenticating the caller (current prototype) |
| `authz`    | Request and Decision types, authorization-facing models                     | Reading policy files, executing tools         |
| `policy`   | Rule model, matching, stateless deterministic evaluation and policy loading | MCP, HTTP, logging                            |
| `audit`    | Audit records and JSONL append operations                                   | Making or changing authorization decisions    |
| `approval` | Human approval flow (planned)                                               | Deciding authorization policy                 |
| `tools`    | Tool registry, mock and real tool calls (planned)                           | Authorization                                 |
| `gateway`  | Front door (MCP/HTTP) and request orchestration (planned)                   | Owning business authorization rules           |
| `config`   | Future gateway and application configuration                                | Policy evaluation                             |

`policy` and `authz` do not depend on `gateway` or `tools`. The decision core remains small and independently testable.

The policy loader belongs to the `policy` module. It translates external JSON configuration into the existing policy model; it does not replace or change the authorization engine.

The audit module receives a request and its authorization decision to construct an audit record. The timestamp is reused from the original `ToolRequest`, rather than generated again by the logger.

## Design principles

1. **Default deny:** requests without an applicable permission are denied.
2. **Agent independence:** the agent never decides its own permissions.
3. **Deterministic decisions:** no LLM participates in the authorization decision path.
4. **Explainable decisions:** each decision carries a reason and, when applicable, the matched rule.
5. **Fail closed:** invalid policy configuration and authorization errors must not result in granting access.
6. **Explicit deny precedence:** Deny overrides RequireApproval and Allow.
7. **Auditable decisions:** authorization decisions, including denials, should be recorded.
8. **Least privilege:** grant the narrowest required operation, not unrestricted access to an entire tool.
9. **Non-amplifying delegation:** delegated permissions must not exceed the authority of the delegating user, agent or task.
10. **Credential isolation:** secrets stay outside the agent (planned).

## Policy configuration

v0.2 introduces external JSON policy configuration.

The initial configuration format uses JSON with schema version `1.0`.

A policy configuration contains:

- Schema version.
- Policy metadata: ID, name, optional description and revision.
- Default effect, currently restricted to `deny`.
- Rules containing an ID, role, tool, operation and effect.

The `PolicyLoader` validates the configuration and constructs the existing `Policy` model. Invalid metadata, unsupported schema versions, malformed JSON, unknown fields, invalid rule identifiers and duplicate rule IDs are rejected.

The initial objective is configuration flexibility: administrators can modify roles, tools, operations and rules without recompiling the application.

The loader is kept modular so alternative formats, such as YAML, or policy-engine integrations, such as Cedar, can be explored later without redesigning the authorization engine.

Richer contextual conditions, such as time restrictions, resource sensitivity, task context and approval conditions, are deliberately deferred.

## Audit logging

v0.2 introduces JSON Lines (JSONL) audit logging.

Each `AuditRecord` captures:

- Request ID.
- Request timestamp.
- Agent identity snapshot, including roles.
- Requested tool.
- Requested operation.
- Authorization decision, including its effect and explanation.

The audit timestamp comes from `ToolRequest.timestamp`. It represents when the request was created or entered the system, not when the record was written to disk.

The current logger appends records to a JSONL file and creates missing parent directories.

The current implementation is a local audit prototype. Centralized logging, tamper resistance, durable storage guarantees and execution-outcome tracking remain future work.

## Implementation status

This document describes both the intended architecture and the implementation boundary of the current prototype.

**Current v0.1 capabilities:**

- Agent identity and role representation.
- Tool requests and authorization decisions.
- Policy and rule definitions.
- Deterministic policy evaluation.
- Default-deny behavior.
- Explicit Deny precedence over RequireApproval and Allow.
- Integration tests for core authorization scenarios.

**Current v0.2 additions:**

- `AuditRecord` for authorization decision snapshots.
- JSONL-based `AuditLogger`.
- Reuse of the request timestamp in audit records.
- JSON policy configuration with schema versioning.
- Policy metadata and revision representation.
- Validation of policy configuration and rule identifiers.
- Rejection of duplicate rule IDs.
- Tests for policy loading and audit logging.

**Current v0.3 implementation status**

The `tools` module currently contains an in-memory tool registry and a
mock tool executor.

The registry validates whether a tool and operation are registered.
The mock executor simulates supported operations and returns structured
JSON results. It does not connect to real databases, MCP servers, or APIs.

The executor is a lower-level component, not an authorization boundary.
Only the future trusted orchestration layer should call it after registry
validation, policy evaluation, successful audit logging, and any required
human approval.

These components are not yet connected through a complete gateway flow.

**Not implemented yet:**

- Gateway orchestration and end-to-end request handling.
- Tool registry and actual tool execution.
- MCP transport integration.
- Integration of policy loading into a running gateway.
- Automatic policy hot-reloading and atomic policy activation.
- Human approval workflow.
- Authenticated user and agent identity.
- Delegation and credential management.
- Centralized and tamper-resistant audit infrastructure.
- Execution outcome auditing.

These components remain part of the planned architecture and will be introduced in later milestones.

## Related documents

[Data model](Data%20model.md) · [Threat model](Threat%20model.md) · [Decisions](Decisions.md) · [Roadmap](Roadmap.md)
