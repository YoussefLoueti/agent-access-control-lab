# Architecture

## Overview

The system is a security enforcement and mediation layer between AI agents and enterprise tools. The agent requests an operation; deterministic code decides whether it is permitted. The agent has no influence over that decision. Every decision is recorded.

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
  Credential broker   secrets stay outside the agent (planned)
  Governance          approvals, limits, audit
    |
    v
Enterprise MCP servers and APIs
  GitHub, databases, cloud, monitoring, internal systems
```

## Request flow

```text
1. The agent sends a tool request (untrusted input)
2. The gateway assigns a request ID and timestamp
3. Identity: the caller is resolved by the gateway, never claimed by the agent
4. Tool lookup: is the tool registered? Is the operation known?
5. Authorization: policy evaluation produces a Decision
6. Audit: the decision is recorded BEFORE execution
7. Allow             -> forward to the tool and return the result
   RequireApproval   -> pause for a human decision (planned)
   Deny              -> block and return a refusal
8. Audit: the outcome (executed, failed, blocked) is recorded
```

The decision is recorded before execution so that a crash mid-call does not lose it. Denied requests are recorded as well.

## Components

| Module     | Responsible for                                               | Not responsible for                     |
| ---------- | ------------------------------------------------------------- | --------------------------------------- |
| `identity` | Representing who is calling                                   | Authenticating the caller (v0.1)        |
| `authz`    | Request and Decision types, the entry point for authorization | Reading policy files, executing tools   |
| `policy`   | Rule model, matching, stateless deterministic evaluation      | MCP, HTTP, logging                      |
| `audit`    | Append-only records of requests and decisions                 | Making or changing decisions            |
| `approval` | Human approval flow                                           | Deciding which operations are sensitive |
| `tools`    | Tool registry, mock and real tool calls                       | Authorization                           |
| `gateway`  | Front door (MCP/HTTP), orchestration of the steps             | Business rules                          |
| `config`   | Loading gateway and policy configuration                      | Policy evaluation                       |

`policy` and `authz` do not depend on `gateway` or `tools`. The decision core stays small and independently testable.

## Design principles

1. Default deny.
2. The agent never decides its own permissions.
3. Decisions are deterministic: no LLM in the decision path.
4. Decisions are explainable: each carries a reason and the matched rule.
5. Fail closed: errors, invalid policy and unknown tools result in Deny.
6. Deny overrides Allow.
7. Every decision is audited, including denials.
8. Least privilege: the narrowest operation is granted, not the whole tool.
9. Delegation must not amplify authority.
10. Secrets stay outside the agent (planned).

## Implementation status

This document describes the intended architecture of Agent Access Control Lab.

**Current v0.1 implementation:**

- Agent identity and role representation.
- Tool requests and authorization decisions.
- Policy and rule definitions.
- Deterministic policy evaluation.
- Default-deny behavior.
- Explicit Deny precedence over RequireApproval and Allow.
- Integration tests for core authorization scenarios.

**Not implemented yet:**

- Gateway orchestration.
- Tool registry and tool execution.
- MCP transport integration.
- Durable audit logging.
- Human approval workflow.
- Authenticated user and agent identity.
- Delegation and credential management.

These components describe the planned architecture and will be introduced in later milestones.

## Related documents

[Data model](Data%20model.md) · [Threat model](Threat%20model.md) · [Decisions](Decisions.md)
