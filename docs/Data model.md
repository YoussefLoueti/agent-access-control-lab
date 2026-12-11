# Data Model

Core types, their meaning, and the version in which they were introduced.

## Types

| Type                | Meaning                                                                             | Version |
| ------------------- | ----------------------------------------------------------------------------------- | ------- |
| `Role`              | A named category of permissions (for example, `monitoring`, `admin`)                | v0.1    |
| `AgentId`           | Unique identifier for an AI agent                                                   | v0.1    |
| `AgentIdentity`     | Agent ID and the roles assigned to that agent                                       | v0.1    |
| `Tool`              | The target system (for example, `ops`, `db`)                                        | v0.1    |
| `Operation`         | The action requested on a tool (for example, `read_logs`)                           | v0.1    |
| `ToolRequest`       | One request: request ID, timestamp, identity, tool, operation, and JSON arguments   | v0.1    |
| `RequestId`         | Unique identifier for one request                                                   | v0.1    |
| `Rule`              | Role, tool, operation, and effect stored as separate fields                         | v0.1    |
| `RuleId`            | Unique identifier for one rule                                                      | v0.1    |
| `Policy`            | A collection of authorization rules                                                 | v0.1    |
| `Effect`            | `Allow`, `Deny`, or `RequireApproval`                                               | v0.1    |
| `Decision`          | Authorization result, reason, optional matched rule ID, and optional denial reason  | v0.1    |
| `PolicyMetadata`    | Descriptive policy information: policy ID, name, optional description, and revision | v0.2    |
| `LoadedPolicy`      | A validated policy together with its metadata                                       | v0.2    |
| `PolicyLoader`      | Parses and validates policy configuration from JSON                                 | v0.2    |
| `AuditRecord`       | Snapshot of a request and its authorization decision                                | v0.2    |
| `AuditLogger`       | Appends audit records to a JSONL file                                               | v0.2    |
| `Sensitivity`       | Risk level of an operation, intended to help drive approval decisions               | v0.3    |
| `UserIdentity`      | The human on whose behalf an agent acts                                             | later   |
| `DelegationContext` | Grant from a user to an agent, including scope, task, and expiry                    | later   |
| `ExecutionResult`   | Result of a mock tool execution: request ID, tool, operation and JSON output        | v0.3    |
| `ExecutionError`    | Error returned when a mock operation or its arguments are unsupported or invalid    | v0.3    |

## Identity model

A human user and an AI agent are different principals.

```text
Human user
    | delegates authority
    v
AI agent
    | requests an operation
    v
Authorization engine
```

In v0.1, only `AgentIdentity` exists. It is supplied by the trusted test harness. It represents test identity data, not an authenticated identity.

The identity model is intentionally separate from authentication and delegation. Those capabilities are future work.

### Identity invariants (v0.1)

- `AgentId` and `Role` must be non-empty.
- An `AgentIdentity` cannot contain duplicate roles.
- Fields are private; construction is validated.
- Identifiers are trimmed during construction.
- An identity represents the caller, but is not proof of authentication or the source of truth for effective permissions (see R-001 in [Decisions](Decisions.md)).

## Effective permissions

An agent acting on behalf of a user may perform only what both the user's delegated authority and the agent's own capabilities permit, further narrowed by the task:

\[
P_{\text{effective}} =
P_{\text{user delegated}}
\cap P_{\text{agent}}
\cap P_{\text{task}}
\]

Delegation must not amplify authority.

This permission intersection is a design principle. Full user delegation and task-scoped permissions are not implemented in v0.1 or v0.2.

## Policy configuration (v0.2)

Policies can now be loaded from external JSON configuration rather than being defined only in code.

The initial configuration format uses JSON with schema version `1.0`.

A policy configuration contains:

- `schema_version`: identifies the configuration format.
- `metadata`: policy ID, name, optional description, and revision.
- `default_effect`: currently supports `deny`.
- `rules`: the authorization rules.

The `PolicyLoader` parses and validates the configuration before producing a `LoadedPolicy`.

Validation includes:

- Supported schema version.
- Required metadata values and a revision greater than zero.
- Valid, non-empty rule identifiers and fields.
- Duplicate rule ID detection.
- Rejection of unknown configuration fields.

The initial goal is configuration flexibility: roles, tools, operations, and rules can be changed without recompiling the application.

More advanced policy conditions, alternative formats such as YAML, and possible Cedar integration are deferred to later work.

## Audit model (v0.2)

An `AuditRecord` captures a snapshot of an authorization decision.

It contains:

- Request ID.
- Request timestamp.
- Agent identity snapshot, including its roles.
- Requested tool and operation.
- Authorization decision.

The record is built from the original `ToolRequest` and its `Decision`. It reuses the request timestamp rather than generating a second timestamp.

**Timestamp meaning:** the timestamp represents when the request was created or entered the system, not when the audit record was written to disk.

`AuditLogger` serializes records as JSON Lines (JSONL) and appends them to a file. Each record is stored as a separate JSON line.

The current implementation is a local prototype. It does not yet provide centralized collection, tamper-resistant storage, or a complete audit pipeline integrated with tool execution.

## Denial reasons (`DenialReason`)

Denials carry a distinguishable reason so the authorization result and audit record can explain why a request was denied.

| Reason             | Meaning                                                    |
| ------------------ | ---------------------------------------------------------- |
| `UnknownTool`      | The requested tool is not registered                       |
| `UnknownOperation` | The tool is registered, but the requested operation is not |
| `NoMatchingRule`   | No rule matches the request (default deny)                 |
| `ExplicitDeny`     | A matching rule explicitly denies the request              |

The first two reasons are represented in the authorization model. A complete tool registry, which can establish whether a tool or operation is registered, remains future work.

## Rule matching and precedence (v0.1)

- Exact matching on role, tool, and operation; no wildcards.
- A request matches a rule if any of the caller's roles matches.
- All matching rules are considered before determining the result.

When several rules match, the precedence is:

| Order | Condition                              | Result                  |
| ----- | -------------------------------------- | ----------------------- |
| 1     | No rule matches                        | Deny (`NoMatchingRule`) |
| 2     | Any matching rule is `Deny`            | Deny (`ExplicitDeny`)   |
| 3     | Any matching rule is `RequireApproval` | `RequireApproval`       |
| 4     | Otherwise                              | Allow                   |

An explicit denial therefore takes precedence over both approval requirements and allows.

## Invariants

- Identifiers are non-empty and trimmed during construction.
- Fields are private and construction is validated.
- `AgentIdentity` contains no duplicate roles.
- `Policy` contains no duplicate rule IDs.
- A `Decision` has a denial reason if and only if its effect is `Deny`.
- An identity represents the caller, not proof of authentication or the source of truth for effective permissions (R-001).
- The authorization engine uses deterministic rule evaluation; an AI model does not make authorization decisions.
- The default authorization outcome is deny.

## Mock execution

`MockToolExecutor` simulates supported tool operations without contacting
external services.

The initial implementation supports `database.read`, which expects an
object containing a non-empty string `table` argument.

`ExecutionResult` preserves the original request ID, tool and operation,
along with the simulated JSON output.

The executor does not perform authorization. Its API must only be called
by trusted orchestration after the required security checks.

## Related documents

- [Architecture](architecture.md)
- [Threat Model](Threat%20model.md)
- [Decisions](Decisions.md)
- [Roadmap](Roadmap.md)
