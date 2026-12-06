# Data Model

Core types and their meaning. Version indicates when each type is introduced.

## Types

| Type                | Meaning                                                                  | Version |
| ------------------- | ------------------------------------------------------------------------ | ------- |
| `Role`              | A named category of permissions (for example `monitoring`, `admin`)      | v0.1    |
| `AgentIdentity`     | Who is calling: agent ID and roles                                       | v0.1    |
| `Tool`              | The target system (for example `ops`, `db`)                              | v0.1    |
| `Operation`         | The action on a tool (for example `read_logs`)                           | v0.1    |
| `ToolRequest`       | One request: request ID, timestamp, identity, tool, operation, arguments | v0.1    |
| `RequestId`         | unique ID of one request                                                 | v0.1    |
| `Rule`              | Role, tool and operation as separate fields, with an effect              | v0.1    |
| `RuleId`            | unique ID of one rule                                                    | v0.1    |
| `Policy`            | A set of rules                                                           | v0.1    |
| `Effect`            | `Allow`, `Deny` or `RequireApproval`                                     | v0.1    |
| `Decision`          | effect, reason, matched rule ID and denial reason                        | v0.1    |
| `AuditRecord`       | Request ID, caller, tool, operation, decision, reason, timestamp         | v0.2    |
| `Sensitivity`       | Risk level of an operation, used to drive approval                       | v0.3    |
| `UserIdentity`      | The human on whose behalf an agent acts                                  | later   |
| `DelegationContext` | Grant from a user to an agent: scope, task, expiry                       | later   |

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

In v0.1 only `AgentIdentity` exists, and it is supplied by the trusted test harness. It is test data, not an authenticated identity.

### Identity invariants (v0.1)

- `AgentId` and `Role` are non-empty
- An `AgentIdentity` contains no duplicate roles
- Fields are private; construction is validated
- An identity is a representation of the caller, not proof of authentication, and not the source of truth for effective permissions (see R-001 in [Decisions](Decisions.md))

## Effective permissions

An agent acting on behalf of a user may perform only what both the user's delegated authority and the agent's own capabilities permit, further narrowed by the task:

$$P_{\text{effective}} = P_{\text{user delegated}} \cap P_{\text{agent}} \cap P_{\text{task}}$$

Delegation must not amplify authority. Full delegation is not implemented in v0.1.

## Denial reasons (DenialReason)

Denials carry a distinguishable reason so the audit log can explain them:

| Reason              | Meaning                                         |
| ------------------- | ----------------------------------------------- |
| `UNKNOWN_TOOL`      | The tool is not registered                      |
| `UNKNOWN_OPERATION` | The tool is registered but the operation is not |
| `NO_MATCHING_RULE`  | No rule grants the request (default deny)       |
| `EXPLICIT_DENY`     | A matching rule denies the request              |

## Rule matching and precedence (v0.1)

- Exact match on role, tool and operation; no wildcards
- A request matches a rule if any of the caller's roles matches
- Effect precedence when several rules match:

| Order | Condition                            | Result                  |
| ----- | ------------------------------------ | ----------------------- |
| 1     | No rule matches                      | Deny (`NoMatchingRule`) |
| 2     | Any matching rule is Deny            | Deny (`ExplicitDeny`)   |
| 3     | Any matching rule is RequireApproval | RequireApproval         |
| 4     | Otherwise                            | Allow                   |

## Invariants

- Identifiers are non-empty and normalized; fields are private
- `AgentIdentity` has no duplicate roles
- `Policy` has no duplicate rule IDs
- A `Decision` has a denial reason if and only if its effect is Deny
- An identity is a representation of the caller, not proof of authentication, and not the source of truth for effective permissions (R-001)
