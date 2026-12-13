# Data Model

This document describes the main data structures used by Agent Access Control Lab and how they work together.

The model separates four concerns:

- Who is making a request?
- What operation is being requested?
- Is that operation authorized?
- What happened after the decision?

## 1. Identity

The `identity` module represents an agent and its assigned roles.

| Type            | Purpose                                 |
| --------------- | --------------------------------------- |
| `AgentId`       | Identifies an agent.                    |
| `Role`          | Represents a role assigned to an agent. |
| `AgentIdentity` | Combines an agent ID with its roles.    |

An `AgentIdentity` is an identity representation, not proof of authentication. The trusted application supplies it to the Gateway.

Duplicate roles are rejected when constructing an identity.

## 2. Requests

The `authz` module distinguishes untrusted incoming data from the enriched request used internally.

### IncomingToolRequest

Represents the operation requested by an agent.

Contains:

- Tool
- Operation
- Arguments

It does not contain an agent identity, request ID, or timestamp.

### ToolRequest

Created by the Gateway after receiving the incoming request and trusted identity.

Contains:

- `RequestId`
- Timestamp
- `AgentIdentity`
- Tool
- Operation
- Arguments

The same request ID and timestamp are reused throughout authorization, approval, execution, and auditing.

### Supporting types

| Type        | Purpose                                   |
| ----------- | ----------------------------------------- |
| `Tool`      | Identifies the requested tool.            |
| `Operation` | Identifies the operation on that tool.    |
| `RequestId` | Identifies one request across the system. |

## 3. Authorization and policy

The authorization model describes the result of evaluating a request.

### Rule and Policy

A `Rule` matches an exact combination of:

- Role
- Tool
- Operation

It defines one effect: `Allow`, `Deny`, or `RequireApproval`.

A `Policy` is a collection of rules with unique rule IDs.

### Decision

The policy engine produces a `Decision` containing:

| Field           | Meaning                                                 |
| --------------- | ------------------------------------------------------- |
| Effect          | Allow, Deny, or RequireApproval.                        |
| Reason          | Human-readable explanation.                             |
| Matched rule ID | The rule responsible for the decision, when applicable. |
| Denial reason   | No matching rule or explicit deny, when denied.         |

The model supports default-deny behavior. Explicit Deny takes precedence over other matching effects.

### Policy configuration

| Type             | Purpose                                                     |
| ---------------- | ----------------------------------------------------------- |
| `PolicyLoader`   | Reads and validates JSON policy configuration.              |
| `LoadedPolicy`   | Holds a validated policy and its metadata.                  |
| `PolicyMetadata` | Stores policy ID, name, optional description, and revision. |

The current configuration format uses schema version `1.0` and supports a default effect of `deny`.

## 4. Tool registry and execution

### ToolRegistry

Stores registered tools and their supported operations.

- Registration is performed by trusted application code.
- Registering an existing tool merges its supported operations.
- Duplicate operations are naturally deduplicated.
- The registry validates availability, not authorization.

### Mock execution

The current executor simulates a `database.read` operation.

| Type               | Purpose                                                          |
| ------------------ | ---------------------------------------------------------------- |
| `MockToolExecutor` | Simulates tool execution.                                        |
| `ExecutionResult`  | Contains the request ID, tool, operation, and structured output. |
| `ExecutionError`   | Represents unsupported operations or invalid arguments.          |

No real database or external service is accessed.

The executor does not make authorization decisions. The Gateway coordinates its use after the required checks.

## 5. Human approval

The `approval` module represents a human review and tracks the lifecycle of requests requiring approval.

### Review information

| Type               | Purpose                                           |
| ------------------ | ------------------------------------------------- |
| `ReviewerId`       | Identifies the human reviewer.                    |
| `ApprovalDecision` | Represents Approve or Reject.                     |
| `ReviewReason`     | Stores the review rationale.                      |
| `ApprovalReview`   | Combines reviewer identity, decision, and reason. |

A reviewer ID is not proof of authentication. The trusted application must authenticate the reviewer before submitting a review.

### Approval lifecycle

`ApprovalStatus` represents the state of an approval request:

- `Pending`
- `DecisionInProgress`
- `Approved`
- `Rejected`
- `DecisionAuditUncertain`
- `ExecutionInProgress`
- `Executed`
- `ExecutionFailed`

The internal `ApprovalManager` manages these transitions. Its `PendingApproval` records retain the original request, current status, and review information.

The state machine prevents a rejected, uncertain, or already executed approval request from being reused for another execution attempt.

## 6. Audit records

The `audit` module records important events associated with a request.

### AuditRecord

Each record contains:

- Request ID
- Original request timestamp
- Agent identity
- Tool
- Operation
- Audit outcome

### AuditOutcome

Four event categories are supported:

| Event                  | Recorded information                   |
| ---------------------- | -------------------------------------- |
| Authorization decision | The policy decision.                   |
| Registry rejection     | Unknown tool or unsupported operation. |
| Human review           | The reviewer, decision, and reason.    |
| Execution              | Succeeded or Failed.                   |

`AuditLogger` appends serialized records to a local JSONL file.

Audit timestamps reuse the original `ToolRequest` timestamp rather than generating a new timestamp when the record is written.

## 7. Gateway response

The Gateway coordinates the components and exposes a consistent response model.

### GatewayResponse

Contains:

- Original `RequestId`
- `GatewayOutcome`

### GatewayOutcome

The current outcomes are:

| Outcome                     | Meaning                       |
| --------------------------- | ----------------------------- |
| `Executed(ExecutionResult)` | The mock operation completed. |
| `Denied`                    | The request was rejected.     |
| `AwaitingApproval`          | Human review is required.     |

`GatewayError` represents failures involving registry validation, policy evaluation, approval, execution, or auditing.

The Gateway owns the approval manager and coordinates the request lifecycle.

## 8. Data model evolution

The current types are intentionally small and suitable for a local prototype.

Future development may extend them with:

- Authenticated agent and reviewer identities.
- User identity and delegated execution context.
- More expressive policy conditions and additional policy formats.
- Persistent approval records and recovery.
- Real tool execution through MCP and HTTP connectors.
- Stronger audit integrity and centralized storage.
- Execution idempotency and safer retry handling.

These are planned extensions, not capabilities of the current implementation. Their proposed development is tracked in the project roadmap.
