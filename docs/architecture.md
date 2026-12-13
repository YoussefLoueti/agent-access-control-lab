# Architecture

## Purpose

Agent Access Control Lab explores how a separate security layer can control AI agents' access to tools.

Its central principle is:

> The agent requests. The security layer decides. The system records.

The authorization decision is made by deterministic Rust code, not by the agent or an LLM.

## Current implementation — v0.3

The current prototype connects identity representation, policy evaluation, a tool registry, mock execution, audit logging, and human approval through a central `Gateway`.

It demonstrates an end-to-end controlled request lifecycle, but it does not yet connect to real enterprise tools or provide production authentication.

## Components

| Component  | Responsibility                                                                                |
| ---------- | --------------------------------------------------------------------------------------------- |
| `identity` | Represents agents and their assigned roles.                                                   |
| `authz`    | Defines incoming requests, trusted tool requests, authorization decisions, and related types. |
| `policy`   | Defines authorization rules, evaluates requests, and loads validated JSON policies.           |
| `tools`    | Registers available tools and operations; provides a mock executor.                           |
| `audit`    | Creates audit records and appends them to a local JSONL file.                                 |
| `approval` | Manages human review decisions and the approval state machine.                                |
| `gateway`  | Coordinates registry validation, authorization, auditing, approval, and execution.            |

### Important boundaries

- **Identity is not authentication.** The Gateway receives an `AgentIdentity` from its trusted caller. It does not authenticate the agent itself.
- **The registry is not the authorization engine.** It establishes which tools and operations are known; the policy engine decides whether a request is permitted.
- **The executor does not authorize requests.** It is called by the Gateway only after the required checks.
- **The approval manager is internal.** Applications interact with the approval workflow through the Gateway rather than managing its internal state directly.
- **The LLM is outside the authorization decision path.** It may request an operation, but it cannot determine whether that operation is allowed.

## Request lifecycle

The Gateway exposes two main operations: `process_request()` and `review_request()`.

### 1. Request processing

1. The Gateway receives an `IncomingToolRequest` and an identity supplied by its trusted caller.
2. It generates a request ID and timestamp, then constructs an internal `ToolRequest`.
3. The tool registry checks whether the requested tool and operation are registered.
4. If validation fails, the rejection is audited before the request is returned as rejected.
5. The policy engine evaluates the validated request.
6. The authorization decision is audited before any execution or approval action.
7. The Gateway handles the decision:

| Decision          | Gateway behavior                                      |
| ----------------- | ----------------------------------------------------- |
| `Allow`           | Executes the mock operation and audits its outcome.   |
| `Deny`            | Returns a denied outcome without execution.           |
| `RequireApproval` | Stores the request as pending and waits for a review. |

### 2. Human approval

A request requiring approval is associated with its original request ID.

The trusted application submits an `ApprovalReview` through `review_request()`.

- The review is recorded before its decision is committed.
- If the audit write fails, the request enters `DecisionAuditUncertain` and cannot proceed normally.
- A rejection returns a denied outcome.
- An approval allows one execution attempt through the state machine.
- The execution outcome is audited, and the approval state is updated accordingly.

The approval manager tracks states including `Pending`, `DecisionInProgress`, `Approved`, `Rejected`, `DecisionAuditUncertain`, `ExecutionInProgress`, `Executed`, and `ExecutionFailed`.

A `ReviewerId` identifies the reviewer but does not prove authentication. The trusted application is responsible for authenticating reviewers before constructing a review.

## Core security principles

1. **Default deny:** no matching authorization rule means the request is denied.
2. **Explicit deny wins:** `Deny` overrides both `RequireApproval` and `Allow`.
3. **Exact matching:** the current policy model does not use wildcards.
4. **Separation of duties:** the agent cannot assign itself roles or approve its own requests through the authorization model.
5. **Audit before action:** authorization and approval decisions must be recorded before the corresponding action proceeds.
6. **Fail closed:** registry, policy, and required audit failures must not result in execution.
7. **Controlled execution:** the Gateway, not the agent, controls when the executor is called.

## Policy configuration

Policies can be loaded from external JSON configuration using `PolicyLoader`.

The loader validates the configuration and produces a `LoadedPolicy`, which is supplied to the Gateway during construction.

The current format uses schema version `1.0`, includes policy metadata and revision information, and supports a default effect of `deny`.

The Gateway uses the loaded policy supplied to it. Automatic policy reload and atomic policy updates are not implemented.

## Audit model

The audit subsystem records four categories of events:

- Authorization decisions.
- Registry rejections.
- Human reviews.
- Execution outcomes.

Each record reuses the original request ID, timestamp, agent identity, tool, and operation.

The logger appends JSON Lines (JSONL) records to a local file. It does not provide tamper-resistant storage, centralized collection, or guaranteed durable persistence.

If an execution succeeds but its audit write fails, the Gateway reports that execution succeeded while reporting the audit failure. This distinction is important because the operation must not be treated as safe to retry.

## Current execution boundary

The registry is an in-memory structure configured by trusted application code. Registering an existing tool merges its supported operations.

The current `MockToolExecutor` supports a simulated `database.read` operation. It validates the arguments and returns structured JSON containing mock data.

**No real database, MCP server, HTTP API, or enterprise system is accessed.**

## Limitations and future evolution

The current prototype does not yet provide:

- Authenticated agent or reviewer identities.
- Verified human user identity or user-to-agent delegation.
- Persistent approval state or recovery after process restart.
- Real MCP or HTTP transport and enterprise tool connectors.
- Persistent execution idempotency for direct `Allow` requests.
- Tamper-evident or centralized audit storage.
- Live policy reload or atomic policy activation.
- Authenticated registry administration or protected runtime registry updates.

The planned evolution of these components is documented in [Roadmap](Roadmap.md).

## Project scope

This is an engineering and security research prototype, not a production-ready enterprise gateway. Its purpose is to explore and test the design of deterministic authorization, controlled execution, human oversight, and auditability for AI agents.
