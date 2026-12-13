# Demo Scenario

## What the prototype demonstrates

Agent Access Control Lab demonstrates how a security layer can control tool requests from AI agents without trusting the agent to make its own authorization decisions.

The v0.3 prototype connects the main components through a central Gateway:

- Tool registry validates whether a tool and operation are known.
- Policy engine determines whether the request is allowed, denied, or requires approval.
- Audit logger records important decisions and outcomes.
- Approval workflow handles requests requiring human review.
- Mock executor simulates an approved tool operation.

No LLM participates in the authorization decision.

## Request lifecycle

A request passes through the following flow:

1. The Gateway receives an incoming request and a trusted `AgentIdentity`.
2. It creates a `ToolRequest` with a generated request ID and timestamp.
3. The registry checks that the requested tool and operation are supported.
4. The policy engine evaluates the request against the loaded policy.
5. The authorization decision is recorded in the audit log.
6. The Gateway routes the decision:
   - `Allow`: execute the operation.
   - `Deny`: reject the request.
   - `RequireApproval`: wait for a human review.
7. Execution outcomes and approval decisions are recorded in the audit log.

```text
Agent Request + Trusted Identity
               |
               v
            Gateway
               |
               v
        Tool Registry
               |
         Valid Request?
          /        \
        No          Yes
        |            |
        v            v
   Audit Rejection  Policy Engine
                       |
                       v
                Authorization Decision
                       |
                       v
                  Audit Log
                       |
                       v
                 Decision Router
                 /      |       \
              Deny    Allow   RequireApproval
                |       |          |
                v       v          v
             Reject  Mock       Human Review
                     Executor       |
                        |           v
                        |      Approval Decision
                        |           |
                        |           v
                        |       Execution
                        |           |
                        v           v
                    Execution Outcome
                           |
                           v
                        Audit Log
```

## Example authorization outcomes

The policy determines the result for each registered operation.

| Scenario                                         | Expected outcome   | Explanation                                       |
| ------------------------------------------------ | ------------------ | ------------------------------------------------- |
| Registered operation with a matching Allow rule  | Allow              | The policy permits the request.                   |
| Registered operation with a matching Deny rule   | Deny               | Explicit denial takes precedence.                 |
| Registered operation with a RequireApproval rule | RequireApproval    | A human review is required before execution.      |
| Registered operation with no matching rule       | Deny               | The policy uses default deny.                     |
| Unknown tool or unsupported operation            | Registry rejection | The request is rejected before policy evaluation. |

When multiple matching rules apply, the most restrictive effect wins: Deny, then RequireApproval, then Allow.

## Mock execution

The current executor provides a controlled demonstration of the execution stage.

It supports a simulated `database.read` operation and validates its arguments before returning a mock result.

This demonstrates the separation between authorization and execution:

- The policy engine decides whether the request is permitted.
- The Gateway controls whether execution can proceed.
- The executor performs the simulated operation but does not authorize it.

**Important:** This is not a real database connection. No external service or enterprise system is contacted.

## Human approval

When a policy returns `RequireApproval`, the Gateway creates a pending approval request.

The review is associated with the original request ID and its original operation. An approval cannot be reused for another request.

The approval lifecycle prevents automatic reuse or repeated execution after a terminal or uncertain state.

Reviewer authentication is not implemented. The current prototype expects the trusted application integrating the Gateway to handle reviewer identity and authentication.

## Audit trail

The local JSONL audit log records important events across the request lifecycle:

- Authorization decisions.
- Registry rejections.
- Human review decisions.
- Execution outcomes.

Each audit record reuses the timestamp from its original `ToolRequest`, rather than generating a separate timestamp.

Audit handling is part of the security flow. Required pre-execution audit failures prevent the Gateway from proceeding. A failure to record an outcome after execution cannot undo an operation that may already have completed.

The current logger is local and does not provide tamper-resistant storage, centralized collection, or guaranteed durable persistence.

## Current limitations

The prototype demonstrates the core authorization and orchestration model, not a production deployment.

- **Identity:** Supplied by trusted application code; authentication is not implemented.
- **Registry:** In-memory and managed by trusted application code.
- **Execution:** Simulated through a mock executor.
- **Approval:** In-memory workflow without authenticated reviewers or persistence.
- **Audit:** Local JSONL logging without tamper protection or centralized storage.
- **Transport:** No MCP or HTTP gateway integration yet.
- **Recovery:** No persistent state or automatic recovery after uncertain audit or execution outcomes.

## Next demonstration milestone

The next major step is connecting the Gateway to real request transports and external tools.

That will allow the project to demonstrate the same authorization boundary across actual agent-to-tool interactions, rather than only through in-process requests and mock execution.
