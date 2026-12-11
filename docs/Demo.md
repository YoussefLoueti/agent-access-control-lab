# Demo Scenario

## Current implementation status

The project currently provides the core authorization components and the first v0.2 supporting features.

Implemented:

- Agent identity and request representation.
- Deterministic policy evaluation with default-deny behavior.
- JSON policy configuration loading and validation.
- Policy metadata and revision representation.
- Audit record creation from a request and its authorization decision.
- Local JSONL audit logging.

Not yet implemented:

- Gateway orchestration connecting all components.
- Mock MCP server and actual tool execution.
- Human approval workflow.
- Live policy reload and atomic policy activation.
- End-to-end audit integration with tool execution and outcomes.

The demonstration therefore focuses on the behavior of the individual components and how they fit into the intended architecture. It does not claim to demonstrate a complete production-style gateway.

## Scenario

A simulated agent with the `monitoring` role submits three tool requests. The policy engine evaluates each request against the loaded policy and returns an authorization decision.

The resulting decision can then be converted into an `AuditRecord` and appended to the local JSONL audit file.

```text
                    policy.json
                         |
                         v
                  Policy Loader
                         |
                   Loaded Policy
                         |
                         v
Simulated agent --> ToolRequest
                         |
                         v
                   Policy Engine
                         |
                  Authorization Decision
                         |
                         v
                    AuditRecord
                         |
                         v
                    AuditLogger
                         |
                         v
                    audit.jsonl
```

The current demonstration exercises these components separately or through tests. The complete end-to-end orchestration shown above remains future work.

## Authorization examples

A sample policy can define the following behavior:

| Request               | Role       | Expected result | Reason              |
| --------------------- | ---------- | --------------- | ------------------- |
| `ops.read_alerts`     | monitoring | ALLOW           | Matching allow rule |
| `ops.restart_service` | monitoring | DENY            | `NoMatchingRule`    |
| `db.delete_database`  | monitoring | DENY            | `ExplicitDeny`      |

An optional additional case is a request for an unregistered tool, expected to be denied with `UnknownTool` once tool-registry enforcement is implemented.

## Policy configuration

The demonstration policy is stored in `policy.json`.

It includes:

- Schema version.
- Policy metadata and revision.
- Default effect (`deny`).
- Rules defining role, tool, operation, and effect.

The loader validates the configuration and produces a `LoadedPolicy` containing the validated policy and its metadata.

This demonstrates that policy rules can be changed through configuration rather than requiring changes to the Rust source code.

## Audit record

For each authorization decision, the project can create an `AuditRecord` containing:

| Field      | Description                                     |
| ---------- | ----------------------------------------------- |
| Request ID | Unique identifier for the request               |
| Timestamp  | Timestamp captured when the request was created |
| Caller     | Agent identity snapshot, including roles        |
| Tool       | Requested target system                         |
| Operation  | Requested action                                |
| Decision   | `Allow`, `Deny`, or `RequireApproval`           |
| Reason     | Explanation associated with the decision        |

The `AuditLogger` serializes the record as JSON and appends it as one line to a local JSONL file.

The timestamp comes from the original `ToolRequest`; the logger does not generate a separate timestamp.

## Assumptions and limitations

- Identity is supplied by the trusted test harness. The simulated agent cannot set or change its own identity or roles.
- The current identity is test data, not authenticated identity.
- The authorization engine evaluates policy deterministically; no LLM participates in the authorization decision.
- Audit records represent authorization decisions, not proof that a tool operation was executed successfully.
- The current audit logger does not provide tamper-resistant storage.
- No real enterprise tool or MCP server is contacted by this demonstration.

## Future demonstration

A later milestone will connect the components through a gateway:

1. Receive a tool request from an agent.
2. Resolve the caller's trusted identity.
3. Validate the requested tool and operation.
4. Evaluate the loaded policy.
5. Record the authorization decision.
6. Allow, deny, or pause for human approval.
7. Forward permitted requests to a mock MCP server.
8. Record the execution outcome.

This will turn the current component-level demonstration into an integrated security-gateway demonstration.
