# Planned Demo Scenario

## Current implementation status

The scenarios below describe the intended demonstration of the project.

The current v0.1 implementation provides the identity, request, policy, and authorization decision components, including deterministic policy evaluation and default-deny behavior.

The mock MCP server, tool execution, gateway orchestration, and durable audit logging are not implemented yet. These will be introduced in later milestones.

## Scenario

A simulated agent with the `monitoring` role submits three tool requests to the policy evaluation component. The engine evaluates each request against the configured policy and returns an authorization decision. The scenarios below illustrate the expected behavior of the authorization engine, not an implemented end-to-end execution flow.

```text
Simulated agent
    | submits three requests
    v
Policy Engine (Rust)
    - evaluates caller roles
    - matches tool and operation
    - applies policy precedence
    |
    +-- ALLOW  ops.read_alerts
    +-- DENY   ops.restart_service
    +-- DENY   db.delete_database
```

## Expected results

| Request               | Role       | Expected | Reason              |
| --------------------- | ---------- | -------- | ------------------- |
| `ops.read_alerts`     | monitoring | ALLOW    | Matching allow rule |
| `ops.restart_service` | monitoring | DENY     | `NO_MATCHING_RULE`  |
| `db.delete_database`  | monitoring | DENY     | `EXPLICIT_DENY`     |

Optional fourth case: a request for an unregistered tool, expected to be denied with `UNKNOWN_TOOL`.

> Planned feature: The following describes the intended audit record structure. Durable audit logging is not implemented in v0.1.

## Audit record format

| Field              | Description                    |
| ------------------ | ------------------------------ |
| request ID         | Unique per request             |
| timestamp          | Time of the decision           |
| caller             | Agent ID                       |
| tool and operation | What was requested             |
| decision           | Allow, Deny or RequireApproval |
| reason             | Why                            |

## Assumption

Identity is supplied by the trusted test harness. The simulated agent cannot set or change its own identity or roles.
