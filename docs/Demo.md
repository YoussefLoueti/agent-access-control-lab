# First Demo

## Scenario

A simulated agent with the `monitoring` role requests three operations. The authorization layer identifies the caller, checks the requested tool, evaluates permissions and records the decision.

```text
Simulated agent
    | requests three operations
    v
Authorization enforcement (Rust)
    - identify the caller
    - check the requested tool
    - evaluate permissions
    - record the decision
    |
    +-- ALLOW  ops.read_alerts       reaches the mock MCP server
    +-- DENY   ops.restart_service   role lacks permission
    +-- DENY   db.delete_database    explicit deny
```

## Expected results

| Request               | Role       | Expected | Reason              |
| --------------------- | ---------- | -------- | ------------------- |
| `ops.read_alerts`     | monitoring | ALLOW    | Matching allow rule |
| `ops.restart_service` | monitoring | DENY     | `NO_MATCHING_RULE`  |
| `db.delete_database`  | monitoring | DENY     | `EXPLICIT_DENY`     |

Optional fourth case: a request for an unregistered tool, expected to be denied with `UNKNOWN_TOOL`.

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
