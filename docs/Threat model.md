# Threat Model

Draft. To be extended as components are implemented.

## Assets

- Enterprise tools and the data behind them
- Policy definitions
- Audit records
- Credentials (once a credential broker exists)

## Trust boundaries

| Component                         | Trust level                          | Rationale                                             |
| --------------------------------- | ------------------------------------ | ----------------------------------------------------- |
| LLM and its output                | Untrusted                            | May hallucinate or be prompt-injected                 |
| Agent harness and tool arguments  | Untrusted                            | Derived from untrusted output                         |
| Identity claims made by the agent | Untrusted                            | The agent could claim any role                        |
| Gateway and authorization engine  | Trusted                              | The enforcement point                                 |
| Policy files                      | Trusted, must be protected           | Control over policy is control over access            |
| Audit log                         | Trusted, must resist tampering       | Loses value if it can be edited                       |
| Enterprise tools                  | Trusted to execute, not to authorize | Authorization happens before them                     |
| Human approver                    | Trusted, a social-engineering target | Must see the exact operation, not the agent's summary |

## Threat scenarios

| Scenario                                                                               | Mitigation                                                                                                        |
| -------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| Prompt injection causes a request for an unintended operation                          | Authorization is independent of the agent's reasoning                                                             |
| Agent claims a higher role                                                             | Identity is established by the gateway, not by the agent                                                          |
| Broad rule overrides a restrictive rule                                                | Deny overrides Allow                                                                                              |
| Request for an unregistered tool                                                       | Deny, audit, never forward                                                                                        |
| Delegation amplifies authority                                                         | Effective permissions are an intersection                                                                         |
| Stale delegation after user revocation                                                 | Grants are checked at request time; revocation takes effect on the next operation (see [decisions](Decisions.md)) |
| Misleading approval prompt                                                             | Approval displays exact tool, operation and arguments                                                             |
| Audit tampering                                                                        | Append-only records; hash chaining planned                                                                        |
| Policy file tampering                                                                  | Out of scope in v0.1; file integrity controls planned                                                             |
| Operation passes authorization, then permissions are revoked before execution (TOCTOU) | Future: revalidation for sensitive operations (see future-work.md)                                                |
| Conflicting rules across a caller's roles                                              | Most restrictive effect wins (D-009)                                                                              |
| Ambiguous matched-rule reporting                                                       | Duplicate rule IDs rejected (D-011)                                                                               |
| In-memory identity out of sync after revocation                                        | Request-time authorization (R-001)                                                                                |

## Out of scope (v0.1)

Real authentication, network-level attacks, compromise of the gateway host.
