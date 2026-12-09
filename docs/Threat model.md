# Threat Model

This document identifies the assets, trust boundaries, and threat scenarios relevant to the Agent Access Control Lab.

The project is developed incrementally. Mitigations are classified according to the current implementation; planned controls are not treated as existing protections.

## Assets

- Enterprise tools and the data they expose.
- Policy definitions and configuration metadata.
- Authorization decisions.
- Audit records and their integrity.
- Agent identity and role assignments.
- Credentials and delegated authority (once credential management and delegation are implemented).
- Configuration files and the integrity of the authorization engine.

## Trust boundaries

| Component                                           | Trust level                                           | Rationale                                                                                                          |
| --------------------------------------------------- | ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| LLM and its output                                  | Untrusted                                             | May hallucinate, follow malicious instructions, or be prompt-injected.                                             |
| Agent harness and tool arguments                    | Untrusted                                             | Requests and arguments may be influenced by untrusted model output.                                                |
| Identity claims made by the agent                   | Untrusted                                             | An agent must not be allowed to assign itself roles or privileges.                                                 |
| Trusted identity provider / gateway identity source | Trusted (planned)                                     | Must establish the caller's identity independently of agent claims.                                                |
| Gateway and authorization engine                    | Trusted                                               | Intended enforcement point for tool access.                                                                        |
| Policy configuration files                          | Trusted input, must be protected                      | Changes to policy can change who is allowed to access enterprise tools.                                            |
| Policy loader                                       | Trusted                                               | Must reject invalid or unsupported policy configurations before they are used.                                     |
| Audit logger                                        | Trusted component, local storage not tamper-resistant | Records decisions, but the current implementation does not protect stored records against privileged modification. |
| Enterprise tools                                    | Trusted to execute, not to authorize                  | Authorization is intended to happen before requests reach them.                                                    |
| Human approver                                      | Trusted, but a social-engineering target              | Must be shown the exact operation and relevant arguments before approving.                                         |

## Threat scenarios

| Scenario                                                                               | Mitigation / current status                                                                                                                                                                                            |
| -------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Prompt injection causes a request for an unintended operation                          | Authorization is deterministic and independent of the agent's reasoning.                                                                                                                                               |
| Agent claims a higher role                                                             | Identity is supplied by the trusted test harness in the current prototype. A production identity source is future work.                                                                                                |
| A broad rule overrides a restrictive rule                                              | Explicit `Deny` overrides `Allow` and `RequireApproval` (D-009).                                                                                                                                                       |
| Request for an unregistered tool                                                       | `UnknownTool` is represented as a denial reason. A complete tool registry and enforcement in the gateway are not yet implemented.                                                                                      |
| Delegation amplifies authority                                                         | Effective permissions are designed as an intersection of user-delegated, agent, and task permissions. Full delegation is not implemented.                                                                              |
| Stale delegation after user revocation                                                 | The design requires authorization checks on each new request. Full delegation and revocation handling are future work.                                                                                                 |
| Misleading approval prompt                                                             | Approval must display the exact tool, operation, and relevant arguments. Human approval workflow is not implemented.                                                                                                   |
| Audit record is modified or deleted                                                    | The current logger writes JSONL records in append mode. This does not prevent privileged users or processes from modifying or replacing the file. Tamper-resistant storage and integrity verification are future work. |
| Policy configuration is modified without authorization                                 | The loader validates configuration structure and content, but does not authenticate the file's origin or enforce file access controls. File integrity protection is future work.                                       |
| Unsupported or malformed policy configuration is loaded                                | The loader rejects unsupported schema versions, malformed JSON, unknown fields, invalid metadata, invalid identifiers, and duplicate rule IDs.                                                                         |
| Policy changes while the system is running                                             | The current loader does not implement live reload or atomic policy activation. Safe reload and validate-before-activate behavior are future work.                                                                      |
| Operation passes authorization, then permissions are revoked before execution (TOCTOU) | The current prototype does not implement execution-time revalidation. Stronger guarantees for sensitive operations are future work (see [Future Work](future-work.md)).                                                |
| Conflicting rules across a caller's roles                                              | The most restrictive matching effect wins: `Deny`, then `RequireApproval`, then `Allow` (D-009).                                                                                                                       |
| Ambiguous matched-rule reporting                                                       | Duplicate rule IDs are rejected when constructing a policy (D-011).                                                                                                                                                    |
| In-memory identity becomes outdated after revocation                                   | The current prototype uses trusted test identity data and does not implement dynamic identity or delegation revocation.                                                                                                |

## Out of scope

The following threats are not addressed by the current prototype:

- Real user or agent authentication.
- Production identity-provider integration.
- Network-level attacks and secure transport.
- Compromise of the gateway host or its operating system.
- Credential storage, distribution, and rotation.
- Human approval workflow and approval identity verification.
- Centralized audit collection and tamper-resistant audit storage.
- Production policy distribution, signing, and integrity verification.
- Atomic policy reload and concurrent policy-update handling.

These are limitations of the current implementation, not claims that the corresponding risks are unimportant.

## Security assumptions

- The authorization engine and its runtime are trusted.
- The trusted component creating a `ToolRequest` supplies its identity and timestamp.
- The agent cannot directly modify the authorization engine's internal identity or policy state.
- Policy configuration is reviewed and controlled by an authorized administrator.
- The current prototype is a local research implementation, not a production security gateway.

## Related documents

- [Architecture](architecture.md)
- [Data Model](Data%20model.md)
- [Decisions](Decisions.md)
- [Future Work](future-work.md)
- [Roadmap](Roadmap.md)
