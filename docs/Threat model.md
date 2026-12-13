# Threat Model

## 1. Purpose

Agent Access Control Lab explores how to prevent AI agents from exercising unrestricted access to tools.

The main security concern is not simply whether an agent can make a request. It is whether that request can be validated, authorized, controlled, and recorded before an operation is performed.

This threat model describes the protections implemented in v0.3 and the limitations that remain.

## 2. Security objectives

The prototype aims to:

1. Prevent agents from deciding their own permissions.
2. Reject tools and operations that are not registered.
3. Apply deterministic, default-deny authorization.
4. Require human review for operations configured to need approval.
5. Prevent execution when required authorization or audit checks fail.
6. Maintain traceability across the request lifecycle.

## 3. Assets to protect

| Asset                    | Security importance                                |
| ------------------------ | -------------------------------------------------- |
| Agent identity and roles | Determine whose permissions are evaluated.         |
| Policy configuration     | Defines which operations can be authorized.        |
| Tool registry            | Defines which capabilities are available.          |
| Tool requests            | Carry the operation and arguments being evaluated. |
| Approval decisions       | Control whether sensitive requests may proceed.    |
| Audit records            | Provide a history of security-relevant events.     |
| Execution results        | Represent the outcome of an authorized operation.  |

## 4. Trust boundaries and assumptions

The prototype relies on a trusted application surrounding the Gateway.

- The Gateway receives an `AgentIdentity` from its caller. It does not authenticate the agent.
- The application is responsible for supplying the correct identity and roles.
- Registry initialization and mutation are performed by trusted application code.
- Reviewer authentication must happen before the application constructs an `ApprovalReview`.
- Policy configuration is assumed to come from a trusted source.
- The mock executor does not access external systems.

These are explicit trust assumptions, not security capabilities already implemented by the prototype.

## 5. Threats and current mitigations

| Threat                                      | Current mitigation                                                   | Remaining limitation                                                              |
| ------------------------------------------- | -------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| Agent requests an unauthorized operation    | Deterministic policy evaluation with default deny                    | Identity authentication is external.                                              |
| Agent requests an unknown tool or operation | Registry validation before policy evaluation                         | Registry administration is not independently authenticated.                       |
| Agent attempts to influence its permissions | Identity and policy are supplied by trusted application components   | Compromise of the trusted application is outside the current protection boundary. |
| Conflicting authorization rules             | Explicit Deny takes precedence over other effects                    | Policy conditions and advanced conflict resolution are not implemented.           |
| Agent bypasses required human review        | Gateway routes `RequireApproval` through the approval manager        | Reviewer authentication is not implemented.                                       |
| Reuse of an approval decision               | Request-specific approval state and one-time execution transition    | Approval state is in memory and does not survive process restart.                 |
| Audit failure before execution              | Gateway stops before routing the authorization decision              | Local file storage does not guarantee durable persistence.                        |
| Audit failure after execution               | Gateway reports whether execution succeeded or failed                | Direct Allow execution has no persistent idempotency mechanism.                   |
| Modification or loss of audit records       | JSONL records provide a structured event history                     | No tamper-evident storage, centralized collection, or guaranteed durability.      |
| Invalid tool arguments                      | Mock executor validates supported arguments                          | Real connectors will need their own validation and isolation.                     |
| Policy configuration errors                 | JSON loader validates configuration before producing a loaded policy | Policy provenance, signatures, and live updates are not implemented.              |

## 6. Important failure scenarios

### Authorization audit failure

The Gateway must successfully record the authorization decision before it routes the request to execution, denial, or approval.

If the write fails, processing stops.

### Approval audit uncertainty

A human review is recorded before its decision is committed.

If the audit write fails, the request enters `DecisionAuditUncertain`. The system does not treat the review as successfully approved or rejected.

### Execution audit failure

Execution and auditing are separate events.

An operation may succeed even when the subsequent audit write fails. The Gateway preserves this distinction in its error result.

For approval-based execution, the approval state is marked according to the known execution outcome, preventing a completed operation from being treated as safely retryable.

### Process restart

The registry and approval manager are in memory. Pending approvals and their lifecycle state are therefore not persistent.

Recovery after restart is not guaranteed in v0.3.

## 7. Out of scope

The current prototype does not claim protection against:

- Compromise of the host or trusted application.
- Theft or forgery of agent credentials.
- Compromised reviewer accounts.
- Malicious or compromised real enterprise tools.
- Tampering by an administrator with access to the local audit file.
- Distributed execution races or cross-instance coordination.
- Network attacks against MCP or HTTP endpoints, which are not implemented yet.

These require additional trust, transport, and infrastructure controls.

## 8. Future security improvements

Future work should strengthen each existing component rather than replace the core authorization model.

| Component     | Planned security evolution                                                          |
| ------------- | ----------------------------------------------------------------------------------- |
| Identity      | Authenticated agent identity and trusted identity resolution.                       |
| Authorization | User delegation, task-scoped permissions, and richer policy conditions.             |
| Policy        | Additional policy formats, protected configuration, and controlled policy updates.  |
| Registry      | Authenticated administration, integrity protection, and controlled runtime updates. |
| Approval      | Authenticated reviewers, persistent state, expiry, and recovery.                    |
| Audit         | Durable storage, integrity protection, centralized collection, and monitoring.      |
| Execution     | Real MCP/HTTP connectors, argument validation, isolation, and idempotency.          |
| Gateway       | Authenticated transport, concurrency controls, and stronger failure recovery.       |

## 9. Security position

v0.3 demonstrates a controlled request lifecycle built around deterministic authorization, registry validation, audit logging, and human approval.

It provides a foundation for experimenting with secure AI-agent tool access, but it is not a production security boundary.

The most important remaining work is to establish authenticated identities, protect persistent state, secure audit records, and integrate real tools without weakening the existing authorization guarantees.
