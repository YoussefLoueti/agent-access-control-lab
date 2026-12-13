# Research Notes

This document tracks relevant projects, standards, and research questions related to securing AI agent access to external tools.

The goal is to understand the existing landscape, identify useful design ideas, and clarify where Agent Access Control Lab fits.

## 1. Related Projects and Technologies

| Project / Technology                                             | Purpose                                                                                      | Relevance to this project                                                                    |
| ---------------------------------------------------------------- | -------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| [Open Policy Agent (OPA)](https://www.openpolicyagent.org/)      | General-purpose policy engine that separates policy decision-making from enforcement.        | Useful reference for policy evaluation, policy distribution, and authorization architecture. |
| [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) | Standardizes communication between AI applications and external tools and context providers. | Provides a potential integration transport for the Gateway.                                  |
| [Cedar](https://www.cedarpolicy.com/)                            | Policy language designed for authorization decisions.                                        | A potential reference for richer authorization models and policy evaluation.                 |

### Project positioning

Agent Access Control Lab is an educational security prototype exploring a specific integration of these concerns:

- Deterministic authorization in a dedicated Rust component.
- Trusted tool registration and request validation.
- Centralized request orchestration.
- Request-bound human approval.
- Audit recording across the request lifecycle.

It is not intended to replace established policy engines or protocol implementations. Its purpose is to explore the architecture and security boundaries of an agent-to-tool enforcement layer.

## 2. Standards and Specifications

### Model Context Protocol

MCP defines how clients and servers exchange requests and expose capabilities such as tools.

Its security considerations highlight the importance of user consent, tool safety, and application-level authorization controls.

**Relevance:** Future Gateway integration must respect MCP transport and security requirements without treating protocol-level connectivity as proof of authorization.

Reference: [MCP Specification](https://modelcontextprotocol.io/specification)

### Authorization and Identity

Future identity and delegation work may build on established authentication and authorization standards, including:

- OAuth 2.1.
- Mutual TLS (mTLS).
- Signed identity assertions.

These are potential integration mechanisms, not currently implemented features.

## 3. Research Questions

### Identity and Delegation

- How can the Gateway verify an agent's identity independently of its request?
- How should user-to-agent delegation be represented?
- How can revocation propagate without relying on stale permissions?
- How should task scope and expiration constrain delegated authority?

### Authorization

- When should authorization consider tool arguments and resource sensitivity?
- How can policy updates avoid inconsistent decisions?
- Would a richer policy language provide meaningful benefits over the current exact-match model?

### Approval and Execution

- How can reviewers be authenticated and authorized?
- Should sensitive operations be revalidated immediately before execution?
- How should the Gateway handle uncertain execution outcomes and prevent accidental duplicate operations?

### Audit and Reliability

- How can audit records become tamper-evident?
- What durability guarantees should be required before execution?
- How can request events be correlated across distributed Gateway instances?

## 4. Evaluation Directions

Future development should be supported by measurable security tests rather than feature count alone.

Potential evaluation scenarios include:

- Conflicting authorization rules across multiple roles.
- Attempts to request unregistered tools or unsupported operations.
- Attempts to reuse or substitute an approved request.
- Identity and permission revocation.
- Audit storage failures before and after execution.
- Malformed tool arguments and unexpected downstream responses.
- Concurrent requests and repeated execution attempts.

Useful evaluation criteria include authorization correctness, fail-closed behavior, audit completeness, execution consistency, and resistance to privilege escalation.

---

## Scope

These notes are research directions, not claims that the listed capabilities are implemented.

The current v0.3 prototype establishes the core authorization and request lifecycle. Further work should be guided by clear security requirements, relevant existing standards, and measurable evaluation results.
