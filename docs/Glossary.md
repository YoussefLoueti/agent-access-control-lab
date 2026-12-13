# Glossary

| Term                     | Meaning in this project                                                                                                       |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| Agent                    | An AI system that plans and requests tool operations; treated as an untrusted requester.                                      |
| Gateway                  | The central component that coordinates request validation, authorization, auditing, approval, and execution.                  |
| Agent identity           | The identity and roles supplied to the Gateway by trusted application code. It is not proof of authentication.                |
| Role                     | A named category used by policy rules to determine which operations are permitted.                                            |
| Tool                     | An external capability or service that an agent can request access to.                                                        |
| Operation                | An action supported by a registered tool, such as `database.read`.                                                            |
| Tool registry            | The trusted in-memory catalog of registered tools and their supported operations.                                             |
| Policy                   | A set of rules that determines whether a request is allowed, denied, or requires approval.                                    |
| Rule                     | A policy entry matching a role, tool, and operation to an authorization effect.                                               |
| Authorization decision   | The result of policy evaluation: `Allow`, `Deny`, or `RequireApproval`.                                                       |
| Default deny             | A request is denied when no policy rule matches.                                                                              |
| Deny overrides           | A matching `Deny` takes precedence over `RequireApproval` and `Allow`, regardless of the caller's matching roles.             |
| Least privilege          | Granting only the permissions necessary for an agent's intended work.                                                         |
| Human approval           | A review step required before a request with `RequireApproval` can execute.                                                   |
| Reviewer                 | The human identity associated with an approval decision. Reviewer authentication is not implemented in the current prototype. |
| Request ID               | A unique identifier used to associate a request with its approval lifecycle and audit records.                                |
| Audit record             | A structured record of an event in the request lifecycle, such as an authorization decision, review, or execution outcome.    |
| JSONL                    | JSON Lines: a format that stores one JSON record per line. Used by the local audit logger.                                    |
| Mock executor            | A component that simulates tool execution without contacting a real external service.                                         |
| MCP                      | Model Context Protocol, a protocol for connecting AI applications to external tools and context providers.                    |
| Trusted application code | The application boundary responsible for supplying trusted identities and managing components such as the tool registry.      |
| Fail closed              | Preventing an operation from proceeding when a required security check cannot be completed safely.                            |
| Delegation               | A user granting an agent authority to act on their behalf. This is a future capability in this project.                       |
| Credential broker        | A component that manages access to secrets without exposing them directly to agents.                                          |
| TOCTOU                   | Time-of-check/time-of-use: a condition where relevant state changes between an authorization check and execution.             |
| Policy snapshot          | A specific policy version used for authorization decisions.                                                                   |
