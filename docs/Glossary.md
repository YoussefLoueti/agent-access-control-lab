# Glossary

| Term                          | Meaning in this project                                                                                                  |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| Agent                         | An AI system that plans and requests tool operations; treated as untrusted                                               |
| Harness                       | The software around the model that plans tasks and calls tools                                                           |
| Principal                     | An entity that can be granted permissions (user or agent)                                                                |
| Role                          | A named category of permissions                                                                                          |
| Policy                        | A set of rules that determine authorization                                                                              |
| Rule                          | A statement of role, tool, operation and effect                                                                          |
| Decision                      | The authorization result: Allow, Deny or RequireApproval, with a reason                                                  |
| Default deny                  | Anything not explicitly allowed is denied                                                                                |
| Fail closed                   | On error or uncertainty, the outcome is Deny                                                                             |
| Deny overrides                | An explicit Deny beats any matching Allow                                                                                |
| Least privilege               | Granting only the narrowest permissions needed                                                                           |
| Delegation                    | A user granting an agent authority to act on the user's behalf                                                           |
| Credential broker             | A component that holds secrets so the agent never sees them                                                              |
| MCP                           | Model Context Protocol, a standard for connecting agents to tools                                                        |
| Effective authorization state | The current set of permissions that applies to a caller at decision time, kept separate from the identity representation |
| TOCTOU                        | Time-of-check/time-of-use: permissions change between the authorization check and execution                              |
| Policy snapshot               | An immutable version of a policy used for a set of decisions                                                             |
