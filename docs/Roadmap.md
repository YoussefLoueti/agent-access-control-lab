# Roadmap

## Versions

- [ ] **v0.1** Authorization engine: core types, exact-match rules, deny-overrides, default deny, unit tests
  - [x] Identity types (`Role`, `AgentId`, `AgentIdentity`)
  - [x] Authorization types (`ToolRequest`, `Decision`)
  - [x] Policy model (`Rule`, `Policy`, `Effect`)
  - [x] `PolicyEngine::evaluate` with tests
  - [x] Integration tests covering core policy scenarios (13 passing)
  - [ ] Demo runner in `main.rs`
- [ ] **v0.2** Audit log (JSONL), policy loading from file
- [ ] **v0.3** Mock tool registry and executor, approval flow
- [ ] **v0.4** MCP / HTTP gateway
- [ ] **v0.5** Authenticated identity, user and delegation model, real connectors

## Out of scope for v0.1

- Real authentication
- MCP and HTTP transport
- Approval flow
- Credential broker
- Persistent or tamper-proof audit storage
- Multi-tenant or distributed deployment

## Future directions

- Task-scoped, expiring permissions
- Immediate effect of revocation on delegated grants
- Argument-aware policies (environment, resource, limits)
- Tamper-evident audit log (hash-chained records)
- Rate limits and budgets per agent
- Approval requests showing exact operation and arguments
- Evaluation suite of attack scenarios with measurable results
- Permission versioning and revocation propagation (R-001)
