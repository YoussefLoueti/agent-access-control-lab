# Agent Access Control Lab

> Exploring secure authorization and controlled tool execution for AI agents.

## Overview

AI agents are increasingly capable of interacting with external tools, APIs and enterprise systems.

However, tool availability should not automatically imply permission to execute an operation.

This project explores how an independent security layer can control AI agent access to enterprise tools through identity-aware authorization, least-privilege policies and auditable authorization decisions.

## Problem Statement

What happens when an increasingly capable AI agent can use almost any enterprise tool, but the enterprise cannot blindly trust the agent?

Details: [Problem Statement](docs/Problem%20statement.md)

## Proposed Approach

Develop a Rust-based security prototype that evaluates agent tool requests against deterministic authorization policies before execution.

The project progressively explores:

- Agent and user identity representation
- Role-based access control
- Task-scoped permissions
- MCP request mediation
- Authorization decisions and auditability
- Controlled tool execution
- Security testing and evaluation

## Architecture

The core principle:

**The agent requests. The security layer decides. The system records.**

### Current Architecture — v0.1

```mermaid
flowchart LR
    A["Simulated Agent"] --> B["ToolRequest"]
    I["AgentIdentity"] --> E["PolicyEngine"]
    B --> E
    P["Policy + Rules"] --> E

    E --> D{"Authorization Decision"}

    D -->|"Allow"| AL["ALLOW"]
    D -->|"Deny"| DN["DENY"]
    D -->|"Approval Required"| AP["REQUIRE APPROVAL"]
```

The current implementation provides:

- Core identity and authorization types
- Policy and rule models
- Deterministic policy evaluation
- Default-deny behavior
- Explicit deny-overrides precedence
- Integration tests for authorization scenarios

The current version evaluates authorization requests and returns decisions. It does not yet execute tools, communicate with MCP servers, authenticate agents or persist audit records.

### Architecture Documentation

Explore the architecture at different stages:

- [Current Architecture — v0.1](docs/diagrams/v0.1-current.md)
- [Next Milestone — v0.2](docs/diagrams/v0.2-next.md)
- [Target Architecture](docs/diagrams/target-architecture.md)
- [Detailed Architecture](docs/architecture.md)

## Planned Technology Stack

- Rust
- Tokio
- Model Context Protocol (MCP)
- Official Rust MCP SDK (`rmcp`)
- Cargo and Rust testing tools

## Development Status

**Phase 1 — In progress**

The initial authorization engine is implemented, including identity models, tool requests, authorization decisions, policy evaluation and integration tests.

Current milestone: [Demo Scenario](docs/Demo.md).

Planned versions: [Roadmap](docs/Roadmap.md).

## Documentation

| Document                                   | Description                                                    |
| ------------------------------------------ | -------------------------------------------------------------- |
| [Architecture](docs/architecture.md)       | Components, request flow and design principles                 |
| [Architecture Diagrams](docs/diagrams/)    | Current implementation, next milestone and target architecture |
| [Data Model](docs/Data%20model.md)         | Core types and their meaning                                   |
| [Threat Model](docs/Threat%20model.md)     | Trust boundaries and attack scenarios                          |
| [Demo](docs/Demo.md)                       | First milestone and expected behavior                          |
| [Roadmap](docs/Roadmap.md)                 | Planned versions and future directions                         |
| [Decisions](docs/Decisions.md)             | Design decisions and their rationale                           |
| [Research Notes](docs/Research%20notes.md) | Related projects and comparisons                               |
| [Glossary](docs/Glossary.md)               | Project terminology                                            |
| [Future Work](docs/future-work.md)         | Deferred features and research directions                      |

## Project Scope

This is an independent learning and engineering research project. It is an evolving prototype, not a production-ready enterprise security product.

## Long-Term Direction

Investigate stronger identity models, delegated authorization, task-scoped permissions, secure execution and measurable security guarantees.
