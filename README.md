# Agent Access Control Lab

> Exploring secure authorization and controlled tool execution for AI agents.

## Overview

AI agents are increasingly capable of interacting with external tools, APIs and enterprise systems.

However, tool availability should not automatically imply permission to execute an operation.

This project explores how an independent security layer can control AI agent access to enterprise tools through identity-aware authorization, least-privilege policies and auditable execution.

## Problem Statement

What happens when an increasingly capable AI agent can use almost any enterprise tool, but the enterprise cannot blindly trust the agent?
Details: [docs/Problem statement.md](docs/Problem%20statement.md)

## Proposed Approach

Develop a Rust-based security prototype that evaluates agent tool requests against deterministic authorization policies before execution.

The project will progressively explore:

- Agent and user identity representation
- Role-based access control
- Task-scoped permissions
- MCP request mediation
- Authorization decisions and auditability
- Security testing and evaluation

## Initial Architecture

```text
AI Agent → Access-Control Layer → Authorization Engine → MCP Server / Enterprise Tool
```

See [docs/architecture.md](docs/architecture.md) for the full request flow and components.

## Planned technology stack

- Rust
- Tokio
- Model Context Protocol (MCP)
- Official Rust MCP SDK (`rmcp`)
- Cargo and Rust testing tools

## Development Status

**Phase 1 — In progress**

Initial implementation of identity models, tool requests, authorization decisions and RBAC tests.
Current milestone: [docs/Demo.md](docs/Demo.md). Planned versions: [docs/Roadmap.md](docs/Roadmap.md).

## Documentation

| Document                                   | Description                                    |
| ------------------------------------------ | ---------------------------------------------- |
| [Architecture](docs/architecture.md)       | Components, request flow and design principles |
| [Data model](docs/Data%20model.md)         | Core types and their meaning                   |
| [Threat model](docs/Threat%20model.md)     | Trust boundaries and attack scenarios          |
| [Demo](docs/Demo.md)                       | First milestone and expected behavior          |
| [Roadmap](docs/Roadmap.md)                 | Planned versions and future directions         |
| [Decisions](docs/Decisions.md)             | Design decisions and their rationale           |
| [Research notes](docs/Research%20notes.md) | Related projects and comparisons               |
| [Glossary](docs/Glossary.md)               | Project terminology                            |
| [Future work](docs/future-work.md)         | Deferred features and research directions      |

## Project Scope

This is an independent learning and engineering research project. It is an evolving prototype, not a production-ready enterprise security product.

## Long-Term Direction

Investigate stronger identity models, delegated authorization, task-scoped permissions, secure execution and measurable security guarantees.
