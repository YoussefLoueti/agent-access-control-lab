# Agent Access Control Lab

> Exploring secure authorization and controlled tool execution for AI agents.

## Overview

AI agents are increasingly capable of interacting with external tools, APIs, and enterprise systems.

However, tool availability should not automatically imply permission to execute an operation.

This project explores how an independent security layer can control AI agent access to enterprise tools through identity-aware authorization, least-privilege policies, deterministic decisions, and auditable authorization records.

## Problem Statement

What happens when an increasingly capable AI agent can use almost any enterprise tool, but the enterprise cannot blindly trust the agent?

Details: [Problem Statement](docs/Problem%20statement.md)

## Proposed Approach

Develop a Rust-based security prototype that evaluates agent tool requests against deterministic authorization policies before execution.

The project progressively explores:

- Agent and user identity representation
- Role-based access control
- Task-scoped permissions
- Configurable authorization policies
- MCP request mediation
- Authorization decisions and auditability
- Controlled tool execution
- Security testing and evaluation

## Architecture

The core principle:

**The agent requests. The security layer decides. The system records.**

### Current Implementation — v0.3

```mermaid
flowchart TB
    A["Simulated Agent"] --> B["ToolRequest"]
    I["AgentIdentity"] --> B

    F["policy.json"] --> L["PolicyLoader"]
    L --> LP["LoadedPolicy"]

    B --> E["PolicyEngine"]
    LP --> E

    E --> D["Authorization Decision"]

    D --> R["AuditRecord"]
    B --> R

    R --> AL["AuditLogger"]
    AL --> J["Local JSONL Audit File"]

    D --> OUT["Allow / Deny / RequireApproval"]
```

The diagram represents the current components and their relationships. They are not yet orchestrated through a complete gateway or connected to actual enterprise tools.

### Implemented capabilities

**Core authorization (v0.1)**

- Identity and authorization types.
- Policy and rule models.
- Deterministic policy evaluation.
- Exact-match authorization.
- Default-deny behavior.
- Explicit deny-overrides precedence.
- Integration tests covering core authorization scenarios.

**Policy configuration (v0.2)**

- External JSON policy configuration.
- Schema version validation.
- Policy metadata and revision.
- Policy loading and validation.
- Duplicate rule ID detection.
- Rejection of malformed and unsupported configurations.

**Audit logging (v0.2)**

- Audit record creation from requests and authorization decisions.
- Agent identity snapshots.
- Reuse of the original request timestamp.
- Local JSONL audit file writing.
- Appending multiple records without overwriting previous entries.

**Tool registry and mock execution (v0.3 — component level)**

- In-memory registry of tools and supported operations.
- Validation of registered tools and operations.
- Mock execution of supported operations.
- Structured execution results.
- Argument validation for the initial mock operation.
- Component-level tests.

### Current limitations

The current implementation evaluates authorization requests and records decisions, but it is not yet a complete security gateway.

It does not yet provide:

- Gateway orchestration connecting the components.
- Real tool execution and MCP server communication.
- Human approval workflow.
- End-to-end execution flow.
- Centralized or tamper-resistant audit storage.
- Live policy reload or atomic policy activation.

### Architecture Documentation

Explore the architecture at different stages:

- [Current Architecture — v0.2](docs/diagrams/v0.2-current.md)
- [v0.3 Architecture](docs/diagrams/v0.3-next.md)
- [Target Architecture](docs/diagrams/target-architecture.md)
- [Detailed Architecture](docs/architecture.md)

## Technology Stack

**Currently implemented**

- Rust
- Cargo
- Serde
- Serde JSON

**Planned for future integration**

- Tokio
- Model Context Protocol (MCP)
- Official Rust MCP SDK (`rmcp`)
- HTTP transport

## Development Status

**Current milestone: v0.3 — Mock Tool Registry and Controlled Execution**

The v0.3 registry and mock executor components are implemented and tested
individually. Component orchestration, registry-rejection audit integration,
and human approval remain in progress.

Real MCP/API integrations are planned for a later milestone.

- [Demo Scenario](docs/Demo.md)
- [Development Roadmap](docs/Roadmap.md)

## Documentation

| Document                                   | Description                                                     |
| ------------------------------------------ | --------------------------------------------------------------- |
| [Architecture](docs/architecture.md)       | Components, request flow, and design principles                 |
| [Architecture Diagrams](docs/diagrams/)    | Current implementation, next milestone, and target architecture |
| [Data Model](docs/Data%20model.md)         | Core types and their meaning                                    |
| [Threat Model](docs/Threat%20model.md)     | Trust boundaries and attack scenarios                           |
| [Demo](docs/Demo.md)                       | Demonstration scenarios and expected behavior                   |
| [Roadmap](docs/Roadmap.md)                 | Milestones and future directions                                |
| [Decisions](docs/Decisions.md)             | Design decisions and their rationale                            |
| [Research Notes](docs/Research%20notes.md) | Related projects and comparisons                                |
| [Glossary](docs/Glossary.md)               | Project terminology                                             |
| [Future Work](docs/future-work.md)         | Deferred features and research directions                       |

## Project Scope

This is an independent learning and engineering research project. It is an evolving security prototype, not a production-ready enterprise security product.

Its purpose is to explore how deterministic authorization, controlled tool access, and auditability can form a security boundary around AI agents.

## Long-Term Direction

Investigate stronger identity models, delegated authorization, task-scoped permissions, secure execution, policy governance, and measurable security guarantees.
