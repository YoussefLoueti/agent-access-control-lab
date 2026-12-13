# Agent Access Control Lab

> A Rust-based security prototype exploring controlled tool access and authorization for AI agents.

**The agent requests. The security layer decides. The system records.**

## Overview

AI agents are becoming increasingly capable of interacting with external tools, APIs, and enterprise systems.

But access to a tool should not automatically mean permission to use it.

Agent Access Control Lab explores how an independent security layer can mediate these interactions through deterministic authorization, least-privilege policies, controlled execution, human approval, and audit logging.

**Core question:**

What happens when an increasingly capable AI agent can use almost any enterprise tool, but the enterprise cannot blindly trust the agent?

Read the [Problem Statement](docs/Problem%20statement.md).

## Current Implementation — v0.3

The project has evolved from a standalone policy engine into an integrated security gateway prototype.

The current implementation includes:

- Deterministic policy evaluation with default-deny and deny-overrides.
- External JSON policy configuration and validation.
- Local JSONL audit logging.
- A trusted tool registry for validating supported tools and operations.
- A mock tool executor.
- A request-bound human approval workflow.
- Gateway orchestration connecting validation, authorization, auditing, approval, and execution.

### Current Architecture

The Gateway coordinates the request lifecycle. Tool requests are validated, evaluated against policy, audited, and either denied, sent for human approval, or executed through the mock executor.

```mermaid
flowchart TB
    A["Agent / Trusted Caller"]
    A --> G["Security Gateway"]

    subgraph INIT["Trusted Application Configuration"]
        PC["JSON Policy Configuration"] --> PL["Policy Loader"]
        PL --> P["Loaded Policy"]
        R["Tool Registry"]
        AL["Audit Logger"]
    end

    P --> G
    R --> G
    AL --> G

    subgraph FLOW["Request Lifecycle"]
        G --> V{"Registry Validation"}
        V -->|"Rejected"| RA["Audit Registry Rejection"]
        RA --> REJ["Reject Request"]
        V -->|"Valid"| PE["Policy Engine"]

        PE --> D["Authorization Decision"]
        D --> DA["Audit Decision"]
        DA --> CHECK{"Audit Successful?"}

        CHECK -->|"No"| BLOCK["Stop — Fail Closed"]
        CHECK -->|"Yes: Deny"| DENY["Denied"]
        CHECK -->|"Yes: Allow"| EX["Mock Execution"]
        CHECK -->|"Yes: Approval Required"| AP["Human Review"]

        AP --> HA["Audit Human Review"]
        HA --> HC{"Audit Successful?"}
        HC -->|"No"| BLOCK
        HC -->|"Yes: Rejected"| DENY
        HC -->|"Yes: Approved"| EX

        EX --> RES["Execution Result"]
        RES --> EA["Audit Execution Outcome"]
    end

    RA --> AL
    DA --> AL
    HA --> AL
    EA --> AL

    DENY --> OUT["Gateway Response"]
    RES --> OUT
    AP --> OUT
```

### Implemented Security Behavior

- Unknown tools and unsupported operations are rejected.
- Authorization decisions are deterministic and independent of an LLM.
- Default-deny applies when no rule permits a request.
- Explicit deny rules override approval and allow decisions.
- Required audit writes must succeed before execution proceeds.
- Human approval is bound to the original request.
- Terminal approval and execution states cannot be reused.
- Execution outcomes and failures are recorded.

### Current Limitations

v0.3 is an integrated prototype, not a production-ready enterprise gateway.

- Tool execution is simulated; no real enterprise services are connected.
- MCP and HTTP transport integration are not implemented.
- Agent and reviewer identities are supplied by trusted application code, not authenticated by the prototype.
- Approval state and registry data are in memory.
- Audit storage is local and is not tamper-resistant or centrally managed.
- There is no persistent recovery or production-grade execution idempotency.

## Long-Term Architecture

The long-term direction is to evolve the prototype into a security mediation layer for AI agents accessing enterprise tools.

The target architecture explores authenticated identities, delegated authorization, MCP and HTTP integration, controlled execution, credential brokering, policy governance, and centralized audit.

### Target Architecture

```mermaid
flowchart TB
    U["Human User"] --> A["AI Agent / Harness"]

    subgraph ENTRY["Integration Layer"]
        MCP["MCP Adapter"]
        HTTP["HTTP Adapter"]
        N["Request Normalization"]
        MCP --> N
        HTTP --> N
    end

    A --> MCP
    A --> HTTP

    subgraph ID["Identity and Delegation"]
        AUTH["Authentication"]
        AGENT["Agent Identity"]
        USER["User Identity"]
        DELEGATION["Delegation Context"]

        AUTH --> AGENT
        USER --> DELEGATION
        AGENT --> DELEGATION
    end

    N --> AUTH

    subgraph SECURITY["Security Mediation"]
        G["Authorization Gateway"]
        REG["Tool Registry"]
        PE["Policy Engine"]
        D{"Authorization Decision"}
        AP["Human Approval"]
        EX["Controlled Execution"]
        DENY["Reject Request"]

        G --> REG --> PE --> D
        D -->|"Allow"| EX
        D -->|"Require Approval"| AP
        D -->|"Deny"| DENY
        AP -->|"Approved"| EX
        AP -->|"Rejected"| DENY
    end

    DELEGATION --> G

    subgraph EXECUTION["External Integrations"]
        ROUTER["Tool Execution Router"]
        BROKER["Credential Broker"]
        ADAPTER["Tool Adapters"]
        SERVICES["MCP Servers / APIs / Enterprise Services"]

        EX --> ROUTER
        BROKER -.-> ADAPTER
        ROUTER --> ADAPTER --> SERVICES
        SERVICES --> ROUTER
    end

    subgraph GOVERNANCE["Governance"]
        ADMIN["Authorized Administrators"]
        CONFIG["Policy and Registry Configuration"]
        ADMIN --> CONFIG
    end

    CONFIG --> REG
    CONFIG --> PE

    subgraph AUDIT["Audit and Monitoring"]
        LOG["Centralized Audit System"]
        MON["Security Monitoring"]
        LOG --> MON
    end

    G -.-> LOG
    AP -.-> LOG
    EX -.-> LOG
    DENY -.-> LOG
    ROUTER -.-> LOG
```

This is a long-term architectural direction, not a description of implemented features.

## Architecture Evolution

The detailed diagrams document the project's evolution and distinguish implemented components from proposed work.

| Diagram                                                     | Description                                      |
| ----------------------------------------------------------- | ------------------------------------------------ |
| [v0.1 — Historical](docs/diagrams/v0.1-current.md)          | Core identity and authorization engine           |
| [v0.2 — Historical](docs/diagrams/v0.2-current.md)          | Policy configuration and audit logging           |
| [v0.3 — Current](docs/diagrams/v0.3-current.md)             | Integrated Gateway, approval, and mock execution |
| [v0.4 — Proposed](docs/diagrams/v0.4-proposed.md)           | MCP and HTTP transport integration               |
| [Target Architecture](docs/diagrams/target-architecture.md) | Long-term enterprise security architecture       |

## Technology Stack

**Currently implemented**

- Rust
- Cargo
- Serde
- Serde JSON
- UUID

**Planned integration technologies**

- Tokio
- Model Context Protocol (MCP)
- Rust MCP SDK (`rmcp`)
- HTTP transport

## Development Roadmap

| Milestone | Focus                                                              | Status      |
| --------- | ------------------------------------------------------------------ | ----------- |
| v0.1      | Identity and deterministic authorization                           | Completed   |
| v0.2      | JSON policy loading and local audit logging                        | Completed   |
| v0.3      | Tool registry, mock execution, approval, and Gateway orchestration | Implemented |
| v0.4      | MCP and HTTP transport integration                                 | Proposed    |
| v0.5      | Authenticated identity, delegation, and real connectors            | Planned     |

See the [Roadmap](docs/Roadmap.md) for details.

## Documentation

| Document                                         | Description                                   |
| ------------------------------------------------ | --------------------------------------------- |
| [Architecture](docs/architecture.md)             | System components and request lifecycle       |
| [Data Model](docs/Data%20model.md)               | Core types and their responsibilities         |
| [Threat Model](docs/Threat%20model.md)           | Trust boundaries, threats, and mitigations    |
| [Demo](docs/Demo.md)                             | Demonstration scenarios and expected behavior |
| [Design Decisions](docs/Decisions.md)            | Architectural choices and rationale           |
| [Research Notes](docs/Research%20notes.md)       | Related technologies and research directions  |
| [Glossary](docs/Glossary.md)                     | Project terminology                           |
| [Future Work](docs/future-work.md)               | Deferred capabilities and research directions |
| [Problem Statement](docs/Problem%20statement.md) | Problem definition and project objectives     |

## Project Scope

Agent Access Control Lab is an independent engineering and security research prototype.

It is not a production-ready enterprise security product. Its purpose is to explore how deterministic authorization, controlled tool access, human oversight, and auditability can establish a security boundary around AI agents.

The architecture and implementation will evolve as the project progresses.
