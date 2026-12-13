# Target Architecture

This diagram represents the long-term architectural vision of Agent Access Control Lab. It explores how the prototype could evolve into an enterprise security mediation layer for AI agents accessing external tools and services.

This is a target design, not a description of the current implementation or a commitment to implement every component.

```mermaid
flowchart TB
    U["Human User"]
    A["AI Agent / Agent Harness"]

    U -->|"Requests an outcome"| A

    subgraph ENTRY["Integration Layer"]
        MCP["MCP Gateway Adapter"]
        HTTP["HTTP API Adapter"]
        NORMALIZE["Request Normalization"]
    end

    A --> MCP
    A --> HTTP
    MCP --> NORMALIZE
    HTTP --> NORMALIZE

    subgraph IDENTITY["Identity and Delegation"]
        AUTH["Authentication"]
        ID["Agent Identity Resolution"]
        USER["User Identity"]
        DELEGATION["Delegation Context"]
        AUTH --> ID
        USER --> DELEGATION
        ID --> DELEGATION
    end

    NORMALIZE --> AUTH

    subgraph SECURITY["Security Mediation Layer"]
        G["Authorization Gateway"]
        REG["Trusted Tool Registry"]
        PE["Policy Engine"]
        DEC{"Authorization Decision"}

        APPROVAL["Human Approval Workflow"]
        REVIEWER["Authenticated Reviewer"]
        DENY["Reject Request"]

        G --> REG
        REG -->|"Valid tool and operation"| PE
        PE --> DEC

        DEC -->|"Deny"| DENY
        DEC -->|"Require Approval"| APPROVAL
        DEC -->|"Allow"| EXEC["Controlled Execution"]

        APPROVAL --> REVIEWER
        REVIEWER -->|"Approved"| EXEC
        REVIEWER -->|"Rejected"| DENY
    end

    DELEGATION --> G

    subgraph EXECUTION["Execution and Integration"]
        EXEC --> ROUTER["Tool Execution Router"]
        ROUTER --> ADAPTERS["Tool-Specific Adapters"]
        BROKER["Credential Broker"]
        BROKER -.->|"Scoped credentials"| ADAPTERS

        ADAPTERS --> MCP_SERVERS["Enterprise MCP Servers"]
        ADAPTERS --> APIS["Enterprise APIs"]
        ADAPTERS --> INTERNAL["Internal Enterprise Services"]
    end

    MCP_SERVERS --> RESULTS["Execution Results"]
    APIS --> RESULTS
    INTERNAL --> RESULTS
    RESULTS --> ROUTER

    subgraph GOVERNANCE["Policy and Configuration Governance"]
        ADMIN["Authorized Administrators"]
        CONFIG["Policy and Registry Configuration"]
        VERSION["Versioning and Integrity Controls"]
        ADMIN --> CONFIG --> VERSION
    end

    VERSION --> REG
    VERSION --> PE

    subgraph AUDIT["Audit and Monitoring"]
        AUD["Centralized Audit System"]
        MON["Security Monitoring and Alerting"]
        AUD --> MON
    end

    G -.-> AUD
    DEC -.-> AUD
    APPROVAL -.-> AUD
    EXEC -.-> AUD
    ROUTER -.-> AUD
    RESULTS -.-> AUD
    DENY -.-> AUD
```

## Architectural responsibilities

- **Integration Layer:** Accepts MCP and HTTP requests and normalizes them into a common internal representation.
- **Identity and Delegation:** Establishes authenticated agent identity and determines the user authority delegated to an agent.
- **Tool Registry:** Maintains trusted tool definitions, supported operations, and integration metadata.
- **Policy Engine:** Makes deterministic authorization decisions using identity, delegated permissions, and request context.
- **Human Approval:** Supports authenticated reviewers and request-bound approval decisions.
- **Controlled Execution:** Routes approved operations to their corresponding external integrations.
- **Credential Broker:** Provides appropriately scoped credentials without exposing them to agents.
- **Governance:** Controls policy and registry changes through authorized administration and integrity protections.
- **Audit and Monitoring:** Collects lifecycle events and supports centralized monitoring and investigation.

## Long-term security principles

- Agents cannot define or expand their own permissions.
- Effective permissions must respect agent permissions, user delegation, and task scope.
- Every operation must pass through the security mediation layer.
- Approval must be tied to the original request and authenticated reviewer.
- Credentials must be scoped to the authorized operation.
- Policy and registry changes must be controlled and traceable.
- Authorization, approval, execution, and failures must be auditable.
- External execution failures and ambiguous outcomes must be handled without unsafe automatic retries.

## Scope boundary

This architecture includes capabilities beyond the current v0.3 prototype and proposed v0.4 direction. Authentication, delegated authorization, credential brokering, centralized audit, governance controls, and enterprise integrations are future architectural capabilities.

The target architecture may evolve as implementation and security research reveal new requirements.
