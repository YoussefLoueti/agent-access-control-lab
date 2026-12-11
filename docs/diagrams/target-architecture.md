# Target Architecture

This diagram represents the long-term vision of Agent Access Control Lab.

```mermaid
flowchart TB
    U["Human User"]
    A["AI Agent / Harness"]
    G["Agent Access Control Gateway"]

    U -->|"Requests an outcome"| A
    A -->|"Untrusted tool request"| G

    subgraph Security["Security Mediation Layer"]
        ID["Identity Resolution"]
        PE["Policy Engine"]
        D{"Authorization Decision"}

        AP["Human Approval Workflow"]
        EX["Controlled Tool Execution"]
        DENY["Block Request"]

        AUD["Audit System"]
        CB["Credential Broker"]

        G --> ID
        ID --> PE
        PE --> D

        D -->|"Allow"| EX
        D -->|"Deny"| DENY
        D -->|"Require Approval"| AP

        AP -->|"Approved"| EX
        AP -->|"Rejected"| DENY

        EX --> AUD
        DENY --> AUD
        AP --> AUD

        CB -.-> EX
    end

    EX --> TR["Tool Registry"]

    TR --> MCP["Enterprise MCP Servers"]
    TR --> API["Enterprise APIs"]
```

## Main Components

- **Identity Resolution:** Establishes the trusted identity associated with a request.
- **Policy Engine:** Evaluates tool and operation permissions.
- **Approval Workflow:** Handles operations requiring human authorization.
- **Controlled Tool Execution:** Forwards authorized operations.
- **Tool Registry:** Manages available enterprise tools.
- **Credential Broker:** Manages access credentials.
- **Audit System:** Records authorization decisions and execution outcomes.

This is the target architecture, not the current implementation.
