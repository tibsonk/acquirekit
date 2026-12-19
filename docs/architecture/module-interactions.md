# Module Interactions

This diagram shows the inputs and outputs of each AcquireKit module, illustrating how data flows between modules via typed Pydantic schemas.

```mermaid
flowchart TD
    %% External Inputs
    subgraph External Inputs
        AcctID[account_id]
        RoleARN[role_arn]
        ExtID[external_id]
        SecBaseline[SecurityBaseline]
        ParentInv[Parent Inventory]
        ConfigSignals[AWS Config signals]
    end

    %% Module 1: Discovery
    subgraph "Module 1: Discovery"
        direction LR
        D_IN[/"Inputs:\naccount_id\nrole_arn\nexternal_id"/]
        D_PROC[[Discovery Engine]]
        D_OUT[/"Outputs:\nEnvironmentInventory\n(JSON + MD)"/]
        D_IN --> D_PROC --> D_OUT
    end

    %% Module 2: Security
    subgraph "Module 2: Security"
        direction LR
        S_IN[/"Inputs:\nEnvironmentInventory\nSecurityBaseline"/]
        S_PROC[[Security Assessment]]
        S_OUT[/"Outputs:\nSecurityScorecard\n(JSON + MD)"/]
        S_IN --> S_PROC --> S_OUT
    end

    %% Module 3: Conflicts
    subgraph "Module 3: Conflicts"
        direction LR
        C_IN[/"Inputs:\nAcquired Inventory\nParent Inventory"/]
        C_PROC[[Conflict Detection]]
        C_OUT[/"Outputs:\nConflictReport\n(JSON + MD)"/]
        C_IN --> C_PROC --> C_OUT
    end

    %% Module 4: Merge Plan
    subgraph "Module 4: Merge Plan"
        direction LR
        M_IN[/"Inputs:\nInventory\nScorecard\nConflictReport"/]
        M_PROC[[Merge Plan Generation]]
        M_OUT[/"Outputs:\nMergePlan\n(JSON + MD + Mermaid + DOT)"/]
        M_IN --> M_PROC --> M_OUT
    end

    LZ_OUT[/"Landing-zone check (optional)\nLandingZoneReport"/]
    LZ_OUT --> M_IN

    %% Module 5: Tracker
    subgraph "Module 5: Tracker"
        direction LR
        T_IN[/"Inputs:\nMergePlan\nAWS Config signals"/]
        T_PROC[[Integration Tracker]]
        T_OUT[/"Outputs:\nTrackerStatus\n(JSON + MD)"/]
        T_IN --> T_PROC --> T_OUT
    end

    %% Connections: External Inputs to Module 1
    AcctID --> D_IN
    RoleARN --> D_IN
    ExtID --> D_IN

    %% Connections: Module 1 outputs flow to Modules 2, 3, 4
    D_OUT --> S_IN
    D_OUT --> C_IN
    D_OUT --> M_IN

    %% Connections: External baselines to Modules 2 and 3
    SecBaseline --> S_IN
    ParentInv --> C_IN

    %% Connections: Module 2 and 3 outputs to Module 4
    S_OUT --> M_IN
    C_OUT --> M_IN

    %% Connections: Module 4 output to Module 5
    M_OUT --> T_IN
    ConfigSignals --> T_IN
```

## Module Summary

| Module | Inputs | Outputs |
|--------|--------|---------|
| 1. Discovery | `account_id`, `role_arn`, `external_id` | EnvironmentInventory (JSON + MD) |
| 2. Security | EnvironmentInventory, SecurityBaseline | SecurityScorecard (JSON + MD) |
| 3. Conflicts | Acquired Inventory, Parent Inventory | ConflictReport (JSON + MD) |
| 4. Merge Plan | Inventory, Scorecard, ConflictReport | MergePlan (JSON + MD + Mermaid + DOT) |
| 5. Tracker | MergePlan, AWS Config signals | TrackerStatus (JSON + MD) |

## Key Design Principles

- **Schema-driven boundaries**: Modules communicate exclusively through typed Pydantic models defined in `acquirekit/outputs/schemas/`. No module imports another directly.
- **Dual-format outputs**: Every module produces both machine-readable JSON (for downstream modules) and human-readable Markdown (for reports and demos).
- **Read-only data flow**: All inputs come from read-only AWS API calls or previously generated module outputs. No module ever writes back to AWS accounts.
