# Architecture

## High-Level Overview

AcquireKit is an AI-powered M&A cloud integration assessment tool built on AWS. It performs read-only scans of acquired AWS environments and produces integration planning deliverables.

High-level architecture diagram sources: [PlantUML](images/high-level-architecture.puml), [draw.io](images/high-level-architecture.drawio).

> [Edit this diagram](images/high-level-architecture.drawio) — open in [draw.io](https://app.diagrams.net)

## Cross-Account Access Pattern

1. Customer deploys `AcquireKitReadOnlyRole` via CloudFormation in their acquired account
2. Parent-account agent execution role assumes that role with ExternalId
3. STS sessions limited to 1 hour; refreshed as needed
4. All API calls are read-only — explicit Deny on mutating actions

![IAM Trust Model](images/iam-trust-model.png)

> [Edit this diagram](images/iam-trust-model.drawio) — open in [draw.io](https://app.diagrams.net)

### Trust Chain

1. **Customer deploys** the CloudFormation template → creates `AcquireKitReadOnlyRole`
2. **Bedrock** is trusted by `AgentExecutionRole` via service principal
3. **AgentExecutionRole** calls `sts:AssumeRole` with required ExternalId
4. **ReadOnlyRole** grants access via SecurityAudit + ViewOnlyAccess policies
5. **Explicit Deny** inline policy blocks all create/update/delete/put operations

## Data Flow

Data moves through the pipeline in a strict sequence. Each module consumes typed Pydantic schemas produced by upstream modules — no module imports another directly.

![Data Flow](images/data-flow.png)

> [Edit this diagram](images/data-flow.drawio) — open in [draw.io](https://app.diagrams.net)

### Pipeline Sequence

1. **Module 1 (Discovery)** — Scans acquired account → `EnvironmentInventory`
2. **Module 2 (Security)** — Compares against parent baseline → `SecurityScorecard`
3. **Module 3 (Conflicts)** — Detects integration conflicts → `ConflictReport`
4. **Module 4 (Merge Plan)** — Claude synthesizes all findings → `MergePlan`
5. **Module 5 (Tracker)** — Monitors remediation via AWS Config → `TrackerStatus`

## Module Inputs and Outputs

| Module | Inputs | Outputs |
|--------|--------|---------|
| 1. Discovery | `account_id`, `role_arn`, `external_id` | EnvironmentInventory (JSON + MD) |
| 2. Security | EnvironmentInventory, SecurityBaseline | SecurityScorecard (JSON + MD) |
| 3. Conflicts | Acquired Inventory, Parent Inventory | ConflictReport (JSON + MD) |
| 4. Merge Plan | Inventory, Scorecard, ConflictReport | MergePlan (JSON + MD + Mermaid + DOT) |
| 5. Tracker | MergePlan, AWS Config signals | TrackerStatus (JSON + MD) |

## AWS Services Used

![AWS Services Map](images/aws-services-map.png)

> [Edit this diagram](images/aws-services-map.drawio) — open in [draw.io](https://app.diagrams.net)

## Design Principles

- **Schema-driven boundaries** — Modules communicate exclusively through typed Pydantic models in `src/outputs/schemas/`. No module imports another directly.
- **Dual-format outputs** — Every module produces both machine-readable JSON and human-readable Markdown.
- **Read-only guarantee** — All inputs come from read-only AWS API calls. Explicit Deny policies prevent any mutation.
- **Defensive scanning** — Per-resource errors are logged and skipped. A single resource failure never aborts the full assessment.
- **Graceful degradation** — If Bedrock or live services are unavailable, the tool continues with offline analysis and produces partial results.

## Editing Diagrams

The architecture diagrams are maintained as `.drawio` files in `docs/images/`. To edit:

1. Open the `.drawio` file at [app.diagrams.net](https://app.diagrams.net) or in the draw.io desktop app
2. The AWS Architecture Icons library is pre-loaded (search "AWS" in the shapes panel)
3. After editing, export as PNG (File → Export as → PNG, 2x scale) and save alongside the `.drawio` file
4. Commit both the `.drawio` source and the `.png` export

## Detailed Diagram Files

- [Data Flow](architecture/data-flow.md) — detailed pipeline with all module connections
- [IAM Trust Model](architecture/iam-trust-model.md) — cross-account trust chain and policy details
- [Module Interactions](architecture/module-interactions.md) — inputs/outputs per module with schema types
