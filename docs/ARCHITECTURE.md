# Architecture

## High-Level Overview

AcquireKit is an AI-powered M&A cloud integration assessment tool built on AWS. It performs read-only scans of acquired AWS environments and produces integration planning deliverables.

The agent runs on Amazon Bedrock AgentCore Runtime and calls six Lambda tools through an AgentCore Gateway. See [AgentCore design](architecture/agentcore.md).

![Overall system](images/acquirekit-overall.svg)

![High-level architecture](images/high-level-architecture.svg)

> Source: [`architecture/sources/high_level_architecture.py`](architecture/sources/high_level_architecture.py)

## Cross-Account Access Pattern

1. Customer deploys `AcquireKitReadOnlyRole` via CloudFormation in their acquired account
2. The parent-account `AcquireKitDiscoveryRole`, `AcquireKitTrackerRole` and `AcquireKitLandingZoneRole` (the Lambda execution roles of those three tools) assume that role with ExternalId, and so can any operator role listed in the role's `TrustedRoleArns`. The agent itself cannot. For an acquired Organization, `discover-org --org-account` first assumes the role in the Organization's management account to list the members (two hops).

The [mapping and runbook](architecture/runbook.md) turn those findings into a per-account mapping to the management account and an ordered migration runbook. They run offline and never run a command.

The optional [landing-zone check](architecture/landing-zone.md) reads the parent Organization and Control Tower and the acquired account, and feeds the merge plan. The deployed agent runs it as the `landing-zone` Gateway tool.
3. STS sessions limited to 1 hour; refreshed as needed
4. All API calls are read-only — explicit Deny on mutating actions

![IAM Trust Model](images/iam-trust-model.svg)

> Source: [`architecture/sources/iam_trust_model.py`](architecture/sources/iam_trust_model.py)

### Trust Chain

1. **Customer deploys** the CloudFormation template → creates `AcquireKitReadOnlyRole`
2. **Lambda** is trusted by `AcquireKitDiscoveryRole`, `AcquireKitTrackerRole` and `AcquireKitLandingZoneRole` via service principal
3. These roles call `sts:AssumeRole` with the required ExternalId, read from Secrets Manager by account alias. The AgentCore Runtime and Gateway roles have no `sts:AssumeRole`
4. **ReadOnlyRole** grants access via SecurityAudit + ViewOnlyAccess policies
5. **Explicit Deny** inline policy blocks all create/update/delete/put operations

## Data Flow

Data moves through the pipeline in a strict sequence. Each module consumes typed Pydantic schemas produced by upstream modules — no module imports another directly.

![Data Flow](images/data-flow.svg)

> Source: [`architecture/sources/data_flow.py`](architecture/sources/data_flow.py)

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

![AWS Services Map](images/aws-services-map.svg)

> Source: [`architecture/sources/aws_services_map.py`](architecture/sources/aws_services_map.py)

## Design Principles

- **Schema-driven boundaries** — Modules communicate exclusively through typed Pydantic models in `acquirekit/outputs/schemas/`. No module imports another directly.
- **Dual-format outputs** — Every module produces both machine-readable JSON and human-readable Markdown.
- **Read-only guarantee** — All inputs come from read-only AWS API calls. Explicit Deny policies prevent any mutation.
- **Defensive scanning** — Per-resource errors are logged and skipped. A single resource failure never aborts the full assessment.
- **Graceful degradation** — If Bedrock or live services are unavailable, the tool continues with offline analysis and produces partial results.

## Editing Diagrams

Architecture diagrams use official AWS Architecture Icons only, from source, rendered with `make diagrams`. Sources are Python files in `docs/architecture/sources/`; PNGs and SVGs are written to `docs/images/`. See [architecture/README.md](architecture/README.md).

## Detailed Diagram Files

- [Data Flow](architecture/data-flow.md) — detailed pipeline with all module connections
- [IAM Trust Model](architecture/iam-trust-model.md) — cross-account trust chain and policy details
- [Module Interactions](architecture/module-interactions.md) — inputs/outputs per module with schema types

- [Overall system](images/acquirekit-overall.svg) and [Module 1 discovery](images/module-1-discovery.svg) — larger diagrams
