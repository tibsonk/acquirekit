# Design Document: Documentation and Packaging

## Overview

This design covers Phase 3 deliverables for AcquireKit: professional documentation, pip-installable packaging with console_scripts entry points, GitHub Actions CI, and example output generation. The goal is to make AcquireKit ready for operator reuse, GitHub open-source publication.

All 5 modules are already fully implemented with 612 passing tests. This spec adds no new business logic — it wraps the existing codebase in professional documentation, proper Python packaging, and automated CI.

### Design Decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Build backend | Keep setuptools | Already configured, widely understood, no reason to migrate |
| Entry point naming | `acquirekit-{verb}` | Consistent namespace, discoverable via tab-completion |
| Entry point wiring | Thin wrappers calling existing functions | Minimal code change; existing `cli_main()`/`main()` already handle argparse |
| CI platform | GitHub Actions | Target is GitHub publication; native integration |
| Diagram format | Mermaid | GitHub renders natively in Markdown; no build step |
| Example outputs | Generated from test fixtures | Realistic data already exists; avoids inventing synthetic data from scratch |
| Changelog format | Keep a Changelog | Industry standard; clear structure |

## Architecture

The documentation and packaging layer sits atop the existing AcquireKit codebase without modifying module internals.

```mermaid
graph TD
    subgraph "New: Packaging Layer"
        PP[pyproject.toml updates]
        CS[console_scripts entry points]
    end

    subgraph "New: CI Layer"
        GH[.github/workflows/ci.yml]
    end

    subgraph "New: Documentation Layer"
        README[README.md]
        SETUP[docs/SETUP.md enhanced]
        CG[docs/CUSTOMER_GUIDE.md enhanced]
        SAP[docs/OPERATOR_PLAYBOOK.md]
        CONTRIB[CONTRIBUTING.md]
        CHANGELOG[CHANGELOG.md]
        LICENSE[LICENSE]
        ARCH[docs/architecture/*.md diagrams]
        EXAMPLES[docs/examples/ sample outputs]
    end

    subgraph "Existing: Source"
        D[discovery.py - cli_main]
        S[security.py - main]
        C[conflicts.py - main]
        M[merge_plan.py - cli_main]
        T[tracker.py - cli_main]
    end

    CS --> D
    CS --> S
    CS --> C
    CS --> M
    CS --> T
    GH --> PP
```

## Components and Interfaces

### Component 1: pyproject.toml Enhancements

The existing `pyproject.toml` needs three additions:

**1a. Project metadata completion:**

```toml
[project]
name = "acquirekit"
version = "0.1.0"
description = "AI-powered AWS M&A cloud environment integration tool"
requires-python = ">=3.11"
authors = [{ name = "AcquireKit Team" }]
readme = "README.md"
license = "Apache-2.0"
dependencies = [
    "boto3>=1.34.0",
    "botocore>=1.34.0",
    "pydantic>=2.0",
    "rich>=13.0",
    "jinja2>=3.1",
    "networkx>=3.0",
]

[project.urls]
Homepage = "https://github.com/<OWNER>/acquirekit"
Repository = "https://github.com/<OWNER>/acquirekit"
Documentation = "https://github.com/<OWNER>/acquirekit/tree/main/docs"
```

**1b. Optional dev dependencies:**

```toml
[project.optional-dependencies]
dev = [
    "pytest>=7.0",
    "moto>=5.0",
    "hypothesis>=6.0",
    "ruff>=0.4.0",
    "mypy>=1.8.0",
]
```

**1c. Console script entry points:**

```toml
[project.scripts]
acquirekit-discover = "acquirekit.agent.tools.discovery:cli_main"
acquirekit-assess = "acquirekit.agent.tools.security:main"
acquirekit-conflicts = "acquirekit.agent.tools.conflicts:main"
acquirekit-plan = "acquirekit.agent.tools.merge_plan:cli_main"
acquirekit-track = "acquirekit.agent.tools.tracker:cli_main"
```

**Entry point wiring details:**

Each module already exposes a CLI function. The console_scripts mapping is:

| Command | Module | Function | Return Type | Notes |
|---------|--------|----------|-------------|-------|
| `acquirekit-discover` | `discovery.py` | `cli_main(argv=None) -> int` | int exit code | Raises SystemExit on error |
| `acquirekit-assess` | `security.py` | `main() -> None` | None (calls sys.exit) | Needs wrapper to return int |
| `acquirekit-conflicts` | `conflicts.py` | `main(argv=None) -> int` | int exit code | Clean |
| `acquirekit-plan` | `merge_plan.py` | `cli_main() -> None` | None (calls sys.exit) | Needs wrapper to return int |
| `acquirekit-track` | `tracker.py` | `cli_main() -> None` | None (calls sys.exit) | Needs wrapper to return int |

**Issue:** `security.py:main()`, `merge_plan.py:cli_main()`, and `tracker.py:cli_main()` call `sys.exit()` internally rather than returning an int. For console_scripts, `sys.exit()` works fine — setuptools wraps the function and handles `SystemExit`. No modification needed; setuptools console_scripts support functions that call `sys.exit()`.

### Component 2: GitHub Actions CI Pipeline

**File:** `.github/workflows/ci.yml`

```yaml
name: CI

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

jobs:
  lint-and-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
          cache: "pip"

      - name: Install dependencies
        run: pip install .[dev]

      - name: Lint (ruff)
        run: ruff check acquirekit tests

      - name: Type check (mypy)
        run: mypy acquirekit

      - name: Test (pytest)
        run: pytest tests/ -v --tb=short
```

**Design choices:**
- Single job with sequential steps (lint gates test execution via step ordering)
- `pip install .[dev]` leverages the new optional-dependencies group
- `cache: "pip"` in setup-python handles pip caching natively (Requirement 9.5)
- Triggers on both PR and push to main (ensures main branch is always green)
- Python 3.11 only (matching project requirement; no matrix needed for v0.1.0)

### Component 3: Documentation File Map

All new/modified documentation files and their locations:

| File | Location | New/Modified | Purpose |
|------|----------|--------------|---------|
| `README.md` | Root | New (replace minimal existing) | Project landing page |
| `CONTRIBUTING.md` | Root | New | Contributor guidelines |
| `CHANGELOG.md` | Root | New | Release history |
| `LICENSE` | Root | New | Apache 2.0 full text |
| `docs/SETUP.md` | docs/ | Modified (enhanced) | Installation and troubleshooting |
| `docs/CUSTOMER_GUIDE.md` | docs/ | Modified (enhanced) | Customer-facing onboarding |
| `docs/OPERATOR_PLAYBOOK.md` | docs/ | New | operator engagement guide |
| `docs/architecture/data-flow.md` | docs/architecture/ | New | Mermaid data flow diagram |
| `docs/architecture/iam-trust-model.md` | docs/architecture/ | New | Mermaid IAM diagram |
| `docs/architecture/module-interactions.md` | docs/architecture/ | New | Mermaid module I/O diagram |
| `docs/ARCHITECTURE.md` | docs/ | Modified | Add links to diagram files |
| `docs/examples/inventory-sample.json` | docs/examples/ | New | Sample Module 1 JSON |
| `docs/examples/inventory-sample.md` | docs/examples/ | New | Sample Module 1 Markdown |
| `docs/examples/scorecard-sample.json` | docs/examples/ | New | Sample Module 2 JSON |
| `docs/examples/scorecard-sample.md` | docs/examples/ | New | Sample Module 2 Markdown |
| `docs/examples/conflicts-sample.json` | docs/examples/ | New | Sample Module 3 JSON |
| `docs/examples/conflicts-sample.md` | docs/examples/ | New | Sample Module 3 Markdown |
| `docs/examples/merge-plan-sample.md` | docs/examples/ | New | Sample Module 4 Markdown |

### Component 4: README.md Structure

```markdown
# AcquireKit

<!-- Badges: CI status, Python version, License -->

One-paragraph description.

## Quick Start
- `pip install .`
- Single-command usage example with `acquirekit-discover`

## Modules
| Module | Command | Purpose | Output |
|--------|---------|---------|--------|
| 1. Discovery | `acquirekit-discover` | ... | EnvironmentInventory |
| 2. Security | `acquirekit-assess` | ... | SecurityScorecard |
| 3. Conflicts | `acquirekit-conflicts` | ... | ConflictReport |
| 4. Merge Plan | `acquirekit-plan` | ... | MergePlan |
| 5. Tracker | `acquirekit-track` | ... | TrackerStatus |

## Architecture
Link to docs/ARCHITECTURE.md + inline Mermaid data flow

## Prerequisites
## Configuration
## Contributing
## License
## Security Note (read-only guarantee)
```

### Component 5: Architecture Diagrams (Mermaid)

**Data Flow Diagram (`docs/architecture/data-flow.md`):**

```mermaid
flowchart LR
    A[Acquired Account] -->|STS AssumeRole| M1[Module 1: Discovery]
    M1 -->|EnvironmentInventory| M2[Module 2: Security]
    M1 -->|EnvironmentInventory| M3[Module 3: Conflicts]
    B[Parent Baseline] --> M2
    B --> M3
    M1 --> M4[Module 4: Merge Plan]
    M2 -->|SecurityScorecard| M4
    M3 -->|ConflictReport| M4
    M4 -->|MergePlan| M5[Module 5: Tracker]
    M5 -->|TrackerStatus| Dashboard
```

**IAM Trust Model Diagram (`docs/architecture/iam-trust-model.md`):**

```mermaid
flowchart TB
    subgraph Parent Account
        AgentRole[AcquireKitDiscoveryRole]
        Bedrock[Amazon Bedrock - Claude]
    end

    subgraph Acquired Account
        ReadOnly[AcquireKitReadOnlyRole]
        Resources[AWS Resources - read only]
    end

    AgentRole -->|sts:AssumeRole + ExternalId| ReadOnly
    ReadOnly -->|SecurityAudit + ViewOnlyAccess| Resources
    ReadOnly -.->|Explicit Deny on mutating actions| Resources
    Bedrock -->|Trusted by| AgentRole
```

**Module Interactions Diagram (`docs/architecture/module-interactions.md`):**

```mermaid
flowchart TD
    subgraph Inputs
        AcctID[Account ID + Role ARN]
        ParentBaseline[Parent Baseline JSONs]
    end

    subgraph "Module 1: Discovery"
        D_IN[target_account_id, role_arn, external_id]
        D_OUT[EnvironmentInventory JSON + MD]
    end

    subgraph "Module 2: Security"
        S_IN[EnvironmentInventory + SecurityBaseline]
        S_OUT[SecurityScorecard JSON + MD]
    end

    subgraph "Module 3: Conflicts"
        C_IN[Acquired Inventory + Parent Inventory]
        C_OUT[ConflictReport JSON + MD]
    end

    subgraph "Module 4: Merge Plan"
        M_IN[Inventory + Scorecard + ConflictReport]
        M_OUT[MergePlan JSON + MD + Mermaid]
    end

    subgraph "Module 5: Tracker"
        T_IN[MergePlan + Config/CloudTrail]
        T_OUT[TrackerStatus JSON + MD]
    end

    AcctID --> D_IN
    D_OUT --> S_IN
    ParentBaseline --> S_IN
    D_OUT --> C_IN
    ParentBaseline --> C_IN
    D_OUT --> M_IN
    S_OUT --> M_IN
    C_OUT --> M_IN
    M_OUT --> T_IN
```

### Component 6: Example Output Generation Strategy

**Approach:** Use existing test fixtures in `tests/fixtures/` as the data source. The fixtures already contain realistic PropTech-shaped data with intentional conflicts and security findings.

**Generation process:**
1. Load `tests/fixtures/acquired_inventory.json` → render through `InventoryRenderer` → produce `docs/examples/inventory-sample.json` and `.md`
2. Load `tests/fixtures/expected_conflicts.json` → render through `ConflictReportRenderer` → produce `docs/examples/conflicts-sample.json` and `.md`
3. For security scorecard and merge plan: create synthetic but realistic JSON conforming to the Pydantic schemas, ensuring all severity levels (CRITICAL, HIGH, MEDIUM, LOW, INFO) are represented
4. All example data uses synthetic account IDs (e.g., `123456789012`, `987654321098`) and fictional company names ("Acme PropTech", "GlobalCorp")

**Severity coverage requirement:** The examples must collectively demonstrate:
- CRITICAL: e.g., IAM role with `*:*` permissions
- HIGH: e.g., unencrypted RDS instance, CIDR overlap on production subnets
- MEDIUM: e.g., security group with overly permissive rules
- LOW: e.g., naming collision on non-critical resources
- INFO: e.g., tagging inconsistency

### Component 7: Operator Playbook Structure

```markdown
# AcquireKit Operator Playbook

## Positioning
- Target: serial acquirers (5-10 acquisitions/year)
- Trigger: customer mentions M&A, cloud consolidation, account merger
- Value prop: weeks to hours reduction, read-only safety, modular adoption

## Demo Workflow
1. Pre-demo: deploy read-only role to sandbox account
2. Run `acquirekit-discover` against sandbox
3. Show inventory output (JSON + Markdown)
4. Run `acquirekit-conflicts` with parent baseline
5. Show conflict report with severity levels
6. Walk through merge plan output
7. Q&A and next steps

## Talking Points
- Time reduction: 4-12 weeks → hours
- Safety: explicit deny on all mutating actions, never modifies customer resources
- Modular: customer can adopt individual modules progressively
- AI-powered: Claude generates contextual merge plans, not generic templates

## Common Objections
- Security concerns → read-only role, explicit deny, STS time-limited
- Scope limitations → modular design, complements professional services
- AI accuracy → human review of merge plans expected, AI accelerates not replaces
- Pricing → open source, no licensing cost

## Handoff to Professional Services
- When: complex multi-region migrations, regulatory constraints, custom tooling needs
- How: share MergePlan output as input to professional services SOW, position as acceleration
```

## Data Models

No new Pydantic data models are introduced by this feature. All documentation and packaging work operates on existing schemas:

- `EnvironmentInventory` (Module 1 output)
- `SecurityScorecard` (Module 2 output)
- `ConflictReport` (Module 3 output)
- `MergePlan` (Module 4 output)
- `TrackerStatus` (Module 5 output)

The only data-level change is adding `license` and `dependencies` metadata to `pyproject.toml`, which is a TOML configuration file, not a runtime data model.

## Error Handling

This feature introduces no new runtime error paths. The console_scripts entry points delegate directly to existing CLI functions that already implement error handling:

| Module | Error Handling Pattern |
|--------|----------------------|
| `discovery:cli_main` | Returns int exit code; exceptions propagate as non-zero exit |
| `security:main` | Calls `sys.exit(2)` on input error, `sys.exit(3)` on output error |
| `conflicts:main` | Returns int exit code (0/2/3) |
| `merge_plan:cli_main` | Calls `sys.exit(1)` on validation or generation failure |
| `tracker:cli_main` | Calls `sys.exit(1)` on file not found, `sys.exit(2)` on STS failure |

**CI pipeline error handling:** GitHub Actions natively treats non-zero exit codes as step failures. Each lint/test step either passes (exit 0) or fails and blocks the workflow.

## Testing Strategy

### PBT Applicability Assessment

Property-based testing is **NOT applicable** to this feature because:

1. **Documentation files** are static content — there is no function with varying inputs to test universally
2. **pyproject.toml changes** are configuration — verifiable with schema validation and single example-based checks
3. **GitHub Actions YAML** is declarative CI configuration — tested by running the pipeline itself
4. **Console script entry points** are thin wiring to existing functions — the underlying functions already have property tests

### Recommended Testing Approach

**Unit tests (example-based):**
- Verify `pip install .` succeeds and all 5 console_scripts are available on PATH
- Verify each `acquirekit-*` command responds to `--help` with exit code 0
- Verify each command fails gracefully with missing required arguments (non-zero exit)
- Verify `pip install .[dev]` installs test dependencies (pytest, ruff, mypy importable)

**Integration tests:**
- Run `acquirekit-discover --help` and validate output contains expected argument names
- Run CI workflow locally with `act` or validate YAML syntax with `actionlint`

**Manual verification:**
- Review rendered Mermaid diagrams on GitHub
- Confirm README badges resolve correctly
- Validate all cross-document links are not broken

**Existing test preservation:**
- All 612 existing tests continue to pass after pyproject.toml changes
- `make test` still works
- `make lint` still works
