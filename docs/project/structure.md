# AcquireKit Project Structure

## Top-Level Layout
```
acquirekit/
├── AGENTS.md             # Rules for any AI coding tool (single source)
├── docs/specs/           # Per-module requirements, design, tasks
├── docs/project/         # Product, structure and tech context (this folder)
├── src/                  # All application source
├── tests/                # Unit, integration, and fixtures
├── deploy/               # CDK and deployment scripts
├── docs/                 # Customer and developer docs
├── requirements.txt
├── pyproject.toml
└── Makefile
```

## src/ — Source Tree

```
src/
├── agent/
│   ├── agent_config.json         # Bedrock AgentCore agent definition
│   ├── tools/                    # One file per module, each is a Lambda-backed action group tool
│   │   ├── discovery.py          # Module 1
│   │   ├── security.py           # Module 2
│   │   ├── conflicts.py          # Module 3
│   │   ├── merge_plan.py         # Module 4
│   │   └── tracker.py            # Module 5
│   ├── prompts/                  # Claude prompt templates
│   │   ├── system_prompt.txt
│   │   ├── merge_plan_prompt.txt
│   │   └── assessment_prompt.txt
│   └── session.py                # Common STS AssumeRole session manager
├── iam/                          # CloudFormation for IAM roles
│   ├── acquired_role.json        # Customer-deployed read-only role
│   ├── parent_role.json          # Parent baseline reader role
│   └── agent_execution_role.json # AgentCore execution role
├── baselines/                    # Default comparison baselines
│   ├── security_baseline.json
│   ├── network_baseline.json
│   └── iam_baseline.json
└── outputs/
    ├── schemas/                  # Pydantic models — the contract between modules
    │   ├── inventory_schema.py
    │   ├── scorecard_schema.py
    │   ├── conflict_schema.py
    │   └── merge_plan_schema.py
    └── templates/                # Jinja2 Markdown templates
        ├── inventory_template.md
        ├── scorecard_template.md
        ├── conflict_template.md
        └── merge_plan_template.md
```

## tests/ — Test Tree

```
tests/
├── unit/
│   ├── test_discovery.py
│   ├── test_security.py
│   ├── test_conflicts.py
│   └── test_merge_plan.py
├── integration/
│   └── test_end_to_end.py
└── fixtures/
    ├── sample_account_data.json     # Mock acquired PropTech account
    ├── sample_parent_baseline.json  # Mock example-parent-style parent baseline
    ├── expected_inventory.json
    └── expected_conflicts.json      # Includes intentional CIDR overlap
```

## deploy/ — Deployment Tree

```
deploy/
├── cdk/
│   ├── app.py
│   ├── cdk.json
│   └── stacks/
│       ├── agent_stack.py        # AgentCore + Lambda action groups
│       └── iam_stack.py          # Parent-account IAM
└── scripts/
    ├── deploy_agent.sh
    ├── setup_cross_account_role.sh
    └── run_assessment.sh
```

## docs/ — Documentation Tree

```
docs/
├── README.md
├── SETUP.md
├── ARCHITECTURE.md
└── CUSTOMER_GUIDE.md             # The 30-minute onboarding doc
```

## Module Boundaries (Critical)

Each module is a self-contained unit. Cross-module communication happens only via Pydantic schemas in `src/outputs/schemas/`.

| Module | Input | Output Schema | Output Template |
|--------|-------|---------------|-----------------|
| 1. Discovery | Account ID + role ARN | `EnvironmentInventory` | `inventory_template.md` |
| 2. Security | Inventory + parent baseline | `SecurityScorecard` | `scorecard_template.md` |
| 3. Conflicts | Acquired inventory + parent inventory | `ConflictReport` | `conflict_template.md` |
| 4. Merge Plan | Inventory + Scorecard + ConflictReport | `MergePlan` | `merge_plan_template.md` |
| 5. Tracker | MergePlan + Config/CloudTrail signals | Status JSON + dashboard MD | (TBD Phase 3) |

Modules must not import from each other directly. They consume schemas, produce schemas.

## File Naming Conventions
- Python files: `snake_case.py`
- Pydantic schemas: one model per concept, suffix file with `_schema.py`
- Templates: `<artifact>_template.md`
- Tests: `test_<module>.py` mirroring the source file
- IAM CloudFormation: `<role_purpose>_role.json` or `.yaml`

## Build Order (Phase 1 MVP)
Build in this exact order to keep dependencies clean:
1. `src/outputs/schemas/inventory_schema.py` — define the contract first
2. `src/outputs/schemas/conflict_schema.py`
3. `src/agent/session.py` — STS session manager
4. `src/agent/tools/discovery.py` — Module 1
5. `tests/unit/test_discovery.py` with moto fixtures
6. `src/agent/tools/conflicts.py` — Module 3
7. `tests/unit/test_conflicts.py`
8. `src/iam/acquired_role.json` + customer CloudFormation template
9. `deploy/cdk/stacks/iam_stack.py` and `agent_stack.py`
10. End-to-end integration test against sandbox account

## Where Things Go (Decision Guide)
- **New AWS API call** → goes in the corresponding tool file under `src/agent/tools/`
- **New data type crossing modules** → new Pydantic model in `src/outputs/schemas/`
- **New Markdown report** → Jinja2 template in `src/outputs/templates/`
- **New IAM permission** → update both `src/iam/` JSON and the customer CloudFormation
- **New baseline rule** → JSON file in `src/baselines/`
- **New Claude prompt** → text file in `src/agent/prompts/`
- **Cross-cutting utility** (logging, config, errors) → `src/agent/` root, not inside `tools/`

## Spec Files (when created)
Each module gets its own spec under `docs/specs/<module-name>/`:
- `requirements.md` — what the module must do, EARS-formatted criteria
- `design.md` — technical approach, API choices, edge cases
- `tasks.md` — implementation task list
