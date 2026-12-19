# AGENTS.md

Rules for any AI coding tool (or person) working in this repository. This file is the single source of agent rules. Tool-specific files (`CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.cursor/rules/acquirekit.mdc`, `.kiro/steering/agents.md`) only point here.

## What this is

AcquireKit assesses an acquired company's AWS account and plans its merge into a parent company's AWS setup. Five modules: Discovery, Security posture, Conflict detection, Merge plan (Claude on Bedrock), Integration tracker. It only reads; it never changes an account. Status: all modules built and tested with moto or mocks. A live test on three AWS accounts passed for Discovery, Conflicts, the landing-zone check and the deployed agent; some scenarios are open.

Read next: [docs/project/product.md](docs/project/product.md) (goals and principles), [docs/project/structure.md](docs/project/structure.md) (layout and module boundaries), [docs/project/tech.md](docs/project/tech.md) (stack and conventions), [docs/specs/](docs/specs/) (per-module requirements, design, tasks).

## Safety rules (never break)

1. **Read-only.** Never add an Allow or remove a Deny so that AcquireKit can write, create, delete or read secrets in any account. Never edit the IAM Deny lists in `acquirekit/iam/` or `deploy/cdk/` to widen access. Change both the JSON and YAML templates and the CDK stack together if a Deny must change for another reason, and have a person review it.
2. **Defensive.** One failed resource or missing permission is logged and skipped. It never aborts a scan.
3. **Customer-safe.** Data stays in the customer's account. Only assessment outputs leave it. No secrets, ExternalIds or real account IDs in code, fixtures, docs or reports. Use placeholders such as `123456789012`.
4. **Actionable.** Every finding has a severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) and a recommended fix.
5. **No live AWS calls in tests.** Use moto or mocks. Do not run deploy commands or write to an AWS account unless a person asked for it.

## Structure and boundaries

- `acquirekit/agent/tools/<module>`: one entry per module. Modules 1 to 3 are packages (`discovery/` with one collector file per AWS service in `collectors/`, `security/` with one rule file per dimension in `rules/`, `conflicts/` with one analyzer file per conflict family in `analyzers/`); Modules 4 and 5 are single files. Each package re-exports its public names from `__init__.py`. Modules never import each other. They exchange the Pydantic models in `acquirekit/outputs/schemas/`. A new collector goes in `acquirekit/agent/tools/discovery/collectors/` (see CONTRIBUTING.md).
- `acquirekit/agent/tools/landing_zone/`: the landing-zone readiness check (collectors that call Organizations and Control Tower list/get APIs, a pure analyzer, and `handler.py`, the Lambda behind the `landing-zone` Gateway tool; its role `AcquireKitLandingZoneRole` has only Organizations and Control Tower list/get, AssumeRole into the read-only role, and the ExternalId secret). It reads and writes the models in `acquirekit/outputs/schemas/landing_zone_schema.py`; Module 4 and `report.py` consume `LandingZoneReport`. It is CLI only (`acquirekit landing-zone`), with no Lambda. Organization policies are readable only from the Organizations management account or a delegated administrator.
- `acquirekit/agent/tools/runbook/`: the management-account mapping (`mapping.py`) and the migration runbook (`builder.py`), pure functions over the schemas `account_mapping_schema.py` and `runbook_schema.py`, plus Markdown and the print-only `runbook.sh` (`render.py`). Deterministic: no model, no AWS call. It only writes text. No code path may run a runbook command, and `runbook.sh` must keep every command inside a quoted here-document (a test checks this). CLI only (`acquirekit runbook`), so there is no Lambda and no diagram change. Golden files are in `tests/fixtures/runbook/expected/`. After an intended change refresh them with `UPDATE_GOLDEN=1 pytest tests/unit/test_runbook.py` and read the diff. Fixtures use placeholder ids only.
- `acquirekit/agent/session.py`: the only place that calls `sts:AssumeRole`.
- `acquirekit/agent/runtime/`: the agent for Amazon Bedrock AgentCore Runtime (Strands). It calls the tools through the AgentCore Gateway and has no AWS access to acquired accounts. `acquirekit/agent/lambda_utils.py` adapts the Gateway event for the tool Lambdas. Tool schemas are generated into `acquirekit/agent/gateway_tools.json` by `python -m acquirekit.agent.tool_schemas`; never add `external_id` or `output_dir` to a tool schema. Design notes: `docs/architecture/agentcore.md`.
- `acquirekit/iam/`: IAM templates (JSON and YAML must stay equal; a test checks this). `deploy/cdk/`: CDK stacks. `deploy/scripts/`: shell helpers.
- `acquirekit/baselines/`, `acquirekit/agent/prompts/`, `acquirekit/outputs/templates/`, `acquirekit/demo_data/`: data files loaded at run time. Resolve them from `Path(__file__)` (count the parent folders again when you move a file), never from the working directory. They are listed in `pyproject.toml` package-data.
- New data type that crosses modules: a Pydantic model in `acquirekit/outputs/schemas/`. New report: a Jinja2 template. New Claude prompt: a text file in `acquirekit/agent/prompts/`.
- Reports must not contain local file paths.

## Conventions

- Python 3.11 or newer (CI covers 3.11 to 3.15), type hints on every function, Pydantic v2, boto3, `logging` (no `print` in library code).
- Inclusive language: allowlist/denylist, primary/replica.
- Tests: pytest, moto, hypothesis. Fixtures in `tests/fixtures/`.
- Before a release: `make publish-check` is the release check (placeholders, stray files, account IDs, e-mails, home paths, size, `make check`).
- Before you finish: `make check` must pass (ruff, mypy, diagram check, pytest). `make demo` must work offline.

## Commands

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,deploy]"     # add ,docs to render diagrams
make check        # lint, type-check, diagram check, tests
make demo         # offline demo into ./demo-output/
make check-docs   # mkdocs strict build and the doc path check
make diagrams     # render architecture diagrams (needs Pillow; downloads the AWS icon package once)
```

## Diagrams

Architecture diagrams use official AWS Architecture Icons only, with straight or right-angle (orthogonal) arrows only. No curved lines. Sources are in `docs/architecture/sources/`, rendered with `make diagrams`. Style rules:

- Arrows start and end on the icon edge, never in empty space, and never cross a label. Plain arrowheads.
- Service names in full under each icon (for example "AWS Lambda", "Amazon S3").
- AWS group boxes with the group icon at the top-left corner: AWS Cloud, account, Region (dashed), VPC, and dashed boxes for logical groups.
- Numbered black circles beside the arrows for the main flow, and a short numbered legend under the diagram.
- White background, dark text, grid alignment, readable at 100% zoom.
- Each diagram shows the current architecture. Update it when the CDK stacks or the data flow change.

See [docs/architecture/README.md](docs/architecture/README.md). `make check` runs `scripts/check_diagrams.py`, which fails on non-AWS icons and on curved or diagonal arrows. Do not commit AWS icon files; the build downloads the official package.

## Deploying

Read [docs/DEPLOYMENT_AGENT_GUIDE.md](docs/DEPLOYMENT_AGENT_GUIDE.md) first. It lists the roles, prerequisites, steps, checks and rollback.

- Deploying needs no Docker or Finch. The AgentCore Runtime agent is a zip built by `deploy/cdk/stacks/agent_package.py` (pip, arm64 wheels, 250 MB limit). The container is opt-in: `-c agentRuntimeMode=container`. Keep the default synth free of Docker; a test checks it.
- `deploy/scripts/deploy_cloudshell.sh` deploys from AWS CloudShell. Keep it shellcheck clean and keep its error messages plain.
- Scenarios for the first live run are in [docs/LIVE_TEST_PLAN.md](docs/LIVE_TEST_PLAN.md).
