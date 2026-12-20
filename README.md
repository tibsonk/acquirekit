# AcquireKit

> **New here? Start with the [Quickstart](docs/QUICKSTART.md).** Run `acquirekit demo` for a full offline example in a few minutes. No AWS account needed. Sample output is in [`examples/sample-output/`](examples/sample-output/).

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-green)

> **Disclaimer:** AcquireKit is an independent open-source project. It is **not an official AWS product** and is not endorsed by or supported by Amazon Web Services.

AcquireKit is an open-source tool for teams doing M&A AWS integrations. It automates the assessment and integration planning of acquired company AWS environments. It compresses 4-12 weeks of manual M&A cloud integration work into under 1 week through automated discovery, security assessment, conflict detection, and Claude-powered merge plan generation.

## Quick Start

```bash
git clone https://github.com/tibsonk/acquirekit.git && cd acquirekit
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
acquirekit demo        # offline demo, writes ./demo-output/ (see docs/QUICKSTART.md)
acquirekit report --input-dir ./demo-output   # one combined report.html
acquirekit discover \
  --output-dir ./outputs \
  --target-account <ACQUIRED_ACCOUNT_ID> \
  --role-arn arn:aws:iam::<ACQUIRED_ACCOUNT_ID>:role/AcquireKitReadOnlyRole
# The ExternalId comes from ACQUIREKIT_EXTERNAL_ID or --external-id-file.
# --external-id <value> also works, but a flag value shows in the process list.
```

### Commands

| Command | What it does |
|---|---|
| `acquirekit demo` | Offline run on sample data |
| `acquirekit discover` | Module 1 on one account |
| `acquirekit discover-org` | Scan every account in an AWS Organization. `--org-account` lists the members through a role in the acquired management account (two-hop), so a parent operator can scan an acquired Organization |
| `acquirekit landing-zone` | Check whether an account can join your Organization or Control Tower landing zone: OUs, SCPs, RCPs, controls, root user, Config, GuardDuty. Suggests a target OU. Read-only. The deployed agent has it too, as the `landing-zone` Gateway tool |
| `acquirekit runbook` | Map the account to the management account (target OU, SCPs, Control Tower controls, shared jobs, address ranges, Identity Center) and write an ordered migration runbook with commands, checks and rollbacks. Offline, deterministic, never runs a command. [Design](docs/architecture/runbook.md) |
| `acquirekit run` | Run the pipeline. `--dry-run` shows the plan and cost, `--token-budget` caps Bedrock tokens |
| `acquirekit report` | Build one combined `report.html` from the module outputs. [Sample](examples/sample-output/report.html) |
| `acquirekit role-link` | Print a Launch Stack link for the customer role |
| `acquirekit gen-external-id` | Create a random ExternalId |
| `acquirekit --version` | Show the version |

What one run costs: [docs/COST.md](docs/COST.md). A plan call reads about 57,000 input tokens for real accounts, and a two-account run cost about $3 in a live test.

## Using an AI coding assistant

Any tool works, or none. All rules are in [AGENTS.md](AGENTS.md). Pointer files for specific tools: [CLAUDE.md](CLAUDE.md) (Claude Code), [GEMINI.md](GEMINI.md) (Gemini), [.github/copilot-instructions.md](.github/copilot-instructions.md) (GitHub Copilot), [.cursor/rules/acquirekit.mdc](.cursor/rules/acquirekit.mdc) (Cursor), [.kiro/steering/agents.md](.kiro/steering/agents.md) (Kiro). Codex reads AGENTS.md directly. To deploy, start with [docs/DEPLOYMENT_AGENT_GUIDE.md](docs/DEPLOYMENT_AGENT_GUIDE.md).

## Modules

| Module | Command | Purpose | Output |
|--------|---------|---------|--------|
| 1. Discovery | `acquirekit-discover` | Read-only scan of acquired AWS account | `EnvironmentInventory` (JSON + MD) |
| 2. Security | `acquirekit-assess` | Compare inventory against parent baseline | `SecurityScorecard` (JSON + MD) |
| 3. Conflicts | `acquirekit-conflicts` | Detect CIDR overlaps, naming collisions, IAM contradictions | `ConflictReport` (JSON + MD) |
| 4. Merge Plan | `acquirekit-plan` | AI-generated phased integration roadmap | `MergePlan` (JSON + MD + Mermaid) |
| 5. Tracker | `acquirekit-track` | Monitor remediation progress via AWS Config | `TrackerStatus` (JSON + MD) |
| Mapping and runbook | `acquirekit runbook` | Per-account mapping to the management account and an ordered migration runbook | `AccountMapping`, `Runbook` (JSON + MD + print-only script) |
| Landing-zone check (feeds 4) | `acquirekit landing-zone` | Readiness of the account for an Organization or Control Tower landing zone | `LandingZoneReport` (JSON + MD) |

## Module Status

| Module | Built | Tested with moto / mocks | Tested live against AWS |
|--------|-------|--------------------------|-------------------------|
| 1. Discovery | Yes | Yes | Yes (two accounts, 17 Regions) |
| 2. Security | Yes | Yes | Yes (assessment ran on live inventories) |
| 3. Conflicts | Yes | Yes | Partly (4 of 7 seeded conflicts; the 3 IAM seeds were not created) |
| 4. Merge Plan | Yes | Yes (Bedrock calls mocked) | Yes (Claude Sonnet 4.6); a person has not yet judged the plans |
| 5. Tracker | Yes | Yes | No |
| Landing-zone check | Yes | Yes (Organizations with moto, Control Tower with a fake client) | Yes (Control Tower landing zone, CLI and agent) |
| Mapping and runbook | Yes | Yes (golden files) | No (offline, uses the outputs above) |

The CDK stacks were deployed once in a test account and the agent ran discovery and the landing-zone check. Deploying needs no Docker: the agent ships as an AgentCore direct code deployment zip built with pip, and [AWS CloudShell](docs/DEPLOYMENT_AGENT_GUIDE.md) works as the deploy host (`deploy/scripts/deploy_cloudshell.sh`). What the live test did not cover: [Known limitations of 0.1.0](docs/LIVE_TEST_PLAN.md#known-limitations-of-010). Treat all modules as pre-release and review the IAM templates before use.

## Architecture

![AcquireKit Architecture](docs/images/readme-architecture.svg)

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full details including IAM trust model, data flow, and AWS service maps. The agent runs on Amazon Bedrock AgentCore: [docs/architecture/agentcore.md](docs/architecture/agentcore.md). Try it offline with `acquirekit agent local`.

## Prerequisites

- Python 3.11 or newer (tested on 3.11 to 3.15)
- AWS CLI configured with parent account credentials
- Amazon Bedrock access (Claude Sonnet model)
- Target account with `AcquireKitReadOnlyRole` deployed

## Configuration

Set the following environment variables:

```bash
ACQUIREKIT_REGION=us-east-1
ACQUIREKIT_PARENT_ACCOUNT_ID=<parent account id>
ACQUIREKIT_AGENT_RUNTIME_ARN=arn:aws:bedrock-agentcore:<region>:<id>:runtime/<name>   # only for 'acquirekit agent invoke'
ACQUIREKIT_BASELINE_PATH=./acquirekit/baselines/
ACQUIREKIT_OUTPUT_PATH=./outputs/
```

The deployed Lambdas also read `ACQUIREKIT_OUTPUT_BUCKET`, `ACQUIREKIT_GUARDRAIL_ID` and `ACQUIREKIT_EXTERNAL_ID_SECRET_PREFIX`. The AgentCore Runtime container reads `ACQUIREKIT_GATEWAY_URL`. The CDK stacks set them. The ExternalId is never a tool parameter. It is read from Secrets Manager by account alias.

The model defaults to Claude Sonnet 4.6 through a cross-region inference profile chosen from `ACQUIREKIT_REGION`. Set `ACQUIREKIT_MODEL_ID` to override it, and `ACQUIREKIT_GUARDRAIL_ID` to add a Bedrock Guardrail. All variables are in [docs/SETUP.md](docs/SETUP.md#environment-variables).

## Security

AcquireKit is strictly read-only. It never modifies any resource in any AWS account. The cross-account IAM role uses SecurityAudit + ViewOnlyAccess managed policies with an explicit Deny on all mutating actions.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, coding standards, and pull request guidelines.

## License

Apache 2.0 — see [LICENSE](LICENSE) for full text.
