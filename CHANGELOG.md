# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-19

First release. Built and tested with moto and fixtures, then tested live against three AWS accounts (CLI scenarios S1, S2, S4, S7 passed, S5 and S6 partly). The bugs the live test found are fixed below.

### Fixed (found in the live test)

- Discovery read `RoleLastUsed` from `iam.get_role_last_used`, an API that does not exist. It now reads it from `iam.get_role`, with no warning per role
- The customer role (`acquired_role.json`, `acquired_role.yaml`, `stackset_role.yaml`) gets a policy `AcquireKitExtraRead` that allows `ce:GetCostAndUsage` and `resource-explorer-2:Search` (read-only). The Deny allow-list alone did not allow them, so both calls were denied
- `sts:ExternalId` values in the trust policies that discovery collects are replaced by `[REDACTED]`. The role AcquireKit assumes carries its own ExternalId, and it ended up in `inventory.json`
- A Region whose endpoint does not answer is skipped after the first failed call, and the connect timeout is 10 s. One scan had run for over an hour on such a Region
- The merge plan parser accepts JSON wrapped in a code fence or prose. Output token caps are 16,384 (plan) and 8,192 (assess); both calls had stopped at the old caps. The first validation errors of a failed attempt are logged
- A failed `sts:AssumeRole` (for example a wrong ExternalId) prints one `error:` line and exits 1 instead of a traceback
- Tool Lambdas upload outputs with SSE-KMS and the project key (`ACQUIREKIT_OUTPUT_KMS_KEY_ARN`, set by CDK); the bucket policy had denied a plain `PutObject`
- The AgentCore Runtime waits up to 900 s for a tool reply (the MCP client default of 30 s cut off the security tool)
- `deploy_agent.sh`: `ACQUIREKIT_REQUIRE_APPROVAL` sets `--require-approval`; a second `--require-approval` argument was rejected
- Landing-zone: LZ-ROOT-002 (no root MFA) says it is a security baseline and not a condition for Control Tower enrollment, and the plan prompt says root findings do not block the account move. The model had called it an enrollment blocker

### Changed

- Conflict detection no longer raises a finding for roles that exist in every account: service-linked roles, `AWSReservedSSO_*`, `AWSControlTower*`, `aws-controltower-*`, `OrganizationAccountAccessRole`, `stacksets-exec-*`, CDK bootstrap roles and `AcquireKit*Role`. They make one INFO entry per analyzer. Add your own (for example the operator sign-in role) with `--expected-role PATTERN` or `ACQUIREKIT_EXPECTED_ROLES`. An external-account trust or broad policy that the parent role with the same name also has is an INFO entry too. A wildcard trust principal is always raised. A default VPC that overlaps a default VPC is one INFO entry, not CRITICAL. In the live test this cut a 97-conflict report to 54, with the seeded conflicts unchanged
- Docs: the S5 seed uses `{"AWS": "*"}` as the principal; COST.md and the README give the measured figure of about 57,000 input tokens per plan call and about $3 per two-account run

- All seven architecture diagrams were redrawn in the AWS reference style: current AWS Architecture Icons, AWS Cloud, account and Region group boxes, straight and right-angle arrows only, numbered step circles and a legend. They show the AgentCore Runtime and Gateway, the six Lambda tools, the two-hop organization scan, the ExternalId in Secrets Manager, the KMS-encrypted output bucket, CloudWatch and X-Ray, and Claude Sonnet 4.6 with a Guardrail. `make diagrams` now needs Pillow only (no Graphviz) and downloads the official icon package once. `scripts/check_diagrams.py` also fails on curved or diagonal arrows.

### Added (agent, landing zone and tooling)

- `acquirekit runbook`: a management-account mapping (`account_mapping.json`) and a deterministic migration runbook (`runbook.json`, `runbook.md` and the print-only `runbook.sh`) for each acquired account. The mapping gives the target OU with the reason, the SCPs on the path and which discovered resources each would deny or break, the Control Tower controls that will flag the account, the parent accounts that take over log archive, security tooling, network and Identity Center, the address ranges against the parent's with a proposed free range for every overlap, and the roles mapped to Identity Center permission sets and groups. Each row has a severity, an owner role and an action. The runbook has twelve phases from pre-flight to rollback. Each step names who runs it and where, gives the AWS CLI command with real values, a check, a rollback and its dependencies, and marks what is hard to undo. A schema validator rejects a step that uses a shell variable no earlier step sets. `acquirekit run` writes both when it has the organization snapshot and account state, and `report.html` has a section for each. Offline: no model and no AWS call. [Design](docs/architecture/runbook.md)

- Landing-zone check as an AgentCore Gateway tool: target `landing-zone`, tool `check`, Lambda `acquirekit-landing-zone` (`acquirekit/agent/tools/landing_zone/handler.py`), with its own role `AcquireKitLandingZoneRole` (Organizations and Control Tower list/get only, `sts:AssumeRole` into `AcquireKitReadOnlyRole` of the listed accounts, the ExternalId secret prefix, and its own output prefix). It has the same log retention, X-Ray, DLQ and alarms as the other tools. The Gateway tool schema, the system prompt, the Gateway role, `setup_cross_account_role.sh` (`LANDING_ZONE_ROLE_ARN`) and `acquirekit role-link --landing-zone-role-arn` know it. The customer role must trust `AcquireKitLandingZoneRole`. Run it from the management account or a delegated administrator to see policy findings. Tested live through the deployed agent
- Architecture diagrams redrawn: the landing-zone check and the two-hop organization scan are in the overall diagram, the services map, the README overview, the IAM trust model and the data-flow diagram
- Landing-zone readiness check (`acquirekit landing-zone collect-org | collect-account | check`, package `acquirekit/agent/tools/landing_zone/`, schemas in `acquirekit/outputs/schemas/landing_zone_schema.py`). It reads the parent Organization (OUs, SCPs, RCPs, declarative EC2 policies, trusted access, delegated administrators) and Control Tower (landing zone, drift, governed Regions, enabled controls and baselines) with Organizations and Control Tower list/get calls, reads the acquired account (organization membership, root user, CloudTrail, Config, GuardDuty, Security Hub), and reports findings with a severity and a resolution plus a suggested target OU. Module 4 puts the report into the plan prompt, `merge_plan.json` and `merge_plan.md`; `report.html` has a "Landing zone" section; `acquirekit run --org-snapshot --account-state` runs it in the pipeline; the demo includes sample data. `parent_role.json` gains `organizations` and `controltower` read actions. Docs: `docs/architecture/landing-zone.md`. CLI first; the Gateway tool is listed above. Tested live in scenario S4 (CLI and agent)
- Two-hop organization scan: `acquirekit discover-org --org-account <ID>` assumes `AcquireKitReadOnlyRole` in the acquired Organization's management (or delegated administrator) account only to list the members, then scans each member from your own credentials. One-hop mode still works
- `ACQUIREKIT_EXTERNAL_ID` and `--external-id-file` (`discover`, `run`, `discover-org`, `landing-zone collect-account`, `--org-external-id-file`). A `--external-id` value shows in the process list, so the docs prefer the variable or the file
- `scripts/check_placeholders.py` (`make check-placeholders`): the release workflow fails a `v*` tag while `<OWNER>` or `<REPOSITORY_URL>` remains in a file
- `deploy_cloudshell.sh --clean` (removes `cdk.out`, `.agent-package` and the pip cache); the free-space check is 850 MB, from measured sizes
- AgentCore Runtime direct code deployment is the default. `deploy/cdk/stacks/agent_package.py` builds the agent zip with pip (Linux arm64 wheels, `--only-binary`, Python 3.13, reproducible, no Docker) and CDK uploads it; the Runtime uses `CodeConfiguration` (`PYTHON_3_13`, entry point `opentelemetry-instrument main.py`). The build and a test fail when the zip is over 250 MB (750 MB unzipped). The container stays available with `-c agentRuntimeMode=container` (or `ACQUIREKIT_AGENT_RUNTIME_MODE=container`). Default `cdk synth` needs no Docker; a test checks it. Sources: AgentCore "Direct code deployment" and "Direct code deployment for Python" guides, the supported-runtimes page and the CloudFormation `AWS::BedrockAgentCore::Runtime` `CodeConfiguration` reference, against `aws-cdk-lib` 2.279.0
- `deploy/scripts/deploy_cloudshell.sh`: deploy from AWS CloudShell (checks prerequisites, venv, pip, CDK bootstrap, deploy). `--check` changes nothing
- `docs/LIVE_TEST_PLAN.md`: seven live-test scenarios (single account, several accounts, an acquired Organization, a parent landing zone baseline, conflicts, least privilege, teardown with read-only proof)
- CI builds the real agent zip and checks its size
- `scripts/check_doc_paths.py` (and `make check-docs`, plus a unit test) fails when a doc names a repository path that does not exist
- Amazon Bedrock AgentCore: new `AcquireKitAgentCore` stack with an IAM-auth Gateway (five Lambda targets, tool schemas in `acquirekit/agent/gateway_tools.json`) and an arm64 container Runtime with its own least-privilege role (no `sts:AssumeRole`). Optional JWT on the Runtime through the CDK context values `runtime_jwt_discovery_url` and `runtime_jwt_allowed_clients`
- Agent app in `acquirekit/agent/runtime/` (Strands Agents SDK, Claude through the inference profile, optional Guardrail, Gateway over SigV4), Dockerfile with a pinned base digest and pinned requirements, new `agent` extra
- `acquirekit agent invoke --prompt ...` (calls the deployed Runtime) and `acquirekit agent local` (offline run on the sample data)
- Tools hand files to each other through the outputs bucket (`s3://` URIs); path arguments are limited to that bucket
- Lambda log groups encrypted with the project key; alarms publish to an encrypted SNS topic; Gateway error alarm
- Design notes with the checked AWS documentation: `docs/architecture/agentcore.md`
- Release workflow: on a `v*` tag it builds the package, runs `twine check`, attests build provenance and creates a GitHub release from this file. PyPI trusted publishing is present but off until the repository variable `PUBLISH_TO_PYPI` is `true`
- Security workflow: CodeQL, bandit, pip-audit, CycloneDX SBOM and gitleaks
- Hashed lock file `requirements-lock.txt` (built from `pyproject.toml`) used by CI
- CI: `ruff format --check`, coverage threshold, shellcheck, package build check, macOS and Windows CLI and demo jobs
- Combined `report.html`, org-wide scan (`discover-org`), Launch Stack link (`role-link`), `gen-external-id`, `run --dry-run` and `--token-budget`, and a cost estimate (`docs/COST.md`)
- `AcquireKitStorage` stack: KMS-encrypted, versioned, private outputs bucket with a TLS-only policy and lifecycle rules
- Per-module Lambda roles, log groups with retention, X-Ray tracing, a dead-letter queue, optional reserved concurrency, alarms and a Bedrock guardrail with a prompt-attack filter
- cdk-nag (AwsSolutions) on every synth, cfn-lint and cfn-guard rules for `acquirekit/iam` (`make check-iac`)
- ExternalId read from Secrets Manager by account alias, retries with adaptive backoff, token cap and usage logging, `<untrusted_data>` wrapping of scanned text
- MkDocs Material docs site and a GitHub Pages workflow; SVG versions of the architecture diagrams
- `.pre-commit-config.yaml`, `NOTICE`, `THIRD_PARTY_LICENSES.md`, `CITATION.cff`, `SUPPORT.md`, `CODEOWNERS`, issue template config, label definitions and release-note categories

### Changed (earlier)

- **Breaking:** the customer role templates (`acquired_role.yaml`, `stackset_role.yaml`) take one parameter `TrustedRoleArns` (a comma-separated list of parent role ARNs) instead of `DiscoveryRoleArn` and `TrackerRoleArn`. List your operator role and the deployed `AcquireKitDiscoveryRole` and `AcquireKitTrackerRole`; each must exist. `setup_cross_account_role.sh` builds the list from `OPERATOR_ROLE_ARN`, `DISCOVERY_ROLE_ARN` and `TRACKER_ROLE_ARN`, or takes `TRUSTED_ROLE_ARNS`. `acquirekit role-link` gains `--operator-role-arn`. This fixes the deployed agent failing at AssumeRole when only the operator role was trusted. Existing stacks need an update
- CIDR overlap detection uses sort-and-sweep instead of comparing every pair, and the 25,500 x 25,500 performance test now runs (about 0.3 s)
- `docs/QUICKSTART.md` Part 3 has the CloudShell Python 3.12 install line. `docs/LIVE_TEST_PLAN.md` S1 (agent step: trust the Lambda roles, one Region, the 900 s Lambda limit), S3 (two-hop) and S4 (landing-zone check) are rewritten
- `parent_role.json` lists the 14 exact Organizations and Control Tower read actions instead of wildcards. The landing-zone collectors keep their warnings (pydantic had copied the list, so they were lost), and a failed GuardDuty or Security Hub client creation is a warning, not an abort. The overall, Module 1 and IAM diagrams were redrawn so arrows meet the icons
- Architecture diagram sources `data_flow.py` and `iam_trust_model.py` show the landing-zone check and the operator role.
- The Runtime role reads the code zip with `s3:GetObject` on one object in zip mode; ECR statements exist only in container mode. `deploy_agent.sh` passes the Python interpreter to `cdk --app`. The architecture diagram label "agent container" became "agent code" in the source and the SVG; the PNG needs `make diagrams` (Graphviz was not available)
- Modules 1 to 3 are now packages with the same public names: `acquirekit.agent.tools.discovery` (one collector file per AWS service in `collectors/`), `acquirekit.agent.tools.security` (one rule file per dimension in `rules/`) and `acquirekit.agent.tools.conflicts` (one analyzer file per conflict family in `analyzers/`). `python -m acquirekit.agent.tools.<module>`, the console scripts and the Lambda handler strings are unchanged. Private helpers moved: import them from their new module (for example `acquirekit.agent.tools.discovery.base._collect_paginated`)
- The Lambda code asset contains only the `acquirekit` package (it held the whole repository before), and a root `.dockerignore` limits the Runtime image build context to the files the Dockerfile copies. A CDK test checks both
- **Breaking:** the import package `src` is now `acquirekit`. Migration: replace `from src.` and `import src.` with `from acquirekit.` and `import acquirekit.`, `python -m src.cli` with `python -m acquirekit.cli` (or the `acquirekit` command), and `src/...` file paths with `acquirekit/...` (for example `src/baselines/` is now `acquirekit/baselines/`, so set `ACQUIREKIT_BASELINE_PATH=./acquirekit/baselines/`). Lambda handlers are now `acquirekit.agent.tools.<module>.lambda_handler`. The diagram sources moved from `docs/architecture/src/` to `docs/architecture/sources/`. Re-run `pip install -e .` after pulling
- **Breaking:** Bedrock Agents is replaced by Amazon Bedrock AgentCore. The Bedrock agent resource, `AcquireKitAgentExecutionRole`, `acquirekit/iam/agent_execution_role.json`, `acquirekit/agent/agent_config.json` and `ACQUIREKIT_AGENT_ROLE_ARN` are removed (`ACQUIREKIT_AGENT_RUNTIME_ARN` is new). The Lambda handlers take the flat Gateway event instead of the action-group `parameters` list and return a plain JSON object. Customer role templates are unchanged: only the Discovery and Tracker Lambda roles still assume into acquired accounts
- Reserved concurrency is off by default; set it with the CDK context value `reserved_concurrency`
- Discovery redacts Lambda environment variable values in the inventory (names are kept)
- The security tool's `baseline_path` is optional and defaults to the bundled baseline
- **Breaking:** the customer role template parameter `AgentRoleArn` is now `DiscoveryRoleArn` (required) and `TrackerRoleArn` (optional). `AGENT_ROLE_ARN` in `setup_cross_account_role.sh` is now `DISCOVERY_ROLE_ARN` and `TRACKER_ROLE_ARN`
- Default model is Claude Sonnet 4.6 through a cross-region inference profile chosen from `ACQUIREKIT_REGION`. `ACQUIREKIT_REGION` is required for Modules 2 and 4
- Lambda runtime is Python 3.15 on arm64; `deploy_agent.sh` needs `ACQUIREKIT_ACQUIRED_ACCOUNT_IDS`
- Code formatted with `ruff format`; coverage gate is 80%; mypy runs with boto3 stubs
- The format check and coverage gate in CI now block

- All GitHub Actions are pinned to full commit SHAs
- Dependabot groups minor and patch updates and adds labels and commit prefixes

### Added (core)

- Module 1, Discovery: read-only AWS environment inventory scanner
- Module 2, Security Posture Assessment: baseline comparison with an 8-dimension rule engine and Claude-powered analysis
- Module 3, Conflict Detection: CIDR overlap, naming collision, IAM contradiction, security group overlap and resource quota analysis
- Module 4, Merge Plan Generation: Claude-powered phased integration roadmap with a dependency graph
- Module 5, Integration Tracker: AWS Config-based remediation progress monitoring
- Unified `acquirekit` CLI (`discover`, `assess`, `conflicts`, `plan`, `track`, `run`, `demo`) and the per-module entry points `acquirekit-discover`, `acquirekit-assess`, `acquirekit-conflicts`, `acquirekit-plan`, `acquirekit-track`
- Offline demo on bundled sample data (`acquirekit demo`, `make demo`) and sample output under `examples/`
- Customer-facing CloudFormation template for the read-only role, plus parent-account IAM
- CDK stacks for the parent account (`deploy/cdk/`) and deploy scripts (`deploy/scripts/`)
- Architecture diagrams rendered from code (`docs/architecture/sources/`, `docs/images/`) with a drift check (`make check-diagrams`)
- Quickstart, setup, architecture, customer, operator and deployment-agent guides; contributor guide, security policy and code of conduct
- JSON and Markdown output for every module
- Test suite of 1,050 tests (1,048 pass and 2 skip with `cfn-guard` and `shellcheck` installed; without them more skip) with unit, integration and property-based tests (hypothesis, moto), measured on Python 3.11 and 3.15 before the first tag
- CI on Python 3.11 to 3.15, dev container and Dependabot

### Added (release check)

- `scripts/publish_check.py` (`make publish-check`) is the release check: placeholders, tracked build or key files, 12-digit numbers that are not example IDs, e-mail addresses, local home paths, files over 1 MB, commit e-mails and `make check`. The release workflow runs it (without the tests) on every `v*` tag

[Unreleased]: https://github.com/<OWNER>/acquirekit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/<OWNER>/acquirekit/releases/tag/v0.1.0
