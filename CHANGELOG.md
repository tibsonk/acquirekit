# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Release workflow: on a `v*` tag it builds the package, runs `twine check`, attests build provenance and creates a GitHub release from this file. PyPI trusted publishing is present but off until the repository variable `PUBLISH_TO_PYPI` is `true`
- Security workflow: CodeQL, bandit, pip-audit, CycloneDX SBOM and gitleaks
- Hashed lock file `requirements-lock.txt` (built from `pyproject.toml`) used by CI
- CI: `ruff format --check`, coverage threshold, shellcheck, package build check, macOS and Windows CLI and demo jobs
- Combined `report.html`, org-wide scan (`discover-org`), Launch Stack link (`role-link`), `gen-external-id`, `run --dry-run` and `--token-budget`, and a cost estimate (`docs/COST.md`)
- `AcquireKitStorage` stack: KMS-encrypted, versioned, private outputs bucket with a TLS-only policy and lifecycle rules
- Per-module Lambda roles, log groups with retention, X-Ray tracing, a dead-letter queue, reserved concurrency, alarms and a Bedrock guardrail with a prompt-attack filter
- cdk-nag (AwsSolutions) on every synth, cfn-lint and cfn-guard rules for `src/iam` (`make check-iac`)
- ExternalId read from Secrets Manager by account alias, retries with adaptive backoff, token cap and usage logging, `<untrusted_data>` wrapping of scanned text
- MkDocs Material docs site and a GitHub Pages workflow; SVG versions of the architecture diagrams
- `.pre-commit-config.yaml`, `NOTICE`, `THIRD_PARTY_LICENSES.md`, `CITATION.cff`, `SUPPORT.md`, `CODEOWNERS`, issue template config, label definitions and release-note categories

### Changed

- **Breaking:** the customer role template parameter `AgentRoleArn` is now `DiscoveryRoleArn` (required) and `TrackerRoleArn` (optional). `AGENT_ROLE_ARN` in `setup_cross_account_role.sh` is now `DISCOVERY_ROLE_ARN` and `TRACKER_ROLE_ARN`
- Default model is Claude Sonnet 4.6 through a cross-region inference profile chosen from `ACQUIREKIT_REGION`. `ACQUIREKIT_REGION` is required for Modules 2 and 4
- Lambda runtime is Python 3.15 on arm64; `deploy_agent.sh` needs `ACQUIREKIT_ACQUIRED_ACCOUNT_IDS`
- Code formatted with `ruff format`; coverage gate is 80%; mypy runs with boto3 stubs
- The format check and coverage gate in CI now block

- All GitHub Actions are pinned to full commit SHAs
- Dependabot groups minor and patch updates and adds labels and commit prefixes

## [0.1.0] - 2026-12-18

First release. Everything is built and tested with moto and fixtures. Nothing has been tested against a live AWS account.

### Added

- Module 1, Discovery: read-only AWS environment inventory scanner
- Module 2, Security Posture Assessment: baseline comparison with an 8-dimension rule engine and Claude-powered analysis
- Module 3, Conflict Detection: CIDR overlap, naming collision, IAM contradiction, security group overlap and resource quota analysis
- Module 4, Merge Plan Generation: Claude-powered phased integration roadmap with a dependency graph
- Module 5, Integration Tracker: AWS Config-based remediation progress monitoring
- Unified `acquirekit` CLI (`discover`, `assess`, `conflicts`, `plan`, `track`, `run`, `demo`) and the per-module entry points `acquirekit-discover`, `acquirekit-assess`, `acquirekit-conflicts`, `acquirekit-plan`, `acquirekit-track`
- Offline demo on bundled sample data (`acquirekit demo`, `make demo`) and sample output under `examples/`
- Customer-facing CloudFormation template for the read-only role, plus parent-account IAM
- CDK stacks for the parent account (`deploy/cdk/`) and deploy scripts (`deploy/scripts/`)
- Architecture diagrams rendered from code (`docs/architecture/src/`, `docs/images/`) with a drift check (`make check-diagrams`)
- Quickstart, setup, architecture, customer, operator and deployment-agent guides; contributor guide, security policy and code of conduct
- JSON and Markdown output for every module
- Test suite of 655 tests (653 pass, 2 skipped) with unit, integration and property-based tests (hypothesis, moto)
- CI on Python 3.11 to 3.15, dev container and Dependabot

[Unreleased]: https://github.com/<OWNER>/acquirekit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/<OWNER>/acquirekit/releases/tag/v0.1.0
