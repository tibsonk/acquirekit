# Implementation Plan: Documentation and Packaging

## Overview

This plan wraps the existing AcquireKit codebase (5 modules, 612 passing tests) in professional Python packaging, CLI entry points, GitHub Actions CI, and comprehensive documentation. No new business logic is introduced — all tasks are configuration, documentation, and verification work.

## Tasks

- [x] 1. Enhance pyproject.toml with packaging metadata, dependencies, and entry points
  - [x] 1.1 Add project metadata, license field, project URLs, runtime dependencies, and optional dev dependencies
    - Add `license = "Apache-2.0"` to `[project]` section
    - Add `[project.urls]` with Homepage, Repository, Documentation
    - Add `dependencies` list: boto3, botocore, pydantic, rich, jinja2, networkx
    - Add `[project.optional-dependencies]` with `dev` group: pytest, moto, hypothesis, ruff, mypy
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 7.3_

  - [x] 1.2 Add console script entry points to pyproject.toml
    - Add `[project.scripts]` section mapping all 5 CLI commands to module functions
    - `acquirekit-discover = "acquirekit.agent.tools.discovery:cli_main"`
    - `acquirekit-assess = "acquirekit.agent.tools.security:main"`
    - `acquirekit-conflicts = "acquirekit.agent.tools.conflicts:main"`
    - `acquirekit-plan = "acquirekit.agent.tools.merge_plan:cli_main"`
    - `acquirekit-track = "acquirekit.agent.tools.tracker:cli_main"`
    - _Requirements: 8.1, 8.4_

- [x] 2. Create LICENSE file and root documentation
  - [x] 2.1 Create LICENSE file with Apache License 2.0 full text
    - Place at repository root
    - Use the standard Apache 2.0 text with year and copyright holder
    - _Requirements: 7.1, 7.2_

  - [x] 2.2 Create CONTRIBUTING.md
    - Include fork/branch/PR workflow instructions
    - Document coding standards: type hints, Pydantic models, ruff, mypy
    - Include commands: `make test`, `make lint`, `make format`
    - State Conventional Commits requirement
    - Include code of conduct reference
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5_

  - [x] 2.3 Create CHANGELOG.md
    - Follow Keep a Changelog format with link to specification
    - Document v0.1.0 release with all 5 modules under "Added"
    - Include release date and "Unreleased" placeholder section
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5_

  - [x] 2.4 Create README.md
    - Include project title, description, badge placeholders (CI, Python, License)
    - Write Quick Start section with `pip install .` and usage example
    - Add Modules table listing all 5 modules with purpose and output
    - Include inline Mermaid data flow diagram and link to docs/ARCHITECTURE.md
    - Add Prerequisites, Configuration, Contributing, License, and read-only security note sections
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6_

- [x] 3. Create GitHub Actions CI pipeline
  - [x] 3.1 Create `.github/workflows/ci.yml`
    - Trigger on pull_request and push to main branch
    - Use Python 3.11 with pip caching
    - Install via `pip install .[dev]`
    - Run ruff linting, mypy type checking, then pytest
    - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5, 9.6_

- [x] 4. Checkpoint - Verify packaging and CI foundation
  - Ensure `pip install .` succeeds and all 5 `acquirekit-*` commands are on PATH
  - Ensure `pip install .[dev]` installs test dependencies
  - Verify each command responds to `--help` with exit code 0
  - Ensure all tests pass, ask the user if questions arise.

- [x] 5. Create architecture diagrams
  - [x] 5.1 Create `docs/architecture/data-flow.md` with Mermaid diagram
    - Show data flow from Module 1 through Module 5
    - Include STS AssumeRole entry point and final dashboard output
    - _Requirements: 11.1, 11.4_

  - [x] 5.2 Create `docs/architecture/iam-trust-model.md` with Mermaid diagram
    - Show cross-account assume-role relationship
    - Include parent account, acquired account, Bedrock, and explicit deny annotations
    - _Requirements: 11.2, 11.4_

  - [x] 5.3 Create `docs/architecture/module-interactions.md` with Mermaid diagram
    - Show inputs and outputs of each module with data type labels
    - _Requirements: 11.3, 11.4_

  - [x] 5.4 Update `docs/ARCHITECTURE.md` with links to new diagram files
    - Add links to each diagram file in docs/architecture/
    - Include inline rendered versions for GitHub viewing
    - _Requirements: 11.5_

- [x] 6. Enhance existing documentation
  - [x] 6.1 Enhance `docs/SETUP.md`
    - Add prerequisite validation checklist (Python version, AWS CLI, Bedrock access)
    - Add platform-specific notes for macOS, Amazon Linux 2, and Windows WSL2
    - Add troubleshooting section: expired credentials, missing Bedrock access, Python mismatch, venv issues
    - Document expected pass/fail outputs for each check
    - Document `pip install .[dev]` for test dependencies
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5_

  - [x] 6.2 Enhance `docs/CUSTOMER_GUIDE.md`
    - Document outputs of all 5 modules
    - Add FAQ section with data, permissions, timing, and modification questions
    - Add sample output snippets or links to docs/examples/
    - Confirm sub-30-minute onboarding with zero installation in customer account
    - Add "What Happens Next" timeline section
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5_

  - [x] 6.3 Create `docs/OPERATOR_PLAYBOOK.md`
    - Write Positioning section: serial acquirers, target segment, 5-10 acquisitions/year
    - Write Demo Workflow: step-by-step live demo using sandbox account
    - Write Talking Points: time reduction, read-only safety, modular adoption
    - Write Common Objections: security, scope, AI accuracy, pricing
    - Write Handoff to Professional Services section
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5_

- [x] 7. Checkpoint - Verify documentation coherence
  - Ensure all cross-document links resolve correctly
  - Ensure Mermaid diagrams render valid syntax
  - Ensure all tests pass, ask the user if questions arise.

- [x] 8. Create example output files
  - [x] 8.1 Create `docs/examples/inventory-sample.json` and `docs/examples/inventory-sample.md`
    - Use realistic synthetic data based on test fixtures (PropTech-shaped)
    - Use synthetic account IDs (123456789012) and fictional company names
    - _Requirements: 12.1, 12.5, 12.6_

  - [x] 8.2 Create `docs/examples/scorecard-sample.json` and `docs/examples/scorecard-sample.md`
    - Include findings across all severity levels (CRITICAL, HIGH, MEDIUM, LOW, INFO)
    - Conform to SecurityScorecard Pydantic schema
    - _Requirements: 12.2, 12.5, 12.6, 12.7_

  - [x] 8.3 Create `docs/examples/conflicts-sample.json` and `docs/examples/conflicts-sample.md`
    - Include CIDR overlaps, naming collisions, IAM contradictions at various severities
    - Conform to ConflictReport Pydantic schema
    - _Requirements: 12.3, 12.5, 12.6, 12.7_

  - [x] 8.4 Create `docs/examples/merge-plan-sample.md`
    - Show phased integration roadmap with prioritized actions
    - Reference findings from scorecard and conflicts examples
    - _Requirements: 12.4, 12.5, 12.6_

- [x] 9. Final verification checkpoint
  - [x] 9.1 Verify `pip install .` installs package and all console scripts work
    - Run `pip install .` in a clean venv
    - Verify all 5 `acquirekit-*` commands respond to `--help`
    - Verify commands fail gracefully with missing required arguments (non-zero exit)
    - _Requirements: 8.1, 8.2, 8.3, 10.1, 10.5_

  - [ ]* 9.2 Write unit tests for console script entry points
    - Test each command responds to `--help` with exit 0
    - Test each command fails with descriptive error on missing args
    - Test `pip install .[dev]` makes pytest, ruff, mypy importable
    - _Requirements: 8.2, 8.3, 10.2_

  - [x] 9.3 Run full test suite and lint
    - Run `make test` to verify all 612+ tests still pass
    - Run `make lint` to verify no regressions
    - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- Each task references specific requirements for traceability
- Checkpoints ensure incremental validation
- No property-based tests are needed — this feature is documentation/config work
- Unit tests only verify packaging mechanics (pip install, console_scripts)
- Example outputs use existing test fixtures in `tests/fixtures/` as data source
- All example data uses synthetic account IDs and fictional company names

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2", "2.1"] },
    { "id": 2, "tasks": ["2.2", "2.3", "2.4", "3.1"] },
    { "id": 3, "tasks": ["5.1", "5.2", "5.3", "6.1", "6.2", "6.3"] },
    { "id": 4, "tasks": ["5.4", "8.1", "8.2", "8.3", "8.4"] },
    { "id": 5, "tasks": ["9.1", "9.2"] },
    { "id": 6, "tasks": ["9.3"] }
  ]
}
```
