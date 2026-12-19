# Requirements Document

## Introduction

AcquireKit is a fully implemented AI-powered tool that automates AWS M&A cloud integration assessment. With all 5 modules complete and over 1,000 tests passing, the project now needs professional documentation, packaging, and CI/CD infrastructure to support Phase 3 goals: operator reuse, GitHub open-source publication. This spec covers the creation of all documentation artifacts, CLI packaging via console script entry points, GitHub Actions CI, and example outputs for customer-facing demonstrations.

## Glossary

- **AcquireKit**: The AI-powered tool that automates AWS M&A cloud integration assessment
- **operator**: integration engineer — the primary user who runs AcquireKit with customers
- **CLI**: Command-line interface for invoking AcquireKit modules
- **Console_Script**: A pyproject.toml entry point that installs a named CLI command into the user's PATH
- **CI_Pipeline**: GitHub Actions workflow that runs linting and tests on pull requests
- **Package_Distribution**: The pip-installable artifact produced by `pip install .` or `pip install .[dev]`
- **Mermaid_Diagram**: A text-based diagram format rendered by GitHub Markdown
- **Target_Segment**: Industry vertical focus — AcquireKit's target market
- **Customer_Guide**: Documentation for infrastructure teams who deploy the read-only IAM role
- **Operator_Playbook**: Documentation for integration engineers explaining engagement workflow and talking points

## Requirements

### Requirement 1: Root README

**User Story:** As an operator or open-source contributor visiting the GitHub repository, I want a professional root README so that I can quickly understand what AcquireKit does, how to install it, and how to get started.

#### Acceptance Criteria

1. THE README SHALL include a project title, one-paragraph description, and badge placeholders for CI status, Python version, and license
2. THE README SHALL include a "Quick Start" section with installation command (`pip install .`) and a single-command usage example
3. THE README SHALL include a "Modules" section with a table listing all 5 modules, their purpose, and their output artifact
4. THE README SHALL include a link to `docs/ARCHITECTURE.md` and an inline Mermaid diagram showing the high-level data flow
5. THE README SHALL include sections for "Prerequisites", "Configuration", "Contributing", and "License"
6. THE README SHALL state that AcquireKit is strictly read-only and never modifies customer accounts

### Requirement 2: Enhanced Setup Documentation

**User Story:** As a new operator or developer, I want expanded setup documentation so that I can install and run AcquireKit without issues regardless of my platform or environment.

#### Acceptance Criteria

1. THE SETUP.md SHALL include a prerequisite validation script or checklist that verifies Python version, AWS CLI presence, and Bedrock model access
2. THE SETUP.md SHALL include platform-specific notes for macOS, Amazon Linux 2, and Windows WSL2
3. THE SETUP.md SHALL include a troubleshooting section covering common failures: expired AWS credentials, missing Bedrock model access, Python version mismatch, and virtual environment activation issues
4. WHEN a user runs the prerequisite check, THE SETUP.md SHALL document expected pass and fail outputs for each check
5. THE SETUP.md SHALL document the `pip install .[dev]` command for installing test dependencies

### Requirement 3: Enhanced Customer Guide

**User Story:** As a customer infrastructure team member, I want the Customer Guide updated to cover all 5 modules so that I understand the full set of deliverables I will receive.

#### Acceptance Criteria

1. THE Customer_Guide SHALL document the outputs of all 5 modules: Environment Inventory, Security Scorecard, Conflict Report, Merge Plan, and Integration Tracker dashboard
2. THE Customer_Guide SHALL include a FAQ section with answers to at least: "What data leaves my account?", "Can AcquireKit modify my resources?", "How long does a scan take?", and "What permissions are granted?"
3. THE Customer_Guide SHALL include sample output snippets or links to example files in `docs/examples/`
4. THE Customer_Guide SHALL confirm that customer onboarding completes in under 30 minutes with zero software installation in their account
5. THE Customer_Guide SHALL include a "What Happens Next" section explaining the timeline from role deployment to receiving the Merge Plan

### Requirement 4: Operator Playbook

**User Story:** As an integration engineer, I want a playbook document so that I can effectively position AcquireKit with customers, run demos, and handle objections.

#### Acceptance Criteria

1. THE Operator_Playbook SHALL include a "Positioning" section explaining when to offer AcquireKit to customers (serial acquirers, target segment, 5-10 acquisitions per year)
2. THE Operator_Playbook SHALL include a "Demo Workflow" section with step-by-step instructions for running a live customer demo using a sandbox account
3. THE Operator_Playbook SHALL include a "Talking Points" section covering value proposition: time reduction from weeks to hours, read-only safety, and modular adoption
4. THE Operator_Playbook SHALL include a "Common Objections" section with responses for at least: security concerns, scope limitations, accuracy of AI-generated plans, and pricing questions
5. THE Operator_Playbook SHALL include a "Handoff to Professional Services" section explaining when and how to transition from automated assessment to advisory engagement

### Requirement 5: Contributing Guidelines

**User Story:** As an open-source contributor, I want clear contribution guidelines so that I know how to set up the development environment, submit changes, and follow project standards.

#### Acceptance Criteria

1. THE CONTRIBUTING.md SHALL include instructions for forking the repository, creating a feature branch, and submitting a pull request
2. THE CONTRIBUTING.md SHALL document the coding standards: type hints required, Pydantic models for cross-module data, ruff for linting, and mypy for type checking
3. THE CONTRIBUTING.md SHALL include the commands for running tests (`make test`), linting (`make lint`), and formatting (`make format`)
4. THE CONTRIBUTING.md SHALL state the commit message format requirement (Conventional Commits)
5. THE CONTRIBUTING.md SHALL include a code of conduct reference or link

### Requirement 6: Changelog

**User Story:** As an operator or contributor, I want a changelog documenting the v0.1.0 release so that I can see what capabilities are included in the initial version.

#### Acceptance Criteria

1. THE CHANGELOG.md SHALL follow the Keep a Changelog format with sections: Added, Changed, Deprecated, Removed, Fixed, Security
2. THE CHANGELOG.md SHALL document all 5 modules under the "Added" section for version 0.1.0
3. THE CHANGELOG.md SHALL include the release date for version 0.1.0
4. THE CHANGELOG.md SHALL include a link to the Keep a Changelog specification at the top
5. THE CHANGELOG.md SHALL include an "Unreleased" section placeholder for future changes

### Requirement 7: License File

**User Story:** As an open-source consumer, I want a LICENSE file so that I know under what terms I can use, modify, and distribute AcquireKit.

#### Acceptance Criteria

1. THE LICENSE file SHALL contain the full text of the Apache License 2.0
2. THE LICENSE file SHALL be placed at the repository root
3. THE pyproject.toml SHALL reference the license as `Apache-2.0` in the project metadata

### Requirement 8: Console Script Entry Points

**User Story:** As an operator, I want named CLI commands so that I can invoke each AcquireKit module directly from the command line after pip installation.

#### Acceptance Criteria

1. WHEN a user runs `pip install .`, THE Package_Distribution SHALL install five CLI commands: `acquirekit-discover`, `acquirekit-assess`, `acquirekit-conflicts`, `acquirekit-plan`, and `acquirekit-track`
2. WHEN a user runs any Console_Script command with `--help`, THE CLI SHALL skip all argument validation and display usage information including required arguments and optional flags even when required arguments are missing
3. WHEN a user runs a Console_Script command without required arguments, THE CLI SHALL print a descriptive error message and exit with a non-zero status code
4. THE pyproject.toml SHALL define all Console_Script entry points under `[project.scripts]` mapping each command to a module-level `main()` function
5. WHEN a user runs `acquirekit-discover --target-account ACCOUNT --role-arn ARN --external-id EID`, THE CLI SHALL invoke Module 1 discovery with those parameters

### Requirement 9: GitHub Actions CI Pipeline

**User Story:** As a maintainer, I want automated CI so that every pull request is validated for lint errors and test failures before merge.

#### Acceptance Criteria

1. WHEN a pull request is opened or updated against the main branch, THE CI_Pipeline SHALL run ruff linting and mypy type checking
2. WHEN linting passes, THE CI_Pipeline SHALL run the full pytest test suite
3. THE CI_Pipeline SHALL use Python 3.11 as the test matrix version
4. IF any lint check or test fails, THEN THE CI_Pipeline SHALL report the failure on the pull request and block merge
5. IF the CI_Pipeline fails to start due to infrastructure issues or GitHub Actions unavailability, THEN the pull request SHALL remain blocked from merge until CI successfully runs
6. THE CI_Pipeline SHALL cache pip dependencies to reduce workflow execution time
7. THE CI_Pipeline SHALL be defined in `.github/workflows/ci.yml`
8. WHEN all CI checks pass, THE CI_Pipeline SHALL report passing status on the pull request without automatically unblocking merge — manual approval SHALL still be required before merge

### Requirement 10: Package Distribution

**User Story:** As a developer or operator, I want AcquireKit installable via pip so that I can use it without manually managing the Python path or dependencies.

#### Acceptance Criteria

1. WHEN a user runs `pip install .` from the repository root, THE Package_Distribution SHALL install AcquireKit with all runtime dependencies (boto3, pydantic, rich, jinja2, networkx)
2. WHEN a user runs `pip install .[dev]`, THE Package_Distribution SHALL additionally install test dependencies (pytest, moto, hypothesis, ruff, mypy)
3. THE pyproject.toml SHALL define an `[project.optional-dependencies]` section with a `dev` extra group
4. THE pyproject.toml SHALL include project metadata: description, author, Python version requirement, license, and project URLs (homepage, repository, documentation)
5. WHEN the package is installed, THE Package_Distribution SHALL make all `acquirekit.*` modules importable without path manipulation

### Requirement 11: Architecture Diagrams

**User Story:** As a developer or operator reviewing the project, I want visual architecture diagrams so that I can quickly understand the data flow, IAM trust model, and module interactions.

#### Acceptance Criteria

1. THE Architecture_Diagrams SHALL include a data flow diagram showing how data moves from Module 1 through Module 5
2. THE Architecture_Diagrams SHALL include an IAM trust model diagram showing the cross-account assume-role relationship between parent account, acquired account, and Bedrock
3. THE Architecture_Diagrams SHALL include a module interaction diagram showing inputs and outputs of each module
4. THE Architecture_Diagrams SHALL be written in Mermaid format and placed in `docs/architecture/`
5. THE ARCHITECTURE.md SHALL link to each diagram file and include inline rendered versions for GitHub viewing

### Requirement 12: Example Outputs

**User Story:** As an operator demoing AcquireKit to customers, I want sample output files so that I can show customers exactly what deliverables they will receive.

#### Acceptance Criteria

1. THE Example_Outputs SHALL include a sample Environment Inventory in both JSON and Markdown formats
2. THE Example_Outputs SHALL include a sample Security Scorecard in both JSON and Markdown formats
3. THE Example_Outputs SHALL include a sample Conflict Report in both JSON and Markdown formats
4. THE Example_Outputs SHALL include a sample Merge Plan in Markdown format
5. THE Example_Outputs SHALL be placed in `docs/examples/` with descriptive filenames indicating the module and format
6. THE Example_Outputs SHALL use synthetic data or anonymized real data with all customer-identifying information removed — real data is acceptable provided customer account IDs, names, and other identifying information are stripped
7. THE Example_Outputs SHALL demonstrate all severity levels (CRITICAL, HIGH, MEDIUM, LOW, INFO) across the samples regardless of whether the examples are used in customer conversations
