# Contributing to AcquireKit

Thank you for your interest in contributing to AcquireKit! This guide covers everything you need to get your development environment set up, write quality code, and submit changes.

## Getting Started

1. **Fork the repository** on GitHub and clone your fork locally:

   ```bash
   git clone git@github.com:<your-username>/acquirekit.git
   cd acquirekit
   ```

2. **Add the upstream remote** so you can pull future changes:

   ```bash
   git remote add upstream git@github.com:tibsonk/acquirekit.git
   ```

3. **Create a feature branch** from `main`:

   ```bash
   git checkout -b feat/your-feature-name main
   ```

   Use a descriptive branch name prefixed with the change type (`feat/`, `fix/`, `docs/`, `refactor/`).

## Development Setup

1. **Create and activate a virtual environment:**

   ```bash
   python -m venv .venv && source .venv/bin/activate
   ```

   On Windows WSL2, the same command works. On native Windows PowerShell, use `.venv\Scripts\Activate.ps1`.

2. **Install the package with dev dependencies:**

   ```bash
   pip install -e ".[dev,deploy]"    # "deploy" is needed for the CDK stack tests
   ```

   CI runs Python 3.11 to 3.15. A devcontainer with Python 3.11 (the minimum) is available in `.devcontainer/`.

   This installs AcquireKit in editable mode along with all testing and linting tools (pytest, hypothesis, moto, ruff, mypy).

3. **Verify your setup:**

   ```bash
   make check   # Lint, type-check and test; should pass
   make demo    # Offline demo; writes ./demo-output/
   ```

## AI coding assistants

Use any tool you like, or none. The rules for tools and people are in [AGENTS.md](AGENTS.md). Pointer files for common tools only say "read AGENTS.md"; change rules in AGENTS.md, nowhere else.

## Architecture diagrams

Architecture diagrams use official AWS Architecture Icons only, with straight or right-angle arrows only (no curved lines), from source, rendered with `make diagrams`.

- Edit or add a Python source in `docs/architecture/sources/`, run `pip install -e ".[docs]"` and `make diagrams`, and commit the source with the PNG and SVG in `docs/images/`. Only Pillow is needed. The first run downloads the official AWS icon package into `~/.cache/acquirekit` (set `AWS_ICONS_ZIP` to use a local copy).
- Style: arrows start and end on the icon edge and never cross a label, service names in full under the icons, AWS group boxes (AWS Cloud, account, Region, VPC, dashed logical groups) with the group icon at the top-left, numbered black circles beside the arrows and a numbered legend under the diagram, white background.
- Icons come from the [AWS Architecture Icons](https://aws.amazon.com/architecture/icons/) and are used under AWS's terms for architecture diagrams. Do not commit the icon files.
- `make check` runs `scripts/check_diagrams.py` and fails on non-AWS icons or shapes and on curved or diagonal arrows.

## Coding Standards

All contributions must follow these standards:

### Type Hints

Type hints are **required** on all function signatures — parameters and return types. This enables `mypy --strict` to catch errors at development time.

```python
# Good
def calculate_severity(score: float, threshold: float) -> str:
    ...

# Bad — missing type hints
def calculate_severity(score, threshold):
    ...
```

### Pydantic v2 Models

All data crossing module boundaries must use **Pydantic v2 models** defined in `acquirekit/outputs/schemas/`. No untyped dicts should cross module boundaries.

```python
from pydantic import BaseModel

class Finding(BaseModel):
    resource_arn: str
    severity: str
    description: str
    recommendation: str
```

### Linting — Ruff

We use [ruff](https://docs.astral.sh/ruff/) for linting and formatting with a line length of **100 characters**. The full configuration lives in `pyproject.toml`:

- Selected rule sets: `E`, `F`, `I`, `N`, `W`, `UP`, `B`, `C4`, `SIM`
- Target Python version: 3.11

### Type Checking — mypy

We run `mypy --strict` against all source code. This means:

- All functions must have complete type annotations
- No `Any` types unless explicitly justified
- No untyped function definitions

### Additional Conventions

- **Logging**: Use `logging` stdlib (no `print` statements). Use structured fields where possible.
- **Error handling**: Catch per-resource failures, log them, and continue. A single resource error must never abort a full scan.
- **No secrets in code**: External IDs and credentials come from environment variables or session context.
- **Inclusive language**: Use allowlist/denylist, primary/replica, and other inclusive terms per Amazon standards.

## Adding a Collector (Module 1)

A collector reads one AWS service and returns `ResourceEntry` objects. It is read-only:
only `Describe*`, `Get*`, `List*`, `Search*` and `Lookup*` calls.

1. Add one file per service in `acquirekit/agent/tools/discovery/collectors/`, for example
   `acquirekit/agent/tools/discovery/collectors/sns.py`. Copy a small collector such as `sqs.py`.
   Set `service_name`, take a `SessionManager` in `__init__`, and implement `collect(region)`
   (or `collect()` for global services). It must return `(resources, warnings)` and never raise.
   Turn a failed call into a `PartialDataWarning` and keep scanning.
2. Import `_collect_paginated` from `acquirekit/agent/tools/discovery/base.py` for paginated list
   calls (shared helpers live there). Tag entries with `entry.properties["_source"]`
   (`"core"` or `"extended"`), as the existing collectors do.
3. Register it. Export the class in `acquirekit/agent/tools/discovery/collectors/__init__.py` and
   add it to the matching tuple in `acquirekit/agent/tools/discovery/collectors/registry.py`
   (`EXTENDED_REGIONAL_COLLECTORS` for most new collectors). Extended collectors only run with
   `--scan-profile full`. A core collector is also instantiated in `DiscoveryScanner`
   (`acquirekit/agent/tools/discovery/scanner.py`).
4. Add the read-only IAM actions it needs to `acquirekit/iam/acquired_role.json` and
   `acquirekit/iam/acquired_role.yaml`. Keep both in sync. Never add an action that writes.
5. Add a moto test in `tests/unit/` (see `tests/unit/test_extended_collectors.py`).
6. If other modules need the data, add fields to `acquirekit/outputs/schemas/inventory_schema.py`.
   Modules share data only through these schemas and never import each other.

## Adding a Baseline Rule (Module 2)

Rules live in `acquirekit/baselines/security_baseline.json`, grouped by dimension (IAM, Encryption,
Network and so on). Each rule has a `check_type`, a `severity` (`CRITICAL`, `HIGH`, `MEDIUM`,
`LOW` or `INFO`), a `description` and a `required_state`.

1. Add the rule to the right dimension in `security_baseline.json`.
2. The JSON entry switches the rule on. The check itself is code in the matching
   `_evaluate_<dimension>` method in `acquirekit/agent/tools/security/rules/<dimension>.py`
   (`RuleEngine` in `rules/engine.py` combines them). Add a branch
   that looks up your `check_type` in `rules_by_type` and appends a `SecurityGap`.
   Every gap needs a severity and a recommended fix.
3. Add tests in `tests/unit/test_security.py`: one inventory that triggers the rule and one
   that does not.
4. Run `make check`.

Conflict rules (Module 3) follow the same pattern: an analyzer in
`acquirekit/agent/tools/conflicts/analyzers/`, registered in `ConflictDetector`
(`acquirekit/agent/tools/conflicts/detector.py`),
a test in `tests/unit/test_conflicts.py`, and a recommended resolution on every conflict.

## Running Tests and Linting

The `Makefile` wraps all common development workflows:

| Command | Description |
|---------|-------------|
| `make test` | Run the full test suite (unit + integration) |
| `make test-unit` | Run unit tests only (`tests/unit/`) |
| `make lint` | Run ruff linting + mypy type checking |
| `make check` | Lint, type-check and test. This is what CI runs |
| `make demo` | Offline demo on sample data; writes `./demo-output/` |
| `make format` | Auto-format code with ruff and apply safe fixes |
| `make clean` | Remove caches and build artifacts |

Run these before pushing to ensure CI will pass:

```bash
make format   # Auto-fix formatting
make check    # Lint, type-check and test (the same as CI)
```

## Commit Messages

We follow the [Conventional Commits](https://www.conventionalcommits.org/) specification. Every commit message must use this format:

```
<type>(<scope>): <subject>

[optional body]

[optional footer]
```

### Types

| Type | When to use |
|------|-------------|
| `feat` | A new feature or capability |
| `fix` | A bug fix |
| `docs` | Documentation-only changes |
| `refactor` | Code restructuring without behavior change |
| `test` | Adding or correcting tests |
| `chore` | Build process, CI, tooling changes |

### Rules

- Use the imperative mood in the subject line ("add" not "added")
- Do not end the subject line with a period
- Limit the subject line to 50 characters
- Wrap the body at 72 characters
- Capitalize the subject line

### Examples

```
feat(discovery): Add ECS cluster scanning support

Adds support for listing ECS clusters and their associated services
during the discovery phase. Outputs include task definitions, desired
count, and launch type.
```

```
fix(conflicts): Correct CIDR overlap detection for /32 subnets
```

## Pull Request Process

1. **Ensure your branch is up to date** with the latest `main`:

   ```bash
   git fetch upstream
   git rebase upstream/main
   ```

2. **Verify locally** before pushing:

   ```bash
   make format && make check
   ```

3. **Push your branch** and open a pull request:

   ```bash
   git push -u origin feat/your-feature-name
   ```

4. **In the pull request description**, include:
   - A summary of what changes were made and why
   - Reference to any relevant requirements (e.g., "Implements Requirement 3.2")
   - How the change was tested (automated tests, manual verification)
   - Any breaking changes or migration steps

5. **Ensure CI passes** — the pipeline runs ruff, mypy, and the full test suite. All checks must be green before merge.

6. **Address review feedback** by pushing additional commits to the same branch. Avoid force-pushing over reviewed commits.

7. **Merge** — once approved and CI is green, the maintainer will merge using a squash merge to keep history clean.

## Releasing

Maintainers only:

1. Run `make publish-check`. It must pass (placeholders, stray files, account IDs, e-mails, home paths, file size, `make check`).
2. Set the date of the version in `CHANGELOG.md`.
3. Create a version tag (`vX.Y.Z`) and push that tag to the remote. The `Release` workflow runs the same check, builds the package and creates the GitHub release.

## Code of Conduct

This project follows the [Amazon Open Source Code of Conduct](https://aws.github.io/code-of-conduct). By participating, you are expected to uphold this code. Please report unacceptable behavior to the project maintainers.
