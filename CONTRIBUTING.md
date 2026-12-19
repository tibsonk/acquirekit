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
   git remote add upstream git@github.com:<OWNER>/acquirekit.git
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
   pip install -e ".[dev]"
   ```

   This installs AcquireKit in editable mode along with all testing and linting tools (pytest, hypothesis, moto, ruff, mypy).

3. **Verify your setup:**

   ```bash
   make lint    # Should complete without errors
   make test    # Should pass all tests
   ```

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

All data crossing module boundaries must use **Pydantic v2 models** defined in `src/outputs/schemas/`. No untyped dicts should cross module boundaries.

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

## Running Tests and Linting

The `Makefile` wraps all common development workflows:

| Command | Description |
|---------|-------------|
| `make test` | Run the full test suite (unit + integration) |
| `make test-unit` | Run unit tests only (`tests/unit/`) |
| `make lint` | Run ruff linting + mypy type checking |
| `make format` | Auto-format code with ruff and apply safe fixes |
| `make clean` | Remove caches and build artifacts |

Run these before pushing to ensure CI will pass:

```bash
make format   # Auto-fix formatting
make lint     # Verify no lint or type errors
make test     # Verify all tests pass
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
   make format && make lint && make test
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

## Code of Conduct

This project follows the [Amazon Open Source Code of Conduct](https://aws.github.io/code-of-conduct). By participating, you are expected to uphold this code. Please report unacceptable behavior to the project maintainers.
