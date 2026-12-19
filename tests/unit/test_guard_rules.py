"""Run the cfn-guard rules in acquirekit/iam/guard/ (skipped when cfn-guard is not installed).

Set CFN_GUARD to the binary path, or put ``cfn-guard`` on PATH.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

IAM_DIR = Path(__file__).parents[2] / "acquirekit" / "iam"
RULES = IAM_DIR / "guard" / "acquirekit_iam.guard"
RULE_TESTS = IAM_DIR / "guard" / "acquirekit_iam_tests.yaml"
TEMPLATES = sorted([*IAM_DIR.glob("*.json"), *IAM_DIR.glob("*.yaml")])

GUARD = os.environ.get("CFN_GUARD") or shutil.which("cfn-guard")
needs_guard = pytest.mark.skipif(GUARD is None, reason="cfn-guard is not installed")


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    assert GUARD is not None
    return subprocess.run(  # noqa: S603 - fixed binary and repo paths
        [GUARD, *args], capture_output=True, text=True, check=False, timeout=60
    )


def test_rule_files_exist() -> None:
    assert RULES.is_file() and RULE_TESTS.is_file()
    assert TEMPLATES, "no IAM templates found"


@needs_guard
def test_guard_rule_unit_tests_pass() -> None:
    result = _run("test", "--rules-file", str(RULES), "--test-data", str(RULE_TESTS))
    assert result.returncode == 0, result.stdout + result.stderr


@needs_guard
@pytest.mark.parametrize("template", TEMPLATES, ids=lambda p: p.name)
def test_iam_templates_pass_guard_rules(template: Path) -> None:
    result = _run("validate", "--rules", str(RULES), "--data", str(template))
    assert result.returncode == 0, result.stdout + result.stderr
