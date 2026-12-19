"""The deploy shell scripts: syntax, shellcheck (when installed) and their error messages."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).parents[2] / "deploy" / "scripts"
CLOUDSHELL = SCRIPTS / "deploy_cloudshell.sh"
DEPLOY = SCRIPTS / "deploy_agent.sh"
BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash")


def run(script: Path, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("ACQUIREKIT_", "AWS_"))}
    return subprocess.run(  # noqa: S603 - fixed test inputs
        [str(BASH), str(script), *args],
        env={**clean, **env},
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


@pytest.mark.parametrize("script", sorted(SCRIPTS.glob("*.sh")), ids=lambda p: p.name)
def test_scripts_parse_and_are_executable(script: Path) -> None:
    assert os.access(script, os.X_OK)
    result = subprocess.run(  # noqa: S603
        [str(BASH), "-n", str(script)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
def test_scripts_are_shellcheck_clean() -> None:
    result = subprocess.run(  # noqa: S603
        ["shellcheck", *map(str, sorted(SCRIPTS.glob("*.sh")))],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout


def test_cloudshell_help_needs_nothing() -> None:
    result = run(CLOUDSHELL, "--help")
    assert result.returncode == 0
    assert "CloudShell" in result.stdout
    assert "--clean" in result.stdout


def test_cloudshell_rejects_an_unknown_option() -> None:
    result = run(CLOUDSHELL, "--bogus")
    assert result.returncode == 2
    assert "unknown option" in result.stderr


def test_cloudshell_names_the_missing_account_ids() -> None:
    result = run(CLOUDSHELL, "--check", "--offline", HOME=str(Path.home()), PATH=os.environ["PATH"])
    if "not found" in result.stderr:  # Python, Node.js or the AWS CLI is missing here
        pytest.skip(result.stderr.strip())
    assert result.returncode == 2
    assert "ACQUIREKIT_ACQUIRED_ACCOUNT_IDS" in result.stderr


def test_cloudshell_rejects_bad_account_ids() -> None:
    env = {"ACQUIREKIT_ACQUIRED_ACCOUNT_IDS": "1234, 5678", "AWS_REGION": "us-east-1"}
    result = run(
        CLOUDSHELL, "--check", "--offline", HOME=str(Path.home()), PATH=os.environ["PATH"], **env
    )
    if "not found" in result.stderr:
        pytest.skip(result.stderr.strip())
    assert result.returncode == 2
    assert "12-digit" in result.stderr


def test_cloudshell_offline_needs_check() -> None:
    env = {"ACQUIREKIT_ACQUIRED_ACCOUNT_IDS": "222222222222", "AWS_REGION": "us-east-1"}
    result = run(CLOUDSHELL, "--offline", HOME=str(Path.home()), PATH=os.environ["PATH"], **env)
    if "not found" in result.stderr:
        pytest.skip(result.stderr.strip())
    assert result.returncode == 2
    assert "--check" in result.stderr


def test_deploy_rejects_an_unknown_runtime_mode() -> None:
    env = {
        "ACQUIREKIT_PARENT_ACCOUNT_ID": "111111111111",
        "ACQUIREKIT_ACQUIRED_ACCOUNT_IDS": "222222222222",
        "ACQUIREKIT_AGENT_RUNTIME_MODE": "vm",
        "PATH": os.environ["PATH"],
    }
    result = run(DEPLOY, **env)
    assert result.returncode == 2
    assert "zip or container" in result.stderr
