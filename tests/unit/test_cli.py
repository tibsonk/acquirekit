"""Tests for the unified ``acquirekit`` CLI and the offline demo."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from acquirekit import cli


def test_help_lists_all_commands(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([]) == 0
    out = capsys.readouterr().out
    for name in ("discover", "assess", "conflicts", "plan", "track", "run", "demo"):
        assert name in out


def test_run_requires_account_details_without_inventory(tmp_path: Path) -> None:
    argv = [
        "run",
        "--parent-inventory",
        "p.json",
        "--parent-account-id",
        "111111111111",
        "--output-dir",
        str(tmp_path),
    ]
    assert cli.main(argv) == 2


def test_conflicts_passthrough_reports_input_error(tmp_path: Path) -> None:
    missing = str(tmp_path / "missing.json")
    argv = ["conflicts", "--acquired", missing, "--parent", missing, "--output-dir", str(tmp_path)]
    assert cli.main(argv) != 0


def test_demo_writes_all_reports(tmp_path: Path) -> None:
    assert cli.main(["demo", "--output-dir", str(tmp_path)]) == 0
    for name in ("inventory", "scorecard", "conflict_report", "merge_plan", "tracker_status"):
        assert (tmp_path / f"{name}.md").exists()
    plan = json.loads((tmp_path / "merge_plan.json").read_text())
    assert plan["metadata"]["source_conflict_count"] == 14


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--version"]) == 0
    assert capsys.readouterr().out.startswith("acquirekit ")


def test_gen_external_id_is_long_and_random(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["gen-external-id"]) == 0
    first = capsys.readouterr().out.strip()
    assert cli.main(["gen-external-id"]) == 0
    assert len(first) >= 32 and first != capsys.readouterr().out.strip()
    assert cli.main(["gen-external-id", "--length", "8"]) == 2


def test_role_link_builds_quick_create_url(capsys: pytest.CaptureFixture[str]) -> None:
    argv = ["role-link", "--template-url", "https://b.s3.amazonaws.com/r.yaml"]
    assert cli.main([*argv, "--parent-account", "111111111111"]) == 0
    url = capsys.readouterr().out.strip()
    assert "#/stacks/quickcreate?templateURL=https%3A%2F%2Fb.s3.amazonaws.com%2Fr.yaml" in url
    assert "param_ParentAccountId=111111111111" in url
    assert "param_TrustedRoleArns=" in url
    assert "AcquireKitDiscoveryRole" in url
    assert "AgentRoleArn" not in url
    assert "ExternalId" not in url
    assert cli.main([*argv, "--parent-account", "abc"]) == 2
    assert cli.main(["role-link", "--template-url", "http://x", "--parent-account", "1" * 12]) == 2


def test_run_dry_run_calls_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    argv = ["run", "--dry-run", "--target-account", "111111111111", "--parent-inventory", "p.json"]
    rest = ["--parent-account-id", "222222222222", "--output-dir", str(tmp_path)]
    assert cli.main([*argv, *rest]) == 0
    out = capsys.readouterr().out
    assert "Dry run" in out and "Cost Explorer: 1" in out
    assert not list(tmp_path.iterdir())


def test_token_budget_refuses_before_running(tmp_path: Path) -> None:
    argv = ["run", "--inventory", "i.json", "--parent-inventory", "p.json", "--parent-account-id"]
    assert cli.main([*argv, "1", "--token-budget", "100", "--output-dir", str(tmp_path)]) == 2


def test_report_command_and_demo_report(tmp_path: Path) -> None:
    assert cli.main(["demo", "--output-dir", str(tmp_path)]) == 0
    assert (tmp_path / "report.html").exists()
    target = tmp_path / "x" / "r.html"
    assert cli.main(["report", "--input-dir", str(tmp_path), "--output", str(target)]) == 0
    assert target.exists()
    assert cli.main(["report", "--input-dir", str(tmp_path / "none")]) == 1


def test_assume_role_failure_is_an_error_line_not_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Live bug: a wrong ExternalId ended in a Python traceback."""
    cli_mod = cli
    from acquirekit.agent.errors import STSAssumeRoleError

    def boom(_argv: list[str]) -> int:
        raise STSAssumeRoleError("sts:AssumeRole failed (code=AccessDenied)")

    monkeypatch.setattr(cli_mod, "import_module", lambda _name: type("M", (), {"cli_main": boom}))
    monkeypatch.setitem(cli_mod._MODULES, "discover", ("x", "cli_main", ""))
    assert cli.invoke("discover", []) == 1
    assert "AccessDenied" in capsys.readouterr().err
