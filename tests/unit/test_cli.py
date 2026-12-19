"""Tests for the unified ``acquirekit`` CLI and the offline demo."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src import cli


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
