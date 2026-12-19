"""A non-editable install must carry every data file and run from any directory."""

from __future__ import annotations

import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]

REQUIRED = [
    "acquirekit/baselines/security_baseline.json",
    "acquirekit/agent/prompts/merge_plan_prompt.txt",
    "acquirekit/agent/prompts/system_prompt.txt",
    "acquirekit/outputs/templates/merge_plan_template.md",
    "acquirekit/outputs/templates/scorecard_template.md",
    "acquirekit/demo_data/acquired_inventory.json",
    "acquirekit/demo_data/sample_parent_baseline.json",
]


@pytest.mark.slow
def test_wheel_contains_data_and_demo_runs_elsewhere(tmp_path: Path) -> None:
    """Build a wheel, check its file list, unpack it and run the demo from a temp dir."""
    wheel_dir = tmp_path / "wheel"
    build = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-deps",
         "-w", str(wheel_dir), str(REPO)],
        capture_output=True, text=True, timeout=300,
    )  # fmt: skip
    if build.returncode != 0:
        pytest.skip(f"cannot build a wheel offline here: {build.stderr[-300:]}")
    wheel = next(wheel_dir.glob("acquirekit-*.whl"))
    with zipfile.ZipFile(wheel) as zf:
        names = set(zf.namelist())
        for name in REQUIRED:
            assert name in names, f"{name} missing from wheel"
        site = tmp_path / "site"
        zf.extractall(site)

    work = tmp_path / "elsewhere"
    work.mkdir()
    env = {**os.environ, "PYTHONPATH": str(site)}
    run = subprocess.run(
        [sys.executable, "-m", "acquirekit.cli", "demo", "--output-dir", "out"],
        cwd=work, env=env, capture_output=True, text=True, timeout=300,
    )  # fmt: skip
    assert run.returncode == 0, run.stdout + run.stderr
    assert (work / "out" / "merge_plan.md").exists()
    # Reports must not leak local paths (F-4).
    for report in (work / "out").glob("*.md"):
        assert str(tmp_path) not in report.read_text(encoding="utf-8"), report.name


def test_demo_data_matches_fixtures() -> None:
    """The packaged demo data is a copy of the test fixtures; keep them equal."""
    for name in ("acquired_inventory.json", "sample_parent_baseline.json"):
        assert (REPO / "acquirekit" / "demo_data" / name).read_bytes() == (
            REPO / "tests" / "fixtures" / name
        ).read_bytes()
