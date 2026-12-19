"""Tests for the combined HTML report."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from acquirekit.report import build_report

SAMPLE = Path(__file__).resolve().parents[2] / "examples" / "sample-output"


@pytest.fixture
def outputs(tmp_path: Path) -> Path:
    for f in SAMPLE.glob("*.json"):
        shutil.copy(f, tmp_path / f.name)
    return tmp_path


def test_report_has_all_sections_and_no_external_requests(outputs: Path) -> None:
    html = build_report(outputs).read_text(encoding="utf-8")
    for section in ("summary", "scorecard", "conflicts", "plan", "tracker"):
        assert f'id="{section}"' in html
    assert html.count("<h1") == 1
    assert not re.search(r"""(src|href)=["']https?://""", html)
    assert "<script" not in html


def test_report_escapes_untrusted_text(outputs: Path) -> None:
    path = outputs / "conflict_report.json"
    data = json.loads(path.read_text())
    data["conflicts"][0]["title"] = "<script>alert(1)</script>"
    path.write_text(json.dumps(data))
    html = build_report(outputs).read_text(encoding="utf-8")
    assert "<script>alert(1)" not in html
    assert "&lt;script&gt;" in html


def test_report_skips_missing_sections(outputs: Path) -> None:
    (outputs / "tracker_status.json").unlink()
    html = build_report(outputs).read_text(encoding="utf-8")
    assert 'id="tracker"' not in html
    assert "tracker_status.json" in html  # listed as not included


def test_report_fails_clearly_on_empty_dir(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        build_report(tmp_path)
