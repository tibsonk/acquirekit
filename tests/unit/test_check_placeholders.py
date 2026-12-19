"""Tests for scripts/check_placeholders.py."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_placeholders.py"
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def _load():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("check_placeholders", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)  # noqa: S603,S607
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)  # noqa: S603,S607
    return tmp_path


def test_flags_a_placeholder_and_skips_exempt_files(tmp_path: Path) -> None:
    mod = _load()
    root = _repo(
        tmp_path, {"pyproject.toml": "url = 'https://x/<OWNER>/y'", "CHANGELOG.md": "<OWNER>"}
    )
    assert mod.find_placeholders(root) == ["pyproject.toml: <OWNER>"]
    assert mod.main(["x", str(root)]) == 1


def test_passes_when_clean(tmp_path: Path) -> None:
    mod = _load()
    root = _repo(tmp_path, {"README.md": "hello"})
    assert mod.main(["x", str(root)]) == 0
