"""Tests for scripts/publish_check.py."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
NOREPLY = "AcquireKit contributors <acquirekit@users.noreply.github.com>"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)  # noqa: S603,S607


def _repo(tmp_path: Path, files: dict[str, str], author: str = NOREPLY) -> Path:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-A")
    name, mail = author.rsplit(" <", 1)
    _git(
        tmp_path,
        "-c", f"user.name={name}", "-c", f"user.email={mail.rstrip('>')}",
        "commit", "-q", "-m", "x",
    )  # fmt: skip
    return tmp_path


def test_clean_repo_passes(tmp_path: Path) -> None:
    mod = _load("publish_check")
    root = _repo(tmp_path, {"a.md": "account 123456789012 and 111111111111"})
    assert mod.scan(root, 1000) == []


def test_flags_each_problem(tmp_path: Path) -> None:
    mod = _load("publish_check")
    files = {
        "a.md": "id 384756291047 mail me@corp.test path /Users/jane/x key AKIAABCDEFGHIJKLMNOP",
        "deploy/cdk/cdk.out/x.json": "{}",
        "b.txt": "x" * 2000,
        "c.md": "https://github.com/<OWNER>/acquirekit",
    }
    root = _repo(tmp_path, files, author="Jane <jane@corp.test>")
    text = "\n".join(mod.scan(root, 1000))
    for needle in (
        "384756291047",
        "me@corp.test",
        "/Users/jane",
        "AWS access key",
        "cdk.out",
        "file over",
        "placeholder left",
        "jane@corp.test",
    ):
        assert needle in text
