"""The Markdown docs name only paths that exist (scripts/check_doc_paths.py)."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_doc_paths", ROOT / "scripts" / "check_doc_paths.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_repo_docs_name_only_existing_paths() -> None:
    assert _load().check(ROOT) == []


def test_missing_path_is_reported(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "real.py").write_text("")
    (tmp_path / "README.md").write_text(
        "See `pkg/real.py`, `pkg/gone.py`, `pkg/*.py` and `pkg/<x>.py`.\n"
        "```\n`pkg/in_fence.py`\n```\n"
    )
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)  # noqa: S607
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)  # noqa: S607
    assert _load().check(tmp_path) == ["README.md:1: `pkg/gone.py` does not exist"]
