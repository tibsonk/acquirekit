"""Tool-neutral agent rules: AGENTS.md is the source, pointer files only point to it."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]

POINTERS = [
    "CLAUDE.md",
    "GEMINI.md",
    ".github/copilot-instructions.md",
    ".cursor/rules/acquirekit.mdc",
    ".kiro/steering/agents.md",
]


@pytest.mark.parametrize("name", POINTERS)
def test_pointer_file_references_agents_md(name: str) -> None:
    path = REPO / name
    assert path.exists(), f"{name} is missing"
    text = path.read_text(encoding="utf-8")
    assert "AGENTS.md" in text
    assert len(text.splitlines()) <= 10, "pointer files must stay short; no duplicated rules"


def test_kiro_pointer_frontmatter() -> None:
    text = (REPO / ".kiro/steering/agents.md").read_text(encoding="utf-8")
    assert "inclusion: always" in text
    assert "#[[file:AGENTS.md]]" in text


def test_agents_md_has_diagram_rule_and_guide_link() -> None:
    text = (REPO / "AGENTS.md").read_text(encoding="utf-8")
    assert (
        "Architecture diagrams use official AWS Architecture Icons only, "
        "with straight or right-angle (orthogonal) arrows only. No curved lines." in text
    )
    assert "docs/DEPLOYMENT_AGENT_GUIDE.md" in text
    assert (REPO / "docs" / "DEPLOYMENT_AGENT_GUIDE.md").exists()


def test_only_agents_pointer_remains_in_kiro_dir() -> None:
    files = [p.relative_to(REPO).as_posix() for p in (REPO / ".kiro").rglob("*") if p.is_file()]
    assert files == [".kiro/steering/agents.md"]


def test_no_kiro_specs_paths_in_src_or_tests() -> None:
    pattern = re.compile(r"\.kiro/(specs|steering/(product|structure|tech))")
    offenders: list[str] = []
    for root in ("acquirekit", "tests"):
        for path in (REPO / root).rglob("*.py"):
            if path.name == Path(__file__).name:
                continue
            if pattern.search(path.read_text(encoding="utf-8")):
                offenders.append(path.relative_to(REPO).as_posix())
    assert offenders == []


def test_specs_moved() -> None:
    assert (REPO / "docs" / "specs" / "module-1-discovery" / "design.md").exists()
    assert not list((REPO / "docs" / "specs").rglob("*.kiro")) and not list(
        (REPO / "docs" / "specs").rglob("tasks.meta.json")
    )
