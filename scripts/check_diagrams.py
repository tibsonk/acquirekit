"""Fail if an architecture diagram source uses non-AWS icons or shapes.

Rule: architecture diagrams use official AWS Architecture Icons only.
  * Python sources (docs/architecture/sources/*.py) may import from ``diagrams``
    only the layout names (Diagram, Cluster, Edge) and anything under
    ``diagrams.aws``. Other node providers (onprem, generic, custom, ...) fail.
  * draw.io files (*.drawio under docs/) may use only ``mxgraph.aws4`` shapes.
  * PlantUML and other diagram sources are not allowed.

Usage: python scripts/check_diagrams.py [repo_root]
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

LAYOUT_NAMES = {"Diagram", "Cluster", "Edge"}
# Non-AWS providers allowed for users/actors only. Keep this list empty unless needed.
ALLOWED_NON_AWS: frozenset[str] = frozenset()
FORBIDDEN_SUFFIXES = {".puml", ".plantuml"}


def check_python(path: Path) -> list[str]:
    problems: list[str] = []
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name
                if name.startswith("diagrams") and not _aws_ok(name):
                    problems.append(f"{path}:{node.lineno}: import {name} is not diagrams.aws")
        elif isinstance(node, ast.ImportFrom) and node.module:
            mod = node.module
            if mod == "diagrams":
                for alias in node.names:
                    if alias.name not in LAYOUT_NAMES:
                        problems.append(
                            f"{path}:{node.lineno}: 'from diagrams import {alias.name}' "
                            "is not allowed (use diagrams.aws.* nodes)"
                        )
            elif mod.startswith("diagrams.") and not _aws_ok(mod):
                problems.append(f"{path}:{node.lineno}: {mod} is not diagrams.aws")
    return problems


def _aws_ok(module: str) -> bool:
    return module == "diagrams" or module.startswith("diagrams.aws") or module in ALLOWED_NON_AWS


def check_drawio(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    bad = {
        m for m in re.findall(r"shape=(mxgraph\.[\w.]+)", text) if not m.startswith("mxgraph.aws4")
    }
    bad |= {m for m in re.findall(r"image=([^;\"]+)", text) if not m.startswith("data:")}
    return [f"{path}: non-AWS shape or image '{b}'" for b in sorted(bad)]


def check(root: Path) -> list[str]:
    problems: list[str] = []
    docs = root / "docs"
    for py in sorted((docs / "architecture" / "sources").glob("*.py")):
        problems += check_python(py)
    for f in sorted(docs.rglob("*")):
        if f.suffix == ".drawio":
            problems += check_drawio(f)
        elif f.suffix in FORBIDDEN_SUFFIXES:
            problems.append(f"{f}: only AWS-icon diagram sources are allowed")
    return problems


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent.parent
    problems = check(root)
    for p in problems:
        print(p, file=sys.stderr)
    if problems:
        print("Diagrams must use official AWS Architecture Icons only.", file=sys.stderr)
        return 1
    print("diagram sources OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
