"""Fail if an architecture diagram breaks the style rules.

Rules:
  * Icons are official AWS Architecture Icons only. Every icon in a rendered SVG carries
    ``data-aws-icon="<file name in the AWS package>"`` and the name must look like an AWS
    icon file (``Arch_*``, ``Res_*`` or a group icon). Diagram sources may import only
    ``_kit`` (which takes icon keys from ``_icons.py``), never ``diagrams`` or other icon sets.
  * No curved lines. Every arrow (``<polyline class="edge">``) must be built from horizontal
    and vertical segments. Curves, ``<path class="edge">`` and Graphviz ``splines=spline``,
    ``curved`` or ``polyline`` are rejected.
  * draw.io files (*.drawio under docs/) may use only ``mxgraph.aws4`` shapes and must not
    use ``curved=1`` or ``edgeStyle=curvedEdgeStyle``. PlantUML sources are not allowed.

Usage: python scripts/check_diagrams.py [repo_root]
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ALLOWED_IMPORTS = {"__future__", "_kit", "pathlib", "sys"}
FORBIDDEN_SUFFIXES = {".puml", ".plantuml"}
ICON_NAME = re.compile(
    r"^(Arch_[A-Za-z0-9\-_]+_(16|32|48|64)|Res_[A-Za-z0-9\-_]+_(16|32|48|64)(_Light|_Dark)?"
    r"|AWS-Cloud(-logo)?_32|AWS-Account_32|Region_32|Virtual-private-cloud-VPC_32"
    r"|Corporate-data-center_32|Private-subnet_32|Public-subnet_32)$"
)
CURVE_ATTRS = re.compile(r"splines[\"']?\s*[=:]\s*[\"']?(spline|curved|polyline|true)", re.I)


def check_python(path: Path) -> list[str]:
    problems: list[str] = []
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(path))
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            names = [node.module]
        for name in names:
            if name.split(".")[0] not in ALLOWED_IMPORTS:
                problems.append(
                    f"{path}:{node.lineno}: import {name} is not allowed "
                    "(diagram sources may import only _kit; icons come from _icons.py)"
                )
    if CURVE_ATTRS.search(text):
        problems.append(f"{path}: curved or non-orthogonal edge routing is not allowed")
    return problems


def check_svg(path: Path) -> list[str]:
    problems: list[str] = []
    text = path.read_text(encoding="utf-8")
    for m in re.finditer(r"<polyline class=\"edge\" points=\"([^\"]+)\"", text):
        pts = [tuple(float(v) for v in p.split(",")) for p in m.group(1).split()]
        for (x1, y1), (x2, y2) in zip(pts, pts[1:]):
            if x1 != x2 and y1 != y2:
                problems.append(f"{path}: diagonal arrow segment {(x1, y1)} -> {(x2, y2)}")
    if re.search(r"<path class=\"edge\"|<(?:path|polyline)[^>]*stroke-linejoin=\"round\"", text):
        problems.append(f"{path}: arrows must be <polyline class=\"edge\"> with straight segments")
    for m in re.finditer(r"<path[^>]* d=\"([^\"]+)\"", text):
        if re.search(r"[CcSsQqTtAa]", m.group(1)) and 'marker' not in m.group(0):
            problems.append(f"{path}: curved path found")
    icons = re.findall(r"data-aws-icon=\"([^\"]+)\"", text)
    if not icons:
        problems.append(f"{path}: no AWS icons found")
    for name in sorted(set(icons)):
        if not ICON_NAME.match(name):
            problems.append(f"{path}: '{name}' is not an official AWS Architecture Icon name")
    other = re.findall(r"<image(?![^>]*data-aws-icon)", text)
    if other:
        problems.append(f"{path}: {len(other)} image(s) without data-aws-icon")
    return problems


def check_drawio(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    bad = {
        m for m in re.findall(r"shape=(mxgraph\.[\w.]+)", text) if not m.startswith("mxgraph.aws4")
    }
    bad |= {m for m in re.findall(r"image=([^;\"]+)", text) if not m.startswith("data:")}
    problems = [f"{path}: non-AWS shape or image '{b}'" for b in sorted(bad)]
    if re.search(r"curved=1|curvedEdgeStyle", text):
        problems.append(f"{path}: curved edges are not allowed (use orthogonalEdgeStyle)")
    return problems


def check(root: Path) -> list[str]:
    problems: list[str] = []
    docs = root / "docs"
    for py in sorted((docs / "architecture" / "sources").glob("*.py")):
        if not py.name.startswith("_") and py.name != "render_all.py":
            problems += check_python(py)
    images = docs / "images"
    if images.exists():
        for svg in sorted(images.glob("*.svg")):
            problems += check_svg(svg)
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
        print(
            "Diagrams must use official AWS Architecture Icons only and straight or "
            "right-angle arrows only.",
            file=sys.stderr,
        )
        return 1
    print("diagram sources OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
