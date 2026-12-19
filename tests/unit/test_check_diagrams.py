"""The diagram checker accepts AWS-only sources and rejects everything else."""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "check_diagrams", REPO / "scripts" / "check_diagrams.py"
)
assert _spec and _spec.loader
cd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cd)


def _tree(tmp_path: Path, source: str) -> Path:
    src = tmp_path / "docs" / "architecture" / "sources"
    src.mkdir(parents=True)
    (src / "d.py").write_text(source, encoding="utf-8")
    return tmp_path


def test_repo_diagrams_pass() -> None:
    assert cd.check(REPO) == []


def test_kit_import_passes(tmp_path: Path) -> None:
    root = _tree(tmp_path, "from _kit import Diagram, save\n")
    assert cd.check(root) == []


def test_diagrams_package_and_other_imports_fail(tmp_path: Path) -> None:
    root = _tree(tmp_path, "from diagrams.onprem.client import Users\nimport graphviz\n")
    assert len(cd.check(root)) == 2


def test_curved_splines_fail(tmp_path: Path) -> None:
    root = _tree(tmp_path, 'ATTR = {"splines": "spline"}\n')
    assert cd.check(root)
    root2 = _tree(tmp_path / "b", 'ATTR = {"splines": "ortho"}\n')
    assert cd.check(root2) == []


def _svg(tmp_path: Path, body: str) -> Path:
    images = tmp_path / "docs" / "images"
    images.mkdir(parents=True)
    (images / "d.svg").write_text(
        '<svg><image data-aws-icon="Arch_AWS-Lambda_64"/>' + body + "</svg>", encoding="utf-8"
    )
    return tmp_path


def test_svg_straight_arrow_passes(tmp_path: Path) -> None:
    root = _svg(tmp_path, '<polyline class="edge" points="0,0 10,0 10,20"/>')
    assert cd.check(root) == []


def test_svg_diagonal_arrow_fails(tmp_path: Path) -> None:
    root = _svg(tmp_path, '<polyline class="edge" points="0,0 10,5"/>')
    assert cd.check(root)


def test_svg_curved_path_fails(tmp_path: Path) -> None:
    root = _svg(tmp_path, '<path d="M0,0 C5,5 10,5 20,0"/>')
    assert cd.check(root)


def test_svg_non_aws_icon_fails(tmp_path: Path) -> None:
    root = _svg(tmp_path, '<image data-aws-icon="my-logo"/>')
    assert cd.check(root)


def test_drawio_non_aws_shape_fails(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "x.drawio").write_text('<c style="shape=mxgraph.azure.vm;"/>', encoding="utf-8")
    assert cd.check(tmp_path)
    (docs / "x.drawio").write_text('<c style="shape=mxgraph.aws4.lambda;"/>', encoding="utf-8")
    assert cd.check(tmp_path) == []
    (docs / "x.drawio").write_text(
        '<c style="curved=1;shape=mxgraph.aws4.lambda;"/>', encoding="utf-8"
    )
    assert cd.check(tmp_path)


def test_plantuml_fails(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "x.puml").write_text("@startuml\n@enduml\n", encoding="utf-8")
    assert cd.check(tmp_path)
