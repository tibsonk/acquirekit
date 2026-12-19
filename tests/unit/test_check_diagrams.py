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


def test_aws_imports_pass(tmp_path: Path) -> None:
    root = _tree(
        tmp_path, "from diagrams import Diagram, Edge\nfrom diagrams.aws.compute import EC2\n"
    )
    assert cd.check(root) == []


def test_onprem_and_custom_fail(tmp_path: Path) -> None:
    root = _tree(
        tmp_path, "from diagrams.onprem.client import Users\nfrom diagrams.custom import Custom\n"
    )
    assert len(cd.check(root)) == 2


def test_generic_node_import_fails(tmp_path: Path) -> None:
    root = _tree(tmp_path, "from diagrams import Node\nimport diagrams.generic.os\n")
    assert len(cd.check(root)) == 2


def test_drawio_non_aws_shape_fails(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "x.drawio").write_text('<c style="shape=mxgraph.azure.vm;"/>', encoding="utf-8")
    assert cd.check(tmp_path)
    (docs / "x.drawio").write_text('<c style="shape=mxgraph.aws4.lambda;"/>', encoding="utf-8")
    assert cd.check(tmp_path) == []


def test_plantuml_fails(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "x.puml").write_text("@startuml\n@enduml\n", encoding="utf-8")
    assert cd.check(tmp_path)
