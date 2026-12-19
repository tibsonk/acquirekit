"""The Gateway tool schemas match the generated file, the handlers and the secret rules."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from acquirekit.agent import tool_schemas

ROOT = Path(__file__).parents[2]


def test_generated_file_is_current() -> None:
    assert tool_schemas.load() == json.loads(json.dumps(tool_schemas.generate())), (
        "run: python -m acquirekit.agent.tool_schemas"
    )


@pytest.mark.parametrize("entry", tool_schemas.generate(), ids=lambda e: e["target"])
def test_entry_matches_handler(entry: dict[str, Any]) -> None:
    tools = ROOT / "acquirekit" / "agent" / "tools"
    files = [tools / f"{entry['module']}.py", *(tools / entry["module"]).rglob("*.py")]
    source = "\n".join(f.read_text() for f in files if f.is_file())
    assert f'tool="{entry["tool"]["name"]}"' in source
    # Gateway target names allow letters, digits and single hyphens.
    assert re.fullmatch(r"([0-9a-zA-Z][-]?){1,100}", entry["target"])
    schema = entry["tool"]["inputSchema"]
    assert schema["type"] == "object"
    assert set(schema["required"]) <= set(schema["properties"])


def test_no_tool_takes_an_external_id_or_output_dir() -> None:
    for entry in tool_schemas.generate():
        names = set(entry["tool"]["inputSchema"]["properties"])
        assert not {"external_id", "output_dir"} & names, entry["target"]


def test_six_targets() -> None:
    assert [e["function"] for e in tool_schemas.generate()] == [
        "acquirekit-discovery",
        "acquirekit-security",
        "acquirekit-conflicts",
        "acquirekit-landing-zone",
        "acquirekit-merge-plan",
        "acquirekit-tracker",
    ]
