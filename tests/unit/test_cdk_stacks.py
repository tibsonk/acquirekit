"""Synthesis tests for the CDK stacks (skipped when aws-cdk-lib is absent)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("aws_cdk")

ROOT = Path(__file__).parents[2]
sys.path.insert(0, str(ROOT / "deploy" / "cdk"))


@pytest.fixture(scope="module")
def templates(tmp_path_factory: pytest.TempPathFactory) -> dict[str, dict[str, Any]]:
    layer = tmp_path_factory.mktemp("layer")
    (layer / "python").mkdir()
    (layer / "python" / "placeholder.txt").write_text("x")
    import os

    os.environ["ACQUIREKIT_LAYER_DIR"] = str(layer)
    os.environ["ACQUIREKIT_PARENT_ACCOUNT_ID"] = "111111111111"
    from app import build_app

    assembly = build_app().synth()
    return {
        name: assembly.get_stack_by_name(name).template
        for name in ("AcquireKitIam", "AcquireKitAgent")
    }


def _resources(template: dict[str, Any], rtype: str) -> list[dict[str, Any]]:
    return [r for r in template["Resources"].values() if r["Type"] == rtype]


def test_iam_stack_limits_bedrock_to_sonnet(templates: dict[str, dict[str, Any]]) -> None:
    policies = _resources(templates["AcquireKitIam"], "AWS::IAM::Policy")
    statements = [s for p in policies for s in p["Properties"]["PolicyDocument"]["Statement"]]
    bedrock = [s for s in statements if "bedrock:" in str(s.get("Action", ""))]
    assert len(bedrock) == 1
    assert all("claude-sonnet-4" in str(r) for r in bedrock[0]["Resource"])


def test_agent_stack_has_five_tools_and_action_groups(
    templates: dict[str, dict[str, Any]],
) -> None:
    template = templates["AcquireKitAgent"]
    functions = _resources(template, "AWS::Lambda::Function")
    handlers = {f["Properties"]["Handler"] for f in functions}
    assert {h.split(".")[-2] for h in handlers} == {
        "discovery",
        "security",
        "conflicts",
        "merge_plan",
        "tracker",
    }
    agent = _resources(template, "AWS::Bedrock::Agent")[0]
    assert len(agent["Properties"]["ActionGroups"]) == 5
