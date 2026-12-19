"""Tests for the AgentCore ``lambda_handler`` entry points of Modules 2-5."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from src.agent.lambda_utils import build_response, coerce_bool, parse_parameters
from src.agent.tools import conflicts, merge_plan, security, tracker

ROOT = Path(__file__).parents[2]
FIXTURES = ROOT / "tests" / "fixtures"
BASELINE = ROOT / "src" / "baselines" / "security_baseline.json"


def _event(group: str, function: str, **params: str) -> dict[str, Any]:
    return {
        "actionGroup": group,
        "function": function,
        "parameters": [{"name": k, "value": v} for k, v in params.items()],
    }


def _body(response: dict[str, Any]) -> dict[str, Any]:
    body = response["response"]["functionResponse"]["responseBody"]["application/json"]["body"]
    assert isinstance(body, str)
    return json.loads(body)  # type: ignore[no-any-return]


def _plan_json(acquired: str, parent: str) -> str:
    return json.dumps(
        {
            "schema_version": "1.0",
            "acquired_account_id": acquired,
            "parent_account_id": parent,
            "generated_at": "2024-01-01T00:00:00Z",
            "phases": [
                {
                    "phase_number": 1,
                    "name": "Phase 1",
                    "objectives": ["Secure the perimeter"],
                    "estimated_duration_weeks": 1.0,
                    "tasks": [
                        {
                            "task_id": "T1.1",
                            "description": "Tighten security group rules",
                            "owner": "acquired_team",
                            "effort_hours": 4.0,
                            "priority": "high",
                            "dependencies": [],
                            "is_quick_win": True,
                        }
                    ],
                }
            ],
            "quick_wins": ["T1.1"],
            "total_estimated_weeks": 1.0,
            "metadata": {
                "source_inventory_account_id": acquired,
                "source_conflict_count": 0,
                "source_scorecard_available": False,
                "model_id": "anthropic.claude-sonnet-4-20250514",
            },
        }
    )


def test_helpers() -> None:
    assert parse_parameters(
        {"parameters": [{"name": "a", "value": "1"}, "junk", {"name": ""}]}
    ) == {"a": "1"}
    assert coerce_bool("True") and not coerce_bool("no")
    out = build_response({}, "G", "f", {"x": 1})
    assert out["response"]["actionGroup"] == "G"
    assert _body(out) == {"x": 1}


def test_security_handler(tmp_path: Path) -> None:
    resp = security.lambda_handler(
        _event(
            "SecurityAssessment",
            "assess",
            inventory_path=str(FIXTURES / "acquired_inventory.json"),
            baseline_path=str(BASELINE),
            output_dir=str(tmp_path),
        ),
        None,
    )
    body = _body(resp)
    assert body["total_gaps"] >= 0
    assert list(tmp_path.glob("*.json"))


def test_security_handler_bad_input(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError):
        security.lambda_handler(
            _event(
                "SecurityAssessment",
                "assess",
                inventory_path=str(tmp_path / "missing.json"),
                baseline_path=str(BASELINE),
                output_dir=str(tmp_path),
            ),
            None,
        )


def test_handlers_require_parameters() -> None:
    for handler in (
        conflicts.lambda_handler,
        security.lambda_handler,
        merge_plan.lambda_handler,
        tracker.lambda_handler,
    ):
        with pytest.raises(ValueError, match="missing required"):
            handler({"parameters": []}, None)


def test_conflicts_merge_plan_tracker_chain(tmp_path: Path) -> None:
    resp = conflicts.lambda_handler(
        _event(
            "ConflictDetection",
            "detect",
            acquired_path=str(FIXTURES / "acquired_inventory.json"),
            parent_path=str(FIXTURES / "sample_parent_baseline.json"),
            output_dir=str(tmp_path),
        ),
        None,
    )
    body = _body(resp)
    assert body["total_conflicts"] >= 1
    assert Path(body["json_path"]).exists()

    acquired_id = json.loads((FIXTURES / "acquired_inventory.json").read_text())["account_id"]
    parent_id = json.loads(Path(body["json_path"]).read_text())["parent_account_id"]
    plan = _plan_json(acquired_id, parent_id)

    with patch.object(merge_plan.MergePlanGenerator, "_invoke_bedrock", return_value=plan):
        resp = merge_plan.lambda_handler(
            _event(
                "MergePlan",
                "generate",
                inventory_path=str(FIXTURES / "acquired_inventory.json"),
                conflicts_path=body["json_path"],
                parent_account_id=parent_id,
                output_dir=str(tmp_path),
            ),
            None,
        )
    plan_body = _body(resp)
    assert plan_body["phases"] == 1
    plan_path = plan_body["paths"]["json"]
    assert Path(plan_path).exists()

    resp = tracker.lambda_handler(
        _event("IntegrationTracker", "track", plan_path=plan_path, output_dir=str(tmp_path / "t")),
        None,
    )
    track_body = _body(resp)
    assert Path(track_body["json_path"]).exists()
    assert track_body["completion_percentage"] == 0.0


def test_agent_config_action_groups_match_handlers() -> None:
    config = json.loads((ROOT / "src" / "agent" / "agent_config.json").read_text())
    groups = {g["actionGroupName"]: g for g in config["actionGroups"]}
    assert set(groups) == {
        "DiscoveryTools",
        "SecurityAssessment",
        "ConflictDetection",
        "MergePlan",
        "IntegrationTracker",
    }
    for g in groups.values():
        assert g["functionSchema"]["functions"], g["actionGroupName"]
