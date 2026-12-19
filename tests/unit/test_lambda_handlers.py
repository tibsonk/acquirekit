"""Tests for the AgentCore Gateway ``lambda_handler`` entry points of Modules 2-5."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from acquirekit.agent.tools import conflicts, merge_plan, security, tracker

ROOT = Path(__file__).parents[2]
FIXTURES = ROOT / "tests" / "fixtures"
BASELINE = ROOT / "acquirekit" / "baselines" / "security_baseline.json"


def _event(**params: str) -> dict[str, Any]:
    """The flat argument map the Gateway passes to the Lambda."""
    return dict(params)


def _body(response: dict[str, Any]) -> dict[str, Any]:
    return response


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


def test_security_handler(tmp_path: Path) -> None:
    resp = security.lambda_handler(
        _event(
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
            handler({}, None)


def test_conflicts_merge_plan_tracker_chain(tmp_path: Path) -> None:
    resp = conflicts.lambda_handler(
        _event(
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
        _event(plan_path=plan_path, output_dir=str(tmp_path / "t")),
        None,
    )
    track_body = _body(resp)
    assert Path(track_body["json_path"]).exists()
    assert track_body["completion_percentage"] == 0.0


# --- landing-zone check -------------------------------------------------------------------


@pytest.fixture
def landing_zone_env(monkeypatch: pytest.MonkeyPatch) -> Any:
    """A moto account with an organization, one ExternalId secret and no output bucket."""
    import boto3
    from moto import mock_aws

    for var in ("ACQUIREKIT_OUTPUT_BUCKET", "ACQUIREKIT_OUTPUT_PREFIX"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("ACQUIREKIT_EXTERNAL_ID_SECRET_PREFIX", "acquirekit/external-id/")
    with mock_aws():
        boto3.client("organizations").create_organization(FeatureSet="ALL")
        boto3.client("secretsmanager").create_secret(
            Name="acquirekit/external-id/assoc", SecretString="not-a-real-id"
        )
        yield


def _landing_zone_event(tmp_path: Path, **overrides: str) -> dict[str, Any]:
    inventory = json.loads((FIXTURES / "acquired_inventory.json").read_text())
    account = inventory["account_id"]
    event = {
        "inventory_path": str(FIXTURES / "acquired_inventory.json"),
        "target_account_id": account,
        "role_arn": f"arn:aws:iam::{account}:role/AcquireKitReadOnlyRole",
        "account_alias": "assoc",
        "output_dir": str(tmp_path),
    }
    return {**event, **overrides}


def test_landing_zone_handler(landing_zone_env: Any, tmp_path: Path) -> None:
    from acquirekit.agent.tools import landing_zone

    body = landing_zone.lambda_handler(_landing_zone_event(tmp_path), None)
    assert body["total_findings"] == sum(body["findings_by_severity"].values())
    assert body["organization_id"].startswith("o-")
    assert Path(body["json_path"]).exists()
    assert Path(body["markdown_path"]).exists()
    assert (tmp_path / "organization_snapshot.json").exists()
    # The ExternalId is read from Secrets Manager and never returned.
    assert "not-a-real-id" not in json.dumps(body)


def test_landing_zone_handler_rejects_bad_input(landing_zone_env: Any, tmp_path: Path) -> None:
    from acquirekit.agent.tools import landing_zone

    with pytest.raises(ValueError, match="missing required"):
        landing_zone.lambda_handler({}, None)
    other = "arn:aws:iam::999999999999:role/AcquireKitReadOnlyRole"
    with pytest.raises(ValueError, match="role ARN in the target account"):
        landing_zone.lambda_handler(_landing_zone_event(tmp_path, role_arn=other), None)
    with pytest.raises(ValueError, match="12 digits"):
        landing_zone.lambda_handler(_landing_zone_event(tmp_path, target_account_id="12"), None)
    with pytest.raises(Exception, match="nope|ExternalId|secret"):
        landing_zone.lambda_handler(_landing_zone_event(tmp_path, account_alias="nope"), None)


def test_landing_zone_handler_refuses_another_tool_name(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from acquirekit.agent.tools import landing_zone

    ctx = SimpleNamespace(
        client_context=SimpleNamespace(custom={"bedrockAgentCoreToolName": "x___y"})
    )
    with pytest.raises(ValueError, match="implements"):
        landing_zone.lambda_handler(_landing_zone_event(tmp_path), ctx)
