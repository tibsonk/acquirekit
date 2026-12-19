"""Synthesis tests for the CDK stacks (skipped when aws-cdk-lib or cdk-nag is absent).

Synth runs the cdk-nag AwsSolutions pack, so a passing synth means no
unacknowledged findings.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("aws_cdk")
pytest.importorskip("cdk_nag")

ROOT = Path(__file__).parents[2]
sys.path.insert(0, str(ROOT / "deploy" / "cdk"))

ACQUIRED = ["222222222222", "333333333333"]
STACKS = ("AcquireKitStorage", "AcquireKitIam", "AcquireKitAgent")


def synth(tmp: Path, context: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """Synthesize the app offline and return each stack's template."""
    layer = tmp / "layer"
    (layer / "python").mkdir(parents=True, exist_ok=True)
    (layer / "python" / "placeholder.txt").write_text("x")
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("ACQUIREKIT_LAYER_DIR", str(layer))
        mp.setenv("ACQUIREKIT_PARENT_ACCOUNT_ID", "111111111111")
        mp.setenv("CDK_OUTDIR", str(tmp / "cdk.out"))
        from app import build_app

        ctx = {"acquired_account_ids": ",".join(ACQUIRED), **(context or {})}
        assembly = build_app(ctx).synth()
    return {name: assembly.get_stack_by_name(name).template for name in STACKS}


@pytest.fixture(scope="module")
def templates(tmp_path_factory: pytest.TempPathFactory) -> dict[str, dict[str, Any]]:
    return synth(tmp_path_factory.mktemp("synth"))


def _resources(template: dict[str, Any], rtype: str) -> dict[str, dict[str, Any]]:
    return {k: r for k, r in template["Resources"].items() if r["Type"] == rtype}


def _role_statements(templates: dict[str, dict[str, Any]], role_name: str) -> list[dict[str, Any]]:
    """Every Allow statement attached to the named role, across stacks."""
    iam_t = templates["AcquireKitIam"]
    logical = next(
        k
        for k, r in _resources(iam_t, "AWS::IAM::Role").items()
        if r["Properties"].get("RoleName") == role_name
    )
    out: list[dict[str, Any]] = []
    for stack in templates.values():
        for policy in _resources(stack, "AWS::IAM::Policy").values():
            if logical in json.dumps(policy["Properties"]["Roles"]):
                out += policy["Properties"]["PolicyDocument"]["Statement"]
    return out


def _actions(statements: list[dict[str, Any]]) -> set[str]:
    acts: set[str] = set()
    for s in statements:
        a = s.get("Action", [])
        acts |= {a} if isinstance(a, str) else set(a)
    return acts


def test_bedrock_only_for_security_merge_plan_and_agent(
    templates: dict[str, dict[str, Any]],
) -> None:
    has_bedrock = {
        name
        for name in (
            "AcquireKitDiscoveryRole",
            "AcquireKitSecurityRole",
            "AcquireKitConflictsRole",
            "AcquireKitMergePlanRole",
            "AcquireKitTrackerRole",
            "AcquireKitAgentExecutionRole",
        )
        if "bedrock:InvokeModel" in _actions(_role_statements(templates, name))
    }
    assert has_bedrock == {
        "AcquireKitSecurityRole",
        "AcquireKitMergePlanRole",
        "AcquireKitAgentExecutionRole",
    }
    stmts = _role_statements(templates, "AcquireKitMergePlanRole")
    invoke = [s for s in stmts if s.get("Sid") == "InvokeSonnetOnly"][0]
    assert all("claude-sonnet-4" in str(r) for r in invoke["Resource"])


def test_assume_role_only_discovery_and_tracker_scoped_to_accounts(
    templates: dict[str, dict[str, Any]],
) -> None:
    for name in ("AcquireKitSecurityRole", "AcquireKitConflictsRole", "AcquireKitMergePlanRole"):
        assert "sts:AssumeRole" not in _actions(_role_statements(templates, name))
    for name in ("AcquireKitDiscoveryRole", "AcquireKitTrackerRole"):
        stmts = _role_statements(templates, name)
        acquired = [s for s in stmts if s.get("Sid") == "AssumeAcquiredReadOnlyRoles"][0]
        assert acquired["Resource"] == [
            f"arn:aws:iam::{a}:role/AcquireKitReadOnlyRole" for a in ACQUIRED
        ]
        assert "*" not in json.dumps(acquired["Resource"])


def test_conflicts_role_has_no_aws_api_access(templates: dict[str, dict[str, Any]]) -> None:
    acts = _actions(_role_statements(templates, "AcquireKitConflictsRole"))
    allowed_prefixes = {"s3", "kms", "xray", "sqs"}
    assert {a.split(":")[0] for a in acts} <= allowed_prefixes


def test_lambda_hardening(templates: dict[str, dict[str, Any]]) -> None:
    template = templates["AcquireKitAgent"]
    functions = _resources(template, "AWS::Lambda::Function").values()
    assert {f["Properties"]["Handler"].split(".")[-2] for f in functions} == {
        "discovery",
        "security",
        "conflicts",
        "merge_plan",
        "tracker",
    }
    log_groups = _resources(template, "AWS::Logs::LogGroup")
    for f in functions:
        p = f["Properties"]
        assert p["Architectures"] == ["arm64"]
        assert p["Runtime"] == "python3.15"
        assert p["TracingConfig"] == {"Mode": "Active"}
        assert "DeadLetterConfig" in p
        assert p["ReservedConcurrentExecutions"] == 5
        assert p["LoggingConfig"]["LogGroup"]["Ref"] in log_groups
        assert p["Environment"]["Variables"]["ACQUIREKIT_OUTPUT_BUCKET"]
        # One role per function, never the agent role.
        assert "AgentExecutionRole" not in json.dumps(p["Role"])
    assert len({json.dumps(f["Properties"]["Role"]) for f in functions}) == 5
    for lg in log_groups.values():
        assert lg["Properties"]["RetentionInDays"] == 90
        assert lg["DeletionPolicy"] == "Retain"
    queue = next(iter(_resources(template, "AWS::SQS::Queue").values()))
    assert queue["Properties"]["SqsManagedSseEnabled"] is True


def test_alarms_on_errors_and_duration(templates: dict[str, dict[str, Any]]) -> None:
    alarms = _resources(templates["AcquireKitAgent"], "AWS::CloudWatch::Alarm").values()
    metrics = sorted(a["Properties"]["MetricName"] for a in alarms)
    assert metrics == ["Duration"] * 5 + ["Errors"] * 5


def test_guardrail_has_prompt_attack_filter(templates: dict[str, dict[str, Any]]) -> None:
    template = templates["AcquireKitAgent"]
    guardrail = next(iter(_resources(template, "AWS::Bedrock::Guardrail").values()))
    filters = guardrail["Properties"]["ContentPolicyConfig"]["FiltersConfig"]
    assert {"Type": "PROMPT_ATTACK", "InputStrength": "HIGH", "OutputStrength": "NONE"} in filters
    assert "GuardrailIdOutput" in template["Outputs"]
    for f in _resources(template, "AWS::Lambda::Function").values():
        env = f["Properties"]["Environment"]["Variables"]
        bedrock_tool = f["Properties"]["Handler"].split(".")[-2] in {"security", "merge_plan"}
        assert ("ACQUIREKIT_GUARDRAIL_ID" in env) is bedrock_tool
    stmts = _role_statements(templates, "AcquireKitMergePlanRole")
    assert "bedrock:ApplyGuardrail" in _actions(stmts)


def test_agent_stack_keeps_bedrock_agent_with_five_action_groups(
    templates: dict[str, dict[str, Any]],
) -> None:
    agent = next(iter(_resources(templates["AcquireKitAgent"], "AWS::Bedrock::Agent").values()))
    assert len(agent["Properties"]["ActionGroups"]) == 5


def test_missing_account_allow_list_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="acquired_account_ids"):
        synth(tmp_path, {"acquired_account_ids": ""})


def test_bad_account_id_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="invalid account IDs"):
        synth(tmp_path, {"acquired_account_ids": "12345"})


def test_org_id_and_permissions_boundary(tmp_path: Path) -> None:
    boundary = "arn:aws:iam::111111111111:policy/AcquireKitBoundary"
    out = synth(tmp_path, {"acquired_org_id": "o-abcdefghij", "permissions_boundary_arn": boundary})
    stmts = _role_statements(out, "AcquireKitTrackerRole")
    acquired = [s for s in stmts if s.get("Sid") == "AssumeAcquiredReadOnlyRoles"][0]
    assert acquired["Condition"] == {"StringEquals": {"aws:ResourceOrgID": "o-abcdefghij"}}
    roles = _resources(out["AcquireKitIam"], "AWS::IAM::Role").values()
    assert roles and all(r["Properties"]["PermissionsBoundary"] == boundary for r in roles)


def test_cdk_nag_is_active(tmp_path: Path) -> None:
    """A non-compliant bucket must fail synth, proving the nag pack runs."""
    from aws_cdk import Stack
    from aws_cdk import aws_s3 as s3

    layer = tmp_path / "layer" / "python"
    layer.mkdir(parents=True)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("ACQUIREKIT_LAYER_DIR", str(layer.parent))
        mp.setenv("CDK_OUTDIR", str(tmp_path / "cdk.out"))
        from app import build_app

        app = build_app({"acquired_account_ids": ACQUIRED[0]})
        s3.Bucket(Stack(app, "NagProbe"), "Plain")
        with pytest.raises(Exception, match="ValidationFailed"):
            app.synth()
