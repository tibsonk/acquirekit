"""Tests for the landing-zone readiness check (no live AWS)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws

from acquirekit import cli
from acquirekit.agent.tools.landing_zone.analyzer import analyze, suggest_target_ou
from acquirekit.agent.tools.landing_zone.collector import (
    collect_account_state,
    collect_control_tower,
    collect_organization,
    parse_policy_content,
)
from acquirekit.outputs.schemas.conflict_schema import ConflictReport
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.landing_zone_schema import (
    AcquiredAccountState,
    LandingZoneReport,
    OrganizationSnapshot,
)

DEMO = Path(cli.__file__).resolve().parent / "demo_data"


def _load() -> tuple[OrganizationSnapshot, AcquiredAccountState, EnvironmentInventory]:
    return (
        OrganizationSnapshot.model_validate_json((DEMO / "organization_snapshot.json").read_text()),
        AcquiredAccountState.model_validate_json((DEMO / "account_state.json").read_text()),
        EnvironmentInventory.model_validate_json((DEMO / "acquired_inventory.json").read_text()),
    )


def _ids(report: LandingZoneReport) -> set[str]:
    return {f.finding_id for f in report.findings}


def test_demo_data_gives_expected_findings() -> None:
    report = analyze(*_load())
    assert {
        "LZ-CT-001",
        "LZ-CT-005",
        "LZ-REGION-p-regions01",
        "LZ-ROOT-001",
        "LZ-SCP-lambda",
        "LZ-RCP-001",
        "LZ-SEC-GuardDuty",
        "LZ-ORG-003",
    } <= _ids(report)
    assert report.target_ou is not None and report.target_ou.create
    assert all(f.recommended_resolution for f in report.findings)
    severities = [f.severity.value for f in report.findings]
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    assert severities == sorted(severities, key=order.index)


def test_management_account_and_member_account_are_flagged() -> None:
    snap, acc, inv = _load()
    own = acc.model_copy(
        update={"organization_id": "o-old", "organization_management_account_id": acc.account_id}
    )
    assert "LZ-ORG-001" in _ids(analyze(snap, own, inv))
    member = acc.model_copy(
        update={"organization_id": "o-old", "organization_management_account_id": "999999999999"}
    )
    ids = _ids(analyze(snap, member, inv))
    assert "LZ-ORG-002" in ids and "LZ-ORG-003" not in ids


def test_onboarding_ou_is_suggested_and_target_ou_changes_policies() -> None:
    snap, acc, inv = _load()
    snap.ous.append(
        snap.ous[0].model_copy(
            update={
                "ou_id": "ou-ex01-onboard1",
                "name": "Acquisitions",
                "parent_id": snap.root_id,
                "path": "Root/Acquisitions",
            }
        )  # fmt: skip
    )
    pick = suggest_target_ou(snap)
    assert pick.ou_id == "ou-ex01-onboard1" and not pick.create
    # An SCP attached only to the Workloads OU does not apply to the onboarding OU.
    snap.policies[2].target_ids = ["ou-ex01-worklo01"]
    assert "LZ-SCP-lambda" not in _ids(analyze(snap, acc, inv))
    assert "LZ-SCP-lambda" in _ids(analyze(snap, acc, inv, target_ou_id="ou-ex01-prod0001"))


def test_deny_all_except_allow_list_blocks_unlisted_services() -> None:
    snap, acc, inv = _load()
    snap.policies[2].unconditional_denied_actions = []
    snap.policies[2].deny_all_except_services = ["s3", "ec2"]
    report = analyze(snap, acc, inv)
    assert "LZ-SCP-lambda" in _ids(report) and "LZ-SCP-s3" not in _ids(report)


def test_parse_policy_content() -> None:
    region = {
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1"]}},
            },
            {"Effect": "Deny", "Action": ["ec2:*"], "Resource": "*"},
            {"Effect": "Deny", "NotAction": ["s3:*", "iam:*"], "Resource": "*"},
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
        ]
    }
    out = parse_policy_content(json.dumps(region))
    assert out["allowed_regions"] == ["eu-west-1"]
    assert out["unconditional_denied_actions"] == ["ec2:*"]
    assert out["deny_all_except_services"] == ["iam", "s3"]
    assert parse_policy_content("not json")["allowed_regions"] is None


@mock_aws
def test_collect_organization_reads_ous_policies_and_access() -> None:
    org = boto3.client("organizations", region_name="us-east-1")
    org.create_organization(FeatureSet="ALL")
    root = org.list_roots()["Roots"][0]["Id"]
    org.enable_policy_type(RootId=root, PolicyType="SERVICE_CONTROL_POLICY")
    ou = org.create_organizational_unit(ParentId=root, Name="Workloads")["OrganizationalUnit"]
    content = json.dumps({"Statement": [{"Effect": "Deny", "Action": "ec2:*", "Resource": "*"}]})
    pol = org.create_policy(
        Content=content, Description="d", Name="NoEc2", Type="SERVICE_CONTROL_POLICY"
    )["Policy"]["PolicySummary"]
    org.attach_policy(PolicyId=pol["Id"], TargetId=ou["Id"])
    snap = collect_organization(org)
    assert snap.feature_set == "ALL" and snap.root_id == root
    assert [o.path for o in snap.ous] == ["Root/Workloads"]
    custom = next(p for p in snap.policies if p.name == "NoEc2")
    assert custom.target_ids == [ou["Id"]]
    assert custom.unconditional_denied_actions == ["ec2:*"]
    assert not snap.control_tower.enabled


class _FakeControlTower:
    """Stands in for the controltower client (moto has no Control Tower)."""

    def get_paginator(self, op: str) -> Any:
        data = {
            "list_landing_zones": {
                "landingZones": [{"arn": "arn:aws:controltower:us-east-1:1:lz/X"}]
            },
            "list_enabled_controls": {
                "enabledControls": [
                    {"controlIdentifier": "AWS-GR_X", "statusSummary": {"status": "SUCCEEDED"}}
                ]
            },
            "list_enabled_baselines": {"enabledBaselines": [{"baselineIdentifier": "b-1"}]},
        }[op]

        class _P:
            def paginate(self, **_: Any) -> list[dict[str, Any]]:
                return [data]

        return _P()

    def get_landing_zone(self, **_: Any) -> dict[str, Any]:
        return {
            "landingZone": {
                "version": "3.3",
                "status": "ACTIVE",
                "driftStatus": {"status": "DRIFTED"},
                "manifest": {"governedRegions": ["us-east-1"]},
            }
        }


def test_collect_control_tower_and_drift_finding() -> None:
    snap, acc, inv = _load()
    warnings: list[str] = []
    state = collect_control_tower(_FakeControlTower(), snap, warnings)
    assert state.enabled and state.drift_status == "DRIFTED"
    assert state.governed_regions == ["us-east-1"] and state.enabled_baselines == ["b-1"]
    assert len(state.enabled_controls) == len(snap.ous)
    snap.control_tower = state
    assert "LZ-CT-004" in _ids(analyze(snap, acc, inv))


@mock_aws
def test_collect_account_state_standalone_account() -> None:
    class _Session:
        def client(self, service: str, region: str | None = None) -> Any:
            return boto3.client(service, region_name=region or "us-east-1")  # type: ignore[call-overload]

    state = collect_account_state(_Session(), "123456789012", ["us-east-1"])
    assert state.root_mfa_enabled is False and state.root_has_access_keys is False
    assert state.guardduty == [] and state.config_recorders == []
    assert state.organization_id is None


@mock_aws
def test_client_creation_error_does_not_abort_account_read() -> None:
    from botocore.exceptions import InvalidRegionError

    class _Session:
        def client(self, service: str, region: str | None = None) -> Any:
            if service in ("guardduty", "securityhub"):
                raise InvalidRegionError(region_name=region)
            return boto3.client(service, region_name=region or "us-east-1")  # type: ignore[call-overload]

    state = collect_account_state(_Session(), "123456789012", ["us-east-1"])
    assert any(w.startswith("guardduty:CreateClient") for w in state.warnings)
    assert any(w.startswith("securityhub:CreateClient") for w in state.warnings)
    assert state.root_mfa_enabled is False


def test_landing_zone_check_cli_and_merge_plan_report(tmp_path: Path) -> None:
    inv = DEMO / "acquired_inventory.json"
    argv = [
        "landing-zone", "check", "--inventory", str(inv),
        "--org-snapshot", str(DEMO / "organization_snapshot.json"),
        "--account-state", str(DEMO / "account_state.json"),
        "--output-dir", str(tmp_path),
    ]  # fmt: skip
    assert cli.main(argv) == 0
    report = LandingZoneReport.model_validate_json(
        (tmp_path / "landing_zone_report.json").read_text()
    )
    assert report.findings
    assert "Suggested target OU" in (tmp_path / "landing_zone_report.md").read_text()
    from acquirekit.report import build_report

    html = build_report(tmp_path).read_text()
    assert "Landing-zone readiness" in html and "LZ-CT-001" in html


def test_cli_errors_on_missing_input(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(
        [
            "landing-zone",
            "check",
            "--inventory",
            "/nope",
            "--org-snapshot",
            "/nope",
            "--account-state",
            "/nope",
        ]
    )
    assert code == 2 and "error" in capsys.readouterr().err


def test_generated_timestamps_are_utc() -> None:
    report = analyze(*_load(), now=datetime(2025, 1, 1, tzinfo=UTC))
    assert report.generated_at.tzinfo is not None


def test_demo_puts_landing_zone_into_plan_markdown_and_report(tmp_path: Path) -> None:
    from acquirekit.agent.tools.merge_plan import PromptAssembler
    from acquirekit.demo import run_demo
    from acquirekit.outputs.schemas.merge_plan_schema import MergePlan

    assert run_demo(tmp_path) == 0
    plan = MergePlan.model_validate_json((tmp_path / "merge_plan.json").read_text())
    assert plan.landing_zone is not None and plan.landing_zone.findings
    assert "## Landing-Zone Readiness" in (tmp_path / "merge_plan.md").read_text()
    assert "LZ-CT-001" in (tmp_path / "report.html").read_text()
    spec = PromptAssembler()._get_schema_spec()
    assert "landing_zone" not in spec and "LandingZoneFinding" not in spec
    prompt = PromptAssembler().assemble(
        EnvironmentInventory.model_validate_json((DEMO / "acquired_inventory.json").read_text()),
        ConflictReport.model_validate_json((tmp_path / "conflict_report.json").read_text()),
        None,
        plan.landing_zone,
    )
    assert "LZ-CT-001" in prompt and "Landing-Zone Readiness" in prompt
