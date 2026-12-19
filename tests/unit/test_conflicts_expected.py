"""Conflict detection leaves out roles and default VPCs that exist in every account."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from acquirekit.agent.tools.conflicts import ConflictDetector
from acquirekit.agent.tools.conflicts.expected import is_expected_role
from acquirekit.outputs.schemas.conflict_schema import ConflictEntry, ConflictType
from acquirekit.outputs.schemas.inventory_schema import (
    EnvironmentInventory,
    IamRoleSummary,
    Severity,
    SubnetSummary,
    VpcSummary,
)

ACQUIRED = "111111111111"
PARENT = "222222222222"
OUTSIDE = "333333333333"


def _trust(account: str) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }


def _role(
    account: str,
    name: str,
    *,
    path: str = "/",
    trust: dict[str, Any] | None = None,
    policies: list[str] | None = None,
) -> IamRoleSummary:
    return IamRoleSummary(
        role_name=name,
        arn=f"arn:aws:iam::{account}:role{path}{name}",
        trust_policy=trust or {"Version": "2012-10-17", "Statement": []},
        attached_managed_policies=policies or [],
    )


def _vpc(vpc_id: str, cidr: str, *, default: bool = False) -> VpcSummary:
    return VpcSummary(
        vpc_id=vpc_id,
        region="us-east-1",
        cidr_block=cidr,
        is_default=default,
        subnets=[
            SubnetSummary(
                subnet_id=f"subnet-{vpc_id[4:]}",
                cidr_block=cidr.replace("/16", "/20"),
                availability_zone="us-east-1a",
                is_public=False,
            )
        ],
    )


def _inventory(
    account: str, roles: list[IamRoleSummary], vpcs: list[VpcSummary]
) -> EnvironmentInventory:
    return EnvironmentInventory(
        account_id=account,
        scan_timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=0,
        iam_roles=roles,
        vpcs=vpcs,
        scan_duration_seconds=1.0,
        scan_profile="test",
    )


def _of(report: Any, kind: ConflictType) -> list[ConflictEntry]:
    return [c for c in report.conflicts if c.conflict_type == kind]


@pytest.mark.parametrize(
    ("name", "path"),
    [
        ("AWSServiceRoleForSupport", "/aws-service-role/support.amazonaws.com/"),
        ("SomeLinkedRole", "/aws-service-role/example.amazonaws.com/"),
        ("AWSReservedSSO_Admin_0123456789abcdef", "/aws-reserved/sso.amazonaws.com/"),
        ("AWSControlTowerExecution", "/"),
        ("aws-controltower-ConfigRecorderRole", "/"),
        ("OrganizationAccountAccessRole", "/"),
        ("stacksets-exec-0123456789abcdef", "/"),
        ("cdk-hnb659fds-cfn-exec-role-111111111111-us-east-1", "/"),
        ("AcquireKitReadOnlyRole", "/"),
    ],
)
def test_expected_role_names(name: str, path: str) -> None:
    assert is_expected_role(name, f"arn:aws:iam::{ACQUIRED}:role{path}{name}")


@pytest.mark.parametrize("name", ["cdk-notes-reader", "AppDeployRole", "Admin"])
def test_ordinary_role_names_are_not_expected(name: str) -> None:
    assert not is_expected_role(name, f"arn:aws:iam::{ACQUIRED}:role/{name}")


def test_expected_roles_make_one_info_naming_entry_and_real_collision_stays() -> None:
    shared = [
        "AWSServiceRoleForSupport",
        "AWSControlTowerExecution",
        "OrganizationAccountAccessRole",
    ]
    acquired = _inventory(
        ACQUIRED,
        [_role(ACQUIRED, n) for n in [*shared, "BillingExport"]],
        [],
    )
    parent = _inventory(PARENT, [_role(PARENT, n) for n in [*shared, "BillingExport"]], [])
    naming = _of(ConflictDetector().detect(acquired, parent), ConflictType.NAMING_COLLISION)
    info = [c for c in naming if c.severity == Severity.INFO]
    high = [c for c in naming if c.severity == Severity.HIGH]
    assert len(info) == 1
    assert all(name in info[0].description for name in shared)
    assert [c.metadata["colliding_name"] for c in high] == ["BillingExport"]


def test_operator_role_is_expected_with_pattern_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    acquired = _inventory(ACQUIRED, [_role(ACQUIRED, "OperatorSignIn")], [])
    parent = _inventory(PARENT, [_role(PARENT, "OperatorSignIn")], [])
    assert _of(ConflictDetector().detect(acquired, parent), ConflictType.NAMING_COLLISION)[
        0
    ].severity == (Severity.HIGH)
    by_arg = ConflictDetector(expected_roles=["Operator*"]).detect(acquired, parent)
    assert [c.severity for c in _of(by_arg, ConflictType.NAMING_COLLISION)] == [Severity.INFO]
    monkeypatch.setenv("ACQUIREKIT_EXPECTED_ROLES", "OperatorSignIn, Other")
    by_env = ConflictDetector().detect(acquired, parent)
    assert [c.severity for c in _of(by_env, ConflictType.NAMING_COLLISION)] == [Severity.INFO]


def test_iam_external_trust_known_to_parent_is_info_but_new_trust_stays_high() -> None:
    acquired = _inventory(
        ACQUIRED,
        [
            _role(ACQUIRED, "ToolingRole", trust=_trust(OUTSIDE)),
            _role(ACQUIRED, "VendorRole", trust=_trust(OUTSIDE)),
            _role(ACQUIRED, "Admin", policies=["arn:aws:iam::aws:policy/AdministratorAccess"]),
        ],
        [],
    )
    parent = _inventory(
        PARENT,
        [
            _role(PARENT, "ToolingRole", trust=_trust(OUTSIDE)),
            _role(PARENT, "Admin", policies=["arn:aws:iam::aws:policy/AdministratorAccess"]),
        ],
        [],
    )
    iam = _of(ConflictDetector().detect(acquired, parent), ConflictType.IAM_CONTRADICTION)
    assert sorted(c.severity.value for c in iam) == ["HIGH", "INFO"]
    high = next(c for c in iam if c.severity == Severity.HIGH)
    assert high.metadata["role_name"] == "VendorRole"
    info = next(c for c in iam if c.severity == Severity.INFO)
    assert "ToolingRole" in info.description
    assert "Admin" in info.description


def test_service_linked_role_with_external_trust_is_not_raised_but_wildcard_is() -> None:
    wildcard = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}],
    }
    acquired = _inventory(
        ACQUIRED,
        [
            _role(
                ACQUIRED,
                "AWSServiceRoleForExample",
                path="/aws-service-role/example.amazonaws.com/",
                trust=_trust(OUTSIDE),
            ),
            _role(ACQUIRED, "AWSControlTowerExecution", trust=wildcard),
        ],
        [],
    )
    parent = _inventory(PARENT, [], [])
    iam = _of(ConflictDetector().detect(acquired, parent), ConflictType.IAM_CONTRADICTION)
    assert sorted((c.severity.value, c.metadata.get("contradiction")) for c in iam) == [
        ("CRITICAL", "wildcard_principal"),
        ("INFO", None),
    ]


def test_default_vpcs_overlapping_default_vpcs_make_one_info_entry() -> None:
    acquired = _inventory(
        ACQUIRED,
        [],
        [_vpc("vpc-aaa1", "172.31.0.0/16", default=True), _vpc("vpc-aaa2", "10.0.0.0/16")],
    )
    parent = _inventory(
        PARENT,
        [],
        [
            _vpc("vpc-bbb1", "172.31.0.0/16", default=True),
            _vpc("vpc-bbb2", "10.0.0.0/16"),
            _vpc("vpc-bbb3", "10.0.0.0/16"),
        ],
    )
    cidr = _of(ConflictDetector().detect(acquired, parent), ConflictType.CIDR_OVERLAP)
    assert [c.severity for c in cidr if c.severity == Severity.INFO] == [Severity.INFO]
    # The created VPCs overlap, so CRITICAL stays; their subnets are HIGH.
    assert any(c.severity == Severity.CRITICAL for c in cidr)
    assert not any("172.31" in c.title for c in cidr if c.severity != Severity.INFO)


def test_default_vpc_overlapping_a_created_vpc_stays_critical() -> None:
    acquired = _inventory(ACQUIRED, [], [_vpc("vpc-aaa1", "172.31.0.0/16", default=True)])
    parent = _inventory(PARENT, [], [_vpc("vpc-bbb1", "172.31.0.0/16")])
    cidr = _of(ConflictDetector().detect(acquired, parent), ConflictType.CIDR_OVERLAP)
    assert any(c.severity == Severity.CRITICAL for c in cidr)
    assert not any(c.severity == Severity.INFO for c in cidr)
