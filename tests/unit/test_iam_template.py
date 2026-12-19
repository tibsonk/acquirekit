"""Tests for the IAM CloudFormation templates in acquirekit/iam/."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from acquirekit.iam.cfn_yaml import IAM_DIR, load_yaml_template

DISCOVERY = Path(__file__).parents[2] / "acquirekit" / "agent" / "tools" / "discovery"


def _discovery_source() -> str:
    """All Python source of the discovery package, joined."""
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(DISCOVERY.rglob("*.py")))


# boto3 client name -> IAM service prefix, where they differ.
_PREFIX = {
    "elbv2": "elasticloadbalancing",
    "efs": "elasticfilesystem",
    "opensearch": "es",
    "resource-explorer-2": "resource-explorer-2",
    "lambda": "lambda",
}

_MUTATING = re.compile(r":(Create|Put|Delete|Update|Run|Terminate|Modify|Attach|Detach|Start|Stop)")


def _role(template: dict[str, Any], name: str) -> dict[str, Any]:
    return template["Resources"][name]["Properties"]  # type: ignore[no-any-return]


def _not_actions(props: dict[str, Any]) -> list[str]:
    stmt = props["Policies"][0]["PolicyDocument"]["Statement"][0]
    assert stmt["Effect"] == "Deny"
    return list(stmt["NotAction"])


@pytest.fixture(scope="module")
def acquired() -> dict[str, Any]:
    return load_yaml_template(IAM_DIR / "acquired_role.yaml")


def test_json_matches_yaml(acquired: dict[str, Any]) -> None:
    on_disk = json.loads((IAM_DIR / "acquired_role.json").read_text())
    assert on_disk == acquired


def test_trust_policy_and_session(acquired: dict[str, Any]) -> None:
    props = _role(acquired, "AcquireKitReadOnlyRole")
    assert props["MaxSessionDuration"] == 3600
    stmt = props["AssumeRolePolicyDocument"]["Statement"][0]
    assert stmt["Condition"]["StringEquals"]["sts:ExternalId"] == {"Ref": "ExternalId"}
    assert stmt["Principal"]["AWS"] == {"Ref": "TrustedRoleArns"}
    assert stmt["Condition"]["StringEquals"]["aws:PrincipalAccount"] == {"Ref": "ParentAccountId"}
    param = acquired["Parameters"]["TrustedRoleArns"]
    assert param["Type"] == "CommaDelimitedList"
    pattern = re.compile(param["AllowedPattern"])
    operator = "arn:aws:iam::111111111111:role/Operator"
    lam = "arn:aws:iam::111111111111:role/AcquireKitDiscoveryRole"
    assert pattern.fullmatch(operator) and pattern.fullmatch(f"{operator},{lam}")
    assert not pattern.fullmatch("") and not pattern.fullmatch("arn:aws:iam::1:role/x")
    assert set(props["ManagedPolicyArns"]) == {
        "arn:aws:iam::aws:policy/SecurityAudit",
        "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess",
    }


def test_deny_allow_list_is_read_only(acquired: dict[str, Any]) -> None:
    actions = _not_actions(_role(acquired, "AcquireKitReadOnlyRole"))
    assert "sts:AssumeRole" not in actions
    assert "s3:HeadBucket" not in actions
    assert "sts:GetCallerIdentity" in actions
    assert [a for a in actions if _MUTATING.search(a)] == []


def test_deny_covers_every_discovery_client(acquired: dict[str, Any]) -> None:
    actions = _not_actions(_role(acquired, "AcquireKitReadOnlyRole"))
    prefixes = {a.split(":")[0] for a in actions}
    clients = set(re.findall(r'\.client\(\s*"([a-z0-9-]+)"', _discovery_source()))
    assert clients, "no boto3 clients found in discovery.py"
    missing = {_PREFIX.get(c, c) for c in clients} - prefixes
    assert not missing, f"deny allow-list lacks services: {sorted(missing)}"


def test_parent_role_trusts_discovery_only() -> None:
    template = json.loads((IAM_DIR / "parent_role.json").read_text())
    props = _role(template, "AcquireKitParentReaderRole")
    stmt = props["AssumeRolePolicyDocument"]["Statement"][0]
    assert stmt["Principal"]["AWS"] == {"Ref": "DiscoveryRoleArn"}
    assert [a for a in _not_actions(props) if _MUTATING.search(a)] == []


_SENSITIVE_DENY = {
    "s3:GetObject*",
    "ec2:GetPasswordData",
    "ec2:GetConsoleOutput",
    "ec2:GetConsoleScreenshot",
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter*",
    "kms:Decrypt",
    "lambda:GetFunction",
    "ecs:DescribeTaskDefinition",
    "cloudformation:GetTemplate",
    "codebuild:BatchGetProjects",
    "states:DescribeStateMachine",
}


def _sensitive_deny(props: dict[str, Any]) -> set[str]:
    stmts = props["Policies"][0]["PolicyDocument"]["Statement"]
    deny = [s for s in stmts if s["Sid"] == "DenySensitiveDataReads"]
    assert len(deny) == 1 and deny[0]["Effect"] == "Deny"
    return set(deny[0]["Action"])


_LANDING_ZONE_READS = (
    "organizations:DescribeOrganization",
    "organizations:ListRoots",
    "organizations:ListOrganizationalUnitsForParent",
    "organizations:ListAccountsForParent",
    "organizations:ListPolicies",
    "organizations:DescribePolicy",
    "organizations:ListTargetsForPolicy",
    "organizations:ListAWSServiceAccessForOrganization",
    "organizations:ListDelegatedAdministrators",
    "organizations:ListDelegatedServicesForAccount",
    "controltower:ListLandingZones",
    "controltower:GetLandingZone",
    "controltower:ListEnabledControls",
    "controltower:ListEnabledBaselines",
)


def test_read_roles_deny_sensitive_data_reads(acquired: dict[str, Any]) -> None:
    assert _sensitive_deny(_role(acquired, "AcquireKitReadOnlyRole")) == _SENSITIVE_DENY
    parent = json.loads((IAM_DIR / "parent_role.json").read_text())
    assert _sensitive_deny(_role(parent, "AcquireKitParentReaderRole")) == _SENSITIVE_DENY


def test_discovery_never_calls_denied_apis() -> None:
    source = _discovery_source()
    for call in (
        "get_object(",
        "get_function(",
        "get_secret_value(",
        "get_parameter",
        "decrypt(",
        "describe_task_definition",
        '"get_template"',
        ".get_template(",
        "batch_get_projects",
        "describe_state_machine",
    ):
        assert call not in source, call


def test_get_function_configuration_stays_allowed(acquired: dict[str, Any]) -> None:
    """Discovery calls it for VPC-attached Lambdas, so it must not be denied."""
    assert "get_function_configuration(" in _discovery_source()
    props = _role(acquired, "AcquireKitReadOnlyRole")
    assert "lambda:GetFunctionConfiguration" not in _sensitive_deny(props)
    assert "lambda:Get*" in _not_actions(props)


def test_cdk_sensitive_deny_matches_templates() -> None:
    pytest.importorskip("aws_cdk")
    from deploy.cdk.stacks.iam_stack import SENSITIVE_DATA_READS

    assert set(SENSITIVE_DATA_READS) == _SENSITIVE_DENY


@pytest.mark.parametrize("name", ["acquired_role.json", "parent_role.json"])
def test_optional_permissions_boundary(name: str) -> None:
    template = json.loads((IAM_DIR / name).read_text())
    assert template["Parameters"]["PermissionsBoundaryArn"]["Default"] == ""
    role = next(r for r in template["Resources"].values() if r["Type"] == "AWS::IAM::Role")
    assert role["Properties"]["PermissionsBoundary"] == {
        "Fn::If": [
            "HasPermissionsBoundary",
            {"Ref": "PermissionsBoundaryArn"},
            {"Ref": "AWS::NoValue"},
        ]
    }


def test_no_new_allow_in_customer_role(acquired: dict[str, Any]) -> None:
    """The customer role grants through the two AWS read-only managed policies and two Allows.

    The Allows are ``ce:GetCostAndUsage`` and ``resource-explorer-2:Search``, which neither
    managed policy grants.
    """
    props = _role(acquired, "AcquireKitReadOnlyRole")
    stmts = [s for p in props["Policies"] for s in p["PolicyDocument"]["Statement"]]
    allows = [s for s in stmts if s["Effect"] != "Deny"]
    assert [(s["Sid"], s["Action"]) for s in allows] == [
        ("AllowCostRead", "ce:GetCostAndUsage"),
        ("AllowResourceExplorerSearch", "resource-explorer-2:Search"),
    ]
    assert all(s["Resource"] == "*" for s in allows)
    assert any(s["Effect"] == "Deny" for s in stmts)


def test_external_id_min_length_16(acquired: dict[str, Any]) -> None:
    assert acquired["Parameters"]["ExternalId"]["MinLength"] == 16


def test_landing_zone_calls_are_allowed_by_the_read_roles(acquired: dict[str, Any]) -> None:
    lz = IAM_DIR.parent / "agent" / "tools" / "landing_zone"
    # Acquired side: clients the account-state collector opens through the assumed role.
    source = (lz / "collector.py").read_text(encoding="utf-8")
    account_part = source[source.index("def collect_account_state") :]
    clients = set(re.findall(r'\.client\(\s*"([a-z0-9-]+)"', account_part))
    prefixes = {a.split(":")[0] for a in _not_actions(_role(acquired, "AcquireKitReadOnlyRole"))}
    assert clients and clients <= prefixes, sorted(clients - prefixes)
    # Parent side: Organizations and Control Tower list/get calls.
    parent = json.loads((IAM_DIR / "parent_role.json").read_text())
    parent_actions = _not_actions(_role(parent, "AcquireKitParentReaderRole"))
    for action in _LANDING_ZONE_READS:
        assert action in parent_actions
    # Exact actions, no wildcards, for Organizations and Control Tower.
    assert not {
        a
        for a in parent_actions
        if a.endswith("*") and a.split(":")[0] in {"organizations", "controltower"}
    }
    assert 'boto3.client("controltower"' in (lz / "cli.py").read_text(encoding="utf-8")
