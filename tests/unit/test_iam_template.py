"""Tests for the IAM CloudFormation templates in src/iam/."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from src.iam.cfn_yaml import IAM_DIR, load_yaml_template

DISCOVERY = Path(__file__).parents[2] / "src" / "agent" / "tools" / "discovery.py"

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
    assert stmt["Principal"]["AWS"] == {"Ref": "AgentRoleArn"}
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
    clients = set(re.findall(r'\.client\(\s*"([a-z0-9-]+)"', DISCOVERY.read_text()))
    assert clients, "no boto3 clients found in discovery.py"
    missing = {_PREFIX.get(c, c) for c in clients} - prefixes
    assert not missing, f"deny allow-list lacks services: {sorted(missing)}"


def test_agent_role_limits_bedrock_to_sonnet() -> None:
    template = json.loads((IAM_DIR / "agent_execution_role.json").read_text())
    props = _role(template, "AcquireKitAgentExecutionRole")
    principals = [s["Principal"]["Service"] for s in props["AssumeRolePolicyDocument"]["Statement"]]
    assert "bedrock.amazonaws.com" in principals
    statements = {s["Sid"]: s for s in props["Policies"][0]["PolicyDocument"]["Statement"]}
    bedrock = statements["InvokeSonnetOnly"]
    assert sorted(bedrock["Action"]) == [
        "bedrock:InvokeModel",
        "bedrock:InvokeModelWithResponseStream",
    ]
    assert all("claude-sonnet" in json.dumps(r) or "ExpectedModelId" in json.dumps(r)
               for r in bedrock["Resource"])
    assert "claude-sonnet" in template["Parameters"]["ExpectedModelId"]["Default"]
    assert statements["AssumeReadOnlyRoles"]["Action"] == "sts:AssumeRole"


def test_parent_role_trusts_agent_only() -> None:
    template = json.loads((IAM_DIR / "parent_role.json").read_text())
    props = _role(template, "AcquireKitParentReaderRole")
    stmt = props["AssumeRolePolicyDocument"]["Statement"][0]
    assert stmt["Principal"]["AWS"] == {"Ref": "AgentRoleArn"}
    assert [a for a in _not_actions(props) if _MUTATING.search(a)] == []
