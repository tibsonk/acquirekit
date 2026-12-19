"""Cross-check: every AWS call Discovery makes is allowed by the customer role (B-12).

The customer role (``acquirekit/iam/acquired_role.yaml``) denies everything outside a
``NotAction`` allow list and denies a short list of sensitive reads. This test
extracts each boto3 client operation that ``discovery.py`` calls (directly or
through a paginator) and checks it against both Deny statements.

Limits (shortcut): it does not check the Allow side (SecurityAudit and
ViewOnlyAccess managed policies are not available offline), and it only sees
calls made on variables named ``client`` or ``*_client`` or ``*_global``.
Helpers that receive a client are resolved to the services Discovery uses.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from fnmatch import fnmatchcase
from pathlib import Path

import boto3
import pytest

from acquirekit.iam.cfn_yaml import load_yaml_template

ROOT = Path(__file__).resolve().parents[2]
DISCOVERY = ROOT / "acquirekit" / "agent" / "tools" / "discovery"


def _discovery_source() -> str:
    """All Python source of the discovery package, joined."""
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(DISCOVERY.rglob("*.py")))


ROLE_TEMPLATE = ROOT / "acquirekit" / "iam" / "acquired_role.yaml"

# boto3 service name -> IAM action prefix, where they differ.
_IAM_PREFIX = {
    "elbv2": "elasticloadbalancing",
    "efs": "elasticfilesystem",
    "opensearch": "es",
}
# boto3 method -> IAM action, where the IAM action is not the API operation name.
_IAM_ACTION_OVERRIDE = {
    ("s3", "list_buckets"): "s3:ListAllMyBuckets",
    ("s3", "head_bucket"): "s3:ListBucket",
    ("s3", "list_objects"): "s3:ListBucket",
    ("s3", "list_objects_v2"): "s3:ListBucket",
}
# Operations that fail today. Each entry is listed in the handover; remove it
# when acquirekit/iam/acquired_role.yaml is fixed.
_KNOWN_GAPS: dict[str, str] = {}

_CLIENT_VAR = re.compile(r"(^client$|_client$|_global$)")


def _policy_statements() -> tuple[list[str], list[str]]:
    """Return (NotAction allow-list of the mutation Deny, Action list of the sensitive Deny)."""
    template = load_yaml_template(ROLE_TEMPLATE)
    props = template["Resources"]["AcquireKitReadOnlyRole"]["Properties"]
    statements = props["Policies"][0]["PolicyDocument"]["Statement"]
    not_action: list[str] = []
    sensitive: list[str] = []
    for st in statements:
        assert st["Effect"] == "Deny"
        if "NotAction" in st:
            not_action = list(st["NotAction"])
        else:
            sensitive = list(st["Action"])
    assert not_action and sensitive
    return not_action, sensitive


def _matches(action: str, patterns: list[str]) -> bool:
    return any(fnmatchcase(action.lower(), p.lower()) for p in patterns)


def is_denied(action: str) -> str | None:
    """Return the reason the role would deny ``action``, or ``None`` when it is allowed."""
    not_action, sensitive = _policy_statements()
    if not _matches(action, not_action):
        return "not in the NotAction allow list (DenyAllExceptReadOnly)"
    if _matches(action, sensitive):
        return "listed in DenySensitiveDataReads"
    return None


def _called_operations() -> Iterator[tuple[str | None, str]]:
    """Yield ``(service or None, boto3 method)`` for every client call in discovery.py."""
    tree = ast.Module(
        body=[
            n
            for p in sorted(DISCOVERY.rglob("*.py"))
            for n in ast.parse(p.read_text(encoding="utf-8")).body
        ],
        type_ignores=[],
    )
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        local_services: dict[str, str] = {}
        for node in ast.walk(fn):
            if (
                isinstance(node, ast.Assign)
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Attribute)
                and node.value.func.attr == "client"
                and node.value.args
                and isinstance(node.value.args[0], ast.Constant)
                and isinstance(node.targets[0], ast.Name)
            ):
                local_services[node.targets[0].id] = str(node.value.args[0].value)
        services = set(local_services.values())
        for node in ast.walk(fn):
            # ``_collect_paginated(client=..., operation="describe_x", service="rds")``
            if isinstance(node, ast.Call):
                kwargs = {
                    kw.arg: kw.value.value
                    for kw in node.keywords
                    if kw.arg and isinstance(kw.value, ast.Constant)
                }
                if isinstance(kwargs.get("operation"), str):
                    svc = kwargs.get("service")
                    yield (svc if isinstance(svc, str) else None), str(kwargs["operation"])
            # ``client.describe_x(...)``, ``client.get_paginator("describe_x")``,
            # and references such as ``_safe_call(client.get_x, ...)``.
            if not isinstance(node, ast.Attribute):
                continue
            target = node.value
            if not (isinstance(target, ast.Name) and _CLIENT_VAR.search(target.id)):
                continue
            service = local_services.get(target.id)
            if service is None and len(services) == 1:
                service = next(iter(services))
            if node.attr not in {"get_paginator", "get_waiter", "can_paginate", "close", "meta"}:
                yield service, node.attr
    # ``client.get_paginator("describe_x")``
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get_paginator"
            and node.args
            and isinstance(node.args[0], ast.Constant)
        ):
            yield None, str(node.args[0].value)


def _discovery_services() -> set[str]:
    return set(re.findall(r'\.client\(\s*"([a-z0-9-]+)"', _discovery_source()))


# Names that appear as ``operation=`` labels but are not API operations.
_NOT_OPERATIONS = {"get_role_last_used"}
_UNRESOLVED: set[str] = set()


def _resolve() -> dict[tuple[str, str], str]:
    """Map ``(service, method)`` to the IAM action it needs."""
    all_services = _discovery_services()
    resolved: dict[tuple[str, str], str] = {}
    for service, method in _called_operations():
        # A ``service=`` label such as "ebs" may not be a boto3 service; then try them all.
        candidates = [service] if service in all_services else sorted(all_services)
        for svc in candidates:
            meta = boto3.client(
                svc, region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x"
            ).meta  # noqa: S106
            api_name = meta.method_to_api_mapping.get(method)
            if api_name is None:
                continue
            action = _IAM_ACTION_OVERRIDE.get(
                (svc, method), f"{_IAM_PREFIX.get(svc, svc)}:{api_name}"
            )
            resolved[(svc, method)] = action
            break
        else:
            _UNRESOLVED.add(method)
    return resolved


_RESOLVED = _resolve()


def test_extraction_finds_the_known_collectors() -> None:
    services = {svc for svc, _ in _RESOLVED}
    assert {"ec2", "iam", "s3", "rds", "lambda", "dynamodb", "kms", "ce"} <= services
    assert len(_RESOLVED) >= 40


def test_every_extracted_name_is_an_operation_or_a_known_label() -> None:
    assert _UNRESOLVED <= _NOT_OPERATIONS, f"unresolved names: {_UNRESOLVED - _NOT_OPERATIONS}"


def test_policy_evaluation_logic() -> None:
    assert is_denied("ec2:DescribeVpcs") is None
    assert is_denied("ec2:RunInstances") is not None
    assert is_denied("s3:GetObject") is not None
    assert is_denied("secretsmanager:GetSecretValue") is not None


@pytest.mark.parametrize(
    ("service", "method", "action"),
    [(s, m, a) for (s, m), a in sorted(_RESOLVED.items())],
    ids=[f"{s}.{m}" for (s, m) in sorted(_RESOLVED)],
)
def test_discovery_call_is_allowed_by_customer_role(
    service: str, method: str, action: str, request: pytest.FixtureRequest
) -> None:
    if action in _KNOWN_GAPS:
        request.applymarker(pytest.mark.xfail(reason=_KNOWN_GAPS[action], strict=True))
    reason = is_denied(action)
    assert reason is None, f"{service}.{method} needs {action}, which the role denies: {reason}"
