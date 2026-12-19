"""AgentCore Gateway Lambda entry point for the landing-zone readiness check."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from acquirekit.agent.external_id import resolve_external_id
from acquirekit.agent.lambda_utils import (
    DEFAULT_OUTPUT_DIR,
    build_response,
    parse_parameters,
    require,
)
from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.landing_zone.analyzer import analyze
from acquirekit.agent.tools.landing_zone.cli import (
    REPORT_FILE,
    REPORT_MD,
    SNAPSHOT_FILE,
    STATE_FILE,
    render_markdown,
)
from acquirekit.agent.tools.landing_zone.collector import (
    collect_account_state,
    collect_organization,
)
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory

_ROLE_ARN = re.compile(r"^arn:aws:iam::(\d{12}):role/.+$")
_ACCOUNT_ID = re.compile(r"^\d{12}$")


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AgentCore Gateway Lambda target for the ``check`` tool.

    Arguments: ``inventory_path``, ``target_account_id``, ``role_arn`` and
    ``account_alias`` (required), and ``target_ou`` (an OU id; default: the suggested
    OU). The ExternalId is read from Secrets Manager by ``account_alias``.

    The Lambda reads the parent organization with its own role (Organizations and
    Control Tower list/get calls). Organization policies can only be read from the
    management account or a delegated administrator, so deploy the stack there.
    The acquired account is read through ``role_arn``. A failed call becomes a
    warning in the report and never stops the check.
    """
    import boto3

    params = parse_parameters(event, context, tool="check")
    require(params, "inventory_path", "target_account_id", "role_arn", "account_alias")
    account_id = str(params["target_account_id"])
    match = _ROLE_ARN.match(str(params["role_arn"]))
    if not _ACCOUNT_ID.match(account_id):
        raise ValueError("target_account_id must be 12 digits")
    if not match or match.group(1) != account_id:
        raise ValueError("role_arn must be a role ARN in the target account")

    inventory = EnvironmentInventory.model_validate_json(
        Path(params["inventory_path"]).read_text(encoding="utf-8")
    )
    if not inventory.regions_scanned:
        raise ValueError("the inventory lists no scanned Regions")
    external_id = resolve_external_id(params["account_alias"])
    output_dir = Path(params.get("output_dir") or DEFAULT_OUTPUT_DIR)
    output_dir.mkdir(parents=True, exist_ok=True)

    region = os.environ.get("ACQUIREKIT_REGION", "us-east-1")
    snapshot = collect_organization(
        boto3.client("organizations", region_name="us-east-1"),
        boto3.client("controltower", region_name=region),
    )
    session = SessionManager()
    session.assume(str(params["role_arn"]), external_id, session_name="AcquireKitLandingZone")
    state = collect_account_state(session, account_id, inventory.regions_scanned)

    report = analyze(snapshot, state, inventory, params.get("target_ou") or None)
    (output_dir / SNAPSHOT_FILE).write_text(snapshot.model_dump_json(indent=2), encoding="utf-8")
    (output_dir / STATE_FILE).write_text(state.model_dump_json(indent=2), encoding="utf-8")
    (output_dir / REPORT_FILE).write_text(report.model_dump_json(indent=2), encoding="utf-8")
    (output_dir / REPORT_MD).write_text(render_markdown(report), encoding="utf-8")

    by_severity: dict[str, int] = {}
    for finding in report.findings:
        by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1
    payload: dict[str, Any] = {
        "account_id": account_id,
        "organization_id": report.parent_organization_id,
        "control_tower_enabled": report.control_tower_enabled,
        "total_findings": len(report.findings),
        "findings_by_severity": by_severity,
        "target_ou": report.target_ou.model_dump() if report.target_ou else None,
        "warning_count": len(snapshot.warnings) + len(state.warnings) + len(report.warnings),
        "json_path": str(output_dir / REPORT_FILE),
        "markdown_path": str(output_dir / REPORT_MD),
        "output_dir": str(output_dir),
    }
    return build_response(params, payload)
