"""``acquirekit landing-zone``: collect the parent organization, collect the acquired
account, and check readiness. All AWS calls are read-only."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from acquirekit.agent.tools.landing_zone.analyzer import analyze
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.landing_zone_schema import (
    AcquiredAccountState,
    LandingZoneReport,
    OrganizationSnapshot,
)

SNAPSHOT_FILE = "organization_snapshot.json"
STATE_FILE = "account_state.json"
REPORT_FILE = "landing_zone_report.json"
REPORT_MD = "landing_zone_report.md"


def render_markdown(report: LandingZoneReport) -> str:
    """A short Markdown view of the report."""
    lines = [
        "# Landing-zone readiness",
        "",
        f"Account {report.acquired_account_id} against organization "
        f"{report.parent_organization_id or 'unknown'}. "
        f"Control Tower: {'enabled' if report.control_tower_enabled else 'not found'}.",
        "",
    ]
    if report.target_ou:
        verb = "Create" if report.target_ou.create else "Use"
        lines += [
            f"**Suggested target OU:** {verb} `{report.target_ou.path}`. {report.target_ou.reason}",
            "",
        ]
    lines += ["| Severity | ID | Finding | Resolution |", "|---|---|---|---|"]
    for f in report.findings:
        cells = [f.severity.value, f.finding_id, f.title, f.recommended_resolution]
        lines.append("| " + " | ".join(c.replace("|", "/") for c in cells) + " |")
    if report.warnings:
        lines += ["", "Warnings:", *[f"- {w}" for w in report.warnings]]
    return "\n".join(lines) + "\n"


def _collect_org(argv: Sequence[str]) -> int:
    p = argparse.ArgumentParser(prog="acquirekit landing-zone collect-org")
    p.add_argument("--output-dir", default="./outputs")
    p.add_argument("--region", default=os.environ.get("ACQUIREKIT_REGION", "us-east-1"),
                   help="Control Tower home Region.")  # fmt: skip
    p.add_argument("--no-control-tower", action="store_true")
    ns = p.parse_args(argv)
    import boto3

    from acquirekit.agent.tools.landing_zone.collector import collect_organization

    ct = None if ns.no_control_tower else boto3.client("controltower", region_name=ns.region)
    snap = collect_organization(boto3.client("organizations", region_name="us-east-1"), ct)
    out = Path(ns.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / SNAPSHOT_FILE).write_text(snap.model_dump_json(indent=2), encoding="utf-8")
    print(f"Wrote {out / SNAPSHOT_FILE} ({len(snap.ous)} OUs, {len(snap.policies)} policies)")
    for w in snap.warnings:
        print(f"warning: {w}", file=sys.stderr)
    return 0 if snap.organization_id else 1


def _collect_account(argv: Sequence[str]) -> int:
    p = argparse.ArgumentParser(prog="acquirekit landing-zone collect-account")
    p.add_argument("--target-account", required=True)
    p.add_argument("--role-arn", required=True)
    p.add_argument("--external-id")
    p.add_argument("--external-id-file")
    p.add_argument("--inventory", help="Inventory JSON; its scanned Regions are checked.")
    p.add_argument("--regions", nargs="*")
    p.add_argument("--output-dir", default="./outputs")
    ns = p.parse_args(argv)
    from acquirekit.agent.external_id import ExternalIdLookupError, read_local_external_id
    from acquirekit.agent.session import SessionManager
    from acquirekit.agent.tools.landing_zone.collector import collect_account_state

    try:
        external_id = read_local_external_id(ns.external_id, ns.external_id_file)
    except ExternalIdLookupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    regions = ns.regions
    if not regions and ns.inventory:
        regions = EnvironmentInventory.model_validate_json(
            Path(ns.inventory).read_text(encoding="utf-8")
        ).regions_scanned
    if not external_id or not regions:
        print("error: need an ExternalId and --regions or --inventory", file=sys.stderr)
        return 2
    session = SessionManager()
    session.assume(ns.role_arn, external_id, session_name="AcquireKitLandingZone")
    state = collect_account_state(session, ns.target_account, regions)
    out = Path(ns.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / STATE_FILE).write_text(state.model_dump_json(indent=2), encoding="utf-8")
    print(f"Wrote {out / STATE_FILE}")
    for w in state.warnings:
        print(f"warning: {w}", file=sys.stderr)
    return 0


def _check(argv: Sequence[str]) -> int:
    p = argparse.ArgumentParser(prog="acquirekit landing-zone check")
    p.add_argument("--inventory", required=True)
    p.add_argument("--org-snapshot", required=True)
    p.add_argument("--account-state", required=True)
    p.add_argument("--target-ou", help="OU id to check against (default: suggested OU).")
    p.add_argument("--output-dir", default="./outputs")
    ns = p.parse_args(argv)
    try:
        inventory = EnvironmentInventory.model_validate_json(Path(ns.inventory).read_text("utf-8"))
        snap = OrganizationSnapshot.model_validate_json(Path(ns.org_snapshot).read_text("utf-8"))
        state = AcquiredAccountState.model_validate_json(Path(ns.account_state).read_text("utf-8"))
    except (OSError, ValidationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = analyze(snap, state, inventory, ns.target_ou)
    out = Path(ns.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / REPORT_FILE).write_text(report.model_dump_json(indent=2), encoding="utf-8")
    (out / REPORT_MD).write_text(render_markdown(report), encoding="utf-8")
    print(f"Wrote {out / REPORT_FILE}: {len(report.findings)} findings")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    commands = {"collect-org": _collect_org, "collect-account": _collect_account, "check": _check}
    if not args or args[0] not in commands:
        print("usage: acquirekit landing-zone {collect-org|collect-account|check} [options]")
        return 0 if args and args[0] in ("-h", "--help") else 2
    return commands[args[0]](args[1:])
