"""``acquirekit runbook``: write the management-account mapping and the migration runbook.

Offline. It reads JSON files and writes JSON, Markdown and a print-only script. It makes no
AWS call and runs no command.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from acquirekit.agent.tools.runbook.builder import build_runbook
from acquirekit.agent.tools.runbook.mapping import build_mapping
from acquirekit.agent.tools.runbook.render import (
    render_mapping_markdown,
    render_runbook_markdown,
    render_script,
)
from acquirekit.outputs.schemas.account_mapping_schema import AccountMapping
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.landing_zone_schema import (
    AcquiredAccountState,
    LandingZoneReport,
    OrganizationSnapshot,
)
from acquirekit.outputs.schemas.runbook_schema import Runbook

MAPPING_JSON = "account_mapping.json"
MAPPING_MD = "account_mapping.md"
RUNBOOK_JSON = "runbook.json"
RUNBOOK_MD = "runbook.md"
RUNBOOK_SCRIPT = "runbook.sh"


def generate(
    inventory: EnvironmentInventory,
    snapshot: OrganizationSnapshot,
    state: AcquiredAccountState,
    report: LandingZoneReport,
    parent: EnvironmentInventory | None = None,
) -> tuple[AccountMapping, Runbook]:
    """Build the mapping and the runbook from already loaded models."""
    mapping = build_mapping(inventory, snapshot, state, report, parent)
    return mapping, build_runbook(inventory, snapshot, state, mapping, report, parent)


def write_outputs(
    mapping: AccountMapping, runbook: Runbook, out: Path, *, script: bool = True
) -> list[Path]:
    """Write JSON, Markdown and (optionally) the print-only script. Returns the paths."""
    out.mkdir(parents=True, exist_ok=True)
    files = {
        MAPPING_JSON: mapping.model_dump_json(indent=2),
        MAPPING_MD: render_mapping_markdown(mapping),
        RUNBOOK_JSON: runbook.model_dump_json(indent=2),
        RUNBOOK_MD: render_runbook_markdown(runbook),
    }
    if script:
        files[RUNBOOK_SCRIPT] = render_script(runbook)
    paths = []
    for name, text in files.items():
        path = out / name
        path.write_text(text, encoding="utf-8")
        paths.append(path)
    return paths


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="acquirekit runbook", description=__doc__)
    p.add_argument("--inventory", required=True, help="Acquired inventory JSON.")
    p.add_argument("--org-snapshot", required=True, help="organization_snapshot.json.")
    p.add_argument("--account-state", required=True, help="account_state.json.")
    p.add_argument("--landing-zone", required=True, help="landing_zone_report.json (target OU).")
    p.add_argument("--parent-inventory", help="Parent inventory JSON, to compare address ranges.")
    p.add_argument("--output-dir", default="./outputs")
    p.add_argument("--no-script", action="store_true", help="Do not write runbook.sh.")
    ns = p.parse_args(list(sys.argv[1:] if argv is None else argv))
    try:
        inventory = EnvironmentInventory.model_validate_json(Path(ns.inventory).read_text("utf-8"))
        snapshot = OrganizationSnapshot.model_validate_json(
            Path(ns.org_snapshot).read_text("utf-8")
        )
        state = AcquiredAccountState.model_validate_json(Path(ns.account_state).read_text("utf-8"))
        report = LandingZoneReport.model_validate_json(Path(ns.landing_zone).read_text("utf-8"))
        parent = (
            EnvironmentInventory.model_validate_json(Path(ns.parent_inventory).read_text("utf-8"))
            if ns.parent_inventory
            else None
        )
        mapping, runbook = generate(inventory, snapshot, state, report, parent)
    except (OSError, ValidationError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    paths = write_outputs(mapping, runbook, Path(ns.output_dir), script=not ns.no_script)
    print(f"Wrote {len(runbook.steps)} steps in {len(runbook.phases)} phases: {paths[2]}")
    for w in runbook.warnings:
        print(f"warning: {w}", file=sys.stderr)
    return 0
