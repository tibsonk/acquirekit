"""Combined HTML report: one self-contained file from the module outputs.

Reads the JSON files the modules write (inventory, scorecard, conflict report,
merge plan, tracker status), validates each against its schema, and renders
``combined_report.html``. The page has inline CSS only and makes no external
requests. Jinja2 autoescape is on, so resource names and tags are escaped.

This file consumes schemas only. It does not import any module under
``acquirekit/agent/tools``.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from pydantic import BaseModel

from acquirekit.outputs.schemas.account_mapping_schema import AccountMapping
from acquirekit.outputs.schemas.conflict_schema import ConflictReport
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.landing_zone_schema import LandingZoneReport
from acquirekit.outputs.schemas.merge_plan_schema import MergePlan
from acquirekit.outputs.schemas.runbook_schema import Runbook
from acquirekit.outputs.schemas.scorecard_schema import SecurityScorecard
from acquirekit.outputs.schemas.tracker_schema import TrackerStatus

logger = logging.getLogger(__name__)

_TEMPLATES = Path(__file__).resolve().parent / "outputs" / "templates"
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# key -> (file name, schema)
_INPUTS: dict[str, tuple[str, type[BaseModel]]] = {
    "inventory": ("inventory.json", EnvironmentInventory),
    "scorecard": ("scorecard.json", SecurityScorecard),
    "conflicts": ("conflict_report.json", ConflictReport),
    "landing_zone": ("landing_zone_report.json", LandingZoneReport),
    "mapping": ("account_mapping.json", AccountMapping),
    "runbook": ("runbook.json", Runbook),
    "plan": ("merge_plan.json", MergePlan),
    "tracker": ("tracker_status.json", TrackerStatus),
}


def _load(input_dir: Path) -> tuple[dict[str, dict[str, Any] | None], list[str]]:
    data: dict[str, dict[str, Any] | None] = {}
    missing: list[str] = []
    for key, (name, schema) in _INPUTS.items():
        path = input_dir / name
        if not path.exists():
            data[key] = None
            missing.append(name)
            continue
        try:
            data[key] = schema.model_validate_json(path.read_text(encoding="utf-8")).model_dump(
                mode="json"
            )
        except Exception as exc:  # a bad file must not block the other sections
            logger.warning("Cannot read %s: %s", path, exc)
            data[key] = None
            missing.append(f"{name} (unreadable)")
    return data, missing


def _sev_key(item: dict[str, Any]) -> int:
    return _SEVERITY_ORDER.get(str(item.get("severity", "")).upper(), 9)


def build_report(input_dir: Path, output_path: Path | None = None) -> Path:
    """Render ``report.html`` from the JSON files in ``input_dir`` and return its path."""
    data, missing = _load(input_dir)
    if all(v is None for v in data.values()):
        raise FileNotFoundError(f"no AcquireKit JSON outputs found in {input_dir}")
    if data["landing_zone"] is None and data["plan"] and data["plan"].get("landing_zone"):
        data["landing_zone"] = data["plan"]["landing_zone"]  # copied into the plan by Module 4
        missing = [m for m in missing if m != "landing_zone_report.json"]
    if data["landing_zone"]:
        data["landing_zone"]["findings"] = sorted(data["landing_zone"]["findings"], key=_sev_key)
    if data["scorecard"]:
        data["scorecard"]["gaps"] = sorted(data["scorecard"]["gaps"], key=_sev_key)
    if data["conflicts"]:
        data["conflicts"]["conflicts"] = sorted(data["conflicts"]["conflicts"], key=_sev_key)

    mapping_counts: dict[str, int] = {}
    if data["mapping"]:
        m = data["mapping"]
        rows = [m["target_ou"], *m["scp_impacts"], *m["control_impacts"], *m["shared_jobs"],
                *m["cidr"], *m["identity"]]  # fmt: skip
        for row in rows:
            mapping_counts[row["severity"]] = mapping_counts.get(row["severity"], 0) + 1

    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES)),
        autoescape=select_autoescape(["html", "xml"], default=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    html = env.get_template("combined_report.html").render(
        generated_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        missing=missing,
        mapping_counts=mapping_counts,
        severities=list(_SEVERITY_ORDER),
        **data,
    )
    out = output_path or (input_dir / "report.html")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    return out
