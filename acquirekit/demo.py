"""Offline demo: run every module on the bundled sample data.

No AWS account or network is needed. Module 1 is replaced by a sample
inventory (it needs a live account), and the two Bedrock calls (Module 2
reasoning, Module 4 plan) are replaced by canned answers. Everything else is
the real module code.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

_PKG = Path(__file__).resolve().parent
_SAMPLES = _PKG / "demo_data"
_BASELINE = _PKG / "baselines" / "security_baseline.json"
_PARENT_ACCOUNT_ID = "987654321098"
_ACQUIRED_ID = "123456789012"
_DEMO_MODEL_ID = "demo-offline-model"


def _canned_plan(conflicts_path: Path) -> str:
    """Build a valid MergePlan JSON from the conflict report (stands in for Bedrock)."""
    report = json.loads(conflicts_path.read_text(encoding="utf-8"))
    groups = [
        ("Network readiness", {"CIDR_OVERLAP", "SECURITY_GROUP_OVERLAP"}),
        ("Identity alignment", {"IAM_CONTRADICTION"}),
        ("Naming and quotas", {"NAMING_COLLISION", "RESOURCE_QUOTA"}),
    ]
    phases: list[dict[str, Any]] = []
    quick: list[str] = []
    prev_last: str | None = None
    for number, (name, types) in enumerate(groups, start=1):
        tasks: list[dict[str, Any]] = []
        for i, c in enumerate((c for c in report["conflicts"] if c["conflict_type"] in types), 1):
            hours = 4.0 if c["severity"] in ("CRITICAL", "HIGH") else 2.0
            is_quick = hours <= 8 and c["severity"] in ("CRITICAL", "HIGH")
            task_id = f"T{number}.{i}"
            tasks.append(
                {
                    "task_id": task_id,
                    "description": f"Resolve: {c['title']}",
                    "owner": "both",
                    "effort_hours": hours,
                    "priority": str(c["severity"]).lower()
                    if str(c["severity"]).lower() in ("critical", "high", "medium", "low")
                    else "low",
                    "dependencies": [prev_last] if prev_last and i == 1 else [],
                    "is_quick_win": is_quick,
                }
            )
            if is_quick:
                quick.append(task_id)
        if not tasks:
            continue
        prev_last = tasks[-1]["task_id"]
        phases.append(
            {
                "phase_number": len(phases) + 1,
                "name": name,
                "objectives": [f"Close all {name.lower()} conflicts"],
                "estimated_duration_weeks": 1.0,
                "tasks": tasks,
                "risk_factors": ["Demo data only; this plan is canned, not model-generated."],
                "success_criteria": ["Conflict report shows no open items in this area"],
            }
        )
    plan = {
        "schema_version": "1.0",
        "acquired_account_id": report["acquired_account_id"],
        "parent_account_id": report["parent_account_id"],
        "generated_at": "2025-01-01T00:00:00Z",
        "phases": phases,
        "quick_wins": quick,
        "total_estimated_weeks": float(len(phases)),
        "metadata": {
            "source_inventory_account_id": report["acquired_account_id"],
            "source_conflict_count": len(report["conflicts"]),
            "source_scorecard_available": True,
            "model_id": _DEMO_MODEL_ID,
        },
    }
    return json.dumps(plan)


class _FakeBedrock:
    def invoke_model(self, **_: Any) -> dict[str, Any]:
        return {"body": BytesIO(json.dumps({"content": [{"text": "[]"}]}).encode())}


@contextmanager
def offline_bedrock(output_dir: Path) -> Iterator[None]:
    """Replace both Bedrock calls (Module 2 reasoning, Module 4 plan) with canned answers.

    Also sets dummy credentials so no real profile is read. Nothing leaves the process.
    """
    from acquirekit.agent.tools.merge_plan import MergePlanGenerator
    from acquirekit.agent.tools.security import ClaudeAnalyzer

    def fake_plan(self: MergePlanGenerator, prompt: str) -> str:
        return _canned_plan(output_dir / "conflict_report.json")

    env = {
        "AWS_ACCESS_KEY_ID": "demo",
        "AWS_SECRET_ACCESS_KEY": "demo",  # noqa: S106  # nosec B105 - dummy value, never sent anywhere
        "AWS_DEFAULT_REGION": "us-east-1",
    }
    with (
        patch.dict(os.environ, env),
        patch.object(MergePlanGenerator, "_invoke_bedrock", fake_plan),
        patch.object(ClaudeAnalyzer, "_get_bedrock_client", lambda self: _FakeBedrock()),
    ):
        yield


def run_demo(output_dir: Path) -> int:
    """Run the five modules offline and write JSON + Markdown to ``output_dir``."""
    from acquirekit import cli

    acquired = _SAMPLES / "acquired_inventory.json"
    parent = _SAMPLES / "sample_parent_baseline.json"
    if not acquired.exists() or not parent.exists():
        print(
            "error: bundled sample data not found; the install is incomplete. "
            "Reinstall with: pip install --force-reinstall acquirekit",
            file=sys.stderr,
        )
        return 2

    output_dir.mkdir(parents=True, exist_ok=True)
    inventory = output_dir / "inventory.json"
    inventory.write_text(acquired.read_text(encoding="utf-8"), encoding="utf-8")
    from acquirekit.outputs.renderer import InventoryRenderer
    from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory

    InventoryRenderer().write_markdown(
        EnvironmentInventory.model_validate_json(inventory.read_text(encoding="utf-8")),
        output_dir / "inventory.md",
    )

    print("AcquireKit offline demo: sample data, no AWS calls.")
    print("Module 1 is skipped (it needs a live account); a sample inventory is used.")
    with offline_bedrock(output_dir):
        code = cli.run_pipeline(
            [
                "--inventory",
                str(inventory),
                "--parent-inventory",
                str(parent),
                "--baseline",
                str(_BASELINE),
                "--parent-account-id",
                _PARENT_ACCOUNT_ID,
                "--org-snapshot",
                str(_SAMPLES / "organization_snapshot.json"),
                "--account-state",
                str(_SAMPLES / "account_state.json"),
                "--output-dir",
                str(output_dir),
            ],
            show_cost=False,  # the demo makes no Bedrock calls
        )
    if code == 0:
        print(f"Demo reports written to {output_dir}/ (open merge_plan.md first).")
    return code
