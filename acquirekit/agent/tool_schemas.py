"""AgentCore Gateway tool definitions for the six Lambda tools.

One entry per Gateway target. ``python -m acquirekit.agent.tool_schemas`` writes
``acquirekit/agent/gateway_tools.json``, which the CDK app reads and which the Gateway
shows to the agent as MCP tools. A test keeps the file in step with this module.

The visible tool name is ``<target>___<tool>``. Target names allow letters,
digits and single hyphens only, so they differ from the Lambda module names.

No tool takes an ``external_id`` or an ``output_dir``. Discovery, tracker and landing-zone take
an ``account_alias`` and the Lambda reads the ExternalId from Secrets Manager.
Path arguments are ``s3://`` URIs of the outputs bucket (see ``lambda_utils``).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

GATEWAY_TOOLS_FILE = Path(__file__).with_name("gateway_tools.json")
_S3_NOTE = "s3:// URI in the outputs bucket, as returned by the earlier tool."


def _str(description: str) -> dict[str, Any]:
    return {"type": "string", "description": description}


def _schema(properties: dict[str, dict[str, Any]], required: list[str]) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required}


# target name -> definition. ``function`` is the Lambda function name and
# ``module`` the tool module (acquirekit/agent/tools/<module>.py) behind it.
TOOLS: dict[str, dict[str, Any]] = {
    "discovery": {
        "function": "acquirekit-discovery",
        "module": "discovery",
        "tool": {
            "name": "run_discovery",
            "description": "Read-only scan of one acquired AWS account. Returns an inventory summary "
            "and the s3:// URIs of the inventory JSON and Markdown.",
            "inputSchema": _schema(
                {
                    "target_account_id": _str("12-digit ID of the acquired account."),
                    "role_arn": _str("ARN of AcquireKitReadOnlyRole in the acquired account."),
                    "account_alias": _str(
                        "Alias of the acquired account. The Lambda reads its ExternalId "
                        "from Secrets Manager. Never ask for or pass an ExternalId."
                    ),
                    "regions": _str("Comma-separated regions. Omit to scan every enabled region."),
                    "include_cost_data": {
                        "type": "boolean",
                        "description": "Read Cost Explorer data. Default true.",
                    },
                    "cost_lookback_months": {
                        "type": "integer",
                        "description": "Months of cost data, 1 to 12. Default 3.",
                    },
                    "scan_profile": {
                        "type": "string",
                        "description": "core (13 services) or full (core plus 14 extended).",
                    },
                },
                ["target_account_id", "role_arn", "account_alias"],
            ),
        },
    },
    "security": {
        "function": "acquirekit-security",
        "module": "security",
        "tool": {
            "name": "assess",
            "description": "Compare an inventory against the security baseline. Returns the gap "
            "counts by severity and the location of the scorecard.",
            "inputSchema": _schema(
                {
                    "inventory_path": _str("Inventory JSON: " + _S3_NOTE),
                    "baseline_path": _str(
                        "Baseline JSON as an s3:// URI. Omit to use the bundled baseline."
                    ),
                },
                ["inventory_path"],
            ),
        },
    },
    "conflicts": {
        "function": "acquirekit-conflicts",
        "module": "conflicts",
        "tool": {
            "name": "detect",
            "description": "Find CIDR overlaps, naming collisions and IAM contradictions between "
            "the acquired and the parent inventory.",
            "inputSchema": _schema(
                {
                    "acquired_path": _str("Acquired-account inventory JSON: " + _S3_NOTE),
                    "parent_path": _str("Parent inventory JSON: " + _S3_NOTE),
                },
                ["acquired_path", "parent_path"],
            ),
        },
    },
    "landing-zone": {
        "function": "acquirekit-landing-zone",
        "module": "landing_zone",
        "tool": {
            "name": "check",
            "description": "Check whether the acquired account can join the parent AWS "
            "Organization or Control Tower landing zone. Reads the parent organization and the "
            "acquired account (read-only). Returns findings by severity and a suggested target OU.",
            "inputSchema": _schema(
                {
                    "inventory_path": _str("Inventory JSON: " + _S3_NOTE),
                    "target_account_id": _str("12-digit ID of the acquired account."),
                    "role_arn": _str("ARN of AcquireKitReadOnlyRole in the acquired account."),
                    "account_alias": _str(
                        "Alias of the acquired account. The Lambda reads its ExternalId "
                        "from Secrets Manager. Never ask for or pass an ExternalId."
                    ),
                    "target_ou": _str("OU id to check against. Omit to use the suggested OU."),
                },
                ["inventory_path", "target_account_id", "role_arn", "account_alias"],
            ),
        },
    },
    "merge-plan": {
        "function": "acquirekit-merge-plan",
        "module": "merge_plan",
        "tool": {
            "name": "generate",
            "description": "Generate a phased integration plan from the inventory, conflicts and "
            "(optionally) the security scorecard.",
            "inputSchema": _schema(
                {
                    "inventory_path": _str("Acquired inventory JSON: " + _S3_NOTE),
                    "conflicts_path": _str("Conflict report JSON: " + _S3_NOTE),
                    "parent_account_id": _str("12-digit ID of the parent account."),
                    "scorecard_path": _str("Security scorecard JSON (optional): " + _S3_NOTE),
                },
                ["inventory_path", "conflicts_path", "parent_account_id"],
            ),
        },
    },
    "tracker": {
        "function": "acquirekit-tracker",
        "module": "tracker",
        "tool": {
            "name": "track",
            "description": "Report remediation progress against a merge plan. Live mode reads "
            "AWS Config and CloudTrail signals from the acquired account.",
            "inputSchema": _schema(
                {
                    "plan_path": _str("Merge plan JSON: " + _S3_NOTE),
                    "live": {"type": "boolean", "description": "Read live signals. Default false."},
                    "role_arn": _str("AcquireKitReadOnlyRole ARN (live mode only)."),
                    "account_alias": _str(
                        "Alias of the acquired account (live mode only). The Lambda reads "
                        "its ExternalId from Secrets Manager."
                    ),
                    "region": _str("Region to read signals from (live mode only)."),
                },
                ["plan_path"],
            ),
        },
    },
}


def generate() -> list[dict[str, Any]]:
    """The contents of ``gateway_tools.json``."""
    return [{"target": target, **spec} for target, spec in TOOLS.items()]


def load() -> list[dict[str, Any]]:
    """Read ``gateway_tools.json``."""
    data: list[dict[str, Any]] = json.loads(GATEWAY_TOOLS_FILE.read_text(encoding="utf-8"))
    return data


def main() -> int:
    """Write ``gateway_tools.json``."""
    GATEWAY_TOOLS_FILE.write_text(json.dumps(generate(), indent=2) + "\n", encoding="utf-8")
    sys.stdout.write(f"wrote {GATEWAY_TOOLS_FILE}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
