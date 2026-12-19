"""Shared helpers for Bedrock AgentCore action-group Lambda handlers."""

from __future__ import annotations

import json
from typing import Any

# Bandit B108 is a false positive here: the only writable path in Lambda
DEFAULT_OUTPUT_DIR = "/tmp/outputs"  # noqa: S108  # nosec B108


def parse_parameters(event: dict[str, Any]) -> dict[str, Any]:
    """Flatten ``event["parameters"]`` (``[{"name", "value"}]``) into a dict."""
    params: dict[str, Any] = {}
    for entry in event.get("parameters", []) or []:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if isinstance(name, str) and name:
            params[name] = entry.get("value")
    return params


def require(params: dict[str, Any], *names: str) -> None:
    """Raise ``ValueError`` naming every required parameter that is missing."""
    missing = [n for n in names if not params.get(n)]
    if missing:
        raise ValueError(f"missing required parameter(s): {', '.join(missing)}")


def coerce_bool(value: Any) -> bool:
    """Interpret the string/bool forms an agent may send for a boolean."""
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"true", "1", "yes"}


def build_response(
    event: dict[str, Any],
    default_group: str,
    default_function: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Wrap ``payload`` in the AgentCore action-group response shape."""
    return {
        "messageVersion": "1.0",
        "response": {
            "actionGroup": event.get("actionGroup", default_group),
            "function": event.get("function", default_function),
            "functionResponse": {
                "responseBody": {"application/json": {"body": json.dumps(payload)}}
            },
        },
    }
