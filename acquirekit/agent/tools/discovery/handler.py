"""AgentCore Gateway Lambda entry point for Module 1."""

from __future__ import annotations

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
from acquirekit.agent.tools.discovery.models import DiscoveryRequest
from acquirekit.agent.tools.discovery.scanner import DiscoveryScanner
from acquirekit.outputs.renderer import InventoryRenderer

# ---------------------------------------------------------------------------
# lambda_handler: AgentCore Gateway Lambda target (tool ``run_discovery``)
# ---------------------------------------------------------------------------


# A model may send booleans and lists as strings ("true", "us-east-1,eu-west-1").
# The coercion helpers below normalise them into the Python types
# ``DiscoveryRequest`` expects.
_TRUE_TOKENS: frozenset[str] = frozenset({"true", "1", "yes", "y", "on"})


def _coerce_bool(value: Any) -> bool:
    """Coerce an tool argument to ``bool``.

    A model may send a boolean as a string, so it can arrive as ``"true"`` / ``"false"``. We accept the common
    affirmative tokens (``true`` / ``1`` / ``yes`` / ``y`` / ``on``,
    case-insensitive) as ``True``; everything else is ``False``. Native
    Python bools are passed through unchanged for callers that bypass the
    string convention.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in _TRUE_TOKENS
    return bool(value)


def _coerce_regions(value: Any) -> list[str] | None:
    """Coerce an region argument into ``list[str] | None``.

    Accepts:

    * ``None`` → ``None`` (let the scanner enumerate every enabled region).
    * ``list[str]`` → returned as-is after stripping whitespace.
    * ``str`` → split on commas (the canonical textual encoding
      for list parameters). Empty strings (after strip) are dropped; an
      input that is empty / whitespace-only collapses to ``None`` so a
      missing-list and an empty-list-in-string look identical to the
      scanner.
    """
    if value is None:
        return None
    if isinstance(value, list):
        cleaned = [str(item).strip() for item in value if str(item).strip()]
        return cleaned or None
    if isinstance(value, str):
        cleaned = [piece.strip() for piece in value.split(",") if piece.strip()]
        return cleaned or None
    # Any other shape is a malformed parameter; surface it as a ValueError so
    # Pydantic's regex validators can produce a clean error message.
    raise ValueError(f"regions parameter must be list[str] or str, got {type(value).__name__}")


def _build_request_from_params(params: dict[str, Any]) -> DiscoveryRequest:
    """Map the Gateway tool arguments to a ``DiscoveryRequest``.

    The ``DiscoveryRequest`` validator enforces the ExternalId / ARN /
    account-id invariants before any AWS client is constructed. ``output_dir``
    defaults to ``/tmp/outputs``, the only writable path in Lambda.
    """
    require(params, "target_account_id", "role_arn", "account_alias")
    kwargs: dict[str, Any] = {
        "target_account_id": params["target_account_id"],
        "role_arn": params["role_arn"],
        # B-06: the model never sees the ExternalId. It passes an account
        # alias and the Lambda reads the secret from Secrets Manager.
        "external_id": resolve_external_id(params.get("account_alias")),
    }
    if "regions" in params:
        kwargs["regions"] = _coerce_regions(params["regions"])
    kwargs["output_dir"] = params.get("output_dir") or DEFAULT_OUTPUT_DIR
    if "include_cost_data" in params:
        kwargs["include_cost_data"] = _coerce_bool(params["include_cost_data"])
    if "cost_lookback_months" in params:
        kwargs["cost_lookback_months"] = int(params["cost_lookback_months"])
    if "scan_profile" in params:
        kwargs["scan_profile"] = params["scan_profile"]
    return DiscoveryRequest(**kwargs)


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AgentCore Gateway Lambda target for the ``run_discovery`` tool.

    ``event`` is the flat map of tool arguments: ``target_account_id``,
    ``role_arn`` and ``account_alias`` (required), and optionally ``regions``
    (comma-separated), ``include_cost_data``, ``cost_lookback_months`` and
    ``scan_profile``. The ExternalId is never an argument: it is read from
    Secrets Manager by ``account_alias``.

    Fatal errors from the scanner (:class:`~acquirekit.agent.errors.STSAssumeRoleError`,
    :class:`~acquirekit.agent.errors.RegionEnumerationError`) propagate. The Gateway
    reports them to the caller as a tool error.

    Returns the scan summary: ``account_id``, ``total_resources``,
    ``regions_scanned``, ``warning_count``, ``json_path``, ``markdown_path``.
    In deployed mode the paths are ``s3://`` URIs of the outputs bucket.
    """
    params = parse_parameters(event, context, tool="run_discovery")
    request = _build_request_from_params(params)

    scanner = DiscoveryScanner(session=SessionManager())
    result = scanner.run(request)

    # The scanner reports the *intended* artefact paths; the handler writes them.
    renderer = InventoryRenderer()
    renderer.write_json(result.inventory, Path(result.json_path))
    renderer.write_markdown(result.inventory, Path(result.markdown_path))

    payload = {
        "account_id": result.inventory.account_id,
        "total_resources": result.inventory.total_resources,
        "regions_scanned": result.inventory.regions_scanned,
        "warning_count": len(result.inventory.warnings),
        "json_path": result.json_path,
        "markdown_path": result.markdown_path,
    }
    return build_response(params, payload)
