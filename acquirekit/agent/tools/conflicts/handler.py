"""AgentCore Gateway Lambda entry point for Module 3."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from acquirekit.agent.tools.conflicts.cli import (
    _DEFAULT_JSON_NAME,
    _DEFAULT_MARKDOWN_NAME,
    _load_acquired_inventory,
)
from acquirekit.agent.tools.conflicts.detector import ConflictDetector

# ---------------------------------------------------------------------------
# AgentCore Gateway Lambda target entry point
# ---------------------------------------------------------------------------


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AgentCore Gateway Lambda target for ``ConflictDetection.detect``.

    Parameters: ``acquired_path`` and ``parent_path`` (required),
    ``output_dir`` (default ``/tmp/outputs``). Makes no AWS API calls.
    """
    from acquirekit.agent.lambda_utils import (
        DEFAULT_OUTPUT_DIR,
        build_response,
        parse_parameters,
        require,
    )
    from acquirekit.outputs.conflict_renderer import ConflictReportRenderer

    params = parse_parameters(event, context, tool="detect")
    require(params, "acquired_path", "parent_path")
    output_dir = Path(params.get("output_dir") or DEFAULT_OUTPUT_DIR)
    acquired = _load_acquired_inventory(Path(params["acquired_path"]))
    report = ConflictDetector().detect_from_paths(acquired, params["parent_path"])
    json_path = output_dir / _DEFAULT_JSON_NAME
    markdown_path = output_dir / _DEFAULT_MARKDOWN_NAME
    renderer = ConflictReportRenderer()
    renderer.write_json(report, json_path)
    renderer.write_markdown(report, markdown_path)
    payload = {
        "total_conflicts": report.summary.total_conflicts,
        "analysis_warning_count": len(report.analysis_warnings),
        "json_path": str(json_path),
        "markdown_path": str(markdown_path),
    }
    return build_response(params, payload)
