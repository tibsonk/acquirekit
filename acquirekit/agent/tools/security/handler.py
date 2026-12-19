"""AgentCore Gateway Lambda entry point for Module 2."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from acquirekit.agent.tools.security.assessor import SecurityAssessor

# ---------------------------------------------------------------------------
# AgentCore Gateway Lambda target entry point
# ---------------------------------------------------------------------------


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AgentCore Gateway Lambda target for ``SecurityAssessment.assess``.

    Arguments: ``inventory_path`` (required) and ``baseline_path`` (default: the
    bundled ``security_baseline.json``). Live mode is not exposed.
    Input and output errors raise ``ValueError`` / ``RuntimeError``.
    """
    from acquirekit.agent.lambda_utils import (
        DEFAULT_OUTPUT_DIR,
        build_response,
        parse_parameters,
        require,
    )

    params = parse_parameters(event, context, tool="assess")
    require(params, "inventory_path")
    output_dir = Path(params.get("output_dir") or DEFAULT_OUTPUT_DIR)
    baseline_path = params.get("baseline_path") or str(
        Path(__file__).resolve().parents[3] / "baselines" / "security_baseline.json"
    )
    try:
        scorecard = SecurityAssessor().assess(
            inventory_path=Path(params["inventory_path"]),
            baseline_path=Path(baseline_path),
            output_dir=output_dir,
        )
    except SystemExit as exc:
        raise RuntimeError(f"security assessment failed (exit code {exc.code})") from exc
    payload = {
        "total_gaps": scorecard.summary.total_gaps,
        "gaps_by_severity": {str(k): v for k, v in scorecard.summary.gaps_by_severity.items()},
        "output_dir": str(output_dir),
    }
    return build_response(params, payload)
