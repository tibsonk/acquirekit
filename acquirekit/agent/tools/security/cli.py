"""Command-line entry point for Module 2 (``acquirekit-assess``)."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from acquirekit.agent.tools.security.assessor import SecurityAssessor

# ---------------------------------------------------------------------------
# CLI Entry Point (Req 8.1, 8.2, 8.3, 8.4, 8.5)
# ---------------------------------------------------------------------------


def main() -> None:
    """CLI entry point for standalone Module 2 invocation.

    Parses command-line arguments and runs the SecurityAssessor pipeline.
    Supports both offline mode (baseline + rule engine only) and live mode
    (adds Security Hub + GuardDuty findings via SessionManager).

    Exit codes:
        0 — successful assessment
        2 — input error (missing/malformed inventory or baseline)
        3 — output write error
    """
    parser = argparse.ArgumentParser(
        prog="security-posture-assessment",
        description=(
            "Module 2: Security Posture Assessment — compares an "
            "EnvironmentInventory against a SecurityBaseline and optionally "
            "live AWS security findings."
        ),
    )
    parser.add_argument(
        "--inventory",
        "-i",
        required=True,
        type=str,
        help="Path to the EnvironmentInventory JSON file (from Module 1).",
    )
    parser.add_argument(
        "--baseline",
        "-b",
        required=True,
        type=str,
        help="Path to the SecurityBaseline JSON file.",
    )
    parser.add_argument(
        "--output-dir",
        "-o",
        type=str,
        default="./outputs/",
        help="Output directory for scorecard JSON and Markdown (default: ./outputs/).",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        default=False,
        help="Enable live mode: retrieve findings from Security Hub and GuardDuty.",
    )
    parser.add_argument(
        "--profile",
        "-p",
        type=str,
        default=None,
        help="AWS profile name for live mode (used by SessionManager).",
    )

    args = parser.parse_args()

    # Configure logging for CLI invocation
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    # Construct the assessor with default (production) components.
    # No AWS session is needed for offline mode; SessionManager is only
    # created internally by LiveFindingsCollector when --live is set.
    assessor = SecurityAssessor()

    # Run the assessment pipeline — handles exit codes internally
    # (sys.exit(2) for input errors, sys.exit(3) for output errors)
    assessor.assess(
        inventory_path=Path(args.inventory),
        baseline_path=Path(args.baseline),
        output_dir=Path(args.output_dir),
        live=args.live,
        profile=args.profile,
    )

    # On success, report output location and exit 0
    output_dir = Path(args.output_dir)
    print(f"Assessment complete. Output files written to: {output_dir.resolve()}")
    sys.exit(0)
