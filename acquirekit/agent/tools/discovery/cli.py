"""Command-line entry point for Module 1 (``acquirekit-discover``)."""

from __future__ import annotations

import argparse
from pathlib import Path

from acquirekit.agent.external_id import ExternalIdLookupError, read_local_external_id
from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.models import DiscoveryRequest
from acquirekit.agent.tools.discovery.scanner import DiscoveryScanner
from acquirekit.outputs.renderer import InventoryRenderer

# ---------------------------------------------------------------------------
# CLI entry point — ``python -m acquirekit.agent.tools.discovery``
# (Requirements 9.3, 9.4, 9.6; design.md §"As a standalone CLI")
# ---------------------------------------------------------------------------


def _build_cli_parser() -> argparse.ArgumentParser:
    """Construct the ``argparse`` parser for the standalone CLI.

    Factored out of :func:`cli_main` so unit tests can introspect the
    parser without invoking the scanner. The flag names match
    Requirement 9.3 verbatim — the agent and the CLI both produce the same
    ``DiscoveryRequest`` shape (Requirement 9.4).
    """
    parser = argparse.ArgumentParser(
        prog="python -m acquirekit.agent.tools.discovery",
        description=(
            "AcquireKit Module 1: read-only AWS account discovery scan. "
            "Produces an EnvironmentInventory JSON and Markdown report "
            "under --output-dir."
        ),
    )
    parser.add_argument(
        "--target-account",
        required=True,
        help="12-digit AWS account ID of the acquired account to scan.",
    )
    parser.add_argument(
        "--role-arn",
        required=True,
        help=(
            "ARN of AcquireKitReadOnlyRole in the acquired account "
            "(e.g. arn:aws:iam::<account-id>:role/AcquireKitReadOnlyRole)."
        ),
    )
    parser.add_argument(
        "--external-id",
        help=(
            "ExternalId enforced by the role's trust policy (never logged). Prefer "
            "--external-id-file or the ACQUIREKIT_EXTERNAL_ID variable: a flag value "
            "shows in the process list."
        ),
    )
    parser.add_argument(
        "--external-id-file", help="File that holds the ExternalId (one line, never logged)."
    )
    parser.add_argument(
        "--regions",
        nargs="*",
        default=None,
        help=(
            "Optional explicit region list. When omitted, every enabled "
            "region of the acquired account is scanned."
        ),
    )
    parser.add_argument(
        "--output-dir",
        default="./outputs",
        help="Directory for inventory.json and inventory.md (default: ./outputs).",
    )
    parser.add_argument(
        "--no-cost",
        action="store_true",
        help="Skip Cost Explorer (faster scans; no cost data in the report).",
    )
    parser.add_argument(
        "--cost-lookback-months",
        type=int,
        default=3,
        help="Number of calendar months covered by Cost Explorer (1-12, default: 3).",
    )
    parser.add_argument(
        "--scan-profile",
        choices=["core", "full"],
        default="core",
        help="Scan scope: 'core' (13 services) or 'full' (core + 14 extended).",
    )
    return parser


def cli_main(argv: list[str] | None = None) -> int:
    """Standalone CLI entry point for ``python -m acquirekit.agent.tools.discovery``.

    Implements the contract from ``design.md`` §"As a standalone CLI" and
    Requirements 9.3 / 9.4 / 9.6. The function:

    1. Parses ``argv`` (or ``sys.argv[1:]`` when ``None``) into a
       :class:`DiscoveryRequest`. ``--regions`` with no values produces
       ``[]`` from argparse, which we coerce to ``None`` so the scanner's
       region-enumeration path runs (matching the Lambda handler's
       behaviour when the parameter is absent).
    2. Drives :meth:`DiscoveryScanner.run` against a fresh
       :class:`SessionManager`. ``DiscoveryRequest`` validation runs
       *before* any AWS API call, so an ExternalId / ARN / account-id
       violation surfaces here as ``pydantic.ValidationError`` before the
       scanner contacts STS.
    3. Persists the populated :class:`EnvironmentInventory` to disk via
       :class:`InventoryRenderer`. The scanner reports the *intended*
       artefact paths on :class:`DiscoveryResult`; the entry point is
       responsible for the actual file writes (per task 11.2, mirroring
       :func:`lambda_handler`).
    4. Prints ``json_path``, ``markdown_path``, the resource count, and
       the warning count to ``stdout`` (Requirement 9.6) and returns ``0``.

    Fatal errors from the scanner —
    :class:`~acquirekit.agent.errors.STSAssumeRoleError` and
    :class:`~acquirekit.agent.errors.RegionEnumerationError` — propagate as
    uncaught exceptions, producing a non-zero exit with a traceback. That
    is the intended operator-visibility behaviour for a CLI: a discovery
    that cannot assume the role or enumerate regions has nothing useful
    to report (Requirement 5.7).

    Args:
        argv: Optional CLI argument list (without the program name). When
            ``None``, :func:`argparse.ArgumentParser.parse_args` falls
            back to ``sys.argv[1:]``. Tests pass an explicit list to
            avoid touching ``sys.argv``.

    Returns:
        Process exit code. ``0`` on success. Non-zero exits surface via
        propagated exceptions or :class:`SystemExit` from argparse on
        bad arguments.
    """
    parser = _build_cli_parser()
    args = parser.parse_args(argv)

    # argparse with ``nargs="*"`` returns ``[]`` when the flag is given with
    # no values (e.g. ``--regions``) and ``None`` when the flag is omitted.
    # The scanner's region-enumeration path keys off ``None``; coerce ``[]``
    # to ``None`` so empty-flag-and-omitted-flag behave identically.
    regions = args.regions if args.regions else None

    try:
        external_id = read_local_external_id(args.external_id, args.external_id_file)
    except ExternalIdLookupError as exc:
        parser.error(str(exc))
    if not external_id:
        parser.error("give --external-id-file, set ACQUIREKIT_EXTERNAL_ID, or use --external-id")

    request = DiscoveryRequest(
        target_account_id=args.target_account,
        role_arn=args.role_arn,
        external_id=external_id,
        regions=regions,
        output_dir=args.output_dir,
        include_cost_data=not args.no_cost,
        cost_lookback_months=args.cost_lookback_months,
        scan_profile=args.scan_profile,
    )

    scanner = DiscoveryScanner(session=SessionManager())
    result = scanner.run(request)

    # Mirror the lambda_handler contract: the scanner reports intended
    # artefact paths; the entry point is responsible for writing them.
    renderer = InventoryRenderer()
    renderer.write_json(result.inventory, Path(result.json_path))
    renderer.write_markdown(result.inventory, Path(result.markdown_path))

    # Print to stdout per Requirement 9.6. ``print`` writes to ``sys.stdout``
    # so test harnesses can capture this with ``capsys``.
    print(f"json_path: {result.json_path}")
    print(f"markdown_path: {result.markdown_path}")
    print(f"resources: {result.inventory.total_resources}")
    print(f"warnings: {len(result.inventory.warnings)}")

    return 0
