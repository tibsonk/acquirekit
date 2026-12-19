"""Command-line entry point for Module 3 (``acquirekit-conflicts``)."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from acquirekit.agent.tools.conflicts.common import BaselineLoadError, OutputWriteError
from acquirekit.agent.tools.conflicts.detector import ConflictDetector
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# CLI entry point (task 14.1)
# ---------------------------------------------------------------------------
#
# Allows Module 3 to be run standalone for local testing, exactly as
# ``structure.md`` documents: ``python -m acquirekit.agent.tools.conflicts``. The CLI
# is deliberately offline — it loads two ``EnvironmentInventory`` JSON files
# from disk, runs the pure ``ConflictDetector``, and writes the JSON + Markdown
# artifacts via ``ConflictReportRenderer``. It constructs no STS/boto3 session
# and makes no AWS API call (Requirement 9.4), so it is safe to run anywhere.

# Default artifact filenames written under ``--output-dir``.
_DEFAULT_JSON_NAME = "conflict_report.json"


_DEFAULT_MARKDOWN_NAME = "conflict_report.md"


# Process exit codes (documented so callers / tests can assert on them).
_EXIT_OK = 0


_EXIT_INPUT_ERROR = 2  # missing/unreadable/malformed input inventory.


_EXIT_OUTPUT_ERROR = 3  # failed to persist an output artifact.


def _load_acquired_inventory(path: Path) -> EnvironmentInventory:
    """Load and validate the acquired-account inventory from a JSON path.

    Mirrors :meth:`BaselineLoader.load` exactly — OS-level read failures
    become a :class:`BaselineLoadError` carrying the path and OS message, while
    malformed-but-readable content propagates as ``pydantic.ValidationError``
    with the offending field path — but phrases the error for the acquired
    side so a mistyped ``--acquired`` path is unambiguous.

    Args:
        path: Filesystem path to the acquired ``EnvironmentInventory`` JSON.

    Returns:
        The validated acquired :class:`EnvironmentInventory`.

    Raises:
        BaselineLoadError: If the file is missing, a directory, or unreadable.
        pydantic.ValidationError: If the content is invalid JSON or violates
            the ``EnvironmentInventory`` schema.
    """
    try:
        raw = path.read_bytes()
    except OSError as exc:
        message = f"Unable to read acquired inventory file {str(path)!r}: {exc.strerror or exc}"
        logger.error("%s", message)
        raise BaselineLoadError(message) from exc
    return EnvironmentInventory.model_validate_json(raw)


def _build_arg_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the standalone conflict-detection CLI."""
    parser = argparse.ArgumentParser(
        prog="python -m acquirekit.agent.tools.conflicts",
        description=(
            "Detect integration conflicts between an acquired AWS account "
            "inventory and a parent baseline inventory. Read-only and offline "
            "— this command makes no AWS API calls."
        ),
    )
    parser.add_argument(
        "--acquired",
        required=True,
        type=Path,
        help="Path to the acquired account's EnvironmentInventory JSON file.",
    )
    parser.add_argument(
        "--parent",
        required=True,
        type=Path,
        help="Path to the parent baseline EnvironmentInventory JSON file.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("./outputs"),
        help="Directory for the JSON + Markdown artifacts (default: ./outputs).",
    )
    parser.add_argument(
        "--json-name",
        default=_DEFAULT_JSON_NAME,
        help=f"JSON artifact filename (default: {_DEFAULT_JSON_NAME}).",
    )
    parser.add_argument(
        "--markdown-name",
        default=_DEFAULT_MARKDOWN_NAME,
        help=f"Markdown artifact filename (default: {_DEFAULT_MARKDOWN_NAME}).",
    )
    parser.add_argument(
        "--expected-role",
        action="append",
        default=[],
        metavar="PATTERN",
        help=(
            "Role name pattern (fnmatch, repeatable) for a role that exists in every account, "
            "such as the operator sign-in role. It is not raised as a conflict. "
            "ACQUIREKIT_EXPECTED_ROLES (comma-separated) does the same."
        ),
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable DEBUG-level logging.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point: detect conflicts and write JSON + Markdown artifacts.

    Args:
        argv: Optional argument vector (defaults to ``sys.argv[1:]`` via
            argparse). Accepting it explicitly makes the entry point testable.

    Returns:
        Process exit code: ``0`` on success, ``2`` on an input error
        (missing / unreadable / malformed inventory), ``3`` on an output
        write failure.
    """
    args = _build_arg_parser().parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    # Imported lazily, inside the function, to avoid a circular import:
    # ``conflict_renderer`` imports ``OutputWriteError`` from this module at its
    # top level, so importing the renderer at module scope here would form a
    # cycle while this module is still initialising.
    from acquirekit.outputs.conflict_renderer import ConflictReportRenderer

    # --- Load + analyze (input-error boundary) ---------------------------
    try:
        acquired = _load_acquired_inventory(args.acquired)
        detector = ConflictDetector(expected_roles=args.expected_role)
        report = detector.detect_from_paths(acquired, args.parent)
    except BaselineLoadError as exc:
        logger.error("Conflict detection aborted: %s", exc)
        return _EXIT_INPUT_ERROR
    except ValidationError as exc:
        logger.error("Conflict detection aborted — input failed validation:\n%s", exc)
        return _EXIT_INPUT_ERROR

    # --- Persist artifacts (output-error boundary) -----------------------
    renderer = ConflictReportRenderer()
    json_path = args.output_dir / args.json_name
    markdown_path = args.output_dir / args.markdown_name
    try:
        renderer.write_json(report, json_path)
        renderer.write_markdown(report, markdown_path)
    except OutputWriteError as exc:
        logger.error("Failed to write conflict report: %s", exc)
        return _EXIT_OUTPUT_ERROR

    logger.info(
        "Detected %d conflict(s) across %d type(s); %d analysis warning(s). Wrote %s and %s.",
        report.summary.total_conflicts,
        len(report.summary.conflicts_by_type),
        len(report.analysis_warnings),
        json_path,
        markdown_path,
    )
    return _EXIT_OK
