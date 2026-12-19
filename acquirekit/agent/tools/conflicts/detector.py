"""ConflictDetector: runs every analyzer and ranks the conflicts."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from acquirekit.agent.tools.conflicts.analyzers.cidr import CIDRAnalyzer
from acquirekit.agent.tools.conflicts.analyzers.iam import IAMAnalyzer
from acquirekit.agent.tools.conflicts.analyzers.naming import NamingAnalyzer
from acquirekit.agent.tools.conflicts.analyzers.quotas import QuotaAnalyzer
from acquirekit.agent.tools.conflicts.analyzers.security_groups import SecurityGroupAnalyzer
from acquirekit.agent.tools.conflicts.baseline import BaselineLoader
from acquirekit.agent.tools.conflicts.common import ConflictAnalyzer
from acquirekit.outputs.schemas.conflict_schema import (
    AnalysisWarning,
    ConflictEntry,
    ConflictReport,
    ConflictSummary,
    ConflictType,
)
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory, Severity

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Severity ranking (deterministic CRITICAL -> INFO ordering)
# ---------------------------------------------------------------------------

# Lower rank sorts first. CRITICAL is the most severe and therefore sorts
# ahead of everything else; INFO is the least severe and sorts last
# (Requirement 10.1-10.5, and the deterministic sort contract of Req 10.6).
_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


# ---------------------------------------------------------------------------
# Component 2: ConflictDetector (orchestrator)
# ---------------------------------------------------------------------------


class ConflictDetector:
    """Top-level orchestrator for Module 3 conflict detection.

    Runs the five conflict analyzers (CIDR, naming, IAM, security group,
    quota) with per-analyzer fault isolation and assembles the final
    :class:`ConflictReport`. The detector is **strictly read-only and pure**:
    it operates entirely on the in-memory :class:`EnvironmentInventory` models
    handed to it and **never calls any AWS API** (Requirement 9.4).

    Defensive by construction (per ``design.md`` §"Defensive fault-isolation
    pattern"): every analyzer is invoked inside a ``try/except`` boundary. If a
    single analyzer raises, the detector catches the exception, logs it,
    appends exactly one :class:`AnalysisWarning` attributed to that analyzer,
    and proceeds to the next analyzer (Requirement 9.1, 9.3). A degenerate
    report — one analyzer crashed, four succeeded — is still valid output.

    Output is deterministic (Requirement 10.6): the analyzers run in a fixed
    canonical order, ``conflict_id`` values are content-derived (not UUIDs or
    counters), and the final conflict list is deduped and sorted by a stable
    key, so equal inputs always produce equal reports modulo
    ``analysis_timestamp``.
    """

    def __init__(
        self,
        analyzers: list[ConflictAnalyzer] | None = None,
        logger: logging.Logger | None = None,
        expected_roles: Sequence[str] = (),
    ) -> None:
        """Construct a detector, optionally injecting analyzers / a logger.

        Args:
            analyzers: The ordered list of analyzers to run. When ``None``
                (the default), the canonical five are installed in this exact
                order: ``CIDRAnalyzer``, ``NamingAnalyzer``, ``IAMAnalyzer``,
                ``SecurityGroupAnalyzer``, ``QuotaAnalyzer``. Injection exists
                so tests can substitute stubs (e.g. a raising analyzer to
                exercise fault isolation).
            expected_roles: Extra role-name patterns (``fnmatch``) that exist in every
                account and are not raised, such as the operator sign-in role.
            logger: Logger for per-analyzer failure diagnostics. Defaults to
                this module's logger.
        """
        if analyzers is None:
            analyzers = [
                CIDRAnalyzer(),
                NamingAnalyzer(expected_roles),
                IAMAnalyzer(expected_roles),
                SecurityGroupAnalyzer(),
                QuotaAnalyzer(),
            ]
        self.analyzers: list[ConflictAnalyzer] = analyzers
        self._logger = logger or globals()["logger"]
        self._baseline_loader = BaselineLoader()

    def detect(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> ConflictReport:
        """Run every analyzer, aggregate results, and build a ConflictReport.

        Args:
            acquired: The acquired account's ``EnvironmentInventory``.
            parent: The parent company's baseline ``EnvironmentInventory``.

        Returns:
            A fully-assembled :class:`ConflictReport` whose summary is
            guaranteed consistent with its conflict list (the report's own
            ``model_validator`` enforces this).

        Raises:
            pydantic.ValidationError: If either input fails re-validation
                against the ``EnvironmentInventory`` schema, surfacing the
                offending field path (Requirement 1.2, 1.3).

        Notes:
            A single analyzer raising never aborts the run — the exception is
            caught and recorded as an :class:`AnalysisWarning` (Requirement
            9.1, 9.3). No AWS API is ever called (Requirement 9.4).
        """
        # Re-validate both inputs defensively (Requirement 1.1-1.3). Even when
        # callers pass already-constructed models, round-tripping through
        # ``model_validate(model_dump())`` re-runs every field + model
        # validator, so a malformed input surfaces a ``ValidationError`` with a
        # field path here rather than as a confusing downstream failure.
        acquired = EnvironmentInventory.model_validate(acquired.model_dump())
        parent = EnvironmentInventory.model_validate(parent.model_dump())

        conflicts: list[ConflictEntry] = []
        warnings: list[AnalysisWarning] = []

        # Run each analyzer inside its own fault-isolation boundary. The loop
        # invariant: after processing analyzer i, ``conflicts`` holds every
        # conflict from analyzers 0..i that succeeded, and ``warnings`` holds
        # one entry for each analyzer that raised plus all per-resource
        # warnings the successful analyzers returned (Req 9.1, 9.3).
        for analyzer in self.analyzers:
            analyzer_name = getattr(analyzer, "name", analyzer.__class__.__name__)
            try:
                analyzer_conflicts, analyzer_warnings = analyzer.analyze(acquired, parent)
                conflicts.extend(analyzer_conflicts)
                warnings.extend(analyzer_warnings)
            except Exception as exc:  # noqa: BLE001 — fault isolation is the point.
                # Per-analyzer isolation (Req 9.1): log, record exactly one
                # AnalysisWarning attributed to this analyzer, and continue.
                self._logger.exception(
                    "Analyzer %s raised; skipping it and continuing",
                    analyzer_name,
                )
                warnings.append(
                    AnalysisWarning(
                        analyzer=analyzer_name,
                        message=f"analyzer raised {type(exc).__name__}: {exc}",
                        skipped_resource=None,
                    )
                )

        # Global dedupe by conflict_id. Analyzers derive ``conflict_id`` from
        # content, so the same conflict surfaced twice (e.g. an identical CIDR
        # owned by multiple resources, or overlap between analyzer scopes)
        # collapses to a single entry, satisfying the report's unique-id
        # invariant (Req 7.11) before assembly.
        deduped: list[ConflictEntry] = []
        seen_ids: set[str] = set()
        for conflict in conflicts:
            if conflict.conflict_id in seen_ids:
                continue
            seen_ids.add(conflict.conflict_id)
            deduped.append(conflict)

        # Deterministic sort (Req 10.6): primary by conflict_type string value,
        # then by severity rank (CRITICAL -> INFO), then by conflict_id as a
        # stable tiebreaker. This makes the output ordering reproducible.
        deduped.sort(
            key=lambda c: (
                c.conflict_type.value,
                _SEVERITY_RANK[c.severity],
                c.conflict_id,
            )
        )

        summary = self._build_summary(deduped)

        return ConflictReport(
            acquired_account_id=acquired.account_id,
            parent_account_id=parent.account_id,
            analysis_timestamp=datetime.now(UTC),
            conflicts=deduped,
            summary=summary,
            analysis_warnings=warnings,
        )

    def detect_from_paths(
        self,
        acquired: EnvironmentInventory,
        parent_path: str | Path,
    ) -> ConflictReport:
        """Load the parent baseline from a JSON path, then run ``detect``.

        Convenience wrapper that defers parent loading + validation to
        :class:`BaselineLoader` (Requirement 1.6, 1.7) and then delegates to
        :meth:`detect`. Like the rest of Module 3 it never calls any AWS API
        (Requirement 9.4).

        Args:
            acquired: The acquired account's ``EnvironmentInventory``.
            parent_path: Filesystem path to the parent baseline JSON file.

        Returns:
            The assembled :class:`ConflictReport`.

        Raises:
            BaselineLoadError: If the baseline file is missing or unreadable
                (Requirement 1.7).
            pydantic.ValidationError: If the baseline content is malformed or
                either input fails schema re-validation (Requirement 1.3).
        """
        parent = self._baseline_loader.load(parent_path)
        return self.detect(acquired, parent)

    @staticmethod
    def _build_summary(conflicts: list[ConflictEntry]) -> ConflictSummary:
        """Build a ``ConflictSummary`` whose counts match ``conflicts`` exactly.

        The resulting summary is constructed to satisfy the
        :class:`ConflictReport` ``model_validator``: ``total_conflicts`` equals
        ``len(conflicts)`` (Req 7.6) and both per-type / per-severity maps
        carry exactly the keys that appear in the conflict list with their true
        counts (Req 7.7, 7.8). Empty maps are correct for an empty conflict
        list.
        """
        by_type: dict[ConflictType, int] = {}
        by_severity: dict[Severity, int] = {}
        for conflict in conflicts:
            by_type[conflict.conflict_type] = by_type.get(conflict.conflict_type, 0) + 1
            by_severity[conflict.severity] = by_severity.get(conflict.severity, 0) + 1

        return ConflictSummary(
            total_conflicts=len(conflicts),
            conflicts_by_type=by_type,
            conflicts_by_severity=by_severity,
        )
