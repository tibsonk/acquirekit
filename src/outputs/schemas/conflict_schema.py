"""ConflictReport — Module 3 (Conflict Detection) output schema.

Pydantic v2 models that form the typed contract consumed by Module 4 (Merge
Plan). Module 3 compares two ``EnvironmentInventory`` instances — one from the
acquired account, one representing the parent baseline — and emits a
``ConflictReport`` describing every integration conflict it finds.

This file is task 1.1 of the conflict-detection spec. It defines, per
``design.md`` §"Data Models":

* ``ConflictType`` — the five categories of integration conflict. Inherits from
  ``str`` so JSON serialization is the bare string (e.g. ``"CIDR_OVERLAP"``),
  matching the ``Severity`` contract (Requirement 12.3).
* ``ConflictEntry`` — a single conflict finding (Requirement 7.10).
* ``ConflictSummary`` — aggregate counts by type and severity (Requirement 7.5).
* ``AnalysisWarning`` — one analyzer degradation or skipped resource
  (Requirement 9.3).
* ``ConflictReport`` — the top-level Module 3 output (Requirement 7), with a
  single ``model_validator(mode="after")`` enforcing aggregate consistency
  (Requirements 7.6, 7.7, 7.8) and unique ``conflict_id`` values
  (Requirement 7.11).

The shared ``Severity`` enum is **imported and reused** from
``inventory_schema`` rather than redefined, keeping the severity contract
identical across modules.

See ``.kiro/specs/conflict-detection/design.md`` §"Data Models" for the full
schema definition and ``requirements.md`` §Requirement 7 / 12 for the EARS
criteria these models satisfy.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

# Reuse the shared severity enum — do NOT redefine it.
from src.outputs.schemas.inventory_schema import Severity

# ---------------------------------------------------------------------------
# Conflict type enum
# ---------------------------------------------------------------------------


class ConflictType(str, Enum):
    """Categories of integration conflict.

    Inherits from ``str`` so JSON serialization is the bare string value
    (e.g. ``"CIDR_OVERLAP"``), which is the contract Module 4 relies on
    (Requirement 12.3).
    """

    CIDR_OVERLAP = "CIDR_OVERLAP"
    NAMING_COLLISION = "NAMING_COLLISION"
    IAM_CONTRADICTION = "IAM_CONTRADICTION"
    SECURITY_GROUP_OVERLAP = "SECURITY_GROUP_OVERLAP"
    RESOURCE_QUOTA = "RESOURCE_QUOTA"


# ---------------------------------------------------------------------------
# Conflict entry (Requirement 7.10)
# ---------------------------------------------------------------------------


class ConflictEntry(BaseModel):
    """A single conflict finding.

    Per Requirement 7.10 every entry carries a unique, deterministic
    ``conflict_id``, its type and severity, a human-readable ``title`` and
    detailed ``description``, both affected resource IDs, an actionable
    ``recommended_resolution``, and a free-form ``metadata`` dict for
    type-specific data (CIDR ranges, policy clauses, ports).

    ``acquired_resource_id`` / ``parent_resource_id`` are non-optional strings
    (empty ``""`` when a side does not apply, e.g. an acquired-only
    ``0.0.0.0/0`` SG rule has no parent counterpart) so Module 4 never has to
    null-check.
    """

    model_config = ConfigDict(extra="forbid")

    conflict_id: str = Field(
        ...,
        min_length=1,
        description="Unique, deterministic ID derived from conflict content.",
    )
    conflict_type: ConflictType = Field(
        ...,
        description="Category of integration conflict.",
    )
    severity: Severity = Field(
        ...,
        description="Impact rating on integration (CRITICAL..INFO).",
    )
    title: str = Field(
        ...,
        min_length=1,
        description="Human-readable summary.",
    )
    description: str = Field(
        ...,
        min_length=1,
        description="Detailed explanation.",
    )
    acquired_resource_id: str = Field(
        ...,
        description="Acquired-side resource ID/ARN; '' if not applicable.",
    )
    parent_resource_id: str = Field(
        ...,
        description="Parent-side resource ID/ARN; '' if not applicable.",
    )
    recommended_resolution: str = Field(
        ...,
        min_length=1,
        description="Actionable remediation guidance.",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Type-specific data (CIDR ranges, policy clauses, ports).",
    )


# ---------------------------------------------------------------------------
# Conflict summary (Requirement 7.5)
# ---------------------------------------------------------------------------


class ConflictSummary(BaseModel):
    """Aggregate counts across the report's conflict list (Requirement 7.5)."""

    model_config = ConfigDict(extra="forbid")

    total_conflicts: int = Field(
        ...,
        ge=0,
        description="Count of entries in the report's ``conflicts`` list.",
    )
    conflicts_by_type: dict[ConflictType, int] = Field(
        default_factory=dict,
        description="Count of conflicts grouped by ``ConflictType``.",
    )
    conflicts_by_severity: dict[Severity, int] = Field(
        default_factory=dict,
        description="Count of conflicts grouped by ``Severity``.",
    )


# ---------------------------------------------------------------------------
# Analysis warning (Requirement 9.3)
# ---------------------------------------------------------------------------


class AnalysisWarning(BaseModel):
    """One analyzer degradation or skipped resource (Requirement 9.3).

    The ``ConflictDetector`` appends one of these when an analyzer raises
    (per-analyzer fault isolation, Req 9.1) or when an analyzer skips a single
    malformed resource (per-resource isolation, Req 2.9 / 4.7 / 9.2).
    """

    model_config = ConfigDict(extra="forbid")

    analyzer: str = Field(
        ...,
        min_length=1,
        description="Analyzer name, e.g., 'CIDRAnalyzer'.",
    )
    message: str = Field(
        ...,
        min_length=1,
        description="What went wrong / what was skipped.",
    )
    skipped_resource: str | None = Field(
        default=None,
        description="Resource ID skipped, when scoped to one resource.",
    )


# ---------------------------------------------------------------------------
# Top-level aggregate (Module 3 output contract — Requirement 7)
# ---------------------------------------------------------------------------


class ConflictReport(BaseModel):
    """Module 3 output — the contract consumed by Module 4 (Requirement 7).

    The ``model_validator(mode="after")`` enforces four correctness invariants
    that downstream modules rely on (per ``design.md`` §"Data Models"):

    * Req 7.6 — ``summary.total_conflicts == len(conflicts)``.
    * Req 7.7 — ``summary.conflicts_by_type`` matches the actual per-type
      counts (so the values also sum to ``total_conflicts``).
    * Req 7.8 — ``summary.conflicts_by_severity`` matches the actual
      per-severity counts (so the values also sum to ``total_conflicts``).
    * Req 7.11 — every ``conflict_id`` in ``conflicts`` is unique.

    Combining the checks into one validator surfaces every violation through a
    single ``ValidationError``, keeping test output readable (same pattern as
    Module 1). ``schema_version`` is pinned at ``"1.0"`` (Req 7.1), both account
    IDs are 12-digit strings (Req 7.2), ``analysis_timestamp`` is a UTC
    ``datetime`` serialized to ISO 8601 (Req 7.3, 12.4), and enum keys/values
    serialize to bare strings (Req 12.3).
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(
        default="1.0",
        description="Schema contract version; pinned at '1.0' for Phase 1.",
    )
    acquired_account_id: str = Field(
        ...,
        pattern=r"^\d{12}$",
        description="12-digit AWS account ID of the acquired account.",
    )
    parent_account_id: str = Field(
        ...,
        pattern=r"^\d{12}$",
        description="12-digit AWS account ID of the parent account.",
    )
    analysis_timestamp: datetime = Field(
        ...,
        description="UTC timestamp captured when conflict detection ran.",
    )
    conflicts: list[ConflictEntry] = Field(
        default_factory=list,
        description="Every detected conflict across all analyzers.",
    )
    summary: ConflictSummary = Field(
        ...,
        description="Aggregate counts by type and severity.",
    )
    analysis_warnings: list[AnalysisWarning] = Field(
        default_factory=list,
        description="Per-analyzer / per-resource degradation diagnostics.",
    )

    @model_validator(mode="after")
    def _check_aggregate_consistency(self) -> Self:
        """Enforce the four ConflictReport correctness invariants.

        Combined into one validator so a single Pydantic ``ValidationError``
        surfaces every violation, which keeps test failure messages readable.
        """
        # Req 7.6 — summary.total_conflicts == len(conflicts).
        if self.summary.total_conflicts != len(self.conflicts):
            raise ValueError(
                "summary.total_conflicts must equal len(conflicts): "
                f"{self.summary.total_conflicts} != {len(self.conflicts)}"
            )

        # Req 7.7 — conflicts_by_type values match the actual per-type counts
        # (and therefore sum to total_conflicts). Computing the expected map
        # from ``conflicts`` catches wrong counts and missing/extra keys in one
        # pass.
        expected_by_type: dict[ConflictType, int] = {}
        for conflict in self.conflicts:
            expected_by_type[conflict.conflict_type] = (
                expected_by_type.get(conflict.conflict_type, 0) + 1
            )
        if self.summary.conflicts_by_type != expected_by_type:
            raise ValueError(
                "summary.conflicts_by_type must match per-type counts: "
                f"got {self.summary.conflicts_by_type!r}, "
                f"expected {expected_by_type!r}"
            )

        # Req 7.8 — conflicts_by_severity values match the actual per-severity
        # counts (and therefore sum to total_conflicts).
        expected_by_sev: dict[Severity, int] = {}
        for conflict in self.conflicts:
            expected_by_sev[conflict.severity] = (
                expected_by_sev.get(conflict.severity, 0) + 1
            )
        if self.summary.conflicts_by_severity != expected_by_sev:
            raise ValueError(
                "summary.conflicts_by_severity must match per-severity counts: "
                f"got {self.summary.conflicts_by_severity!r}, "
                f"expected {expected_by_sev!r}"
            )

        # Req 7.11 — no duplicate conflict_id values.
        seen: set[str] = set()
        for conflict in self.conflicts:
            if conflict.conflict_id in seen:
                raise ValueError(f"duplicate conflict_id: {conflict.conflict_id!r}")
            seen.add(conflict.conflict_id)

        return self


__all__ = [
    "AnalysisWarning",
    "ConflictEntry",
    "ConflictReport",
    "ConflictSummary",
    "ConflictType",
    "Severity",
]
