"""SecurityScorecard — Module 2 (Security Posture Assessment) output schema.

Pydantic v2 models that form the typed contract consumed by Module 4 (Merge
Plan). Module 2 compares the ``EnvironmentInventory`` against a security
baseline and optionally live AWS security service findings, producing a
``SecurityScorecard`` describing every security gap across eight dimensions.

This file is task 1.1 of the security-posture-assessment spec. It defines,
per ``design.md`` §"Data Models":

* ``SecurityDimension`` — the eight assessment categories. Inherits from
  ``str`` so JSON serialization is the bare string (e.g. ``"IAM"``),
  matching the ``Severity`` contract (Requirement 6.8).
* ``SecurityGap`` — a single security finding (Requirement 6.3).
* ``ScorecardSummary`` — aggregate counts by dimension and severity
  (Requirement 6.4).
* ``ScorecardWarning`` — one dimension degradation or skipped resource
  (Requirement 9.3).
* ``SecurityScorecard`` — the top-level Module 2 output (Requirement 6.2),
  with a single ``model_validator(mode="after")`` enforcing aggregate
  consistency (Requirements 6.4, 6.5) and unique ``gap_id`` values.

The shared ``Severity`` enum is **imported and reused** from
``inventory_schema`` rather than redefined, keeping the severity contract
identical across modules (Requirement 6.7).

See ``.kiro/specs/security-posture-assessment/design.md`` for the full
schema definition and ``requirements.md`` §Requirement 6 for the EARS
criteria these models satisfy.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

# Reuse the shared severity enum — do NOT redefine it (Requirement 6.7).
from src.outputs.schemas.inventory_schema import Severity

# ---------------------------------------------------------------------------
# Security dimension enum
# ---------------------------------------------------------------------------


class SecurityDimension(str, Enum):
    """The eight security assessment categories.

    Inherits from ``str`` so JSON serialization is the bare string value
    (e.g. ``"IAM"``), which is the contract Module 4 relies on
    (Requirement 6.8).
    """

    IAM = "IAM"
    ENCRYPTION = "Encryption"
    NETWORK = "Network"
    LOGGING = "Logging"
    TAGGING = "Tagging"
    DATA_PROTECTION = "DataProtection"
    INCIDENT_RESPONSE = "IncidentResponse"
    COMPLIANCE = "Compliance"


# ---------------------------------------------------------------------------
# Security gap entry (Requirement 6.3)
# ---------------------------------------------------------------------------


class SecurityGap(BaseModel):
    """A single security finding.

    Per Requirement 6.3 every entry carries a unique, deterministic
    ``gap_id``, its dimension and severity, a human-readable ``finding``
    description, the ``current_state`` observed, the ``required_state``
    from the baseline, an actionable ``remediation`` recommendation,
    ``estimated_effort_hours`` (positive float), the ``resource_id``
    that triggered the finding, and a free-form ``metadata`` dict for
    dimension-specific data.
    """

    model_config = ConfigDict(extra="forbid")

    gap_id: str = Field(
        ...,
        min_length=1,
        description="Unique, deterministic ID derived from gap content.",
    )
    dimension: SecurityDimension = Field(
        ...,
        description="Security dimension this gap belongs to.",
    )
    finding: str = Field(
        ...,
        min_length=1,
        description="Human-readable description of the security gap.",
    )
    severity: Severity = Field(
        ...,
        description="Impact rating (CRITICAL..INFO).",
    )
    current_state: str = Field(
        ...,
        min_length=1,
        description="What was observed in the acquired account.",
    )
    required_state: str = Field(
        ...,
        min_length=1,
        description="What the baseline or best practice expects.",
    )
    remediation: str = Field(
        ...,
        min_length=1,
        description="Actionable recommendation for resolving the gap.",
    )
    estimated_effort_hours: float = Field(
        ...,
        gt=0,
        description="Estimated hours to remediate; must be positive.",
    )
    resource_id: str = Field(
        ...,
        min_length=1,
        description="ID or ARN of the resource that triggered this gap.",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Dimension-specific data (policy clauses, ports, etc.).",
    )


# ---------------------------------------------------------------------------
# Scorecard summary (Requirement 6.4)
# ---------------------------------------------------------------------------


class ScorecardSummary(BaseModel):
    """Aggregate counts across the scorecard's gap list (Requirement 6.4)."""

    model_config = ConfigDict(extra="forbid")

    total_gaps: int = Field(
        ...,
        ge=0,
        description="Count of entries in the scorecard's ``gaps`` list.",
    )
    gaps_by_dimension: dict[SecurityDimension, int] = Field(
        default_factory=dict,
        description="Count of gaps grouped by ``SecurityDimension``.",
    )
    gaps_by_severity: dict[Severity, int] = Field(
        default_factory=dict,
        description="Count of gaps grouped by ``Severity``.",
    )


# ---------------------------------------------------------------------------
# Scorecard warning (Requirement 9.3)
# ---------------------------------------------------------------------------


class ScorecardWarning(BaseModel):
    """One dimension degradation or skipped resource (Requirement 9.3).

    The ``SecurityAssessor`` appends one of these when a dimension handler
    raises (per-dimension fault isolation, Req 9.2) or when the RuleEngine
    skips individual resources within a dimension (per-resource isolation,
    Req 9.1).
    """

    model_config = ConfigDict(extra="forbid")

    dimension: SecurityDimension = Field(
        ...,
        description="Which dimension was degraded or partially skipped.",
    )
    message: str = Field(
        ...,
        min_length=1,
        description="What went wrong / what was skipped.",
    )
    resources_skipped: int = Field(
        default=0,
        ge=0,
        description="Number of resources skipped in this dimension.",
    )


# ---------------------------------------------------------------------------
# Top-level aggregate (Module 2 output contract — Requirement 6)
# ---------------------------------------------------------------------------


class SecurityScorecard(BaseModel):
    """Module 2 output — the contract consumed by Module 4 (Requirement 6.2).

    The ``model_validator(mode="after")`` enforces four correctness invariants
    that downstream modules rely on (per ``design.md``):

    * Req 6.5 — ``summary.total_gaps == len(gaps)``.
    * Req 6.5 — ``summary.gaps_by_dimension`` matches the actual per-dimension
      counts (so the values also sum to ``total_gaps``).
    * Req 6.5 — ``summary.gaps_by_severity`` matches the actual per-severity
      counts (so the values also sum to ``total_gaps``).
    * Unique gap_ids — every ``gap_id`` in ``gaps`` is unique.

    Combining the checks into one validator surfaces every violation through a
    single ``ValidationError``, keeping test output readable (same pattern as
    Modules 1 and 3). ``schema_version`` is pinned at ``"1.0"`` (Req 6.1),
    ``account_id`` is a 12-digit string, ``assessment_timestamp`` is a UTC
    ``datetime`` serialized to ISO 8601 (Req 6.8), and enum keys/values
    serialize to bare strings (Req 6.8).
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(
        default="1.0",
        description="Schema contract version; pinned at '1.0' for Phase 1.",
    )
    account_id: str = Field(
        ...,
        pattern=r"^\d{12}$",
        description="12-digit AWS account ID of the assessed account.",
    )
    assessment_timestamp: datetime = Field(
        ...,
        description="UTC timestamp captured when the assessment ran.",
    )
    inventory_path: str = Field(
        ...,
        min_length=1,
        description="Path to the EnvironmentInventory JSON used as input.",
    )
    baseline_path: str = Field(
        ...,
        min_length=1,
        description="Path to the SecurityBaseline JSON used as input.",
    )
    gaps: list[SecurityGap] = Field(
        default_factory=list,
        description="Every detected security gap across all dimensions.",
    )
    summary: ScorecardSummary = Field(
        ...,
        description="Aggregate counts by dimension and severity.",
    )
    warnings: list[ScorecardWarning] = Field(
        default_factory=list,
        description="Per-dimension degradation diagnostics.",
    )

    @model_validator(mode="after")
    def _check_aggregate_consistency(self) -> Self:
        """Enforce the four SecurityScorecard correctness invariants.

        Combined into one validator so a single Pydantic ``ValidationError``
        surfaces every violation, which keeps test failure messages readable.
        """
        # Req 6.5 — summary.total_gaps == len(gaps).
        if self.summary.total_gaps != len(self.gaps):
            raise ValueError(
                "summary.total_gaps must equal len(gaps): "
                f"{self.summary.total_gaps} != {len(self.gaps)}"
            )

        # Req 6.5 — gaps_by_dimension values match the actual per-dimension
        # counts (and therefore sum to total_gaps). Computing the expected map
        # from ``gaps`` catches wrong counts and missing/extra keys in one
        # pass.
        expected_by_dim: dict[SecurityDimension, int] = {}
        for gap in self.gaps:
            expected_by_dim[gap.dimension] = (
                expected_by_dim.get(gap.dimension, 0) + 1
            )
        if self.summary.gaps_by_dimension != expected_by_dim:
            raise ValueError(
                "summary.gaps_by_dimension must match per-dimension counts: "
                f"got {self.summary.gaps_by_dimension!r}, "
                f"expected {expected_by_dim!r}"
            )

        # Req 6.5 — gaps_by_severity values match the actual per-severity
        # counts (and therefore sum to total_gaps).
        expected_by_sev: dict[Severity, int] = {}
        for gap in self.gaps:
            expected_by_sev[gap.severity] = (
                expected_by_sev.get(gap.severity, 0) + 1
            )
        if self.summary.gaps_by_severity != expected_by_sev:
            raise ValueError(
                "summary.gaps_by_severity must match per-severity counts: "
                f"got {self.summary.gaps_by_severity!r}, "
                f"expected {expected_by_sev!r}"
            )

        # Unique gap_ids — no duplicate gap_id values.
        seen: set[str] = set()
        for gap in self.gaps:
            if gap.gap_id in seen:
                raise ValueError(f"duplicate gap_id: {gap.gap_id!r}")
            seen.add(gap.gap_id)

        return self


__all__ = [
    "ScorecardSummary",
    "ScorecardWarning",
    "SecurityDimension",
    "SecurityGap",
    "SecurityScorecard",
    "Severity",
]
