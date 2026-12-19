"""MergePlan — Module 4 (Merge Plan Generation) output schema.

Pydantic v2 models that form the typed contract consumed by Module 5
(Integration Tracker) and CLI consumers. Module 4 synthesizes findings from
Modules 1-3 into a phased integration roadmap using Claude Sonnet on Bedrock.

This file defines, per ``design.md`` §"Data Models":

* ``Owner`` — team assignment enum (acquired_team, parent_team, both).
  Inherits from ``str`` so JSON serialization is the bare string value.
* ``Priority`` — task priority enum (critical, high, medium, low).
  Inherits from ``str`` for bare-string serialization.
* ``PlanTask`` — a single actionable work item within a Phase
  (Requirement 4.6).
* ``Phase`` — a time-bounded unit of work (Requirement 4.5).
* ``MergePlanMetadata`` — provenance metadata (Requirement 4.9).
* ``MergePlan`` — the top-level Module 4 output (Requirement 4.1–4.12),
  with a single ``model_validator(mode="after")`` enforcing five structural
  invariants (Requirements 11.1–11.5):
  1. Referential integrity — all dependency task_ids exist.
  2. Topological ordering — deps in earlier/equal phase.
  3. Quick win consistency — quick_wins match is_quick_win=True tasks.
  4. Aggregate consistency — total_estimated_weeks == sum of phase durations.
  5. Task ID uniqueness — no duplicate task_ids across the plan.

See ``docs/specs/merge-plan-generation/design.md`` for the full schema
definition and ``requirements.md`` §Requirement 4 and §Requirement 11
for the EARS criteria these models satisfy.
"""

from __future__ import annotations

import json
from datetime import datetime
from enum import Enum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from acquirekit.outputs.schemas.landing_zone_schema import LandingZoneReport

# ---------------------------------------------------------------------------
# Owner enum
# ---------------------------------------------------------------------------


class Owner(str, Enum):
    """Team assignment for a merge plan task.

    Inherits from ``str`` so JSON serialization is the bare string value
    (e.g. ``"acquired_team"``).
    """

    ACQUIRED_TEAM = "acquired_team"
    PARENT_TEAM = "parent_team"
    BOTH = "both"


# ---------------------------------------------------------------------------
# Priority enum
# ---------------------------------------------------------------------------


class Priority(str, Enum):
    """Task priority classification.

    Inherits from ``str`` so JSON serialization is the bare string value
    (e.g. ``"critical"``).
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# ---------------------------------------------------------------------------
# PlanTask model (Requirement 4.6)
# ---------------------------------------------------------------------------


class PlanTask(BaseModel):
    """A single actionable work item within a Phase.

    Per Requirement 4.6 every task carries a unique ``task_id``, a
    ``description``, ``owner`` assignment, ``effort_hours`` estimate,
    ``priority`` classification, ``dependencies`` (list of task_id
    references), and ``is_quick_win`` flag.
    """

    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(
        ...,
        min_length=1,
        description="Unique identifier within the plan, e.g. 'T1.1'.",
    )
    description: str = Field(
        ...,
        min_length=1,
        description="Human-readable task description.",
    )
    owner: Owner = Field(
        ...,
        description="Team responsible: acquired_team, parent_team, or both.",
    )
    effort_hours: float = Field(
        ...,
        gt=0,
        description="Estimated effort in hours. Must be > 0.",
    )
    priority: Priority = Field(
        ...,
        description="Priority classification: critical, high, medium, low.",
    )
    dependencies: list[str] = Field(
        default_factory=list,
        description="List of task_id strings this task depends on.",
    )
    is_quick_win: bool = Field(
        default=False,
        description="True if effort <= 8h and addresses HIGH/CRITICAL finding.",
    )


# ---------------------------------------------------------------------------
# Phase model (Requirement 4.5)
# ---------------------------------------------------------------------------


class Phase(BaseModel):
    """A time-bounded unit of work within the MergePlan.

    Per Requirement 4.5 each phase has a 1-indexed ``phase_number``,
    human-readable ``name``, at least one objective, a duration between
    1.0 and 2.0 weeks, at least one task, and optional risk factors and
    success criteria.
    """

    model_config = ConfigDict(extra="forbid")

    phase_number: int = Field(
        ...,
        ge=1,
        description="1-indexed execution sequence number.",
    )
    name: str = Field(
        ...,
        min_length=1,
        description="Human-readable phase name.",
    )
    objectives: list[str] = Field(
        ...,
        min_length=1,
        description="Phase objectives (at least one required).",
    )
    estimated_duration_weeks: float = Field(
        ...,
        ge=1.0,
        le=2.0,
        description="Phase duration in weeks, between 1.0 and 2.0 inclusive.",
    )
    tasks: list[PlanTask] = Field(
        ...,
        min_length=1,
        description="Tasks in this phase (at least one required).",
    )
    risk_factors: list[str] = Field(
        default_factory=list,
        description="Risks that could impact this phase.",
    )
    success_criteria: list[str] = Field(
        default_factory=list,
        description="Measurable criteria for phase completion.",
    )


# ---------------------------------------------------------------------------
# MergePlanMetadata model (Requirement 4.9)
# ---------------------------------------------------------------------------


class MergePlanMetadata(BaseModel):
    """Provenance metadata for the generated plan.

    Per Requirement 4.9 the metadata captures the source inventory account
    ID, conflict count, whether a scorecard was available, and which Bedrock
    model produced the plan.
    """

    model_config = ConfigDict(extra="forbid")

    source_inventory_account_id: str = Field(
        ...,
        pattern=r"^\d{12}$",
        description="Account ID from the source EnvironmentInventory.",
    )
    source_conflict_count: int = Field(
        ...,
        ge=0,
        description="Number of conflicts in the source ConflictReport.",
    )
    source_scorecard_available: bool = Field(
        ...,
        description="Whether a SecurityScorecard was provided.",
    )
    model_id: str = Field(
        ...,
        min_length=1,
        description="Bedrock model ID used for generation.",
    )


# ---------------------------------------------------------------------------
# MergePlan model — top-level output contract (Requirement 4)
# ---------------------------------------------------------------------------


class MergePlan(BaseModel):
    """Module 4 output — the typed integration roadmap.

    The ``model_validator(mode="after")`` enforces five structural invariants
    that downstream modules rely on (per ``design.md``):

    * Req 11.1 — Referential integrity: all dependency task_ids exist.
    * Req 11.4 — Topological ordering: deps in earlier/equal phase.
    * Req 11.2 — Quick win consistency: quick_wins match is_quick_win=True.
    * Req 11.3 — Aggregate consistency: total_estimated_weeks == sum of
      phase durations.
    * Req 11.5 — Task ID uniqueness: no duplicate task_ids.

    Combining the checks into one validator surfaces every violation through a
    single ``ValidationError``, keeping test output readable (same pattern as
    Modules 1, 2, and 3).
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(
        default="1.0",
        description="Schema contract version; pinned at '1.0'.",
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
    generated_at: datetime = Field(
        ...,
        description="UTC timestamp of plan generation (ISO 8601).",
    )
    phases: list[Phase] = Field(
        ...,
        min_length=1,
        description="Phases ordered by execution sequence.",
    )
    quick_wins: list[str] = Field(
        default_factory=list,
        description="task_id list of tasks flagged as quick wins.",
    )
    total_estimated_weeks: float = Field(
        ...,
        gt=0,
        description="Sum of all phase durations.",
    )
    metadata: MergePlanMetadata = Field(
        ...,
        description="Provenance and source metadata.",
    )
    landing_zone: LandingZoneReport | None = Field(
        default=None,
        description="Landing-zone readiness report, copied in by the generator (not model output).",
    )

    @model_validator(mode="after")
    def _check_plan_invariants(self) -> Self:
        """Enforce the five MergePlan structural invariants.

        Combined into one validator so a single Pydantic ``ValidationError``
        surfaces every violation, which keeps test failure messages readable.
        """
        # Build task lookup: task_id → (PlanTask, phase_number)
        task_map: dict[str, tuple[PlanTask, int]] = {}
        all_task_ids: list[str] = []

        for phase in self.phases:
            for task in phase.tasks:
                all_task_ids.append(task.task_id)
                task_map[task.task_id] = (task, phase.phase_number)

        # Invariant 5 (Req 11.5): Task ID uniqueness
        if len(all_task_ids) != len(set(all_task_ids)):
            seen: set[str] = set()
            for tid in all_task_ids:
                if tid in seen:
                    raise ValueError(f"duplicate task_id: {tid!r}")
                seen.add(tid)

        # Invariant 1 (Req 11.1): Referential integrity
        for phase in self.phases:
            for task in phase.tasks:
                for dep_id in task.dependencies:
                    if dep_id not in task_map:
                        raise ValueError(
                            f"task {task.task_id!r} depends on {dep_id!r} which does not exist"
                        )

        # Invariant 2 (Req 11.4): Topological ordering
        for phase in self.phases:
            for task in phase.tasks:
                for dep_id in task.dependencies:
                    dep_phase = task_map[dep_id][1]
                    if dep_phase > phase.phase_number:
                        raise ValueError(
                            f"task {task.task_id!r} (phase {phase.phase_number}) "
                            f"depends on {dep_id!r} (phase {dep_phase}) — "
                            f"dependencies must be in earlier or equal phase"
                        )

        # Invariant 3 (Req 11.2): Quick win consistency
        for qw_id in self.quick_wins:
            if qw_id not in task_map:
                raise ValueError(f"quick_wins contains {qw_id!r} which is not a valid task_id")
            task_obj = task_map[qw_id][0]
            if not task_obj.is_quick_win:
                raise ValueError(f"quick_wins contains {qw_id!r} but task.is_quick_win is False")

        # Invariant 4 (Req 11.3): Aggregate consistency
        expected_total = sum(p.estimated_duration_weeks for p in self.phases)
        if abs(self.total_estimated_weeks - expected_total) > 0.001:
            raise ValueError(
                f"total_estimated_weeks ({self.total_estimated_weeks}) != "
                f"sum of phase durations ({expected_total})"
            )

        return self


# ---------------------------------------------------------------------------
# Response validation helper (Requirement 3.3, 3.4, 6.1, 6.3)
# ---------------------------------------------------------------------------


def _extract_json_object(text: str) -> str:
    """Return the outermost ``{...}`` of ``text``.

    Claude often wraps the JSON in a ```json fence or adds a sentence around it, which made
    ``json.loads`` fail and burned a retry (and its cost) in the live test.
    """
    start, end = text.find("{"), text.rfind("}")
    return text[start : end + 1] if 0 <= start < end else text


def validate_response(raw_json: str) -> MergePlan | list[str]:
    """Validate a raw JSON string as a MergePlan.

    Used by the MergePlan_Generator to validate Claude's response and provide
    structured error feedback for retry prompt injection.

    Returns either:
    - A valid MergePlan instance on success
    - A list of error strings suitable for retry prompt injection on failure
    """
    try:
        data = json.loads(_extract_json_object(raw_json))
    except json.JSONDecodeError as exc:
        return [f"JSON parse error: {str(exc)}"]

    try:
        return MergePlan.model_validate(data)
    except ValidationError as exc:
        return [f"{'.'.join(str(x) for x in err['loc'])}: {err['msg']}" for err in exc.errors()]


__all__ = [
    "MergePlan",
    "MergePlanMetadata",
    "Owner",
    "Phase",
    "PlanTask",
    "Priority",
    "validate_response",
]
