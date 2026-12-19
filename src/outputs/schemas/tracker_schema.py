"""TrackerStatus — Module 5 (Integration Tracker) output schema.

Pydantic v2 models that form the typed contract for integration progress
tracking. Module 5 consumes a ``MergePlan`` produced by Module 4 and
monitors integration task progress by querying AWS Config rule compliance
status in the acquired account.

This file defines, per ``design.md`` §"Components and Interfaces":

* ``TaskStatus`` — the four tracking states (NOT_STARTED, IN_PROGRESS,
  COMPLETED, BLOCKED). Inherits from ``str`` so JSON serialization is the
  bare string (e.g. ``"COMPLETED"``).
* ``ComplianceStatus`` — AWS Config rule evaluation result states
  (COMPLIANT, NON_COMPLIANT, NOT_APPLICABLE, INSUFFICIENT_DATA).
  Inherits from ``str`` for bare-string serialization.
* ``TaskProgress`` — per-task status record (Requirement 6.9).
* ``BlockerEntry`` — top-level blocker summary (Requirement 6.11).
* ``TrackerSummary`` — aggregate progress metrics (Requirement 6.5).
* ``TrackerStatus`` — the top-level Module 5 output (Requirement 6.1–6.11),
  with a single combined ``model_validator(mode="after")`` enforcing three
  structural invariants (Requirements 12.1, 12.2, 12.3):
  1. Count consistency — total_tasks == len(task_progress).
  2. Partition completeness — status counts sum to total_tasks.
  3. Percentage accuracy — completion_percentage matches formula.

See ``.kiro/specs/integration-tracker/design.md`` for the full schema
definition and ``requirements.md`` §Requirement 6 and §Requirement 12
for the EARS criteria these models satisfy.
"""

from __future__ import annotations

from datetime import date, datetime
from enum import Enum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

# ---------------------------------------------------------------------------
# TaskStatus enum
# ---------------------------------------------------------------------------


class TaskStatus(str, Enum):
    """Current state of a tracked integration task.

    Inherits from ``str`` so JSON serialization is the bare string value
    (e.g. ``"COMPLETED"``), which is the contract downstream consumers
    rely on (Requirement 6.9).
    """

    NOT_STARTED = "NOT_STARTED"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    BLOCKED = "BLOCKED"


# ---------------------------------------------------------------------------
# ComplianceStatus enum
# ---------------------------------------------------------------------------


class ComplianceStatus(str, Enum):
    """AWS Config rule evaluation result states.

    Inherits from ``str`` so JSON serialization is the bare string value
    (e.g. ``"COMPLIANT"``). Maps directly to the compliance types returned
    by the AWS Config ``GetComplianceDetailsByConfigRule`` API.
    """

    COMPLIANT = "COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


# ---------------------------------------------------------------------------
# TaskProgress model (Requirement 6.9)
# ---------------------------------------------------------------------------


class TaskProgress(BaseModel):
    """Per-task status record within a TrackerStatus.

    Per Requirement 6.9 every entry carries a ``task_id``, the parent
    ``phase_number``, a human-readable ``description``, the current
    ``status`` (TaskStatus), the list of ``mapped_config_rules``,
    a ``compliance_results`` dict mapping rule names to their evaluation
    state, optional ``planned_completion_date`` and
    ``actual_completion_date``, and a ``blockers`` list of blocking
    task_ids.
    """

    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(
        ...,
        min_length=1,
        description="Unique task identifier from the source MergePlan.",
    )
    phase_number: int = Field(
        ...,
        ge=1,
        description="Phase number this task belongs to.",
    )
    description: str = Field(
        ...,
        min_length=1,
        description="Human-readable task description.",
    )
    status: TaskStatus = Field(
        ...,
        description="Current tracking status of this task.",
    )
    mapped_config_rules: list[str] = Field(
        default_factory=list,
        description="AWS Config rule names mapped to this task.",
    )
    compliance_results: dict[str, ComplianceStatus] = Field(
        default_factory=dict,
        description="Compliance evaluation per mapped rule name.",
    )
    planned_completion_date: date | None = Field(
        default=None,
        description="Planned completion date from the MergePlan.",
    )
    actual_completion_date: datetime | None = Field(
        default=None,
        description="UTC timestamp when task reached COMPLETED status.",
    )
    blockers: list[str] = Field(
        default_factory=list,
        description="Task IDs that are blocking this task.",
    )


# ---------------------------------------------------------------------------
# BlockerEntry model (Requirement 6.11)
# ---------------------------------------------------------------------------


class BlockerEntry(BaseModel):
    """Top-level blocker summary entry.

    Per Requirement 6.11 the TrackerStatus includes a top-level ``blockers``
    list where each entry identifies the blocked task, the list of blocking
    task IDs, and a human-readable reason.
    """

    model_config = ConfigDict(extra="forbid")

    blocked_task_id: str = Field(
        ...,
        min_length=1,
        description="Task ID of the blocked task.",
    )
    blocking_task_ids: list[str] = Field(
        ...,
        min_length=1,
        description="Task IDs that are blocking this task.",
    )
    reason: str = Field(
        ...,
        min_length=1,
        description="Human-readable explanation of why the task is blocked.",
    )


# ---------------------------------------------------------------------------
# TrackerSummary model (Requirement 6.5)
# ---------------------------------------------------------------------------


class TrackerSummary(BaseModel):
    """Aggregate progress metrics (Requirement 6.5).

    Contains task counts by status and an overall completion percentage.
    Structural invariants (count consistency, partition completeness,
    percentage accuracy) are enforced at the TrackerStatus level via
    model_validator.
    """

    model_config = ConfigDict(extra="forbid")

    total_tasks: int = Field(
        ...,
        ge=0,
        description="Total number of tasks in the MergePlan.",
    )
    completed: int = Field(
        ...,
        ge=0,
        description="Number of tasks with status COMPLETED.",
    )
    in_progress: int = Field(
        ...,
        ge=0,
        description="Number of tasks with status IN_PROGRESS.",
    )
    not_started: int = Field(
        ...,
        ge=0,
        description="Number of tasks with status NOT_STARTED.",
    )
    blocked: int = Field(
        ...,
        ge=0,
        description="Number of tasks with status BLOCKED.",
    )
    completion_percentage: float = Field(
        ...,
        ge=0.0,
        le=100.0,
        description="Percentage of tasks completed (0.0 to 100.0).",
    )


# ---------------------------------------------------------------------------
# TrackerStatus model — top-level output contract (Requirement 6)
# ---------------------------------------------------------------------------


class TrackerStatus(BaseModel):
    """Module 5 output — integration tracking status snapshot.

    The ``model_validator(mode="after")`` enforces three structural invariants
    that downstream consumers rely on (per ``design.md``):

    * Req 12.1 — Count consistency: total_tasks == len(task_progress).
    * Req 12.2 — Partition completeness: status counts sum to total_tasks.
    * Req 12.3 — Percentage accuracy: completion_percentage matches the
      formula (completed / total_tasks) * 100 when total > 0, else 0.0.

    Combining the checks into one validator surfaces every violation through a
    single ``ValidationError``, keeping test output readable (same pattern as
    Modules 1, 2, 3, and 4).
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(
        default="1.0",
        description="Schema contract version; pinned at '1.0'.",
    )
    plan_id: str = Field(
        ...,
        min_length=1,
        description="Identifier referencing the source MergePlan.",
    )
    polled_at: datetime = Field(
        ...,
        description="UTC timestamp when this status poll occurred (ISO 8601).",
    )
    task_progress: list[TaskProgress] = Field(
        default_factory=list,
        description="Per-task status records, one per MergePlan task.",
    )
    summary: TrackerSummary = Field(
        ...,
        description="Aggregate progress metrics.",
    )
    blockers: list[BlockerEntry] = Field(
        default_factory=list,
        description="Top-level blocker summary entries.",
    )
    analysis_warnings: list[str] = Field(
        default_factory=list,
        description="Non-fatal warnings from polling or resolution.",
    )

    @model_validator(mode="after")
    def _check_tracker_invariants(self) -> Self:
        """Enforce the three TrackerStatus structural invariants.

        Combined into one validator so a single Pydantic ``ValidationError``
        surfaces every violation, which keeps test failure messages readable.
        """
        errors: list[str] = []

        # Invariant 1 (Req 12.1): Count consistency
        # total_tasks == len(task_progress)
        if self.summary.total_tasks != len(self.task_progress):
            errors.append(
                f"summary.total_tasks ({self.summary.total_tasks}) != "
                f"len(task_progress) ({len(self.task_progress)})"
            )

        # Invariant 2 (Req 12.2): Partition completeness
        # completed + in_progress + not_started + blocked == total_tasks
        status_sum = (
            self.summary.completed
            + self.summary.in_progress
            + self.summary.not_started
            + self.summary.blocked
        )
        if status_sum != self.summary.total_tasks:
            errors.append(
                f"Status counts sum ({status_sum}) != "
                f"total_tasks ({self.summary.total_tasks})"
            )

        # Invariant 3 (Req 12.3): Percentage accuracy
        # completion_percentage == (completed / total_tasks) * 100
        # when total > 0, else 0.0
        if self.summary.total_tasks == 0:
            expected_pct = 0.0
        else:
            expected_pct = (
                self.summary.completed / self.summary.total_tasks
            ) * 100
        if abs(self.summary.completion_percentage - expected_pct) > 0.01:
            errors.append(
                f"completion_percentage ({self.summary.completion_percentage}) != "
                f"expected ({expected_pct:.2f})"
            )

        if errors:
            raise ValueError(
                "TrackerStatus invariant violations: " + "; ".join(errors)
            )

        return self


__all__ = [
    "BlockerEntry",
    "ComplianceStatus",
    "TaskProgress",
    "TaskStatus",
    "TrackerStatus",
    "TrackerSummary",
]
