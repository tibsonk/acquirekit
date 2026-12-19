"""Baseline models and the errors Module 2 raises."""

from __future__ import annotations

import logging

from pydantic import BaseModel, ConfigDict, Field

from acquirekit.outputs.schemas.inventory_schema import (
    Severity,
)

# ---------------------------------------------------------------------------
# Module-level logger
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# SecurityBaseline models (loaded from acquirekit/baselines/security_baseline.json)
# ---------------------------------------------------------------------------


class BaselineRule(BaseModel):
    """A single security rule in the baseline.

    Each rule defines what to check (check_type), the severity to assign when
    violated, and optionally the required state and sensitive ports (for
    Network dimension rules).
    """

    model_config = ConfigDict(extra="forbid")

    check_type: str = Field(
        ...,
        min_length=1,
        description="Rule identifier, e.g., 'wildcard_actions'.",
    )
    description: str = Field(
        ...,
        min_length=1,
        description="Human-readable description of what is checked.",
    )
    severity: Severity = Field(
        ...,
        description="Severity to assign when this rule is violated.",
    )
    required_state: str = Field(
        default="",
        description="What the baseline expects. Empty when not applicable.",
    )
    sensitive_ports: list[int] | None = Field(
        default=None,
        description="For Network dimension rules: ports considered sensitive.",
    )


class DimensionBaseline(BaseModel):
    """Rules for one security dimension.

    The ``required_tags`` field is used exclusively by the Tagging dimension
    to define the set of cost-allocation tags every resource must carry.
    """

    model_config = ConfigDict(extra="forbid")

    rules: list[BaselineRule] = Field(
        default_factory=list,
        description="Security rules for this dimension.",
    )
    required_tags: list[str] = Field(
        default_factory=list,
        description="For Tagging dimension: required tag keys.",
    )


class SecurityBaseline(BaseModel):
    """The full security baseline loaded from JSON.

    Defines the expected security posture rules that an acquired account is
    evaluated against. The ``dimensions`` dict is keyed by dimension name
    (matching SecurityDimension enum values): IAM, Encryption, Network,
    Logging, Tagging, DataProtection, IncidentResponse, Compliance.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(
        default="1.0",
        description="Baseline schema version; pinned at '1.0' for Phase 1.",
    )
    dimensions: dict[str, DimensionBaseline] = Field(
        default_factory=dict,
        description="Keyed by SecurityDimension value (e.g., 'IAM', 'Network').",
    )


# ---------------------------------------------------------------------------
# Custom exceptions
# ---------------------------------------------------------------------------


class BaselineLoadError(Exception):
    """Raised when the SecurityBaseline JSON file cannot be read or validated.

    Carries a descriptive message including the file path and underlying
    error, enabling the SecurityAssessor to exit with code 2 and log the
    failure context (Requirements 1.2, 1.4).
    """


class OutputWriteError(Exception):
    """Raised when the ScorecardRenderer cannot write to the output directory.

    Carries the target path and OS-level error message, enabling the
    SecurityAssessor to exit with code 3 and log the failure context
    (Requirement 7.5).
    """
