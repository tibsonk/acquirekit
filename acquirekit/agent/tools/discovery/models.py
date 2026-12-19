"""Request and result models for the discovery scan."""

from __future__ import annotations

import re
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory

# ---------------------------------------------------------------------------
# Regex constants
# ---------------------------------------------------------------------------

# 12-digit AWS account ID.
ACCOUNT_ID_PATTERN: str = r"^\d{12}$"


# IAM role ARN — captures the embedded 12-digit account ID for the
# DiscoveryRequest cross-field consistency check.
ROLE_ARN_PATTERN: str = r"^arn:aws:iam::\d{12}:role/.+$"


# Same shape as ROLE_ARN_PATTERN but with the account ID captured so the
# model validator can compare it against ``target_account_id``.
_ROLE_ARN_ACCOUNT_RE: re.Pattern[str] = re.compile(r"^arn:aws:iam::(\d{12}):role/.+$")


# ---------------------------------------------------------------------------
# DiscoveryRequest — scanner input
# ---------------------------------------------------------------------------


class DiscoveryRequest(BaseModel):
    """Pydantic-validated input to ``DiscoveryScanner.run``.

    Validation strategy:

    * Field-level regex constraints catch syntactically invalid account IDs
      and role ARNs.
    * ``cost_lookback_months`` is clamped to ``[1, 12]`` so a malformed
      request cannot trigger an oversized Cost Explorer call.
    * The ``_validate_consistency`` ``model_validator`` enforces two
      cross-field invariants that protect the scanner from being pointed at
      the wrong account:

      1. ``external_id.strip() != ""`` — Requirement 1.7 / Property 5
         (ExternalId enforcement). An all-whitespace ExternalId would slip
         past the trust policy check on the other side, so we reject it
         here before any STS call.
      2. The 12-digit account ID embedded in ``role_arn`` equals
         ``target_account_id`` — Requirements 10.1 / 10.2 / Property 7
         (account-id consistency). Module 2/3/4 consumers correlate
         findings by ``account_id``; a mismatch would silently corrupt
         that correlation.

    Both invariants fire **before** any AWS client is constructed, satisfying
    Requirement 1.7's "before any AWS API call is made" clause.
    """

    model_config = ConfigDict(extra="forbid")

    target_account_id: str = Field(
        ...,
        pattern=ACCOUNT_ID_PATTERN,
        description="12-digit AWS account ID of the acquired account to scan.",
    )
    role_arn: str = Field(
        ...,
        pattern=ROLE_ARN_PATTERN,
        description=(
            "ARN of the customer-deployed AcquireKitReadOnlyRole, "
            "shaped 'arn:aws:iam::<account-id>:role/<role-name>'."
        ),
    )
    external_id: str = Field(
        ...,
        description=(
            "Shared secret required by the role's trust policy. Must be "
            "non-empty and non-whitespace; never logged."
        ),
    )
    regions: list[str] | None = Field(
        default=None,
        description=(
            "Explicit region list; ``None`` lets the scanner enumerate every "
            "enabled region of the acquired account."
        ),
    )
    output_dir: str = Field(
        default="./outputs",
        description="Directory where ``inventory.json`` and ``inventory.md`` are written.",
    )
    include_cost_data: bool = Field(
        default=True,
        description="When True, the scanner runs the CostExplorerCollector once.",
    )
    cost_lookback_months: int = Field(
        default=3,
        ge=1,
        le=12,
        description="Number of calendar months covered by the Cost Explorer query.",
    )
    scan_profile: Literal["core", "full"] = Field(
        default="core",
        description=(
            "Controls collector scope. 'core' runs the original 13 collectors; "
            "'full' adds 14 extended service collectors."
        ),
    )

    @model_validator(mode="after")
    def _validate_consistency(self) -> Self:
        """Enforce ExternalId non-emptiness and ARN/account-id agreement.

        Combined into one validator so a single ``ValidationError`` surfaces
        every violation, which keeps test failure messages readable.
        """
        # (a) Non-empty / non-whitespace external_id.
        # Requirement 1.7, Correctness Property 5 (ExternalId enforcement).
        if self.external_id.strip() == "":
            raise ValueError("external_id must be non-empty / non-whitespace")

        # (b) Account ID embedded in role_arn must match target_account_id.
        # Requirements 10.1 / 10.2, Correctness Property 7
        # (account-id consistency).
        match = _ROLE_ARN_ACCOUNT_RE.match(self.role_arn)
        if match is None:
            # The field-level pattern should already have rejected this, but
            # defend against an upstream pattern change drifting away from
            # this validator.
            raise ValueError(f"Could not extract account ID from role_arn: {self.role_arn!r}")
        embedded = match.group(1)
        if embedded != self.target_account_id:
            raise ValueError(
                f"role_arn account ID {embedded!r} does not match "
                f"target_account_id {self.target_account_id!r}"
            )

        return self


# ---------------------------------------------------------------------------
# DiscoveryResult — scanner output
# ---------------------------------------------------------------------------


class DiscoveryResult(BaseModel):
    """Pydantic-validated output of a successful ``DiscoveryScanner.run``.

    Wraps the ``EnvironmentInventory`` (the cross-module contract) with the
    on-disk artifact paths and a flat list of human-readable warning
    messages. The duration is duplicated here (also present on
    ``inventory.scan_duration_seconds``) so the Lambda / CLI entry points
    can include it in their response without re-reading the inventory.
    """

    model_config = ConfigDict(extra="forbid")

    inventory: EnvironmentInventory = Field(
        ...,
        description="The fully populated EnvironmentInventory contract.",
    )
    json_path: str = Field(
        ...,
        min_length=1,
        description="Filesystem path to the written ``inventory.json``.",
    )
    markdown_path: str = Field(
        ...,
        min_length=1,
        description="Filesystem path to the written ``inventory.md``.",
    )
    duration_seconds: float = Field(
        ...,
        ge=0.0,
        description="Wall-clock duration of the scan in seconds.",
    )
    warnings: list[str] = Field(
        default_factory=list,
        description="Human-readable summary of every PartialDataWarning emitted.",
    )
