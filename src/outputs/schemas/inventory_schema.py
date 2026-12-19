"""EnvironmentInventory — Module 1 (Discovery) output schema.

Pydantic v2 models that form the typed contract consumed by Modules 2, 3, and 4.

This file is built incrementally across spec tasks 2.1 / 2.2 / 2.3 / 2.4.
Task 2.3 adds the top-level aggregate that ties everything together:

* ``EnvironmentInventory`` — Module 1's contract output. Carries the resource
  list plus the typed sub-models (``VpcSummary``, ``IamRoleSummary``,
  ``CostSummary``, ``CrossAccountReference``) and the diagnostic
  ``PartialDataWarning`` list. A ``model_validator(mode="after")`` enforces
  three correctness invariants required by Properties 2 and 3 in
  ``design.md``:

  1. ``total_resources == len(resources)`` (Requirement 7.4).
  2. ``resources_by_type[t] == sum(1 for r in resources if r.resource_type == t)``
     for every key ``t`` (Requirement 7.4).
  3. ``set(regions_scanned).isdisjoint(set(regions_skipped))`` (Requirement 2.6).

Task 2.1 introduces the foundational primitives:

* ``Severity`` — shared severity enum used across AcquireKit modules.
* ``ResourceEntry`` — one AWS resource of any type, the building block of an
  inventory's ``resources`` list.
* ``PartialDataWarning`` — diagnostic emitted by collectors when a single
  resource, region, or service fails without aborting the scan.

Task 2.2 adds the typed sub-models that ``EnvironmentInventory`` aggregates so
Modules 2 and 3 do not need to reach into ``ResourceEntry.properties``:

* ``SubnetSummary`` / ``VpcSummary`` — VPC topology consumed by Module 3
  (CIDR overlap detection).
* ``IamRoleSummary`` — IAM trust + policy snapshot consumed by Modules 2 / 3.
* ``MonthlyCostEntry`` / ``CostSummary`` — Cost Explorer roll-up.
* ``CrossAccountReference`` — foreign-account principals discovered in S3
  bucket policies and IAM trust policies (Requirement 4).

See ``.kiro/specs/module-1-discovery/design.md`` §"Data Models" for the full
schema definition. Validation rules (regex constraints on ``resource_type`` and
``region``, non-empty ``resource_id``) come straight from that section and from
the EARS criteria in ``requirements.md`` (3.8, 3.9, 4.3, 5.1, 5.4, 5.5, 5.6,
7.8).
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

# ---------------------------------------------------------------------------
# Shared enums
# ---------------------------------------------------------------------------


class Severity(str, Enum):
    """Shared severity rating used across all AcquireKit modules.

    Inheriting from ``str`` keeps JSON serialization as the bare string value
    (e.g., ``"HIGH"``) which is the contract Modules 2-4 rely on.
    """

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


# ---------------------------------------------------------------------------
# Regex constraints (kept as module-level constants so collectors and tests
# can import them and stay in lockstep with the schema)
# ---------------------------------------------------------------------------

# CloudFormation-style resource type, e.g., "AWS::EC2::Instance".
RESOURCE_TYPE_PATTERN: str = r"^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$"

# Either an AWS region code ("us-east-1", "eu-west-2") or the literal "global"
# used for account-scoped resources (IAM, S3 list-buckets, Cost Explorer).
REGION_PATTERN: str = r"^([a-z]{2}-[a-z]+-\d|global)$"


# ---------------------------------------------------------------------------
# Core resource entry
# ---------------------------------------------------------------------------


class ResourceEntry(BaseModel):
    """One AWS resource of any type.

    The ``properties`` dict is intentionally untyped — it carries the raw
    service-specific payload (e.g., the EC2 ``Instance`` dict, the RDS
    ``DBInstance`` dict). Cross-module consumers should use the typed
    sub-models (``VpcSummary``, ``IamRoleSummary``) on ``EnvironmentInventory``
    rather than reaching into ``properties``.
    """

    model_config = ConfigDict(extra="forbid")

    resource_type: str = Field(
        ...,
        pattern=RESOURCE_TYPE_PATTERN,
        description="CloudFormation-style type, e.g. 'AWS::EC2::Instance'.",
    )
    resource_id: str = Field(
        ...,
        min_length=1,
        description="Resource ID or ARN; must be non-empty.",
    )
    arn: str | None = Field(
        default=None,
        description="Full ARN when distinct from resource_id; otherwise None.",
    )
    region: str = Field(
        ...,
        pattern=REGION_PATTERN,
        description="AWS region code or the literal 'global'.",
    )
    tags: dict[str, str] = Field(
        default_factory=dict,
        description="Tag map flattened from AWS '[{Key, Value}]' lists.",
    )
    properties: dict[str, Any] = Field(
        default_factory=dict,
        description="Service-specific raw payload; opaque to the schema.",
    )


# ---------------------------------------------------------------------------
# Partial-data warning
# ---------------------------------------------------------------------------


class PartialDataWarning(BaseModel):
    """Diagnostic emitted when a collector cannot fully complete its work.

    Per Requirement 5, a single resource / region / service failure must never
    abort the scan. Collectors append one ``PartialDataWarning`` per failure
    and continue. The renderer surfaces these in the Markdown report's
    "Partial Data Warnings" section (Requirement 8.9).
    """

    model_config = ConfigDict(extra="forbid")

    service: str = Field(
        ...,
        min_length=1,
        description="AWS service name, e.g., 'ec2', 's3'. '*' for region-wide.",
    )
    region: str = Field(
        ...,
        pattern=REGION_PATTERN,
        description="AWS region code or the literal 'global'.",
    )
    resource_id: str | None = Field(
        default=None,
        description="Resource ID when the failure is scoped to one resource.",
    )
    error_code: str | None = Field(
        default=None,
        description="boto3 ClientError code when available (e.g., 'AccessDenied').",
    )
    message: str = Field(
        ...,
        min_length=1,
        description="Human-readable description of the failure.",
    )


# ---------------------------------------------------------------------------
# VPC topology (consumed by Module 3 for CIDR overlap detection — Req. 3.9)
# ---------------------------------------------------------------------------


class SubnetSummary(BaseModel):
    """One subnet inside a VPC.

    ``is_public`` reflects whether the subnet's route table has a default route
    pointing at an Internet Gateway. Module 3 uses this when classifying
    network exposure during conflict assessment.
    """

    model_config = ConfigDict(extra="forbid")

    subnet_id: str = Field(..., min_length=1, description="EC2 subnet ID.")
    cidr_block: str = Field(
        ...,
        min_length=1,
        description="IPv4 CIDR block assigned to the subnet.",
    )
    availability_zone: str = Field(
        ...,
        min_length=1,
        description="AZ the subnet resides in (e.g., 'us-east-1a').",
    )
    is_public: bool = Field(
        ...,
        description="True when the subnet has a default route to an IGW.",
    )


class VpcSummary(BaseModel):
    """A VPC and the topology Module 3 needs for conflict detection.

    Per Requirement 3.9, the ``VpcCollector`` populates one of these per VPC,
    including all subnets, NAT gateway IDs, peering connection IDs, and the
    primary plus any additional CIDR blocks.
    """

    model_config = ConfigDict(extra="forbid")

    vpc_id: str = Field(..., min_length=1, description="EC2 VPC ID.")
    region: str = Field(
        ...,
        pattern=REGION_PATTERN,
        description="AWS region the VPC lives in.",
    )
    cidr_block: str = Field(
        ...,
        min_length=1,
        description="Primary IPv4 CIDR block of the VPC.",
    )
    additional_cidr_blocks: list[str] = Field(
        default_factory=list,
        description="Any secondary IPv4 CIDR associations on the VPC.",
    )
    is_default: bool = Field(
        ...,
        description="True for the account's default VPC in this region.",
    )
    subnets: list[SubnetSummary] = Field(
        default_factory=list,
        description="Subnets attached to this VPC.",
    )
    nat_gateway_ids: list[str] = Field(
        default_factory=list,
        description="NAT Gateway IDs attached to this VPC.",
    )
    peering_connection_ids: list[str] = Field(
        default_factory=list,
        description="Active VPC peering connection IDs touching this VPC.",
    )
    tags: dict[str, str] = Field(
        default_factory=dict,
        description="Tag map flattened from AWS '[{Key, Value}]' lists.",
    )


# ---------------------------------------------------------------------------
# IAM role summary (consumed by Modules 2 and 3)
# ---------------------------------------------------------------------------


class IamRoleSummary(BaseModel):
    """An IAM role with the trust + permissions detail Modules 2/3 consume.

    The ``trust_policy`` is preserved as the raw assume-role policy document
    so the ``CrossAccountReferenceCollector`` (Requirement 4) can scan it for
    foreign-account principals without re-fetching from IAM.
    """

    model_config = ConfigDict(extra="forbid")

    role_name: str = Field(..., min_length=1, description="IAM role name.")
    arn: str = Field(..., min_length=1, description="Full IAM role ARN.")
    trust_policy: dict[str, Any] = Field(
        default_factory=dict,
        description="Raw AssumeRolePolicyDocument as returned by IAM.",
    )
    attached_managed_policies: list[str] = Field(
        default_factory=list,
        description="ARNs of attached managed policies.",
    )
    inline_policy_names: list[str] = Field(
        default_factory=list,
        description="Names of inline policies attached to the role.",
    )
    last_used_at: datetime | None = Field(
        default=None,
        description="Timestamp of the last role activity, or None if never used.",
    )
    last_used_region: str | None = Field(
        default=None,
        description="Region where the role was last used, if known.",
    )
    tags: dict[str, str] = Field(
        default_factory=dict,
        description="Tag map flattened from AWS '[{Key, Value}]' lists.",
    )


# ---------------------------------------------------------------------------
# Cost summary (Cost Explorer roll-up)
# ---------------------------------------------------------------------------


class MonthlyCostEntry(BaseModel):
    """One row of monthly cost-by-service from Cost Explorer."""

    model_config = ConfigDict(extra="forbid")

    month: str = Field(
        ...,
        pattern=r"^\d{4}-(0[1-9]|1[0-2])$",
        description="Calendar month in 'YYYY-MM' format.",
    )
    service: str = Field(
        ...,
        min_length=1,
        description="AWS service name as returned by Cost Explorer.",
    )
    amount_usd: float = Field(
        ...,
        description="Cost in USD for the (month, service) tuple.",
    )
    unit: str = Field(
        default="USD",
        description="Currency unit; always 'USD' in Phase 1.",
    )


class CostSummary(BaseModel):
    """Aggregated Cost Explorer output for the acquired account.

    ``entries`` holds the per-(month, service) breakdown returned by Cost
    Explorer; ``total_usd`` is the sum across all entries within the lookback.
    """

    model_config = ConfigDict(extra="forbid")

    lookback_months: int = Field(
        ...,
        ge=1,
        description="Number of months covered by this summary.",
    )
    granularity: str = Field(
        default="MONTHLY",
        description="Cost Explorer granularity; Phase 1 always uses MONTHLY.",
    )
    entries: list[MonthlyCostEntry] = Field(
        default_factory=list,
        description="Per (month, service) cost rows.",
    )
    total_usd: float = Field(
        default=0.0,
        description="Sum of all entry amounts in USD.",
    )


# ---------------------------------------------------------------------------
# Cross-account reference (Requirement 4)
# ---------------------------------------------------------------------------


class CrossAccountReference(BaseModel):
    """A foreign-account principal discovered in the acquired account.

    Per Requirement 4, the ``CrossAccountReferenceCollector`` derives one of
    these for every foreign principal it finds in S3 bucket policies and IAM
    trust policies. Module 3 uses these to flag pre-existing cross-account
    trust relationships during merge planning.
    """

    model_config = ConfigDict(extra="forbid")

    source_resource_arn: str = Field(
        ...,
        min_length=1,
        description="ARN of the resource carrying the cross-account grant.",
    )
    source_resource_type: str = Field(
        ...,
        pattern=RESOURCE_TYPE_PATTERN,
        description="CloudFormation-style type of the source resource.",
    )
    foreign_account_id: str = Field(
        ...,
        pattern=r"^\d{12}$",
        description="12-digit AWS account ID of the foreign principal.",
    )
    relationship: str = Field(
        ...,
        min_length=1,
        description=(
            "Kind of grant, e.g. 's3_bucket_policy_principal' or "
            "'iam_trust_principal'."
        ),
    )
    detail: str = Field(
        ...,
        min_length=1,
        description="Human-readable description of the relationship.",
    )


# ---------------------------------------------------------------------------
# Top-level aggregate (Module 1 output contract)
# ---------------------------------------------------------------------------


class EnvironmentInventory(BaseModel):
    """Module 1's typed output — the contract consumed by Modules 2, 3, and 4.

    The ``model_validator(mode="after")`` enforces three correctness invariants
    that downstream modules rely on (per ``design.md`` §"Correctness
    Properties"):

    * Property 2 (aggregate consistency) — Requirement 7.4
      - ``total_resources == len(resources)``
      - ``resources_by_type[t] == sum(1 for r in resources if r.resource_type == t)``
        for every key ``t`` in ``resources_by_type``.
    * Property 3 (region partition) — Requirement 2.6
      - ``regions_scanned`` and ``regions_skipped`` are disjoint sets.
    * Property 6 (schema round-trip) — Requirements 7.7 / 7.8
      - ``model_config = ConfigDict(extra="forbid")`` rejects unknown fields,
        and the explicit invariants above keep
        ``EnvironmentInventory.model_validate_json(model.model_dump_json())``
        equal to the original.

    The ``account_id`` regex (Requirement 10.5) and ``schema_version="1.0"``
    literal default (Requirement 7.2) are pinned at the field level.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(
        default="1.0",
        description="Schema contract version; pinned at '1.0' for Phase 1.",
    )
    account_id: str = Field(
        ...,
        pattern=r"^\d{12}$",
        description="12-digit AWS account ID of the scanned acquired account.",
    )
    scan_timestamp: datetime = Field(
        ...,
        description="UTC timestamp captured when the scan started.",
    )
    regions_scanned: list[str] = Field(
        default_factory=list,
        description="Regions where at least one collector ran successfully.",
    )
    regions_skipped: list[str] = Field(
        default_factory=list,
        description="Regions abandoned mid-scan due to a region-level failure.",
    )

    total_resources: int = Field(
        ...,
        ge=0,
        description="Count of entries in ``resources``; enforced by validator.",
    )
    resources_by_type: dict[str, int] = Field(
        default_factory=dict,
        description="Count of resources grouped by ``resource_type``.",
    )
    resources: list[ResourceEntry] = Field(
        default_factory=list,
        description="Every AWS resource discovered across all regions/services.",
    )

    vpcs: list[VpcSummary] = Field(
        default_factory=list,
        description="Typed VPC summaries used by Module 3 for CIDR analysis.",
    )
    iam_roles: list[IamRoleSummary] = Field(
        default_factory=list,
        description="Typed IAM role summaries (trust + policy snapshots).",
    )
    cost_summary: CostSummary | None = Field(
        default=None,
        description="Cost Explorer roll-up; ``None`` when cost data was skipped.",
    )
    cross_account_references: list[CrossAccountReference] = Field(
        default_factory=list,
        description="Foreign-account principals discovered in policies.",
    )

    warnings: list[PartialDataWarning] = Field(
        default_factory=list,
        description="Per-resource / per-region / per-service partial-data diagnostics.",
    )
    scan_duration_seconds: float = Field(
        ...,
        ge=0.0,
        description="Wall-clock duration of the scan in seconds.",
    )
    scan_profile: str = Field(
        default="core",
        description="Which scan profile produced this inventory: 'core' or 'full'.",
    )

    @model_validator(mode="after")
    def _check_aggregate_invariants(self) -> Self:
        """Enforce the three EnvironmentInventory correctness invariants.

        Combined into one validator so a single Pydantic ``ValidationError``
        surfaces every violation, which keeps test failure messages readable.
        """
        # Invariant 1 — total_resources matches len(resources).  (Req. 7.4)
        if self.total_resources != len(self.resources):
            raise ValueError(
                "total_resources must equal len(resources): "
                f"total_resources={self.total_resources}, "
                f"len(resources)={len(self.resources)}"
            )

        # Invariant 2 — resources_by_type[t] matches the actual count for
        # every key.  Computing the expected map from `resources` first lets
        # us catch both wrong counts and missing/extra keys in one pass.
        # (Req. 7.4)
        expected_by_type: dict[str, int] = {}
        for entry in self.resources:
            expected_by_type[entry.resource_type] = (
                expected_by_type.get(entry.resource_type, 0) + 1
            )
        if self.resources_by_type != expected_by_type:
            raise ValueError(
                "resources_by_type must match the actual count per "
                f"resource_type: got {self.resources_by_type!r}, "
                f"expected {expected_by_type!r}"
            )

        # Invariant 3 — regions_scanned and regions_skipped are disjoint.
        # (Req. 2.6)
        scanned = set(self.regions_scanned)
        skipped = set(self.regions_skipped)
        overlap = scanned & skipped
        if overlap:
            raise ValueError(
                "regions_scanned and regions_skipped must be disjoint; "
                f"overlap={sorted(overlap)!r}"
            )

        return self


__all__ = [
    "REGION_PATTERN",
    "RESOURCE_TYPE_PATTERN",
    "CostSummary",
    "CrossAccountReference",
    "EnvironmentInventory",
    "IamRoleSummary",
    "MonthlyCostEntry",
    "PartialDataWarning",
    "ResourceEntry",
    "Severity",
    "SubnetSummary",
    "VpcSummary",
]
