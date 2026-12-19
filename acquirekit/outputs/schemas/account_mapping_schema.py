"""Management-account mapping schema (``account_mapping.json``).

For one acquired account, the mapping says what will happen to it inside the parent's
AWS Organization: the target OU and why, the SCPs and Control Tower controls that will
apply and what they would deny or flag, which parent accounts take over shared jobs,
how its network ranges fit the parent's, and how its roles map to IAM Identity Center.

Every row has a severity, an owner role and a recommended action. The migration runbook
(``runbook_schema.py``) is built from this mapping. Nothing here changes an account.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from acquirekit.outputs.schemas.inventory_schema import Severity


class OwnerRole(str, Enum):
    """Who does the work. The runbook says which account that person signs in to."""

    MANAGEMENT_ADMIN = "management-account-admin"
    ACQUIRED_ADMIN = "acquired-account-admin"
    SECURITY_ADMIN = "security-admin"
    NETWORK_ADMIN = "network-admin"
    IDENTITY_ADMIN = "identity-admin"
    PLATFORM_TEAM = "platform-team"
    APPLICATION_OWNER = "application-owner"


class MappingRow(BaseModel):
    """Common to every mapping row: a severity, an owner and a recommended action."""

    model_config = ConfigDict(extra="forbid")

    severity: Severity
    owner: OwnerRole
    recommended_action: str = Field(min_length=1)


class TargetOuMapping(MappingRow):
    """Where the account is placed first, and why."""

    ou_id: str | None = Field(default=None, description="None when the OU must be created.")
    path: str
    create: bool = False
    parent_ou_id: str | None = Field(
        default=None, description="Id of the existing OU or root the new OU is created under."
    )
    missing_segments: list[str] = Field(
        default_factory=list, description="OU names to create, outermost first."
    )
    reason: str


class PolicyOnPath(BaseModel):
    """An SCP that applies to the target OU path."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str
    name: str
    attached_to: str = Field(description="Path of the root or OU the policy is attached to.")
    aws_managed: bool = False


class AffectedResources(BaseModel):
    """Discovered resources of one type that a policy or control touches."""

    model_config = ConfigDict(extra="forbid")

    resource_type: str
    count: int = Field(ge=0)
    regions: list[str] = Field(default_factory=list)
    examples: list[str] = Field(default_factory=list, description="Up to three resource ids.")


class ScpImpact(MappingRow):
    """One SCP on the target path and what it would deny for this account."""

    policy_id: str
    policy_name: str
    attached_to: str
    kind: Literal["service_not_allowed", "service_denied", "actions_denied", "region_restricted"]
    denied: list[str] = Field(description="Services, action patterns or Regions that are denied.")
    effect: str
    affected: list[AffectedResources] = Field(default_factory=list)


class ControlImpact(MappingRow):
    """A Control Tower control that applies to the target path and what it flags."""

    control_ids: list[str] = Field(min_length=1)
    title: str
    applies_via: str = Field(description="Where the control is enabled, or how it was inferred.")
    flags: str
    matched: int = Field(default=0, ge=0, description="Discovered items the control flags.")


class SharedJobMapping(MappingRow):
    """A parent account that takes over a shared job for the acquired account."""

    job: Literal["log_archive", "audit_security", "network", "identity_center"]
    parent_account_id: str | None = Field(default=None, pattern=r"^\d{12}$")
    parent_account_name: str = ""
    found_by: str = Field(description="How the account was found in the organization snapshot.")
    delegated_services: list[str] = Field(default_factory=list)
    in_acquired_account: str = Field(description="What the acquired account runs today.")


class CidrMapping(MappingRow):
    """One address range of the acquired account compared with the parent's ranges."""

    vpc_ids: list[str] = Field(min_length=1)
    regions: list[str] = Field(min_length=1)
    cidr: str
    is_default: bool = False
    overlaps: list[str] = Field(
        default_factory=list, description="Parent ranges, as 'cidr (region)', that overlap."
    )
    overlaps_in_account: list[str] = Field(
        default_factory=list, description="Other VPCs of this account in the same Region."
    )
    proposed_cidr: str | None = Field(
        default=None, description="A free range of the same size, or None when none is needed."
    )


class IdentityMapping(MappingRow):
    """How existing roles or users map to IAM Identity Center."""

    source_kind: Literal[
        "iam_role", "saml_federation", "oidc_federation", "service_roles",
        "external_trust", "internal_trust", "iam_users", "acquirekit_role",
    ]  # fmt: skip
    source_names: list[str] = Field(min_length=1)
    treatment: Literal["map_to_permission_set", "keep", "review", "retire", "inventory"]
    permission_set: str | None = None
    group_name: str | None = None
    managed_policies: list[str] = Field(default_factory=list)
    detail: str = ""


class AccountMapping(BaseModel):
    """Everything the management account needs to know about one acquired account."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    generated_at: datetime
    acquired_account_id: str = Field(pattern=r"^\d{12}$")
    management_account_id: str | None = Field(default=None, pattern=r"^\d{12}$")
    parent_organization_id: str | None = None
    control_tower_enabled: bool = False
    governed_regions: list[str] = Field(default_factory=list)
    target_ou: TargetOuMapping
    scps_on_path: list[PolicyOnPath] = Field(default_factory=list)
    scp_impacts: list[ScpImpact] = Field(default_factory=list)
    control_impacts: list[ControlImpact] = Field(default_factory=list)
    shared_jobs: list[SharedJobMapping] = Field(default_factory=list)
    cidr: list[CidrMapping] = Field(default_factory=list)
    identity: list[IdentityMapping] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    def rows(self) -> list[MappingRow]:
        """Every mapping row, for counting by severity."""
        return [
            self.target_ou, *self.scp_impacts, *self.control_impacts,
            *self.shared_jobs, *self.cidr, *self.identity,
        ]  # fmt: skip

    def count(self, severity: Severity) -> int:
        return sum(1 for r in self.rows() if r.severity == severity)


__all__ = [
    "AccountMapping",
    "AffectedResources",
    "CidrMapping",
    "ControlImpact",
    "IdentityMapping",
    "MappingRow",
    "OwnerRole",
    "PolicyOnPath",
    "ScpImpact",
    "SharedJobMapping",
    "TargetOuMapping",
]
