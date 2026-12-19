"""Landing-zone readiness schemas (AWS Organizations and Control Tower).

The contract for the landing-zone check. Three documents, each one JSON file:

* ``OrganizationSnapshot``: the parent organization, read with Organizations and
  Control Tower list/get calls (``organization_snapshot.json``).
* ``AcquiredAccountState``: what the acquired account looks like to a landing zone
  (``account_state.json``).
* ``LandingZoneReport``: findings with a severity and a recommended resolution, and
  a suggested target OU (``landing_zone_report.json``). The merge plan and the HTML
  report embed this one.

Modules read and write these files. They do not import each other.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from acquirekit.outputs.schemas.inventory_schema import Severity


class OrgUnit(BaseModel):
    """One organizational unit."""

    model_config = ConfigDict(extra="forbid")

    ou_id: str
    name: str
    parent_id: str
    path: str = Field(description="Slash path from the root, for example 'Root/Workloads/Prod'.")
    arn: str | None = None


class OrgAccountRef(BaseModel):
    """One member account and the OU (or root) that holds it."""

    model_config = ConfigDict(extra="forbid")

    account_id: str
    name: str = ""
    parent_id: str = ""


class OrgPolicy(BaseModel):
    """One Organizations policy and where it is attached.

    ``denied_actions`` and ``allowed_services`` are read from SCP and RCP JSON so the
    check can tell which services a policy blocks. They are best effort.
    """

    model_config = ConfigDict(extra="forbid")

    policy_id: str
    name: str
    policy_type: str
    aws_managed: bool = False
    target_ids: list[str] = Field(default_factory=list)
    unconditional_denied_actions: list[str] = Field(
        default_factory=list, description="Action patterns in Deny statements with no Condition."
    )
    deny_all_except_services: list[str] | None = Field(
        default=None,
        description="Service prefixes allowed by an unconditional 'Deny NotAction' allow list.",
    )
    allowed_regions: list[str] | None = Field(
        default=None,
        description="Regions left open by a Deny with aws:RequestedRegion StringNotEquals.",
    )


class DelegatedAdmin(BaseModel):
    """A delegated administrator account and the services it administers."""

    model_config = ConfigDict(extra="forbid")

    account_id: str
    services: list[str] = Field(default_factory=list)


class EnabledControl(BaseModel):
    """A Control Tower control enabled on an OU or account."""

    model_config = ConfigDict(extra="forbid")

    control_identifier: str
    target_identifier: str
    status: str = ""


class ControlTowerState(BaseModel):
    """Control Tower landing zone state (``enabled`` is False when none exists)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    landing_zone_arn: str | None = None
    version: str | None = None
    latest_available_version: str | None = None
    status: str | None = None
    drift_status: str | None = None
    governed_regions: list[str] = Field(default_factory=list)
    enabled_controls: list[EnabledControl] = Field(default_factory=list)
    enabled_baselines: list[str] = Field(default_factory=list)


class OrganizationSnapshot(BaseModel):
    """The parent organization as the landing-zone check sees it."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    collected_at: datetime
    organization_id: str | None = None
    management_account_id: str | None = None
    feature_set: str | None = None
    root_id: str | None = None
    enabled_policy_types: list[str] = Field(default_factory=list)
    ous: list[OrgUnit] = Field(default_factory=list)
    accounts: list[OrgAccountRef] = Field(default_factory=list)
    policies: list[OrgPolicy] = Field(default_factory=list)
    trusted_access_services: list[str] = Field(default_factory=list)
    delegated_admins: list[DelegatedAdmin] = Field(default_factory=list)
    control_tower: ControlTowerState = Field(default_factory=ControlTowerState)
    warnings: list[str] = Field(default_factory=list)


class TrailInfo(BaseModel):
    """A CloudTrail trail in the acquired account."""

    model_config = ConfigDict(extra="forbid")

    name: str
    home_region: str = ""
    is_organization_trail: bool = False
    is_multi_region: bool = False


class RegionalService(BaseModel):
    """A regional security service setup (Config, GuardDuty or Security Hub)."""

    model_config = ConfigDict(extra="forbid")

    region: str
    detail: str = ""
    administrator_account_id: str | None = None


class AcquiredAccountState(BaseModel):
    """What the acquired account looks like to a landing zone."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    account_id: str = Field(pattern=r"^\d{12}$")
    collected_at: datetime
    organization_id: str | None = Field(
        default=None, description="None when the account is standalone."
    )
    organization_management_account_id: str | None = None
    root_has_access_keys: bool | None = None
    root_mfa_enabled: bool | None = None
    trails: list[TrailInfo] = Field(default_factory=list)
    config_recorders: list[RegionalService] = Field(default_factory=list)
    guardduty: list[RegionalService] = Field(default_factory=list)
    security_hub: list[RegionalService] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    @property
    def is_management_account(self) -> bool:
        return self.organization_management_account_id == self.account_id


class FindingCategory(str, Enum):
    """Where a landing-zone finding comes from."""

    ORGANIZATION = "organization"
    ROOT_USER = "root_user"
    POLICY = "policy"
    REGION = "region"
    NETWORK = "network"
    CONTROL_TOWER = "control_tower"
    SECURITY_SERVICES = "security_services"


class LandingZoneFinding(BaseModel):
    """One readiness finding. Every finding has a severity and a resolution."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    category: FindingCategory
    severity: Severity
    title: str
    description: str
    recommended_resolution: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class SuggestedOu(BaseModel):
    """Where to place the acquired account first."""

    model_config = ConfigDict(extra="forbid")

    ou_id: str | None = Field(default=None, description="None when the OU must be created.")
    path: str
    create: bool = False
    reason: str


class LandingZoneReport(BaseModel):
    """Landing-zone readiness of one acquired account against the parent organization."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    generated_at: datetime
    acquired_account_id: str = Field(pattern=r"^\d{12}$")
    parent_organization_id: str | None = None
    control_tower_enabled: bool = False
    target_ou: SuggestedOu | None = None
    findings: list[LandingZoneFinding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity == severity)


__all__ = [
    "AcquiredAccountState",
    "ControlTowerState",
    "DelegatedAdmin",
    "EnabledControl",
    "FindingCategory",
    "LandingZoneFinding",
    "LandingZoneReport",
    "OrgAccountRef",
    "OrgPolicy",
    "OrgUnit",
    "OrganizationSnapshot",
    "RegionalService",
    "SuggestedOu",
    "TrailInfo",
]
