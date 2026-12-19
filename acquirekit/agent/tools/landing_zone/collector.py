"""Read-only collectors for the landing-zone check.

AWS calls used (all list/describe/get):

* Organizations: ``DescribeOrganization``, ``ListRoots``, ``ListOrganizationalUnitsForParent``,
  ``ListAccountsForParent``, ``ListPolicies`` (SERVICE_CONTROL_POLICY, RESOURCE_CONTROL_POLICY,
  DECLARATIVE_POLICY_EC2), ``DescribePolicy``, ``ListTargetsForPolicy``,
  ``ListAWSServiceAccessForOrganization``, ``ListDelegatedAdministrators``,
  ``ListDelegatedServicesForAccount``.
* Control Tower: ``ListLandingZones``, ``GetLandingZone``, ``ListEnabledControls``,
  ``ListEnabledBaselines``.
* Acquired account: ``organizations:DescribeOrganization``, ``iam:GetAccountSummary``,
  ``cloudtrail:DescribeTrails``, ``config:DescribeConfigurationRecorders``,
  ``guardduty:ListDetectors`` and ``GetAdministratorAccount``, ``securityhub:DescribeHub``
  and ``GetAdministratorAccount``.

A failed call becomes a warning. The collector never stops on one error.
Organization policies can only be read from the management account or a delegated
administrator, so run ``collect_organization`` with credentials from there.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from acquirekit.outputs.schemas.landing_zone_schema import (
    AcquiredAccountState,
    ControlTowerState,
    DelegatedAdmin,
    EnabledControl,
    OrgAccountRef,
    OrganizationSnapshot,
    OrgPolicy,
    OrgUnit,
    RegionalService,
    TrailInfo,
)

logger = logging.getLogger(__name__)

# shortcut: Control Tower enabled controls are read per OU, capped here to bound API calls;
# raise it for organizations with more OUs.
_MAX_OUS_FOR_CONTROLS = 50

# Policy types whose targets and content the check reads.
_POLICY_TYPES = ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY", "DECLARATIVE_POLICY_EC2")


def _pages(client: Any, op: str, key: str, **kwargs: Any) -> list[Any]:
    """Return the items of ``key`` from every page of ``op``."""
    items: list[Any] = []
    for page in client.get_paginator(op).paginate(**kwargs):
        items.extend(page.get(key, []))
    return items


def _safe(warnings: list[str], what: str, fn: Callable[[], Any], default: Any = None) -> Any:
    """Run ``fn``; on an AWS error add a warning and return ``default``."""
    try:
        return fn()
    except (ClientError, BotoCoreError) as exc:
        code = exc.response.get("Error", {}).get("Code", "") if isinstance(exc, ClientError) else ""
        warnings.append(f"{what}: {code or type(exc).__name__}")
        logger.warning("landing-zone: %s failed (%s)", what, code or type(exc).__name__)
        return default


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    return [value] if isinstance(value, str) else [str(v) for v in value]


def parse_policy_content(content: str) -> dict[str, Any]:
    """Read the parts of an SCP or RCP the check needs. Best effort, never raises."""
    out: dict[str, Any] = {
        "unconditional_denied_actions": [],
        "deny_all_except_services": None,
        "allowed_regions": None,
    }
    try:
        doc = json.loads(content)
        statements = doc.get("Statement", [])
    except (ValueError, AttributeError):
        return out
    if isinstance(statements, dict):
        statements = [statements]
    for st in statements:
        if not isinstance(st, dict) or st.get("Effect") != "Deny":
            continue
        cond = st.get("Condition") or {}
        if cond:
            for op, body in cond.items():
                if op.startswith("StringNotEquals") and isinstance(body, dict):
                    for key, val in body.items():
                        if key.lower() == "aws:requestedregion":
                            known = out["allowed_regions"] or []
                            out["allowed_regions"] = sorted({*known, *_as_list(val)})
            continue
        if _as_list(st.get("Resource", "*")) != ["*"]:
            continue
        if "Action" in st:
            out["unconditional_denied_actions"] += _as_list(st["Action"])
        elif "NotAction" in st:
            allowed = {a.split(":")[0].lower() for a in _as_list(st["NotAction"]) if a != "*"}
            prior = out["deny_all_except_services"]
            out["deny_all_except_services"] = sorted(
                allowed if prior is None else allowed & set(prior)
            )
    return out


def collect_organization(
    org_client: Any, ct_client: Any | None = None, *, now: datetime | None = None
) -> OrganizationSnapshot:
    """Snapshot the organization that ``org_client`` belongs to."""
    snap = OrganizationSnapshot(collected_at=now or datetime.now(UTC))
    warnings = snap.warnings  # pydantic copies a list passed in, so write to the model's own

    org = _safe(warnings, "organizations:DescribeOrganization", org_client.describe_organization)
    if not org:
        warnings.append("This account is not in an organization or cannot read it.")
        return snap
    o = org["Organization"]
    snap.organization_id = o.get("Id")
    snap.management_account_id = o.get("MasterAccountId")
    snap.feature_set = o.get("FeatureSet")

    roots = _safe(
        warnings, "organizations:ListRoots", lambda: _pages(org_client, "list_roots", "Roots"), []
    )
    if not roots:
        return snap
    root = roots[0]
    snap.root_id = root["Id"]
    snap.enabled_policy_types = sorted(
        p["Type"] for p in root.get("PolicyTypes", []) if p.get("Status") == "ENABLED"
    )

    # OUs and accounts, breadth first from the root.
    queue: list[tuple[str, str]] = [(root["Id"], "Root")]
    while queue:
        parent_id, path = queue.pop(0)
        accounts = _safe(
            warnings,
            "organizations:ListAccountsForParent",
            lambda p=parent_id: _pages(
                org_client, "list_accounts_for_parent", "Accounts", ParentId=p
            ),  # type: ignore[misc]
            [],
        )
        snap.accounts += [
            OrgAccountRef(account_id=a["Id"], name=a.get("Name", ""), parent_id=parent_id)
            for a in accounts
            if a.get("Status", "ACTIVE") == "ACTIVE"
        ]
        children = _safe(
            warnings,
            "organizations:ListOrganizationalUnitsForParent",
            lambda p=parent_id: _pages(  # type: ignore[misc]
                org_client,
                "list_organizational_units_for_parent",
                "OrganizationalUnits",
                ParentId=p,
            ),
            [],
        )
        for ou in children:
            ou_path = f"{path}/{ou['Name']}"
            snap.ous.append(
                OrgUnit(
                    ou_id=ou["Id"],
                    name=ou["Name"],
                    parent_id=parent_id,
                    path=ou_path,
                    arn=ou.get("Arn"),
                )
            )
            queue.append((ou["Id"], ou_path))

    for ptype in _POLICY_TYPES:
        if ptype not in snap.enabled_policy_types:
            continue
        summaries = _safe(
            warnings,
            f"organizations:ListPolicies {ptype}",
            lambda t=ptype: _pages(org_client, "list_policies", "Policies", Filter=t),  # type: ignore[misc]
            [],
        )
        for s in summaries:
            pol = OrgPolicy(
                policy_id=s["Id"],
                name=s["Name"],
                policy_type=ptype,
                aws_managed=bool(s.get("AwsManaged")),
            )
            targets = _safe(
                warnings,
                f"organizations:ListTargetsForPolicy {s['Id']}",
                lambda pid=s["Id"]: _pages(
                    org_client, "list_targets_for_policy", "Targets", PolicyId=pid
                ),  # type: ignore[misc]
                [],
            )
            pol.target_ids = [t["TargetId"] for t in targets]
            if not pol.aws_managed and ptype != "DECLARATIVE_POLICY_EC2":
                detail = _safe(
                    warnings,
                    f"organizations:DescribePolicy {s['Id']}",
                    lambda pid=s["Id"]: org_client.describe_policy(PolicyId=pid),  # type: ignore[misc]
                )
                if detail:
                    parsed = parse_policy_content(detail["Policy"].get("Content", ""))
                    pol.unconditional_denied_actions = parsed["unconditional_denied_actions"]
                    pol.deny_all_except_services = parsed["deny_all_except_services"]
                    pol.allowed_regions = parsed["allowed_regions"]
            snap.policies.append(pol)

    access = _safe(
        warnings,
        "organizations:ListAWSServiceAccessForOrganization",
        lambda: _pages(
            org_client, "list_aws_service_access_for_organization", "EnabledServicePrincipals"
        ),
        [],
    )
    snap.trusted_access_services = sorted(a["ServicePrincipal"] for a in access)
    admins = _safe(
        warnings,
        "organizations:ListDelegatedAdministrators",
        lambda: _pages(org_client, "list_delegated_administrators", "DelegatedAdministrators"),
        [],
    )
    for adm in admins:
        services = _safe(
            warnings,
            f"organizations:ListDelegatedServicesForAccount {adm['Id']}",
            lambda a=adm["Id"]: _pages(  # type: ignore[misc]
                org_client, "list_delegated_services_for_account", "DelegatedServices", AccountId=a
            ),
            [],
        )
        snap.delegated_admins.append(
            DelegatedAdmin(
                account_id=adm["Id"], services=sorted(s["ServicePrincipal"] for s in services)
            )
        )

    if ct_client is not None:
        snap.control_tower = collect_control_tower(ct_client, snap, warnings)
    return snap


def collect_control_tower(
    ct: Any, snap: OrganizationSnapshot, warnings: list[str]
) -> ControlTowerState:
    """Read the landing zone, enabled controls and enabled baselines."""
    zones = _safe(
        warnings,
        "controltower:ListLandingZones",
        lambda: _pages(ct, "list_landing_zones", "landingZones"),
        [],
    )
    if not zones:
        return ControlTowerState()
    arn = zones[0]["arn"]
    detail = _safe(
        warnings,
        "controltower:GetLandingZone",
        lambda: ct.get_landing_zone(landingZoneIdentifier=arn),
    )
    lz = (detail or {}).get("landingZone", {})
    manifest = lz.get("manifest")
    governed = manifest.get("governedRegions", []) if isinstance(manifest, dict) else []
    state = ControlTowerState(
        enabled=True,
        landing_zone_arn=arn,
        version=lz.get("version"),
        latest_available_version=lz.get("latestAvailableVersion"),
        status=lz.get("status"),
        drift_status=(lz.get("driftStatus") or {}).get("status"),
        governed_regions=sorted(governed),
    )
    for ou in snap.ous[:_MAX_OUS_FOR_CONTROLS]:
        if not ou.arn:
            continue
        controls = _safe(
            warnings,
            f"controltower:ListEnabledControls {ou.ou_id}",
            lambda a=ou.arn: _pages(
                ct, "list_enabled_controls", "enabledControls", targetIdentifier=a
            ),  # type: ignore[misc]
            [],
        )
        state.enabled_controls += [
            EnabledControl(
                control_identifier=c.get("controlIdentifier", ""),
                target_identifier=ou.ou_id,
                status=(c.get("statusSummary") or {}).get("status", ""),
            )
            for c in controls
        ]
    baselines = _safe(
        warnings,
        "controltower:ListEnabledBaselines",
        lambda: _pages(ct, "list_enabled_baselines", "enabledBaselines"),
        [],
    )
    state.enabled_baselines = sorted({b.get("baselineIdentifier", "") for b in baselines} - {""})
    return state


def collect_account_state(
    session: Any, account_id: str, regions: list[str], *, now: datetime | None = None
) -> AcquiredAccountState:
    """Read the acquired account through an assumed-role ``SessionManager``."""
    state = AcquiredAccountState(account_id=account_id, collected_at=now or datetime.now(UTC))
    warnings = state.warnings  # pydantic copies a list passed in, so write to the model's own

    try:
        org = session.client("organizations", region="us-east-1").describe_organization()
        state.organization_id = org["Organization"].get("Id")
        state.organization_management_account_id = org["Organization"].get("MasterAccountId")
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code != "AWSOrganizationsNotInUseException":
            warnings.append(f"organizations:DescribeOrganization: {code}")
    except BotoCoreError as exc:
        warnings.append(f"organizations:DescribeOrganization: {type(exc).__name__}")

    summary = _safe(
        warnings,
        "iam:GetAccountSummary",
        lambda: session.client("iam", region="us-east-1").get_account_summary()["SummaryMap"],
    )
    if summary:
        state.root_has_access_keys = bool(summary.get("AccountAccessKeysPresent", 0))
        state.root_mfa_enabled = bool(summary.get("AccountMFAEnabled", 0))

    seen_trails: set[str] = set()
    for region in regions:
        trails = _safe(
            warnings,
            f"cloudtrail:DescribeTrails {region}",
            lambda r=region: session.client("cloudtrail", region=r).describe_trails(  # type: ignore[misc]
                includeShadowTrails=False
            )["trailList"],
            [],
        )
        for t in trails:
            key = t.get("TrailARN", t.get("Name", ""))
            if key in seen_trails:
                continue
            seen_trails.add(key)
            state.trails.append(
                TrailInfo(
                    name=t.get("Name", ""),
                    home_region=t.get("HomeRegion", region),
                    is_organization_trail=bool(t.get("IsOrganizationTrail")),
                    is_multi_region=bool(t.get("IsMultiRegionTrail")),
                )
            )
        recorders = _safe(
            warnings,
            f"config:DescribeConfigurationRecorders {region}",
            lambda r=region: session.client("config", region=r).describe_configuration_recorders()[  # type: ignore[misc]
                "ConfigurationRecorders"
            ],
            [],
        )
        state.config_recorders += [
            RegionalService(region=region, detail=rec.get("name", "")) for rec in recorders
        ]

        gd = _safe(
            warnings,
            f"guardduty:CreateClient {region}",
            lambda r=region: session.client("guardduty", region=r),  # type: ignore[misc]
        )
        detectors = (
            _safe(
                warnings,
                f"guardduty:ListDetectors {region}",
                lambda c=gd: c.list_detectors()["DetectorIds"],  # type: ignore[misc]
                [],
            )
            if gd is not None
            else []
        )
        for det in detectors:
            admin = _safe(
                warnings,
                f"guardduty:GetAdministratorAccount {region}",
                lambda c=gd, d=det: c.get_administrator_account(DetectorId=d).get(  # type: ignore[misc]
                    "Administrator", {}
                ),
                {},
            )
            state.guardduty.append(
                RegionalService(
                    region=region,
                    detail=det,
                    administrator_account_id=(admin or {}).get("AccountId"),
                )
            )

        sh = _safe(
            warnings,
            f"securityhub:CreateClient {region}",
            lambda r=region: session.client("securityhub", region=r),  # type: ignore[misc]
        )
        if sh is None:
            continue
        try:
            sh.describe_hub()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code not in ("InvalidAccessException", "ResourceNotFoundException"):
                warnings.append(f"securityhub:DescribeHub {region}: {code}")
            continue
        except BotoCoreError as exc:
            warnings.append(f"securityhub:DescribeHub {region}: {type(exc).__name__}")
            continue
        admin = _safe(
            warnings,
            f"securityhub:GetAdministratorAccount {region}",
            lambda c=sh: c.get_administrator_account().get("Administrator", {}),  # type: ignore[misc]
            {},
        )
        state.security_hub.append(
            RegionalService(region=region, administrator_account_id=(admin or {}).get("AccountId"))
        )
    return state
