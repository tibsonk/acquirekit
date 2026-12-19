"""Landing-zone readiness analyzer. A pure function: no AWS calls, no I/O.

``analyze(snapshot, account, inventory)`` returns a ``LandingZoneReport``. It checks the
acquired account against the parent organization (and Control Tower, when present) and
suggests the OU to place the account in first.
"""

from __future__ import annotations

from datetime import UTC, datetime
from fnmatch import fnmatchcase

from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory, Severity
from acquirekit.outputs.schemas.landing_zone_schema import (
    AcquiredAccountState,
    FindingCategory,
    LandingZoneFinding,
    LandingZoneReport,
    OrganizationSnapshot,
    OrgPolicy,
    SuggestedOu,
)

# OU names that look like a place to hold a new account until it is remediated.
_ONBOARDING_HINTS = (
    "acqui",
    "onboard",
    "incoming",
    "quarantine",
    "transition",
    "migrat",
    "staging",
)
# OU names that hold shared platform accounts. Never suggested for an acquired workload.
_PLATFORM_HINTS = ("security", "infrastructure", "log", "audit", "core", "management")

# CloudFormation namespace -> IAM service prefix, where they differ.
_IAM_PREFIX = {
    "opensearchservice": "es",
    "elasticloadbalancingv2": "elasticloadbalancing",
    "elasticloadbalancing": "elasticloadbalancing",
    "efs": "elasticfilesystem",
}

_REGION_DENY_CONTROL = "AWS-GR_REGION_DENY"


def services_in_use(inventory: EnvironmentInventory) -> set[str]:
    """IAM service prefixes of the resource types in the inventory (``AWS::S3::Bucket`` -> ``s3``)."""
    out: set[str] = set()
    for rtype in inventory.resources_by_type:
        parts = rtype.split("::")
        if len(parts) == 3:
            ns = parts[1].lower()
            out.add(_IAM_PREFIX.get(ns, ns))
    return out


def regions_in_use(inventory: EnvironmentInventory) -> set[str]:
    """Regions that hold at least one resource or VPC."""
    regions = {r.region for r in inventory.resources if r.region != "global"}
    regions |= {v.region for v in inventory.vpcs}
    return regions


def _ancestors(snapshot: OrganizationSnapshot, ou_id: str | None) -> list[str]:
    """Target ids from the root down to ``ou_id`` (root and every OU on the way)."""
    chain: list[str] = []
    by_id = {o.ou_id: o for o in snapshot.ous}
    current = ou_id
    while current and current in by_id:
        chain.append(current)
        current = by_id[current].parent_id
    if snapshot.root_id:
        chain.append(snapshot.root_id)
    return list(reversed(chain))


def _effective(snapshot: OrganizationSnapshot, ou_id: str | None, ptype: str) -> list[OrgPolicy]:
    targets = set(_ancestors(snapshot, ou_id))
    return [p for p in snapshot.policies if p.policy_type == ptype and targets & set(p.target_ids)]


def suggest_target_ou(snapshot: OrganizationSnapshot) -> SuggestedOu:
    """Pick the OU to hold the acquired account first."""
    for ou in sorted(snapshot.ous, key=lambda o: o.path.count("/")):
        name = ou.name.lower()
        if any(h in name for h in _ONBOARDING_HINTS) and not any(
            h in name for h in _PLATFORM_HINTS
        ):
            return SuggestedOu(
                ou_id=ou.ou_id,
                path=ou.path,
                reason=f"OU '{ou.name}' looks like an onboarding OU. Hold the account here until "
                "the findings are fixed, then move it to its workload OU.",
            )
    return SuggestedOu(
        ou_id=None,
        path="Root/Acquisitions",
        create=True,
        reason="No onboarding OU found. Create 'Acquisitions' under the root with a restrictive "
        "SCP, enrol the account there, then move it to its workload OU.",
    )


def _finding(
    fid: str,
    category: FindingCategory,
    severity: Severity,
    title: str,
    description: str,
    resolution: str,
    **evidence: object,
) -> LandingZoneFinding:
    return LandingZoneFinding(
        finding_id=fid,
        category=category,
        severity=severity,
        title=title,
        description=description,
        recommended_resolution=resolution,
        evidence=dict(evidence),
    )


def _denies_service(policy: OrgPolicy, service: str) -> bool:
    if (
        policy.deny_all_except_services is not None
        and service not in policy.deny_all_except_services
    ):
        return True
    return any(
        fnmatchcase(f"{service}:anything", pat.lower()) or pat == "*"
        for pat in policy.unconditional_denied_actions
        if pat == "*" or pat.lower().endswith(":*")
    )


def analyze(
    snapshot: OrganizationSnapshot,
    account: AcquiredAccountState,
    inventory: EnvironmentInventory,
    target_ou_id: str | None = None,
    *,
    now: datetime | None = None,
) -> LandingZoneReport:
    """Check ``account`` against ``snapshot`` and return the findings."""
    findings: list[LandingZoneFinding] = []
    ct = snapshot.control_tower
    target: SuggestedOu
    if target_ou_id:
        match = next((o for o in snapshot.ous if o.ou_id == target_ou_id), None)
        target = SuggestedOu(
            ou_id=target_ou_id,
            path=match.path if match else target_ou_id,
            reason="Chosen with --target-ou.",
        )
    else:
        target = suggest_target_ou(snapshot)
    chain_ou = target.ou_id

    # --- organization membership ---------------------------------------------------
    if snapshot.organization_id is None:
        findings.append(
            _finding(
                "LZ-ORG-000", FindingCategory.ORGANIZATION, Severity.HIGH,
                "Parent organization could not be read",
                "The organization snapshot is empty, so policy and Control Tower checks did not run.",
                "Run 'acquirekit landing-zone collect-org' with credentials from the parent "
                "organization's management account (or a delegated administrator).",
            )
        )  # fmt: skip
    elif snapshot.feature_set not in (None, "ALL"):
        findings.append(
            _finding(
                "LZ-ORG-004", FindingCategory.ORGANIZATION, Severity.HIGH,
                "Parent organization does not have all features enabled",
                f"Feature set is {snapshot.feature_set}. SCPs and Control Tower need ALL.",
                "Enable all features in the parent organization before inviting accounts.",
                feature_set=snapshot.feature_set,
            )
        )  # fmt: skip

    if account.is_management_account:
        findings.append(
            _finding(
                "LZ-ORG-001", FindingCategory.ORGANIZATION, Severity.CRITICAL,
                "Acquired account is the management account of its own organization",
                f"Account {account.account_id} manages organization {account.organization_id}. "
                "A management account cannot join another organization.",
                "Move or close the member accounts, or invite them one by one into the parent "
                "organization; delete the old organization; then bring this account in last.",
                organization_id=account.organization_id,
            )
        )  # fmt: skip
    elif account.organization_id:
        findings.append(
            _finding(
                "LZ-ORG-002", FindingCategory.ORGANIZATION, Severity.HIGH,
                "Acquired account is a member of another organization",
                f"Account {account.account_id} belongs to organization {account.organization_id} "
                f"(management account {account.organization_management_account_id}).",
                "Have the old organization's administrators remove the account (it needs a "
                "payment method and support plan of its own), then invite it to the parent "
                "organization or enrol it in Control Tower.",
                organization_id=account.organization_id,
            )
        )  # fmt: skip
    else:
        findings.append(
            _finding(
                "LZ-ORG-003", FindingCategory.ORGANIZATION, Severity.INFO,
                "Acquired account is standalone",
                "The account is not in an organization, so it can accept an invitation directly.",
                f"Invite the account from the parent management account, then place it in "
                f"'{target.path}'.",
            )
        )  # fmt: skip

    # --- root user -----------------------------------------------------------------
    if account.root_has_access_keys:
        findings.append(
            _finding(
                "LZ-ROOT-001", FindingCategory.ROOT_USER, Severity.HIGH,
                "Root user has access keys",
                "Landing-zone guardrails expect no root access keys.",
                "Delete the root access keys after confirming nothing uses them (check the "
                "access key last-used data).",
            )
        )  # fmt: skip
    if account.root_mfa_enabled is False:
        findings.append(
            _finding(
                "LZ-ROOT-002", FindingCategory.ROOT_USER, Severity.HIGH,
                "Root user has no MFA",
                "Root MFA is a security baseline for every account. It is not a condition for enrolling the account in Control Tower, so it does not block the move.",
                "Enable MFA on the root user, or use centralized root access management in "
                "the parent organization and remove root credentials.",
            )
        )  # fmt: skip

    # --- policies on the target OU ---------------------------------------------------
    used_services = services_in_use(inventory)
    scps = _effective(snapshot, chain_ou, "SERVICE_CONTROL_POLICY")
    for svc in sorted(used_services):
        blockers = [p.name for p in scps if _denies_service(p, svc)]
        if blockers:
            findings.append(
                _finding(
                    f"LZ-SCP-{svc}", FindingCategory.POLICY, Severity.HIGH,
                    f"SCP would deny a service the account uses: {svc}",
                    f"The account has {svc} resources. SCPs on '{target.path}' deny {svc} actions.",
                    "Pick another target OU, ask the platform team to allow the service for this "
                    "OU, or plan to retire the resources before the move.",
                    service=svc, policies=blockers,
                )
            )  # fmt: skip
    used_regions = regions_in_use(inventory)
    for pol in scps:
        if pol.allowed_regions is not None:
            outside = sorted(used_regions - set(pol.allowed_regions))
            if outside:
                findings.append(
                    _finding(
                        f"LZ-REGION-{pol.policy_id}", FindingCategory.REGION, Severity.HIGH,
                        "SCP region restriction blocks Regions the account uses",
                        f"SCP '{pol.name}' limits Regions to {sorted(pol.allowed_regions)}. "
                        f"The account has resources in {outside}.",
                        "Migrate the resources to an allowed Region, or place the account in an "
                        "OU whose SCPs allow those Regions.",
                        policy=pol.name, regions=outside,
                    )
                )  # fmt: skip
    rcps = _effective(snapshot, chain_ou, "RESOURCE_CONTROL_POLICY")
    custom_rcps = [p.name for p in rcps if not p.aws_managed]
    if custom_rcps:
        findings.append(
            _finding(
                "LZ-RCP-001", FindingCategory.POLICY, Severity.MEDIUM,
                "Resource control policies apply to the target OU",
                "RCPs cap access to resources such as S3, STS, SQS, KMS and Secrets Manager, "
                "for example by requiring TLS or denying outside principals.",
                "Review acquired resource policies and cross-account access against these RCPs "
                "before the move. Test with the IAM policy simulator.",
                policies=custom_rcps,
            )
        )  # fmt: skip
    decl = _effective(snapshot, chain_ou, "DECLARATIVE_POLICY_EC2")
    if decl:
        findings.append(
            _finding(
                "LZ-DECL-001", FindingCategory.POLICY, Severity.MEDIUM,
                "Declarative EC2 policies apply to the target OU",
                "Declarative policies enforce account-wide EC2 settings (for example image "
                "block public access, IMDSv2 defaults, snapshot sharing).",
                "Compare the acquired account's EC2 settings with these policies and expect "
                "them to change after the move.",
                policies=[p.name for p in decl],
            )
        )  # fmt: skip

    # --- network ---------------------------------------------------------------------
    default_vpcs = sorted({v.region for v in inventory.vpcs if v.is_default})
    if default_vpcs:
        findings.append(
            _finding(
                "LZ-VPC-001", FindingCategory.NETWORK, Severity.LOW,
                "Default VPCs exist",
                f"Default VPCs in {default_vpcs}. Control Tower enrolment does not remove "
                "default VPCs from an existing account.",
                "Delete unused default VPCs after checking nothing runs in them.",
                regions=default_vpcs,
            )
        )  # fmt: skip

    # --- Control Tower ---------------------------------------------------------------
    if snapshot.organization_id and not ct.enabled:
        findings.append(
            _finding(
                "LZ-CT-003", FindingCategory.CONTROL_TOWER, Severity.MEDIUM,
                "No Control Tower landing zone found in the parent organization",
                "Either the parent has no landing zone or the collector could not read it.",
                "If you want Control Tower, set up the landing zone first. Otherwise plan the "
                "OU, SCP and logging baseline by hand with the findings above.",
            )
        )  # fmt: skip
    if ct.enabled:
        if ct.drift_status == "DRIFTED":
            findings.append(
                _finding(
                    "LZ-CT-004", FindingCategory.CONTROL_TOWER, Severity.HIGH,
                    "Landing zone has drifted",
                    "Control Tower reports drift. Enrolment can fail until it is repaired.",
                    "Repair the landing zone drift before you enrol more accounts.",
                    drift_status=ct.drift_status,
                )
            )  # fmt: skip
        if ct.governed_regions:
            ungoverned = sorted(used_regions - set(ct.governed_regions))
            region_deny = any(
                c.control_identifier.endswith(_REGION_DENY_CONTROL)
                and c.target_identifier in set(_ancestors(snapshot, chain_ou))
                for c in ct.enabled_controls
            )
            if ungoverned:
                findings.append(
                    _finding(
                        "LZ-CT-005", FindingCategory.CONTROL_TOWER,
                        Severity.HIGH if region_deny else Severity.MEDIUM,
                        "Account uses Regions Control Tower does not govern",
                        f"Governed Regions: {ct.governed_regions}. The account has resources in "
                        f"{ungoverned}."
                        + (" The Region deny control is on for the target OU." if region_deny else ""),
                        "Add the Regions to the landing zone, or move the resources.",
                        regions=ungoverned,
                    )
                )  # fmt: skip
        if account.config_recorders:
            regs = sorted({r.region for r in account.config_recorders})
            findings.append(
                _finding(
                    "LZ-CT-001", FindingCategory.CONTROL_TOWER, Severity.HIGH,
                    "Existing AWS Config recorder blocks Control Tower enrolment",
                    f"Config recorders exist in {regs}. The account to enrol must not have "
                    "existing Config resources.",
                    "Export the Config history you need, then stop and delete the recorder and "
                    "delivery channel in each governed Region before you enrol.",
                    regions=regs,
                )
            )  # fmt: skip
        own_trails = [t.name for t in account.trails if not t.is_organization_trail]
        if own_trails:
            findings.append(
                _finding(
                    "LZ-CT-002", FindingCategory.CONTROL_TOWER, Severity.LOW,
                    "Account-level CloudTrail trails duplicate the landing zone trail",
                    "With the organization trail enabled, existing account trails add duplicate "
                    "CloudTrail charges.",
                    "Keep the trails until the central log archive is confirmed, then delete them.",
                    trails=own_trails,
                )
            )  # fmt: skip
        if ct.enabled_controls:
            on_path = {c.control_identifier for c in ct.enabled_controls
                       if c.target_identifier in set(_ancestors(snapshot, chain_ou))}  # fmt: skip
            findings.append(
                _finding(
                    "LZ-CT-006", FindingCategory.CONTROL_TOWER, Severity.INFO,
                    "Control Tower controls apply to the target OU",
                    f"{len(on_path)} controls are enabled on the target OU path.",
                    "Review them with the account owners before the move.",
                    controls=sorted(on_path)[:50],
                )
            )  # fmt: skip

    # --- security services -------------------------------------------------------------
    delegated = {s: d.account_id for d in snapshot.delegated_admins for s in d.services}
    for label, items, principal in (
        ("GuardDuty", account.guardduty, "guardduty.amazonaws.com"),
        ("Security Hub", account.security_hub, "securityhub.amazonaws.com"),
    ):
        parent_admin = delegated.get(principal)
        foreign = sorted(
            {
                i.administrator_account_id
                for i in items
                if i.administrator_account_id and i.administrator_account_id != parent_admin
            }  # fmt: skip
        )
        if foreign:
            findings.append(
                _finding(
                    f"LZ-SEC-{label.replace(' ', '')}", FindingCategory.SECURITY_SERVICES,
                    Severity.MEDIUM,
                    f"{label} is managed by another administrator account",
                    f"The account is a {label} member of {foreign}. The parent's delegated "
                    f"administrator is {parent_admin or 'not set'}.",
                    f"Disassociate the account from the old {label} administrator, then let the "
                    "parent's delegated administrator enrol it.",
                    administrators=foreign,
                )
            )  # fmt: skip

    order = {s: i for i, s in enumerate(Severity)}
    findings.sort(key=lambda f: (order[f.severity], f.finding_id))
    return LandingZoneReport(
        generated_at=now or datetime.now(UTC),
        acquired_account_id=account.account_id,
        parent_organization_id=snapshot.organization_id,
        control_tower_enabled=ct.enabled,
        target_ou=target,
        findings=findings,
        warnings=[*snapshot.warnings, *account.warnings],
    )
