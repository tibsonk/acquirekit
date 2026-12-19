"""Management-account mapping. A pure function: no AWS calls, no I/O.

``build_mapping`` reads the schemas (inventory, parent inventory, organization snapshot,
acquired-account state, landing-zone report) and returns an ``AccountMapping``.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from typing import Any

from acquirekit.outputs.schemas.account_mapping_schema import (
    AccountMapping,
    AffectedResources,
    CidrMapping,
    ControlImpact,
    IdentityMapping,
    OwnerRole,
    PolicyOnPath,
    ScpImpact,
    SharedJobMapping,
    TargetOuMapping,
)
from acquirekit.outputs.schemas.inventory_schema import (
    EnvironmentInventory,
    IamRoleSummary,
    Severity,
)
from acquirekit.outputs.schemas.landing_zone_schema import (
    AcquiredAccountState,
    LandingZoneReport,
    OrganizationSnapshot,
    OrgPolicy,
)

# CloudFormation namespace -> IAM service prefix, where they differ.
_IAM_PREFIX = {
    "opensearchservice": "es",
    "elasticloadbalancingv2": "elasticloadbalancing",
    "efs": "elasticfilesystem",
}
_EXAMPLES = 3
_AWS_MANAGED_PERMISSION_SETS = {
    "AdministratorAccess": "AdministratorAccess",
    "PowerUserAccess": "PowerUserAccess",
    "ReadOnlyAccess": "ReadOnlyAccess",
    "job-function/ViewOnlyAccess": "ViewOnlyAccess",
    "SecurityAudit": "SecurityAudit",
    "job-function/DatabaseAdministrator": "DatabaseAdministrator",
    "job-function/NetworkAdministrator": "NetworkAdministrator",
}
_POOLS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")


def service_of(resource_type: str) -> str | None:
    """IAM service prefix of a CloudFormation type (``AWS::S3::Bucket`` -> ``s3``)."""
    parts = resource_type.split("::")
    if len(parts) != 3:
        return None
    ns = parts[1].lower()
    return _IAM_PREFIX.get(ns, ns)


def path_ids(snapshot: OrganizationSnapshot, parent_id: str | None) -> list[str]:
    """Ids from the root down to ``parent_id`` (the root, every OU on the way, the OU)."""
    by_id = {o.ou_id: o for o in snapshot.ous}
    chain: list[str] = []
    current = parent_id
    while current and current in by_id:
        chain.append(current)
        current = by_id[current].parent_id
    if snapshot.root_id:
        chain.append(snapshot.root_id)
    return list(reversed(dict.fromkeys(chain)))


def _label(snapshot: OrganizationSnapshot, target_id: str) -> str:
    if target_id == snapshot.root_id:
        return "Root"
    match = next((o.path for o in snapshot.ous if o.ou_id == target_id), None)
    return match or target_id


def resolve_target(snapshot: OrganizationSnapshot, report: LandingZoneReport) -> TargetOuMapping:
    """Where the account goes: the OU of the landing-zone report, split into what exists."""
    target = report.target_ou
    if target is None:
        raise ValueError("the landing-zone report has no target OU")
    by_path = {o.path: o for o in snapshot.ous}
    if not target.create and target.ou_id:
        return TargetOuMapping(
            severity=Severity.INFO, owner=OwnerRole.MANAGEMENT_ADMIN, ou_id=target.ou_id,
            path=target.path, reason=target.reason,
            recommended_action=f"Move the account into '{target.path}' after it joins.",
        )  # fmt: skip
    segments = [s for s in target.path.split("/") if s][1:]  # drop "Root"
    existing = "Root"
    missing: list[str] = []
    for i, seg in enumerate(segments):
        candidate = "/".join(["Root", *segments[: i + 1]])
        if candidate in by_path and not missing:
            existing = candidate
        else:
            missing.append(seg)
    parent_id = by_path[existing].ou_id if existing in by_path else snapshot.root_id
    return TargetOuMapping(
        severity=Severity.MEDIUM, owner=OwnerRole.MANAGEMENT_ADMIN, ou_id=None,
        path=target.path, create=True, parent_ou_id=parent_id, missing_segments=missing,
        reason=target.reason,
        recommended_action=f"Create '{target.path}' under '{existing}'"
        + (", register it in Control Tower," if snapshot.control_tower.enabled else "")
        + " and attach a restrictive onboarding SCP before the account is moved in.",
    )  # fmt: skip


# --------------------------------------------------------------------------- SCPs


def _resources_for(
    inventory: EnvironmentInventory, match: Any, limit: int = _EXAMPLES
) -> list[AffectedResources]:
    """Group resources that ``match(resource)`` selects by type."""
    groups: dict[str, list[Any]] = defaultdict(list)
    for res in inventory.resources:
        if match(res):
            groups[res.resource_type].append(res)
    return [
        AffectedResources(
            resource_type=rtype,
            count=len(items),
            regions=sorted({r.region for r in items}),
            examples=[r.resource_id for r in items[:limit]],
        )
        for rtype, items in sorted(groups.items())
    ]


def _service_denied(policy: OrgPolicy, svc: str) -> bool:
    return any(
        pat == "*" or (pat.lower().endswith(":*") and fnmatchcase(f"{svc}:x", pat.lower()))
        for pat in policy.unconditional_denied_actions
    )


def scp_mapping(
    snapshot: OrganizationSnapshot, inventory: EnvironmentInventory, chain: list[str]
) -> tuple[list[PolicyOnPath], list[ScpImpact]]:
    """SCPs on the path and what each denies of what the account uses."""
    on_path: list[PolicyOnPath] = []
    impacts: list[ScpImpact] = []
    used = {r.resource_type: service_of(r.resource_type) for r in inventory.resources}
    services = {s for s in used.values() if s}
    regions_used = {r.region for r in inventory.resources if r.region != "global"}
    regions_used |= {v.region for v in inventory.vpcs}
    for pol in snapshot.policies:
        if pol.policy_type != "SERVICE_CONTROL_POLICY":
            continue
        attached = [t for t in chain if t in pol.target_ids]
        if not attached:
            continue
        where = _label(snapshot, attached[-1])
        on_path.append(
            PolicyOnPath(
                policy_id=pol.policy_id,
                name=pol.name,
                attached_to=where,
                aws_managed=pol.aws_managed,
            )  # fmt: skip
        )
        base = {"policy_id": pol.policy_id, "policy_name": pol.name, "attached_to": where}
        if pol.deny_all_except_services is not None:
            blocked = sorted(services - set(pol.deny_all_except_services))
            if blocked:
                impacts.append(
                    ScpImpact(
                        severity=Severity.HIGH,
                        owner=OwnerRole.PLATFORM_TEAM,
                        kind="service_not_allowed",
                        denied=blocked,
                        effect="Only an allow list of services stays open. Every other service "
                        "is denied, so these services stop working once the account is moved in.",
                        affected=_resources_for(
                            inventory, lambda r, b=blocked: service_of(r.resource_type) in b
                        ),
                        recommended_action="Pick another target OU, add an exception SCP for "
                        f"{', '.join(blocked)}, or retire these resources before the move.",
                        **base,
                    )  # fmt: skip
                )
        whole = sorted(s for s in services if _service_denied(pol, s))
        if whole:
            impacts.append(
                ScpImpact(
                    severity=Severity.HIGH,
                    owner=OwnerRole.PLATFORM_TEAM,
                    kind="service_denied",
                    denied=whole,
                    effect="All API calls to these services are denied. Running resources may "
                    "keep running, but nobody can manage them.",
                    affected=_resources_for(
                        inventory, lambda r, b=whole: service_of(r.resource_type) in b
                    ),
                    recommended_action="Move the account to an OU that allows these services, "
                    "ask for an SCP exception, or retire the resources.",
                    **base,
                )  # fmt: skip
            )
        narrow = [
            p for p in pol.unconditional_denied_actions
            if p != "*" and not p.lower().endswith(":*")
        ]  # fmt: skip

        def svc_hits(action: str) -> set[str]:
            return {sv for sv in services if fnmatchcase(sv, action.split(":")[0].lower())}

        hits = sorted(p for p in narrow if svc_hits(p) - set(whole))
        if hits:
            hit_services = set().union(*(svc_hits(p) for p in hits)) - set(whole)
            impacts.append(
                ScpImpact(
                    severity=Severity.MEDIUM,
                    owner=OwnerRole.PLATFORM_TEAM,
                    kind="actions_denied",
                    denied=hits,
                    effect="These API actions fail after the move. Existing resources keep "
                    "running, but pipelines and people that call these actions break.",
                    affected=_resources_for(
                        inventory, lambda r, b=hit_services: service_of(r.resource_type) in b
                    ),
                    recommended_action="Find automation that calls these actions (CloudTrail "
                    "event history) and change it, or ask for an exception before the move.",
                    **base,
                )  # fmt: skip
            )
        if pol.allowed_regions is not None:
            outside = sorted(regions_used - set(pol.allowed_regions))
            if outside:
                impacts.append(
                    ScpImpact(
                        severity=Severity.HIGH,
                        owner=OwnerRole.PLATFORM_TEAM,
                        kind="region_restricted",
                        denied=outside,
                        effect="API calls in these Regions are denied after the move.",
                        affected=_resources_for(inventory, lambda r, b=outside: r.region in b),
                        recommended_action="Migrate the resources to an allowed Region "
                        f"({', '.join(sorted(pol.allowed_regions))}), or choose an OU whose "
                        "SCPs allow these Regions.",
                        **base,
                    )  # fmt: skip
                )
    return on_path, impacts


# --------------------------------------------------------------------------- controls


def _short(control_arn: str) -> str:
    return control_arn.rsplit("/", 1)[-1]


def control_mapping(
    snapshot: OrganizationSnapshot,
    inventory: EnvironmentInventory,
    state: AcquiredAccountState,
    chain: list[str],
    target_created: bool,
) -> list[ControlImpact]:
    """Control Tower controls that will apply on the path and what they flag."""
    ct = snapshot.control_tower
    if not ct.enabled:
        return []
    on_path: dict[str, str] = {}
    for c in ct.enabled_controls:
        if c.target_identifier in chain:
            on_path.setdefault(_short(c.control_identifier), _label(snapshot, c.target_identifier))
    via_note = ""
    if target_created and snapshot.ous:
        per_ou = [
            {_short(c.control_identifier) for c in ct.enabled_controls if c.target_identifier == o.ou_id}
            for o in snapshot.ous
        ]  # fmt: skip
        for cid in sorted(set.intersection(*per_ou)) if per_ou else []:
            on_path.setdefault(cid, "inferred: enabled on every existing OU")
        via_note = "The OU does not exist yet. Controls enabled on every existing OU are expected."
    if not on_path:
        return []

    own_trails = [t.name for t in state.trails if not t.is_organization_trail]
    cfg_regions = sorted({r.region for r in state.config_recorders})
    ungoverned = sorted(
        ({r.region for r in inventory.resources if r.region != "global"}
         | {v.region for v in inventory.vpcs}) - set(ct.governed_regions)
    )  # fmt: skip
    ct_named = {
        "iam": sum(1 for r in inventory.iam_roles if r.role_name.lower().startswith("aws-controltower")),
        "lambda": sum(
            1 for r in inventory.resources
            if r.resource_type == "AWS::Lambda::Function"
            and r.resource_id.lower().startswith("aws-controltower")
        ),
        "sns": sum(
            1 for r in inventory.resources
            if r.resource_type == "AWS::SNS::Topic" and "aws-controltower" in r.resource_id.lower()
        ),
    }  # fmt: skip

    def pick(prefixes: tuple[str, ...]) -> list[str]:
        return sorted(c for c in on_path if c.startswith(prefixes))

    out: list[ControlImpact] = []
    used: set[str] = set()

    def add(
        ids: list[str], title: str, flags: str, matched: int, sev: Severity,
        owner: OwnerRole, action: str,
    ) -> None:  # fmt: skip
        if not ids:
            return
        used.update(ids)
        via = sorted({on_path[i] for i in ids})
        out.append(
            ControlImpact(
                control_ids=ids,
                title=title,
                applies_via="; ".join(via) + (f". {via_note}" if via_note else ""),
                flags=flags,
                matched=matched,
                severity=sev,
                owner=owner,
                recommended_action=action,
            )  # fmt: skip
        )

    add(
        pick(("AWS-GR_CONFIG",)), "AWS Config is managed by Control Tower",
        f"Existing Config recorders in {cfg_regions}." if cfg_regions
        else "No Config recorder exists. Control Tower sets one up.",
        len(cfg_regions), Severity.HIGH if cfg_regions else Severity.INFO, OwnerRole.ACQUIRED_ADMIN,
        "Export Config history, then stop and delete the recorder and delivery channel in every "
        "governed Region before enrolment (runbook phase P01)." if cfg_regions
        else "Nothing to do before enrolment.",
    )  # fmt: skip
    add(
        pick(("AWS-GR_CLOUDTRAIL", "AWS-GR_DETECT_CLOUDTRAIL")), "CloudTrail is managed by Control Tower",
        f"Account-level trails duplicate the organization trail: {own_trails}." if own_trails
        else "No account-level trail exists.",
        len(own_trails), Severity.LOW if own_trails else Severity.INFO, OwnerRole.SECURITY_ADMIN,
        "Keep the trails until the central log archive is confirmed, then delete them (P10)."
        if own_trails else "Nothing to do.",
    )  # fmt: skip
    add(
        ["AWS-GR_REGION_DENY"] if "AWS-GR_REGION_DENY" in on_path else [],
        "Region deny control", f"Resources in Regions that are not governed: {ungoverned}." if ungoverned
        else "All Regions in use are governed.", len(ungoverned),
        Severity.HIGH if ungoverned else Severity.INFO, OwnerRole.PLATFORM_TEAM,
        "Add the Regions to the landing zone, or move the resources." if ungoverned else "Nothing to do.",
    )  # fmt: skip
    for prefix, key, title in (
        ("AWS-GR_IAM_ROLE", "iam", "IAM roles named aws-controltower-*"),
        ("AWS-GR_LAMBDA", "lambda", "Lambda functions named aws-controltower-*"),
        ("AWS-GR_SNS", "sns", "SNS topics named aws-controltower-*"),
    ):
        add(
            pick((prefix,)), f"Change-prohibited control: {title}",
            f"{ct_named[key]} matching resources exist in the account.", ct_named[key],
            Severity.LOW if ct_named[key] else Severity.INFO, OwnerRole.PLATFORM_TEAM,
            "Control Tower resources are read-only for everyone. Do not edit them." if ct_named[key]
            else "Nothing to do. Control Tower creates these resources during enrolment.",
        )  # fmt: skip
    rest = sorted(set(on_path) - used)
    if rest:
        out.append(
            ControlImpact(
                control_ids=rest,
                title="Other controls on the path",
                applies_via="; ".join(sorted({on_path[i] for i in rest})),
                flags="Detective and preventive controls without a matching check in the inventory "
                "(for example log archive bucket and Config aggregation controls).",
                matched=0,
                severity=Severity.INFO,
                owner=OwnerRole.PLATFORM_TEAM,
                recommended_action="Review them with the account owners. After enrolment, check "
                "the Control Tower dashboard for non-compliant resources.",
            )  # fmt: skip
        )
    return out


# --------------------------------------------------------------------------- shared jobs

_NAME_HINTS = {
    "log_archive": re.compile(r"log.?archive", re.I),
    "audit_security": re.compile(r"audit|security", re.I),
    "network": re.compile(r"network|transit|connectivity|ipam", re.I),
}
_DELEGATED = {
    "log_archive": ("cloudtrail.amazonaws.com", "config.amazonaws.com"),
    "audit_security": (
        "guardduty.amazonaws.com", "securityhub.amazonaws.com",
        "inspector2.amazonaws.com", "access-analyzer.amazonaws.com",
    ),
    "network": ("ipam.amazonaws.com", "ram.amazonaws.com"),
    "identity_center": ("sso.amazonaws.com",),
}  # fmt: skip


def shared_job_mapping(
    snapshot: OrganizationSnapshot, state: AcquiredAccountState
) -> list[SharedJobMapping]:
    """Which parent accounts take over log archive, security tooling, network and identity."""
    names = {a.account_id: a.name for a in snapshot.accounts}
    delegated: dict[str, list[str]] = defaultdict(list)
    for d in snapshot.delegated_admins:
        for svc in d.services:
            delegated[svc].append(d.account_id)
    mgmt = snapshot.management_account_id

    def find(job: str) -> tuple[str | None, list[str], str]:
        services = [s for s in _DELEGATED[job] if s in delegated]
        hint = _NAME_HINTS.get(job)
        if hint:
            named = [
                a for a in snapshot.accounts
                if hint.search(a.name)
                and not (job == "audit_security" and _NAME_HINTS["log_archive"].search(a.name))
            ]  # fmt: skip
            if named:
                return named[0].account_id, services, f"account named '{named[0].name}'"
        for svc in services:
            return delegated[svc][0], services, f"delegated administrator for {svc}"
        if job == "identity_center" and "sso.amazonaws.com" in snapshot.trusted_access_services:
            return (
                mgmt,
                [],
                "IAM Identity Center is enabled; it is administered from the management account",
            )
        return mgmt, [], "no dedicated account found, so the management account is used"

    gd = sorted({r.region for r in state.guardduty})
    sh = sorted({r.region for r in state.security_hub})
    cfg = sorted({r.region for r in state.config_recorders})
    trails = [t.name for t in state.trails]
    current = {
        "log_archive": f"Trails: {trails or 'none'}; Config recorders in {len(cfg)} Region(s).",
        "audit_security": f"GuardDuty in {len(gd)} Region(s); Security Hub in {len(sh)} Region(s).",
        "network": "Own VPCs and no shared network account.",
        "identity_center": "IAM roles and users inside the account.",
    }
    actions = {
        "log_archive": ("CloudTrail and Config delivery move to the central log archive.", OwnerRole.SECURITY_ADMIN),
        "audit_security": ("The delegated administrator enrols the account in GuardDuty and Security Hub.", OwnerRole.SECURITY_ADMIN),
        "network": ("Attach the account's VPCs to the shared transit gateway and allocate CIDRs from IPAM.", OwnerRole.NETWORK_ADMIN),
        "identity_center": ("Create permission sets and assign groups to the account.", OwnerRole.IDENTITY_ADMIN),
    }  # fmt: skip
    rows: list[SharedJobMapping] = []
    for job in ("log_archive", "audit_security", "network", "identity_center"):
        acct, services, how = find(job)
        fallback = how.startswith("no dedicated")
        rows.append(
            SharedJobMapping(
                job=job,
                parent_account_id=acct,
                parent_account_name=names.get(acct or "", ""),
                found_by=how,
                delegated_services=services,
                in_acquired_account=current[job],
                severity=Severity.MEDIUM if fallback else Severity.INFO,
                owner=actions[job][1],
                recommended_action=actions[job][0]
                + (" Decide which account owns this job; none was found." if fallback else ""),
            )  # fmt: skip
        )
    return rows


# --------------------------------------------------------------------------- network


def _net(cidr: str) -> ipaddress.IPv4Network | None:
    try:
        n = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None
    return n if isinstance(n, ipaddress.IPv4Network) else None


def _vpc_cidrs(vpc: Any) -> list[str]:
    return [vpc.cidr_block, *vpc.additional_cidr_blocks]


def free_block(prefix: int, used: list[ipaddress.IPv4Network]) -> ipaddress.IPv4Network | None:
    """First block of size ``/prefix`` in the private ranges that overlaps nothing in ``used``."""
    for pool in _POOLS:
        base = ipaddress.IPv4Network(pool)
        if prefix < base.prefixlen:
            continue
        for cand in base.subnets(new_prefix=prefix):
            if not any(cand.overlaps(u) for u in used):
                return cand
    return None


def cidr_mapping(
    inventory: EnvironmentInventory, parent: EnvironmentInventory | None
) -> tuple[list[CidrMapping], list[str]]:
    """Compare the account's ranges with the parent's and propose a free range per overlap."""
    warnings: list[str] = []
    if parent is None:
        warnings.append("No parent inventory was given, so address ranges were not compared.")
        return [], warnings
    parent_nets: list[tuple[ipaddress.IPv4Network, str]] = []
    for v in parent.vpcs:
        for c in _vpc_cidrs(v):
            if (n := _net(c)) is not None:
                parent_nets.append((n, f"{c} ({v.region})"))
    used = [n for n, _ in parent_nets]
    mine = [(v, [n for c in _vpc_cidrs(v) if (n := _net(c)) is not None]) for v in inventory.vpcs]
    used += [n for v, nets in mine for n in nets]
    rows: list[CidrMapping] = []
    defaults: dict[str, list[Any]] = defaultdict(list)
    for vpc, nets in sorted(mine, key=lambda m: (m[0].region, m[0].vpc_id)):
        if vpc.is_default:
            defaults[vpc.cidr_block].append(vpc)
            continue
        hits = sorted({label for n, label in parent_nets if any(n.overlaps(x) for x in nets)})
        local = sorted(
            f"{o.vpc_id} ({o.cidr_block})" for o, onets in mine
            if o is not vpc and not o.is_default and o.region == vpc.region
            and any(a.overlaps(b) for a in nets for b in onets)
        )  # fmt: skip
        proposed = None
        if hits and nets:
            block = free_block(max(n.prefixlen for n in nets), used)
            if block is None:
                warnings.append(
                    f"No free private range of size /{nets[0].prefixlen} for {vpc.vpc_id}."
                )
            else:
                proposed = str(block)
                used.append(block)
        owner = OwnerRole.NETWORK_ADMIN
        if hits:
            rows.append(
                CidrMapping(
                    vpc_ids=[vpc.vpc_id],
                    regions=[vpc.region],
                    cidr=vpc.cidr_block,
                    overlaps=hits,
                    overlaps_in_account=local,
                    proposed_cidr=proposed,
                    severity=Severity.CRITICAL,
                    owner=owner,
                    recommended_action=f"Re-address before the network join: build a new VPC on "
                    f"{proposed or 'a free range from IPAM'}, move the workloads, then retire "
                    f"{vpc.vpc_id}. Do not attach it to the transit gateway while it overlaps.",
                )  # fmt: skip
            )
        else:
            rows.append(
                CidrMapping(
                    vpc_ids=[vpc.vpc_id],
                    regions=[vpc.region],
                    cidr=vpc.cidr_block,
                    overlaps_in_account=local,
                    severity=Severity.MEDIUM if local else Severity.INFO,
                    owner=owner,
                    recommended_action="Keep this range and register it in IPAM before the "
                    "transit gateway attachment."
                    if not local
                    else "No overlap with the parent, but it overlaps another VPC of this account in the "
                    "same Region. Re-address one of them.",
                )  # fmt: skip
            )
    for cidr, vpcs in sorted(defaults.items()):
        parent_hit = sorted({lbl for n, lbl in parent_nets if (m := _net(cidr)) and n.overlaps(m)})
        rows.append(
            CidrMapping(
                vpc_ids=[v.vpc_id for v in vpcs],
                regions=sorted({v.region for v in vpcs}),
                cidr=cidr,
                is_default=True,
                overlaps=parent_hit[:5],
                severity=Severity.LOW,
                owner=OwnerRole.NETWORK_ADMIN,
                recommended_action="Default VPCs. Do not attach them to the transit gateway. "
                "Delete them after checking nothing runs in them (runbook phase P10).",
            )  # fmt: skip
        )
    return rows, warnings


# --------------------------------------------------------------------------- identity


def _principals(role: IamRoleSummary) -> dict[str, list[str]]:
    kinds: dict[str, list[str]] = {"AWS": [], "Service": [], "Federated": []}
    for st in role.trust_policy.get("Statement", []):
        if st.get("Effect") != "Allow":
            continue
        principal = st.get("Principal")
        if principal == "*":
            kinds["AWS"].append("*")
        elif isinstance(principal, dict):
            for key, val in principal.items():
                if key in kinds:
                    kinds[key] += [val] if isinstance(val, str) else list(val)
    return kinds


def _account_of(principal: str) -> str | None:
    if re.fullmatch(r"\d{12}", principal):
        return principal
    m = re.match(r"arn:aws[a-z-]*:iam::(\d{12}):", principal)
    return m.group(1) if m else None


def permission_set_for(role: IamRoleSummary) -> tuple[str, list[str]]:
    """Permission set name for a role and the managed policies to attach to it."""
    for arn in role.attached_managed_policies:
        key = arn.split(":policy/", 1)[-1]
        if key in _AWS_MANAGED_PERMISSION_SETS and ":aws:policy/" in arn:
            return _AWS_MANAGED_PERMISSION_SETS[key], [arn]
    name = re.sub(r"[^\w+=,.@-]", "-", role.role_name)[:32]
    return name, list(role.attached_managed_policies)


def identity_mapping(
    inventory: EnvironmentInventory, snapshot: OrganizationSnapshot
) -> list[IdentityMapping]:
    """Map roles to Identity Center permission sets and groups; roll up the rest."""
    acct = inventory.account_id
    org_accounts = {a.account_id for a in snapshot.accounts}
    service_roles: list[str] = []
    own_roles: list[str] = []
    out: list[IdentityMapping] = []
    for role in sorted(inventory.iam_roles, key=lambda r: r.role_name):
        name = role.role_name
        if name.startswith(("AcquireKit", "AWSServiceRole", "aws-controltower", "AWSControlTower")):
            if name.startswith("AcquireKit"):
                own_roles.append(name)
            continue
        kinds = _principals(role)
        feds = kinds["Federated"]
        aws = list(kinds["AWS"])
        if feds:
            saml = [f for f in feds if ":saml-provider/" in f]
            ps, pols = permission_set_for(role)
            if saml:
                out.append(
                    IdentityMapping(
                        source_kind="saml_federation",
                        source_names=[name],
                        treatment="map_to_permission_set",
                        permission_set=ps,
                        group_name=f"Acq-{acct}-{ps}"[:128],
                        managed_policies=pols,
                        detail=f"SAML provider: {saml[0].rsplit('/', 1)[-1]}.",
                        severity=Severity.MEDIUM,
                        owner=OwnerRole.IDENTITY_ADMIN,
                        recommended_action="Connect the acquired company's identity provider to "
                        "IAM Identity Center (or map its groups), then retire the SAML provider "
                        "after the cutover.",
                    )  # fmt: skip
                )
            else:
                out.append(
                    IdentityMapping(
                        source_kind="oidc_federation",
                        source_names=[name],
                        treatment="review",
                        detail=f"Federated principal: {feds[0].rsplit('/', 1)[-1]}.",
                        severity=Severity.LOW,
                        owner=OwnerRole.PLATFORM_TEAM,
                        recommended_action="Workload identity. Keep it. Check the trust "
                        "conditions (audience and subject) still match after the move.",
                    )  # fmt: skip
                )
            continue
        if not aws:
            service_roles.append(name)
            continue
        accounts = {a for p in aws if (a := _account_of(p))}
        foreign = sorted(a for a in accounts if a != acct and a not in org_accounts)
        inside = sorted(a for a in accounts if a != acct and a in org_accounts)
        if foreign or "*" in aws:
            out.append(
                IdentityMapping(
                    source_kind="external_trust",
                    source_names=[name],
                    treatment="review",
                    detail="Trusts "
                    + (", ".join(foreign) if foreign else "any principal ('*')")
                    + ", which is outside the parent organization.",
                    severity=Severity.HIGH if "*" in aws else Severity.MEDIUM,
                    owner=OwnerRole.SECURITY_ADMIN,
                    recommended_action="Ask the owner of the trusted account whether the access is "
                    "still needed. Remove it, or add an aws:PrincipalOrgID or ExternalId condition.",
                )  # fmt: skip
            )
            continue
        ps, pols = permission_set_for(role)
        admin = ps == "AdministratorAccess"
        out.append(
            IdentityMapping(
                source_kind="iam_role" if not inside else "internal_trust",
                source_names=[name],
                treatment="map_to_permission_set",
                permission_set=ps,
                group_name=f"Acq-{acct}-{ps}"[:128],
                managed_policies=pols,
                detail="Trusts the account itself"
                + (f" and organization accounts {inside}" if inside else "")
                + ".",
                severity=Severity.HIGH if admin else Severity.MEDIUM,
                owner=OwnerRole.IDENTITY_ADMIN,
                recommended_action=(
                    "Administrator access: give it to a small break-glass group with approval, "
                    "not to everyone. "
                    if admin
                    else ""
                )
                + f"Create permission set '{ps}', assign group 'Acq-{acct}-{ps}' to the account, "
                "then stop using the role for people.",
            )  # fmt: skip
        )
    if service_roles:
        out.append(
            IdentityMapping(
                source_kind="service_roles",
                source_names=service_roles,
                treatment="keep",
                detail=f"{len(service_roles)} roles trusted only by AWS services.",
                severity=Severity.INFO,
                owner=OwnerRole.APPLICATION_OWNER,
                recommended_action="Keep them. They belong to the account's workloads and do not "
                "map to Identity Center.",
            )  # fmt: skip
        )
    if own_roles:
        out.append(
            IdentityMapping(
                source_kind="acquirekit_role",
                source_names=own_roles,
                treatment="retire",
                detail="Created for the AcquireKit assessment.",
                severity=Severity.LOW,
                owner=OwnerRole.ACQUIRED_ADMIN,
                recommended_action="Delete the AcquireKit role stack after the migration is "
                "verified (runbook phase P10).",
            )  # fmt: skip
        )
    out.append(
        IdentityMapping(
            source_kind="iam_users",
            source_names=["IAM users"],
            treatment="inventory",
            detail="Discovery does not list IAM users or access keys.",
            severity=Severity.MEDIUM,
            owner=OwnerRole.IDENTITY_ADMIN,
            recommended_action="List the IAM users (runbook step P09-01), create matching "
            "Identity Center users or groups, and plan to delete the IAM users and access keys.",
        )  # fmt: skip
    )
    return out


# --------------------------------------------------------------------------- entry


def build_mapping(
    inventory: EnvironmentInventory,
    snapshot: OrganizationSnapshot,
    state: AcquiredAccountState,
    report: LandingZoneReport,
    parent: EnvironmentInventory | None = None,
    *,
    now: datetime | None = None,
) -> AccountMapping:
    """Build the management-account mapping for one acquired account."""
    target = resolve_target(snapshot, report)
    chain = path_ids(snapshot, target.ou_id if not target.create else target.parent_ou_id)
    on_path, impacts = scp_mapping(snapshot, inventory, chain)
    controls = control_mapping(snapshot, inventory, state, chain, target.create)
    cidr, warnings = cidr_mapping(inventory, parent)
    if not snapshot.organization_id:
        warnings.append("The organization snapshot is empty; policy and control rows are missing.")
    order = {s: i for i, s in enumerate(Severity)}
    return AccountMapping(
        generated_at=now or datetime.now(UTC),
        acquired_account_id=inventory.account_id,
        management_account_id=snapshot.management_account_id,
        parent_organization_id=snapshot.organization_id,
        control_tower_enabled=snapshot.control_tower.enabled,
        governed_regions=snapshot.control_tower.governed_regions,
        target_ou=target,
        scps_on_path=on_path,
        scp_impacts=sorted(impacts, key=lambda r: order[r.severity]),
        control_impacts=sorted(controls, key=lambda r: order[r.severity]),
        shared_jobs=shared_job_mapping(snapshot, state),
        cidr=sorted(cidr, key=lambda r: order[r.severity]),
        identity=sorted(identity_mapping(inventory, snapshot), key=lambda r: order[r.severity]),
        warnings=[*warnings, *report.warnings],
    )
