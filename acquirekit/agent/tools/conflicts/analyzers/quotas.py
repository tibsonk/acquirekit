"""Service quota analyzer."""

from __future__ import annotations

import logging

from acquirekit.agent.tools.conflicts.common import _make_conflict_id
from acquirekit.outputs.schemas.conflict_schema import AnalysisWarning, ConflictEntry, ConflictType
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory, Severity

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Analyzer 5: QuotaAnalyzer (Requirement 6)
# ---------------------------------------------------------------------------


# CloudFormation-style resource type the QuotaAnalyzer filters on when counting
# Elastic IPs out of an inventory's ``resources`` list (Req 6.2).
_EIP_TYPE: str = "AWS::EC2::EIP"


# Default AWS service quotas the analyzer compares combined counts against.
# These are the documented out-of-the-box defaults; an account may have higher
# adjusted quotas, but Module 3 cannot see those (it makes no AWS calls — Req
# 9.4), so it conservatively flags against the defaults so the operator knows a quota
# increase *may* be needed before migration (Req 6.1, 6.2, 6.3).
_VPCS_PER_REGION_LIMIT: int = 5


_EIPS_PER_REGION_LIMIT: int = 5


_IAM_ROLES_PER_ACCOUNT_LIMIT: int = 1000


class QuotaAnalyzer:
    """Detect resource-quota conflicts from combined resource counts (Req 6).

    Implements the :class:`ConflictAnalyzer` protocol. Unlike the other
    analyzers, ``QuotaAnalyzer`` does not compare individual resources for
    overlap or collision — it sums resource *counts* across the acquired and
    parent inventories and flags any total that would exceed a default AWS
    service quota once the two accounts' workloads are consolidated. Every
    quota conflict is ``MEDIUM`` (Req 6.4, 10.3): it should be resolved before
    migration but does not block integration the way a CIDR overlap or S3 name
    collision does.

    The three checks (per ``design.md`` §"Component 7: ``QuotaAnalyzer``"):

    * **VPCs per region** — for each region present in either inventory, the
      combined VPC count (acquired + parent) is compared against the default
      quota of 5 VPCs per region. A combined count strictly greater than 5
      emits one conflict for that region (Req 6.1, 6.4).
    * **Elastic IPs per region** — Elastic IPs are extracted from each
      inventory's ``resources`` list by filtering for
      ``resource_type == "AWS::EC2::EIP"`` (Req 6.2). For each region, the
      combined EIP count is compared against the default quota of 5 EIPs per
      region; a combined count strictly greater than 5 emits one conflict for
      that region (Req 6.2, 6.4).
    * **IAM roles per account** — the combined IAM-role count
      (``len(acquired.iam_roles) + len(parent.iam_roles)``) is compared against
      the default quota of 1000 roles per account; a combined count strictly
      greater than 1000 emits one account-scoped conflict (Req 6.3, 6.4).

    Each emitted :class:`ConflictEntry` records the resource type, the current
    combined count, and the default quota limit in ``metadata`` (Req 6.5) and
    carries a ``recommended_resolution`` directing the operator to request a service
    quota increase via AWS Service Quotas before migration (Req 6.6).

    The combined count is symmetric — ``acquired + parent`` equals
    ``parent + acquired`` — so swapping the two inventories produces the same
    conflict set and the same content-derived ``conflict_id`` values
    (Req 10.6). The ``acquired_resource_id`` / ``parent_resource_id`` fields
    carry each side's account ID so Module 4 can attribute the contributing
    counts.

    The analyzer is pure, **defensive** (a malformed resource is skipped with
    an :class:`AnalysisWarning` rather than raised — Req 9.2), and **never
    calls any AWS API** (Req 9.4).
    """

    #: Analyzer name used in :class:`AnalysisWarning` entries and log records.
    name: str = "QuotaAnalyzer"

    # -- counting helpers ---------------------------------------------------

    @staticmethod
    def _vpc_counts_by_region(
        inventory: EnvironmentInventory,
    ) -> dict[str, int]:
        """Return a ``region -> VPC count`` map for ``inventory.vpcs``.

        Counts the typed :class:`VpcSummary` entries grouped by their
        ``region`` field. An inventory with no VPCs yields an empty map, which
        contributes nothing to any combined total (Req 6.1).
        """
        counts: dict[str, int] = {}
        for vpc in inventory.vpcs:
            counts[vpc.region] = counts.get(vpc.region, 0) + 1
        return counts

    def _eip_counts_by_region(
        self,
        inventory: EnvironmentInventory,
        side: str,
        warnings: list[AnalysisWarning],
    ) -> dict[str, int]:
        """Return a ``region -> Elastic IP count`` map for ``inventory``.

        Filters ``inventory.resources`` to those whose ``resource_type`` is
        ``AWS::EC2::EIP`` (Req 6.2) and groups them by ``region``. A malformed
        resource is skipped with an :class:`AnalysisWarning` rather than raised
        (Req 9.2).
        """
        counts: dict[str, int] = {}
        for resource in inventory.resources:
            try:
                if resource.resource_type != _EIP_TYPE:
                    continue
                counts[resource.region] = counts.get(resource.region, 0) + 1
            except Exception as exc:  # pragma: no cover - defensive guard
                message = f"skipping malformed {side} {_EIP_TYPE} resource: {exc}"
                logger.warning("QuotaAnalyzer %s", message)
                warnings.append(
                    AnalysisWarning(
                        analyzer=self.name,
                        message=message,
                        skipped_resource=getattr(resource, "resource_id", None),
                    )
                )
        return counts

    # -- conflict builder ---------------------------------------------------

    def _make_quota_entry(
        self,
        *,
        resource_type: str,
        scope_label: str,
        scope_key: str,
        combined_count: int,
        acquired_count: int,
        parent_count: int,
        default_limit: int,
        acquired_account_id: str,
        parent_account_id: str,
    ) -> ConflictEntry:
        """Build a single ``RESOURCE_QUOTA`` :class:`ConflictEntry` (Req 6.4-6.6).

        ``scope_label`` is a human-readable scope description (e.g.
        ``"region us-east-1"`` or ``"account"``) and ``scope_key`` is the
        order-independent ID component (the region code, or ``"account"`` for
        the account-scoped IAM-role check). ``metadata`` records the resource
        type, the combined count, and the default quota limit (Req 6.5).
        """
        conflict_id = _make_conflict_id(
            ConflictType.RESOURCE_QUOTA,
            resource_type,
            scope_key,
        )
        resolution = (
            f"Request a service quota increase for {resource_type} via AWS "
            f"Service Quotas before migration: the combined {scope_label} count "
            f"({combined_count}) exceeds the default limit of {default_limit}. "
            f"Plan the increase ahead of consolidation so the migration is not "
            f"blocked by the quota."
        )
        return ConflictEntry(
            conflict_id=conflict_id,
            conflict_type=ConflictType.RESOURCE_QUOTA,
            severity=Severity.MEDIUM,
            title=(
                f"Resource quota: combined {resource_type} count "
                f"({combined_count}) for {scope_label} exceeds the default "
                f"limit of {default_limit}"
            ),
            description=(
                f"Consolidating the two accounts would put {combined_count} "
                f"{resource_type} resources in {scope_label} "
                f"({acquired_count} from the acquired account, {parent_count} "
                f"from the parent account), exceeding the default AWS quota of "
                f"{default_limit}. A service quota increase is required before "
                f"migration to avoid hitting the limit."
            ),
            acquired_resource_id=acquired_account_id,
            parent_resource_id=parent_account_id,
            recommended_resolution=resolution,
            metadata={
                "resource_type": resource_type,
                "scope": scope_label,
                "combined_count": combined_count,
                "acquired_count": acquired_count,
                "parent_count": parent_count,
                "default_limit": default_limit,
            },
        )

    # -- main entry point ---------------------------------------------------

    def analyze(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> tuple[list[ConflictEntry], list[AnalysisWarning]]:
        """Return all RESOURCE_QUOTA conflicts plus any per-resource warnings.

        See the class docstring and ``design.md`` §"Component 7:
        ``QuotaAnalyzer``" for the full contract. Empty inventories yield zero
        conflicts rather than an error; a malformed resource is skipped with an
        :class:`AnalysisWarning` and never raised (Req 9.2); no AWS API is
        called (Req 9.4).
        """
        conflicts: list[ConflictEntry] = []
        warnings: list[AnalysisWarning] = []
        seen_ids: set[str] = set()

        def _add(entry: ConflictEntry) -> None:
            if entry.conflict_id not in seen_ids:
                seen_ids.add(entry.conflict_id)
                conflicts.append(entry)

        # --- VPCs per region: combined > 5 → MEDIUM (Req 6.1, 6.4) ----------
        acq_vpcs = self._vpc_counts_by_region(acquired)
        par_vpcs = self._vpc_counts_by_region(parent)
        for region in sorted(acq_vpcs.keys() | par_vpcs.keys()):
            acquired_count = acq_vpcs.get(region, 0)
            parent_count = par_vpcs.get(region, 0)
            combined = acquired_count + parent_count
            if combined > _VPCS_PER_REGION_LIMIT:
                _add(
                    self._make_quota_entry(
                        resource_type="AWS::EC2::VPC",
                        scope_label=f"region {region}",
                        scope_key=region,
                        combined_count=combined,
                        acquired_count=acquired_count,
                        parent_count=parent_count,
                        default_limit=_VPCS_PER_REGION_LIMIT,
                        acquired_account_id=acquired.account_id,
                        parent_account_id=parent.account_id,
                    )
                )

        # --- Elastic IPs per region: combined > 5 → MEDIUM (Req 6.2, 6.4) ---
        acq_eips = self._eip_counts_by_region(acquired, "acquired", warnings)
        par_eips = self._eip_counts_by_region(parent, "parent", warnings)
        for region in sorted(acq_eips.keys() | par_eips.keys()):
            acquired_count = acq_eips.get(region, 0)
            parent_count = par_eips.get(region, 0)
            combined = acquired_count + parent_count
            if combined > _EIPS_PER_REGION_LIMIT:
                _add(
                    self._make_quota_entry(
                        resource_type=_EIP_TYPE,
                        scope_label=f"region {region}",
                        scope_key=region,
                        combined_count=combined,
                        acquired_count=acquired_count,
                        parent_count=parent_count,
                        default_limit=_EIPS_PER_REGION_LIMIT,
                        acquired_account_id=acquired.account_id,
                        parent_account_id=parent.account_id,
                    )
                )

        # --- IAM roles per account: combined > 1000 → MEDIUM (Req 6.3, 6.4) -
        acquired_roles = len(acquired.iam_roles)
        parent_roles = len(parent.iam_roles)
        combined_roles = acquired_roles + parent_roles
        if combined_roles > _IAM_ROLES_PER_ACCOUNT_LIMIT:
            _add(
                self._make_quota_entry(
                    resource_type="AWS::IAM::Role",
                    scope_label="account",
                    scope_key="account",
                    combined_count=combined_roles,
                    acquired_count=acquired_roles,
                    parent_count=parent_roles,
                    default_limit=_IAM_ROLES_PER_ACCOUNT_LIMIT,
                    acquired_account_id=acquired.account_id,
                    parent_account_id=parent.account_id,
                )
            )

        return conflicts, warnings
