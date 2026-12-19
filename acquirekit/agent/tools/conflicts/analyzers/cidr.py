"""CIDR overlap analyzer."""

from __future__ import annotations

import ipaddress
import logging

from acquirekit.agent.tools.conflicts.common import _make_conflict_id
from acquirekit.outputs.schemas.conflict_schema import AnalysisWarning, ConflictEntry, ConflictType
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory, Severity

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Analyzer 1: CIDRAnalyzer (Requirement 2)
# ---------------------------------------------------------------------------


def _overlapping_pairs(
    acq: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, _LabeledCidr]],
    par: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, _LabeledCidr]],
) -> list[tuple[int, int]]:
    """Return ``(acq_index, par_index)`` for every overlapping pair, sorted.

    Sort-and-sweep: O((n + m) log (n + m) + overlaps) instead of n * m checks.
    CIDR blocks are either nested or disjoint, so each active set is a short chain.
    """
    pairs: list[tuple[int, int]] = []
    for version in (4, 6):
        events = [
            (int(net.network_address), int(net.broadcast_address), side, idx)
            for side, items in ((0, acq), (1, par))
            for idx, (net, _) in enumerate(items)
            if net.version == version
        ]
        events.sort()
        active: tuple[list[tuple[int, int]], list[tuple[int, int]]] = ([], [])  # (end, idx)
        for start, end, side, idx in events:
            other = active[1 - side]
            other[:] = [e for e in other if e[0] >= start]
            for _, other_idx in other:
                pairs.append((idx, other_idx) if side == 0 else (other_idx, idx))
            active[side].append((end, idx))
    pairs.sort()
    return pairs


class _LabeledCidr:
    """A single CIDR string labeled with its owning resource and level.

    A lightweight internal carrier (not part of the public contract) used by
    :class:`CIDRAnalyzer` to flatten every VPC primary/additional CIDR and
    every subnet CIDR into one comparable list per side while remembering, for
    each CIDR, whether it came from a VPC (``level == "vpc"``) or a subnet
    (``level == "subnet"``), which resource owns it (``owner_id`` — the VPC ID
    or subnet ID), and the region it lives in.
    """

    __slots__ = ("cidr", "is_default", "level", "owner_id", "region")

    def __init__(
        self, cidr: str, level: str, owner_id: str, region: str, is_default: bool = False
    ) -> None:
        self.is_default = is_default
        self.cidr = cidr
        self.level = level
        self.owner_id = owner_id
        self.region = region


class CIDRAnalyzer:
    """Detect IPv4 CIDR overlaps between acquired and parent networks.

    Implements the :class:`ConflictAnalyzer` protocol. Compares **every**
    acquired VPC CIDR (primary + ``additional_cidr_blocks``) against **every**
    parent VPC CIDR (Requirement 2.1), and **every** acquired subnet CIDR
    against **every** parent subnet CIDR (Requirement 2.2), using the
    module-level :func:`_cidrs_overlap` helper (which wraps
    ``ipaddress.ip_network(..., strict=False).overlaps`` — Requirement 2.8).

    Severity rules (Requirements 2.4, 2.5, 10.1, 10.2):

    * VPC-level overlap (both sides are VPC CIDRs) → ``CRITICAL`` — VPC peering
      is impossible without re-addressing.
    * Any overlap involving a subnet CIDR (subnet↔subnet, or VPC↔subnet) →
      ``HIGH``.

    Each emitted :class:`ConflictEntry` records both CIDRs, the overlapping
    address range, and both owning resource IDs in ``metadata`` (Requirement
    2.3) and carries a level-appropriate ``recommended_resolution``
    (Requirements 2.6, 2.7).

    Malformed CIDR strings are isolated: the offending string is skipped, an
    :class:`AnalysisWarning` is recorded, and analysis of the remaining CIDRs
    continues — the analyzer never raises for per-resource data problems
    (Requirement 2.9).

    The analyzer is **symmetric** (Requirement 2.10): because ``conflict_id``
    derives from the sorted CIDR pair via :func:`_make_conflict_id`, swapping
    the acquired and parent inventories yields the identical set of
    ``conflict_id`` values.
    """

    #: Analyzer name used in :class:`AnalysisWarning` entries and log records.
    name: str = "CIDRAnalyzer"

    @staticmethod
    def _collect_cidrs(inventory: EnvironmentInventory) -> list[_LabeledCidr]:
        """Flatten an inventory's VPC + subnet CIDRs into one labeled list.

        For every VPC: the primary ``cidr_block`` and each entry in
        ``additional_cidr_blocks`` become VPC-level items owned by the VPC ID;
        every subnet's ``cidr_block`` becomes a subnet-level item owned by the
        subnet ID. The VPC's ``region`` is propagated to its subnets so the
        overlap metadata can report where each side lives.
        """
        labeled: list[_LabeledCidr] = []
        for vpc in inventory.vpcs:
            labeled.append(
                _LabeledCidr(vpc.cidr_block, "vpc", vpc.vpc_id, vpc.region, vpc.is_default)
            )
            for extra_cidr in vpc.additional_cidr_blocks:
                labeled.append(
                    _LabeledCidr(extra_cidr, "vpc", vpc.vpc_id, vpc.region, vpc.is_default)
                )
            for subnet in vpc.subnets:
                labeled.append(
                    _LabeledCidr(
                        subnet.cidr_block, "subnet", subnet.subnet_id, vpc.region, vpc.is_default
                    )
                )
        return labeled

    def _parse_side(
        self,
        labeled: list[_LabeledCidr],
        side: str,
        warnings: list[AnalysisWarning],
    ) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, _LabeledCidr]]:
        """Pre-parse every labeled CIDR, isolating malformed strings.

        Returns the list of ``(parsed_network, labeled_cidr)`` tuples for the
        CIDRs that parsed cleanly. Any string that fails to parse is skipped
        and recorded as an :class:`AnalysisWarning` (Requirement 2.9); it never
        propagates as an exception.
        """
        parsed: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, _LabeledCidr]] = []
        for item in labeled:
            try:
                net = ipaddress.ip_network(item.cidr, strict=False)
            except ValueError as exc:
                message = (
                    f"malformed {side} {item.level} CIDR {item.cidr!r} on {item.owner_id}: {exc}"
                )
                logger.warning("CIDRAnalyzer skipping %s", message)
                warnings.append(
                    AnalysisWarning(
                        analyzer=self.name,
                        message=message,
                        skipped_resource=item.owner_id,
                    )
                )
                continue
            parsed.append((net, item))
        return parsed

    def analyze(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> tuple[list[ConflictEntry], list[AnalysisWarning]]:
        """Return all CIDR_OVERLAP conflicts plus any per-resource warnings.

        See the class docstring and ``design.md`` §"Function 2:
        ``CIDRAnalyzer.analyze``" for the full contract. Empty ``vpcs`` on
        either side yields zero conflicts rather than an error (Requirements
        1.4, 1.5).
        """
        conflicts: list[ConflictEntry] = []
        warnings: list[AnalysisWarning] = []

        # 1. Build flat, labeled CIDR lists for each side.
        acq_labeled = self._collect_cidrs(acquired)
        par_labeled = self._collect_cidrs(parent)

        # 2. Pre-parse, isolating malformed strings as warnings (Req 2.9).
        acq_parsed = self._parse_side(acq_labeled, "acquired", warnings)
        par_parsed = self._parse_side(par_labeled, "parent", warnings)

        # 3. Pairwise overlap check. ``ipaddress`` ``.overlaps`` is commutative,
        #    so the conflict set is symmetric regardless of argument order
        #    (Req 2.10). De-duplicate by conflict_id as we go: identical CIDRs
        #    across multiple resources collapse to a single entry (Req 7.11).
        seen_ids: set[str] = set()
        default_pairs: list[tuple[_LabeledCidr, _LabeledCidr]] = []
        for i, j in _overlapping_pairs(acq_parsed, par_parsed):
            net_a, item_a = acq_parsed[i]
            net_b, item_b = par_parsed[j]
            if item_a.is_default and item_b.is_default:
                # A default VPC overlapping a default VPC (same 172.31.0.0/16 everywhere) is
                # expected and nobody peers default VPCs: one INFO entry below.
                default_pairs.append((item_a, item_b))
                continue
            is_vpc_level = item_a.level == "vpc" and item_b.level == "vpc"
            severity = Severity.CRITICAL if is_vpc_level else Severity.HIGH

            # The shared addresses are exactly the more-specific (longer
            # prefix) of the two overlapping networks.
            overlap_net = net_a if net_a.prefixlen >= net_b.prefixlen else net_b
            overlap_range = str(overlap_net)

            # Order-independent ID from the sorted CIDR pair (Req 2.10).
            conflict_id = _make_conflict_id(ConflictType.CIDR_OVERLAP, item_a.cidr, item_b.cidr)
            if conflict_id in seen_ids:
                continue
            seen_ids.add(conflict_id)

            if is_vpc_level:
                resolution = (
                    "Acquired VPC requires full CIDR re-addressing before "
                    "peering: the acquired and parent VPC address ranges "
                    "overlap, so a VPC peering connection cannot be "
                    "established until one side is renumbered onto a "
                    "non-overlapping CIDR block."
                )
            else:
                resolution = (
                    "Subnet-level re-addressing or VPC segmentation is "
                    "required before peering: re-number the overlapping "
                    "subnet(s) onto a non-overlapping range, or segment the "
                    "affected workloads into a separate VPC, so routing "
                    "between the connected networks stays unambiguous."
                )

            level_label = f"{item_a.level}/{item_b.level}"
            title = (
                f"CIDR overlap ({level_label}): "
                f"{item_a.cidr} (acquired) overlaps {item_b.cidr} (parent)"
            )
            description = (
                f"Acquired {item_a.level} {item_a.owner_id} uses CIDR "
                f"{item_a.cidr} which overlaps parent {item_b.level} "
                f"{item_b.owner_id} CIDR {item_b.cidr}. The shared address "
                f"range is {overlap_range}. Overlapping network ranges "
                f"prevent the two environments from being connected via VPC "
                f"peering or a transit gateway without re-addressing."
            )

            conflicts.append(
                ConflictEntry(
                    conflict_id=conflict_id,
                    conflict_type=ConflictType.CIDR_OVERLAP,
                    severity=severity,
                    title=title,
                    description=description,
                    acquired_resource_id=item_a.owner_id,
                    parent_resource_id=item_b.owner_id,
                    recommended_resolution=resolution,
                    metadata={
                        "acquired_cidr": item_a.cidr,
                        "parent_cidr": item_b.cidr,
                        "overlap_range": overlap_range,
                        "level": level_label,
                        "acquired_region": item_a.region,
                        "parent_region": item_b.region,
                    },
                )
            )

        if default_pairs:
            conflicts.append(self._default_vpc_summary(default_pairs))
        return conflicts, warnings

    @staticmethod
    def _default_vpc_summary(pairs: list[tuple[_LabeledCidr, _LabeledCidr]]) -> ConflictEntry:
        """One INFO entry for every overlap between a default VPC and a default VPC."""
        acquired_vpcs = sorted({a.owner_id for a, _ in pairs if a.level == "vpc"})
        parent_vpcs = sorted({b.owner_id for _, b in pairs if b.level == "vpc"})
        cidrs = sorted({a.cidr for a, _ in pairs if a.level == "vpc"})
        return ConflictEntry(
            conflict_id=_make_conflict_id(ConflictType.CIDR_OVERLAP, "default_vpc_summary"),
            conflict_type=ConflictType.CIDR_OVERLAP,
            severity=Severity.INFO,
            title=(
                f"Default VPCs overlap default VPCs ({len(acquired_vpcs)} acquired, "
                f"{len(parent_vpcs)} parent)"
            ),
            description=(
                "Every Region of every account has a default VPC with the same address range "
                f"({', '.join(cidrs) or 'none'}). They overlap by design. Default VPCs are "
                "rarely peered, so this is not an integration blocker. Overlaps between a "
                "default VPC and a VPC you created are still raised on their own."
            ),
            acquired_resource_id=", ".join(acquired_vpcs[:5])
            + (" ..." if len(acquired_vpcs) > 5 else ""),
            parent_resource_id=", ".join(parent_vpcs[:5])
            + (" ..." if len(parent_vpcs) > 5 else ""),
            recommended_resolution=(
                "No action unless a workload runs in a default VPC and must connect to the "
                "parent network. Then move it to a VPC with a planned address range."
            ),
            metadata={
                "acquired_default_vpcs": str(len(acquired_vpcs)),
                "parent_default_vpcs": str(len(parent_vpcs)),
                "overlapping_pairs": str(len(pairs)),
            },
        )
