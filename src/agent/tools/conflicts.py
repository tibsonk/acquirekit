"""Module 3: Conflict Detection.

Strictly read-only, pure analysis. Module 3 consumes two
``EnvironmentInventory`` instances — one from the **acquired** account
(produced by Module 1 Discovery) and one representing the **parent** company's
baseline — and emits a typed ``ConflictReport`` (the contract defined in
``src/outputs/schemas/conflict_schema.py``) serialized to both JSON and a
Jinja2-rendered Markdown report.

The module **never calls any AWS API** (Requirement 9.4): every input already
lives in memory, so the whole module is deterministic and trivially testable —
the same pair of inventories always yields the same ``ConflictReport``
(Requirement 10.6).

This file is built incrementally across spec tasks 3 / 4 / 5 / 6 / 7 / 8 / 10 /
11 / 13 / 14. Task 3.1 introduces the module skeleton:

* :class:`ConflictAnalyzer` — a ``typing.Protocol`` defining the common
  interface every one of the five analyzers (CIDR, naming, IAM, security
  group, quota) implements. Keeping it a ``Protocol`` lets the
  ``ConflictDetector`` orchestrator iterate over a heterogeneous list of
  analyzers uniformly and makes each analyzer independently unit-testable
  (per ``design.md`` §"Component 1").
* A module-level ``logger`` obtained via ``logging.getLogger(__name__)`` for
  structured, per-analyzer / per-resource diagnostics (Requirement 9.1, 9.2).
* :class:`BaselineLoadError` — raised by the (future) ``BaselineLoader`` when a
  parent baseline JSON file is missing or unreadable (Requirement 1.7).
* :class:`OutputWriteError` — raised by the (future) ``ConflictReportRenderer``
  when the JSON or Markdown artifact cannot be written (Requirement 8.1, 8.2).

The shared helpers (``conflict_id`` content-hash, ``_cidrs_overlap``), the five
concrete analyzers, the ``BaselineLoader``, the ``ConflictDetector``
orchestrator, the renderer, and the CLI entry point are out of scope for this
task and are added in tasks 3.2-3.3, 4-8, 10, 11, 13, and 14.

See ``.kiro/specs/conflict-detection/design.md`` §"Components and Interfaces"
and §"Error Handling" for the full contracts these definitions satisfy.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from pydantic import ValidationError

from src.outputs.schemas.conflict_schema import (
    AnalysisWarning,
    ConflictEntry,
    ConflictReport,
    ConflictSummary,
    ConflictType,
)
from src.outputs.schemas.inventory_schema import (
    EnvironmentInventory,
    ResourceEntry,
    Severity,
)

# Module-level logger. Per ``tech.md`` coding conventions, all diagnostics flow
# through the ``logging`` stdlib (never ``print``). The ``ConflictDetector`` and
# each analyzer use this logger to record per-analyzer failures (Requirement
# 9.1) and per-resource skips (Requirement 9.2) with structured fields.
logger = logging.getLogger(__name__)


class BaselineLoadError(Exception):
    """Raised when a parent baseline JSON file cannot be loaded.

    Per Requirement 1.7, the (future) ``BaselineLoader`` raises this exception
    when the baseline file does not exist or is unreadable. The message is
    descriptive and includes both the offending file path and the OS-level
    error message so the caller can diagnose the failure without guesswork.

    A *malformed but readable* baseline (valid file, invalid contents) is a
    distinct condition: that surfaces as a ``pydantic.ValidationError`` with a
    field path (Requirement 1.3), not this exception.
    """


class OutputWriteError(Exception):
    """Raised when a conflict report artifact cannot be written to disk.

    Per Requirements 8.1 and 8.2, the (future) ``ConflictReportRenderer``
    serializes the ``ConflictReport`` to JSON and renders it to Markdown,
    writing both to the configured output path. If either write fails, this
    exception is raised with a descriptive message including the target path
    and the OS-level error message.

    This is Module 3's own write-failure type and is intentionally distinct
    from the Module 1 ``OutputWriteError`` in ``src.agent.errors``: Module 3
    operates purely on in-memory inputs, so there is no scanned inventory to
    attach for recovery — the ``ConflictReport`` is already fully in memory and
    held by the caller.
    """


class ConflictAnalyzer(Protocol):
    """Common interface for all five conflict analyzers.

    Every analyzer (``CIDRAnalyzer``, ``NamingAnalyzer``, ``IAMAnalyzer``,
    ``SecurityGroupAnalyzer``, ``QuotaAnalyzer``) is a structural implementation
    of this protocol, which lets :class:`ConflictDetector` treat them uniformly
    as a heterogeneous list (per ``design.md`` §"Component 1").

    Contract for every analyzer:

    * Pure function of its two inputs — no I/O, no AWS calls, no mutation of
      the inputs.
    * Per-resource failures (a malformed CIDR string, an unparseable trust
      policy) are caught internally and returned as :class:`AnalysisWarning`
      entries — they are **never** raised (Requirement 9.2).
    * ``conflict_id`` values are **not** assigned by the analyzer; ID
      assignment stays centralized in ``ConflictDetector`` so it remains
      deterministic and symmetric (Requirement 2.10, 10.6).
    """

    #: Analyzer name, e.g. ``"CIDRAnalyzer"`` — used in :class:`AnalysisWarning`
    #: entries and log records to attribute conflicts and failures.
    name: str

    def analyze(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> tuple[list[ConflictEntry], list[AnalysisWarning]]:
        """Return all conflicts this analyzer detects plus any warnings.

        Args:
            acquired: The acquired account's ``EnvironmentInventory``.
            parent: The parent company's baseline ``EnvironmentInventory``.

        Returns:
            A ``(conflicts, warnings)`` tuple. ``conflicts`` is the list of
            :class:`ConflictEntry` findings; ``warnings`` is the list of
            :class:`AnalysisWarning` entries for any per-resource data that was
            skipped.

        Note:
            Implementations MUST NOT raise for per-resource data problems —
            those become :class:`AnalysisWarning` entries — and MUST NOT call
            any AWS API (Requirement 9.2, 9.4).
        """
        ...


def _make_conflict_id(conflict_type: ConflictType, *key_parts: str) -> str:
    """Build a deterministic, order-independent ``conflict_id`` content hash.

    Per ``design.md`` §"Deterministic ``conflict_id``", a conflict's ID is a
    content hash — **not** a UUID or counter — so that reports are reproducible
    (Requirement 10.6) and symmetric (Requirement 2.10). The ID has the shape::

        conflict_id = f"{conflict_type.value}-{sha1(canonical_key)[:12]}"

    where ``canonical_key`` is built from the conflict's defining attributes
    (``key_parts``) **sorted** before joining. Sorting the parts means swapping
    the two resource sides (acquired ↔ parent) yields the identical key, hence
    the identical ID — which is exactly what makes the conflict *set* symmetric:
    ``analyze(a, b)`` and ``analyze(b, a)`` produce the same ``conflict_id``
    values (Requirement 2.10). Determinism of the same ID for equal inputs
    further guarantees stable, duplicate-collapsible IDs (Requirement 7.11).

    Args:
        conflict_type: The category of conflict; its ``value`` becomes the
            human-readable ID prefix (e.g. ``"CIDR_OVERLAP"``).
        *key_parts: The conflict's defining string attributes (for a CIDR
            overlap, the two CIDR strings; for a naming collision, the colliding
            name and resource class, etc.). These are sorted and joined to form
            the canonical key, so argument order does not affect the result.

    Returns:
        A deterministic ID of the form ``"{conflict_type.value}-{12 hex chars}"``.

    Note:
        ``sha1`` is used purely as a fast, stable content digest for ID
        generation — not for any security purpose.
    """
    canonical_key = "|".join(sorted(key_parts))
    digest = hashlib.sha1(canonical_key.encode("utf-8")).hexdigest()[:12]
    return f"{conflict_type.value}-{digest}"


def _cidrs_overlap(cidr_a: str, cidr_b: str) -> str | None:
    """Return a description of the overlapping range, or ``None`` if disjoint.

    Per ``design.md`` §"Function 5: ``_cidrs_overlap`` (helper)", this is the
    low-level primitive the ``CIDRAnalyzer`` uses to decide whether two IPv4
    networks collide. Both CIDR strings are parsed with
    ``ipaddress.ip_network(cidr, strict=False)`` so that host bits set in the
    input (e.g. ``"10.0.0.5/24"``) are tolerated rather than rejected, and
    overlap is decided by ``ipaddress`` ``.overlaps``.

    Postconditions:

    * Returns a human-readable string describing the overlapping address range
      when the two networks overlap, else ``None``.
    * **Symmetric**: ``_cidrs_overlap(x, y)`` is truthy iff
      ``_cidrs_overlap(y, x)`` is truthy, because ``.overlaps`` is commutative
      (Requirement 2.10).
    * Raises :class:`ValueError` when *either* argument is not a valid IPv4
      network. The caller (``CIDRAnalyzer``) is responsible for catching this
      and converting it into an :class:`AnalysisWarning` (Requirement 2.9) —
      this helper deliberately does **not** swallow the error (Requirement 2.8).

    Args:
        cidr_a: The first CIDR string (possibly malformed).
        cidr_b: The second CIDR string (possibly malformed).

    Returns:
        A string describing the overlapping range (the smaller, more-specific
        of the two networks — i.e. the actual set of addresses they share), or
        ``None`` if the two networks do not overlap.

    Raises:
        ValueError: If either ``cidr_a`` or ``cidr_b`` cannot be parsed as a
            valid IPv4 network.
    """
    net_a = ipaddress.ip_network(cidr_a, strict=False)
    net_b = ipaddress.ip_network(cidr_b, strict=False)

    if not net_a.overlaps(net_b):
        return None

    # When two networks overlap, the shared addresses are exactly the more
    # specific (longer-prefix / smaller) of the two networks, which is fully
    # contained within the broader one. Report that range as the overlap.
    overlap = net_a if net_a.prefixlen >= net_b.prefixlen else net_b
    return str(overlap)


# ---------------------------------------------------------------------------
# Analyzer 1: CIDRAnalyzer (Requirement 2)
# ---------------------------------------------------------------------------


class _LabeledCidr:
    """A single CIDR string labeled with its owning resource and level.

    A lightweight internal carrier (not part of the public contract) used by
    :class:`CIDRAnalyzer` to flatten every VPC primary/additional CIDR and
    every subnet CIDR into one comparable list per side while remembering, for
    each CIDR, whether it came from a VPC (``level == "vpc"``) or a subnet
    (``level == "subnet"``), which resource owns it (``owner_id`` — the VPC ID
    or subnet ID), and the region it lives in.
    """

    __slots__ = ("cidr", "level", "owner_id", "region")

    def __init__(self, cidr: str, level: str, owner_id: str, region: str) -> None:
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
                _LabeledCidr(vpc.cidr_block, "vpc", vpc.vpc_id, vpc.region)
            )
            for extra_cidr in vpc.additional_cidr_blocks:
                labeled.append(
                    _LabeledCidr(extra_cidr, "vpc", vpc.vpc_id, vpc.region)
                )
            for subnet in vpc.subnets:
                labeled.append(
                    _LabeledCidr(
                        subnet.cidr_block, "subnet", subnet.subnet_id, vpc.region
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
        parsed: list[
            tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, _LabeledCidr]
        ] = []
        for item in labeled:
            try:
                net = ipaddress.ip_network(item.cidr, strict=False)
            except ValueError as exc:
                message = (
                    f"malformed {side} {item.level} CIDR "
                    f"{item.cidr!r} on {item.owner_id}: {exc}"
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
        for net_a, item_a in acq_parsed:
            for net_b, item_b in par_parsed:
                if not net_a.overlaps(net_b):
                    continue

                is_vpc_level = item_a.level == "vpc" and item_b.level == "vpc"
                severity = Severity.CRITICAL if is_vpc_level else Severity.HIGH

                # The shared addresses are exactly the more-specific (longer
                # prefix) of the two overlapping networks.
                overlap_net = net_a if net_a.prefixlen >= net_b.prefixlen else net_b
                overlap_range = str(overlap_net)

                # Order-independent ID from the sorted CIDR pair (Req 2.10).
                conflict_id = _make_conflict_id(
                    ConflictType.CIDR_OVERLAP, item_a.cidr, item_b.cidr
                )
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

        return conflicts, warnings


# ---------------------------------------------------------------------------
# Analyzer 2: NamingAnalyzer (Requirement 3)
# ---------------------------------------------------------------------------


# AWS CloudFormation-style resource types the NamingAnalyzer filters on when
# pulling S3 buckets and Lambda functions out of an inventory's ``resources``
# list (Requirements 3.2, 3.3).
_S3_BUCKET_TYPE: str = "AWS::S3::Bucket"
_LAMBDA_FUNCTION_TYPE: str = "AWS::Lambda::Function"


class NamingAnalyzer:
    """Detect naming collisions across IAM roles, S3 buckets, and Lambdas.

    Implements the :class:`ConflictAnalyzer` protocol. Compares names that
    appear in **both** the acquired and parent inventories, per resource class,
    with the per-class case and scope rules required by Requirement 3:

    * **IAM roles** — compares every ``role_name`` in ``iam_roles`` across both
      inventories **case-sensitively** (Requirement 3.1, 3.9). A collision is
      ``HIGH`` because IAM role names are unique within an account and must be
      resolved before account merger (Requirement 3.4, 10.2).
    * **S3 buckets** — compares bucket names (the ``resource_id`` of resources
      whose ``resource_type == "AWS::S3::Bucket"``) **case-insensitively**
      because S3 bucket names are globally unique and case-folded
      (Requirement 3.2, 3.9). A collision is ``CRITICAL`` (Requirement 3.5,
      10.1).
    * **Lambda functions** — compares function names (the ``resource_id`` of
      resources whose ``resource_type == "AWS::Lambda::Function"``)
      **case-sensitively**, and only flags a collision when both sides are in
      the **same region** (Requirement 3.3, 3.6, 3.9). A same-region collision
      is ``MEDIUM`` (Requirement 3.6, 10.3).

    Each emitted :class:`ConflictEntry` carries both sides' ARNs — falling back
    to the resource ID when an ARN is unavailable (Requirement 3.7) — and a
    ``recommended_resolution`` suggesting an ``acquired-<original-name>`` prefix
    convention or namespace strategy (Requirement 3.8).

    A name that appears in only one inventory never produces a collision. The
    analyzer is pure and never calls any AWS API; per-item data problems are
    isolated as :class:`AnalysisWarning` entries rather than raised.
    """

    #: Analyzer name used in :class:`AnalysisWarning` entries and log records.
    name: str = "NamingAnalyzer"

    @staticmethod
    def _iam_role_index(
        inventory: EnvironmentInventory,
    ) -> dict[str, tuple[str, str | None]]:
        """Map each IAM role name to ``(resource_id, arn)`` (case-sensitive).

        Keys are the raw ``role_name`` values so the comparison stays
        case-sensitive (Requirement 3.9). The value carries the role name as
        the resource ID and the role ARN (always present on
        :class:`IamRoleSummary`, but typed optional here to share the
        collision-emit helper with S3 / Lambda).
        """
        index: dict[str, tuple[str, str | None]] = {}
        for role in inventory.iam_roles:
            index[role.role_name] = (role.role_name, role.arn)
        return index

    def _resource_index(
        self,
        inventory: EnvironmentInventory,
        resource_type: str,
        side: str,
        warnings: list[AnalysisWarning],
        *,
        case_insensitive: bool = False,
        by_region: bool = False,
    ) -> dict[str, tuple[str, str | None, str]]:
        """Index resources of one type by collision key → ``(id, arn, region)``.

        Filters ``inventory.resources`` to those whose ``resource_type``
        matches (Requirements 3.2, 3.3) and builds a lookup keyed by:

        * the lower-cased ``resource_id`` when ``case_insensitive`` (S3 —
          Requirement 3.9), else the raw ``resource_id`` (Lambda — case
          sensitive, Requirement 3.9); optionally
        * suffixed with the region when ``by_region`` so Lambda collisions are
          scoped to the same region (Requirement 3.6).

        Per-resource problems are isolated as :class:`AnalysisWarning` entries
        and skipped rather than raised (defensive contract).
        """
        index: dict[str, tuple[str, str | None, str]] = {}
        for resource in inventory.resources:
            try:
                if resource.resource_type != resource_type:
                    continue
                name = resource.resource_id
                key = name.lower() if case_insensitive else name
                if by_region:
                    key = f"{key}@{resource.region}"
                index[key] = (name, resource.arn, resource.region)
            except Exception as exc:  # pragma: no cover - defensive guard
                message = (
                    f"skipping malformed {side} {resource_type} resource: {exc}"
                )
                logger.warning("NamingAnalyzer %s", message)
                warnings.append(
                    AnalysisWarning(
                        analyzer=self.name,
                        message=message,
                        skipped_resource=getattr(resource, "resource_id", None),
                    )
                )
        return index

    @staticmethod
    def _ref(resource_id: str, arn: str | None) -> str:
        """Return the ARN when present, else fall back to the resource ID.

        Implements the ARN-or-resource-ID rule (Requirement 3.7): the
        :class:`ConflictEntry` carries the ARN when one is available and the
        bare resource ID (role name / bucket name / function name) when it is
        not.
        """
        return arn if arn else resource_id

    def _make_entry(
        self,
        *,
        resource_class: str,
        display_name: str,
        severity: Severity,
        acquired_id: str,
        acquired_arn: str | None,
        parent_id: str,
        parent_arn: str | None,
        key_parts: list[str],
        extra_metadata: dict[str, str] | None = None,
    ) -> ConflictEntry:
        """Build a single ``NAMING_COLLISION`` :class:`ConflictEntry`.

        Centralizes ID generation (order-independent via
        :func:`_make_conflict_id`), the prefix-convention resolution string
        (Requirement 3.8), and the ARN-or-ID resource references
        (Requirement 3.7) so the three resource classes stay consistent.
        """
        conflict_id = _make_conflict_id(
            ConflictType.NAMING_COLLISION, *key_parts
        )
        resolution = (
            f"Apply a naming prefix convention before integration: rename the "
            f"acquired {resource_class} to 'acquired-{display_name}' (or adopt "
            f"an equivalent namespace strategy) so the acquired and parent "
            f"resources no longer collide."
        )
        metadata: dict[str, str] = {
            "resource_class": resource_class,
            "colliding_name": display_name,
            "acquired_resource_id": acquired_id,
            "parent_resource_id": parent_id,
            "acquired_arn": acquired_arn or "",
            "parent_arn": parent_arn or "",
        }
        if extra_metadata:
            metadata.update(extra_metadata)
        return ConflictEntry(
            conflict_id=conflict_id,
            conflict_type=ConflictType.NAMING_COLLISION,
            severity=severity,
            title=(
                f"Naming collision ({resource_class}): "
                f"'{display_name}' exists in both accounts"
            ),
            description=(
                f"The {resource_class} name '{display_name}' is present in both "
                f"the acquired and parent accounts. Acquired resource "
                f"{self._ref(acquired_id, acquired_arn)} collides with parent "
                f"resource {self._ref(parent_id, parent_arn)}. The duplicate "
                f"name must be resolved before the accounts are merged."
            ),
            acquired_resource_id=self._ref(acquired_id, acquired_arn),
            parent_resource_id=self._ref(parent_id, parent_arn),
            recommended_resolution=resolution,
            metadata=metadata,
        )

    def analyze(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> tuple[list[ConflictEntry], list[AnalysisWarning]]:
        """Return all NAMING_COLLISION conflicts plus any per-resource warnings.

        See the class docstring and ``design.md`` §"Function 3:
        ``NamingAnalyzer.analyze``" for the full contract. A name present in
        only one inventory never produces a collision; empty inventories yield
        zero conflicts rather than an error.
        """
        conflicts: list[ConflictEntry] = []
        warnings: list[AnalysisWarning] = []
        seen_ids: set[str] = set()

        # --- IAM roles: case-sensitive role_name match → HIGH (Req 3.1/3.4) ---
        acq_roles = self._iam_role_index(acquired)
        par_roles = self._iam_role_index(parent)
        for name in acq_roles.keys() & par_roles.keys():
            acq_id, acq_arn = acq_roles[name]
            par_id, par_arn = par_roles[name]
            entry = self._make_entry(
                resource_class="IAM role",
                display_name=name,
                severity=Severity.HIGH,
                acquired_id=acq_id,
                acquired_arn=acq_arn,
                parent_id=par_id,
                parent_arn=par_arn,
                key_parts=["iam_role", name],
            )
            if entry.conflict_id not in seen_ids:
                seen_ids.add(entry.conflict_id)
                conflicts.append(entry)

        # --- S3 buckets: case-INSENSITIVE name match → CRITICAL (Req 3.2/3.5) -
        acq_buckets = self._resource_index(
            acquired, _S3_BUCKET_TYPE, "acquired", warnings,
            case_insensitive=True,
        )
        par_buckets = self._resource_index(
            parent, _S3_BUCKET_TYPE, "parent", warnings,
            case_insensitive=True,
        )
        for key in acq_buckets.keys() & par_buckets.keys():
            acq_id, acq_arn, _ = acq_buckets[key]
            par_id, par_arn, _ = par_buckets[key]
            entry = self._make_entry(
                resource_class="S3 bucket",
                display_name=acq_id,
                severity=Severity.CRITICAL,
                acquired_id=acq_id,
                acquired_arn=acq_arn,
                parent_id=par_id,
                parent_arn=par_arn,
                # Lower-cased key keeps the ID order- and case-independent so
                # buckets differing only in case collapse to one conflict.
                key_parts=["s3_bucket", key],
            )
            if entry.conflict_id not in seen_ids:
                seen_ids.add(entry.conflict_id)
                conflicts.append(entry)

        # --- Lambda: case-sensitive, SAME-region name match → MEDIUM (3.3/3.6)
        acq_lambdas = self._resource_index(
            acquired, _LAMBDA_FUNCTION_TYPE, "acquired", warnings,
            by_region=True,
        )
        par_lambdas = self._resource_index(
            parent, _LAMBDA_FUNCTION_TYPE, "parent", warnings,
            by_region=True,
        )
        for key in acq_lambdas.keys() & par_lambdas.keys():
            acq_id, acq_arn, acq_region = acq_lambdas[key]
            par_id, par_arn, par_region = par_lambdas[key]
            entry = self._make_entry(
                resource_class="Lambda function",
                display_name=acq_id,
                severity=Severity.MEDIUM,
                acquired_id=acq_id,
                acquired_arn=acq_arn,
                parent_id=par_id,
                parent_arn=par_arn,
                # Region is part of the key so same-name/different-region
                # functions never collide (Req 3.6).
                key_parts=["lambda", key],
                extra_metadata={"region": acq_region},
            )
            if entry.conflict_id not in seen_ids:
                seen_ids.add(entry.conflict_id)
                conflicts.append(entry)

        return conflicts, warnings


# ---------------------------------------------------------------------------
# Analyzer 3: IAMAnalyzer (Requirement 4)
# ---------------------------------------------------------------------------


# Managed-policy names that grant overly broad permissions. The
# ``attached_managed_policies`` field on :class:`IamRoleSummary` carries full
# ARNs (e.g. ``arn:aws:iam::aws:policy/AdministratorAccess``); the comparison is
# made against the final path segment (the policy name) so both AWS-managed and
# customer-managed copies of these names are caught (Requirement 4.3).
_OVERLY_PERMISSIVE_POLICY_NAMES: frozenset[str] = frozenset(
    {"AdministratorAccess", "PowerUserAccess"}
)


class IAMAnalyzer:
    """Detect IAM policy contradictions on acquired-side roles (Requirement 4).

    Implements the :class:`ConflictAnalyzer` protocol. For every role in the
    **acquired** inventory's ``iam_roles`` it inspects the role's trust policy
    (the raw ``AssumeRolePolicyDocument`` preserved on
    :class:`IamRoleSummary.trust_policy`) and its attached managed policies, and
    emits a ``IAM_CONTRADICTION`` :class:`ConflictEntry` for each of:

    * **Wildcard principal** — a trust-policy ``Allow`` statement whose
      ``Principal`` is ``"*"`` or ``{"AWS": "*"}`` (any principal may assume the
      role) → ``CRITICAL`` (Requirement 4.5, 10.1).
    * **External-account trust** — a trust-policy ``Allow`` statement that
      grants trust to an AWS account ID **outside** the set
      ``{acquired.account_id, parent.account_id}`` → ``HIGH`` (Requirement 4.1,
      4.2, 10.2). One entry per distinct external account.
    * **Overly permissive policy** — an attached managed policy named
      ``AdministratorAccess`` / ``PowerUserAccess``, or a policy-document
      statement granting ``"Effect": "Allow"`` on ``"Action": "*"`` and
      ``"Resource": "*"`` → ``HIGH`` (Requirement 4.3, 4.4, 10.2).

    Each entry includes the role name, the role ARN, and the specific offending
    clause in its ``description`` and ``metadata`` (Requirement 4.6), and a
    ``recommended_resolution`` scoped to the contradiction type (e.g.
    least-privilege scope-down for permissive policies).

    **Acquired-only**: only acquired-side roles produce entries — the parent
    baseline supplies the trusted-account allowlist
    (``{acquired, parent}`` account IDs) and never generates findings of its own
    (per ``design.md`` §"Function 4: ``IAMAnalyzer.analyze``"). Consequently
    ``parent_resource_id`` is always ``""`` on these entries.

    **Defensive** (Requirement 4.7): a role whose trust policy cannot be parsed
    (a malformed JSON string, or a structurally invalid document) is skipped
    with an :class:`AnalysisWarning`; the analyzer never raises for per-role
    data problems and continues with the remaining roles. The analyzer is pure
    and never calls any AWS API.

    .. note::
       Module 1's :class:`IamRoleSummary` captures inline policies by **name
       only** (``inline_policy_names``), not by document, so the
       ``Allow Action:* Resource:*`` statement scan (Requirement 4.3) is applied
       to the policy document that *is* available on the role — the trust
       policy. Attached **managed** policies are matched by name. This keeps the
       check faithful to the data the schema actually carries.
    """

    #: Analyzer name used in :class:`AnalysisWarning` entries and log records.
    name: str = "IAMAnalyzer"

    # -- parsing helpers ----------------------------------------------------

    @staticmethod
    def _coerce_policy_doc(raw: object) -> dict[str, Any]:
        """Coerce a trust/policy document into a ``dict``.

        ``IamRoleSummary.trust_policy`` is typed as a ``dict`` (the raw
        ``AssumeRolePolicyDocument``), but this helper is defensive about the
        shape it actually receives so Requirement 4.7 is honored end-to-end:

        * a ``dict`` is returned as-is;
        * a ``str`` is parsed as JSON (IAM sometimes URL-decodes the document
          into a JSON string) — a malformed string raises
          :class:`json.JSONDecodeError` (a subclass of :class:`ValueError`);
        * any other type raises :class:`ValueError`.

        The caller converts any raised error into an :class:`AnalysisWarning`
        and skips the role.
        """
        import json

        if isinstance(raw, dict):
            return raw
        if isinstance(raw, str):
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError(
                    f"trust policy JSON is not an object: {type(parsed).__name__}"
                )
            return parsed
        raise ValueError(
            f"unsupported trust policy type: {type(raw).__name__}"
        )

    @staticmethod
    def _as_list(value: object) -> list[Any]:
        """Normalize a scalar-or-list policy field into a list.

        IAM policy elements (``Statement``, ``Action``, ``Resource``) may each
        be a single value or a list. ``None`` collapses to the empty list.
        """
        if value is None:
            return []
        if isinstance(value, list):
            return value
        return [value]

    @classmethod
    def _statements(cls, policy_doc: dict[str, Any]) -> list[dict[str, Any]]:
        """Return the policy document's ``Statement`` entries as dicts.

        Tolerates a single-statement document (``Statement`` is a dict) and a
        multi-statement document (``Statement`` is a list); non-dict members are
        ignored so a malformed individual statement cannot abort the scan.
        """
        statements: list[dict[str, Any]] = []
        for stmt in cls._as_list(policy_doc.get("Statement")):
            if isinstance(stmt, dict):
                statements.append(stmt)
        return statements

    @staticmethod
    def _account_id_from_principal_value(value: str) -> str | None:
        """Extract a 12-digit account ID from one AWS principal string.

        Handles the two AWS-principal forms that name an account:

        * a bare account ID (``"123456789012"``);
        * an ARN whose 5th colon-delimited field is the account
          (``"arn:aws:iam::123456789012:root"`` →  ``"123456789012"``).

        Returns ``None`` for anything else (e.g. a service principal, a
        federated principal, or an ARN without an account field).
        """
        if not isinstance(value, str):
            return None
        stripped = value.strip()
        if stripped.isdigit() and len(stripped) == 12:
            return stripped
        if stripped.startswith("arn:"):
            parts = stripped.split(":")
            if len(parts) >= 5 and parts[4].isdigit() and len(parts[4]) == 12:
                return parts[4]
        return None

    @classmethod
    def _classify_principal(
        cls, principal: object
    ) -> tuple[bool, set[str]]:
        """Inspect a statement ``Principal`` for wildcards and account IDs.

        Returns ``(has_wildcard, account_ids)`` where:

        * ``has_wildcard`` is ``True`` when the principal is ``"*"`` or an
          ``{"AWS": "*"}`` / ``{"AWS": ["*", ...]}`` form (any principal may
          assume the role — Requirement 4.5);
        * ``account_ids`` is the set of distinct 12-digit AWS account IDs named
          by the principal's ``AWS`` entries (Requirement 4.1).

        Only the ``AWS`` principal type contributes account IDs; ``Service`` and
        ``Federated`` principals are not account-scoped and are ignored for the
        external-account check.
        """
        has_wildcard = False
        account_ids: set[str] = set()

        # Principal: "*"  (bare wildcard string)
        if principal == "*":
            return True, account_ids

        if isinstance(principal, dict):
            aws_entries = cls._as_list(principal.get("AWS"))
            for entry in aws_entries:
                if entry == "*":
                    has_wildcard = True
                    continue
                acct = cls._account_id_from_principal_value(entry)
                if acct is not None:
                    account_ids.add(acct)

        return has_wildcard, account_ids

    @classmethod
    def _statement_is_allow_all(cls, stmt: dict[str, Any]) -> bool:
        """Return ``True`` for an ``Allow`` on ``Action:* Resource:*`` (Req 4.3).

        A statement is "allow-all" when its ``Effect`` is ``Allow`` and the
        wildcard ``"*"`` appears in both its ``Action`` and its ``Resource``
        (each of which may be a scalar or a list).
        """
        if stmt.get("Effect") != "Allow":
            return False
        actions = cls._as_list(stmt.get("Action"))
        resources = cls._as_list(stmt.get("Resource"))
        return "*" in actions and "*" in resources

    @staticmethod
    def _policy_name_from_arn(arn: str) -> str:
        """Return the policy name (final path segment) of a managed-policy ARN.

        ``arn:aws:iam::aws:policy/AdministratorAccess`` → ``AdministratorAccess``;
        ``arn:aws:iam::aws:policy/job-function/Billing`` → ``Billing``. A bare
        name (no ``/``) is returned unchanged.
        """
        return arn.rsplit("/", 1)[-1] if isinstance(arn, str) else str(arn)

    # -- main entry point ---------------------------------------------------

    def analyze(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> tuple[list[ConflictEntry], list[AnalysisWarning]]:
        """Return all IAM_CONTRADICTION conflicts plus any per-role warnings.

        See the class docstring and ``design.md`` §"Function 4:
        ``IAMAnalyzer.analyze``" for the full contract. Only acquired-side roles
        produce entries; a role with an unparseable trust policy is skipped with
        an :class:`AnalysisWarning` and the remaining roles are still analyzed
        (Requirement 4.7).
        """
        conflicts: list[ConflictEntry] = []
        warnings: list[AnalysisWarning] = []
        seen_ids: set[str] = set()

        # The allowlist of "internal" accounts is the acquired + parent account
        # IDs; trust to anything outside this set is external (Req 4.1, 4.2).
        allowed_accounts = {acquired.account_id, parent.account_id}

        def _add(entry: ConflictEntry) -> None:
            if entry.conflict_id not in seen_ids:
                seen_ids.add(entry.conflict_id)
                conflicts.append(entry)

        for role in acquired.iam_roles:
            role_name = role.role_name
            role_arn = role.arn
            try:
                # --- Trust policy: parse defensively (Req 4.7) -------------
                trust_doc = self._coerce_policy_doc(role.trust_policy)
                statements = self._statements(trust_doc)

                role_has_wildcard = False
                external_accounts: set[str] = set()
                trust_allow_all = False

                for stmt in statements:
                    # Only ``Allow`` statements can grant trust; a ``Deny`` with
                    # a wildcard principal is not a contradiction.
                    if stmt.get("Effect") != "Allow":
                        continue
                    has_wildcard, account_ids = self._classify_principal(
                        stmt.get("Principal")
                    )
                    role_has_wildcard = role_has_wildcard or has_wildcard
                    external_accounts |= {
                        acct
                        for acct in account_ids
                        if acct not in allowed_accounts
                    }
                    if self._statement_is_allow_all(stmt):
                        trust_allow_all = True

                # --- Wildcard principal → CRITICAL (Req 4.5, 10.1) ---------
                if role_has_wildcard:
                    _add(
                        ConflictEntry(
                            conflict_id=_make_conflict_id(
                                ConflictType.IAM_CONTRADICTION,
                                "wildcard_principal",
                                role_arn,
                            ),
                            conflict_type=ConflictType.IAM_CONTRADICTION,
                            severity=Severity.CRITICAL,
                            title=(
                                f"Wildcard trust principal on IAM role "
                                f"'{role_name}'"
                            ),
                            description=(
                                f"Acquired IAM role '{role_name}' ({role_arn}) "
                                f"has a trust policy statement that allows "
                                f"`\"Principal\": \"*\"` — any AWS principal may "
                                f"assume this role. This is a critical "
                                f"contradiction that must be remediated before "
                                f"any cross-account trust is granted during "
                                f"integration."
                            ),
                            acquired_resource_id=role_arn,
                            parent_resource_id="",
                            recommended_resolution=(
                                "Replace the wildcard principal with the "
                                "specific AWS account(s), role(s), or service "
                                "principal(s) that legitimately need to assume "
                                f"role '{role_name}', and add a condition (e.g. "
                                "an ExternalId or aws:PrincipalOrgID) to scope "
                                "trust tightly before integration."
                            ),
                            metadata={
                                "role_name": role_name,
                                "role_arn": role_arn,
                                "offending_clause": (
                                    'trust policy Allow with "Principal": "*"'
                                ),
                                "contradiction": "wildcard_principal",
                            },
                        )
                    )

                # --- External-account trust → HIGH (Req 4.1, 4.2, 10.2) ----
                for account_id in sorted(external_accounts):
                    _add(
                        ConflictEntry(
                            conflict_id=_make_conflict_id(
                                ConflictType.IAM_CONTRADICTION,
                                "external_trust",
                                role_arn,
                                account_id,
                            ),
                            conflict_type=ConflictType.IAM_CONTRADICTION,
                            severity=Severity.HIGH,
                            title=(
                                f"External-account trust on IAM role "
                                f"'{role_name}' (account {account_id})"
                            ),
                            description=(
                                f"Acquired IAM role '{role_name}' ({role_arn}) "
                                f"trusts AWS account {account_id}, which is "
                                f"outside both the acquired "
                                f"({acquired.account_id}) and parent "
                                f"({parent.account_id}) accounts. This "
                                f"pre-existing third-party trust relationship "
                                f"should be reviewed and re-authorized (or "
                                f"removed) before the accounts are integrated."
                            ),
                            acquired_resource_id=role_arn,
                            parent_resource_id="",
                            recommended_resolution=(
                                f"Confirm whether external account "
                                f"{account_id} still requires access. If so, "
                                f"re-document and constrain the trust (add an "
                                f"ExternalId / condition keys); otherwise remove "
                                f"the external principal from role "
                                f"'{role_name}' before integration."
                            ),
                            metadata={
                                "role_name": role_name,
                                "role_arn": role_arn,
                                "external_account_id": account_id,
                                "offending_clause": (
                                    f"trust policy Allow to AWS account "
                                    f"{account_id}"
                                ),
                                "contradiction": "external_account_trust",
                            },
                        )
                    )

                # --- Overly permissive policies → HIGH (Req 4.3, 4.4, 10.2)
                # (a) Attached managed policies named Admin / PowerUser.
                for policy_arn in role.attached_managed_policies:
                    policy_name = self._policy_name_from_arn(policy_arn)
                    if policy_name not in _OVERLY_PERMISSIVE_POLICY_NAMES:
                        continue
                    _add(
                        ConflictEntry(
                            conflict_id=_make_conflict_id(
                                ConflictType.IAM_CONTRADICTION,
                                "permissive_managed",
                                role_arn,
                                policy_name,
                            ),
                            conflict_type=ConflictType.IAM_CONTRADICTION,
                            severity=Severity.HIGH,
                            title=(
                                f"Overly permissive policy '{policy_name}' on "
                                f"IAM role '{role_name}'"
                            ),
                            description=(
                                f"Acquired IAM role '{role_name}' ({role_arn}) "
                                f"has the overly permissive managed policy "
                                f"'{policy_name}' attached ({policy_arn}). "
                                f"Broad administrative grants contradict "
                                f"least-privilege standards and should be "
                                f"scoped down before integration."
                            ),
                            acquired_resource_id=role_arn,
                            parent_resource_id="",
                            recommended_resolution=(
                                f"Scope role '{role_name}' down to "
                                f"least-privilege: replace '{policy_name}' with "
                                f"a policy granting only the specific actions "
                                f"and resources the role actually needs."
                            ),
                            metadata={
                                "role_name": role_name,
                                "role_arn": role_arn,
                                "policy_arn": policy_arn,
                                "policy_name": policy_name,
                                "offending_clause": (
                                    f"attached managed policy {policy_name}"
                                ),
                                "contradiction": "overly_permissive_policy",
                            },
                        )
                    )

                # (b) A policy-document statement granting Allow Action:*
                #     Resource:* (applied to the available trust document; see
                #     the class note on inline-policy data availability).
                if trust_allow_all:
                    _add(
                        ConflictEntry(
                            conflict_id=_make_conflict_id(
                                ConflictType.IAM_CONTRADICTION,
                                "permissive_allow_all",
                                role_arn,
                            ),
                            conflict_type=ConflictType.IAM_CONTRADICTION,
                            severity=Severity.HIGH,
                            title=(
                                f"Allow-all policy statement on IAM role "
                                f"'{role_name}'"
                            ),
                            description=(
                                f"Acquired IAM role '{role_name}' ({role_arn}) "
                                f"has a policy statement granting "
                                f"`\"Effect\": \"Allow\"` on `\"Action\": \"*\"` "
                                f"and `\"Resource\": \"*\"`. This unrestricted "
                                f"grant contradicts least-privilege standards "
                                f"and should be scoped down before integration."
                            ),
                            acquired_resource_id=role_arn,
                            parent_resource_id="",
                            recommended_resolution=(
                                f"Scope role '{role_name}' down to "
                                f"least-privilege: replace the wildcard "
                                f"Action:* / Resource:* statement with explicit "
                                f"actions and resource ARNs the role requires."
                            ),
                            metadata={
                                "role_name": role_name,
                                "role_arn": role_arn,
                                "offending_clause": (
                                    'Allow on "Action": "*", "Resource": "*"'
                                ),
                                "contradiction": "overly_permissive_policy",
                            },
                        )
                    )

            except Exception as exc:
                # Req 4.7 — an unparseable trust policy (or otherwise malformed
                # role data) is skipped with a warning; never raised.
                message = (
                    f"skipping acquired IAM role {role_name!r} ({role_arn}): "
                    f"trust policy / role data could not be parsed: {exc}"
                )
                logger.warning("IAMAnalyzer %s", message)
                warnings.append(
                    AnalysisWarning(
                        analyzer=self.name,
                        message=message,
                        skipped_resource=role_arn or role_name,
                    )
                )
                continue

        return conflicts, warnings


# ---------------------------------------------------------------------------
# Analyzer 4: SecurityGroupAnalyzer (Requirement 5)
# ---------------------------------------------------------------------------


# CloudFormation-style resource type the SecurityGroupAnalyzer filters on when
# pulling security groups out of an inventory's ``resources`` list (Req 5.6).
_SECURITY_GROUP_TYPE: str = "AWS::EC2::SecurityGroup"

# The "open to the world" IPv4 source CIDR. An ingress rule allowing this
# source exposes the rule's ports to all inbound traffic (Req 5.2, 5.3).
_OPEN_IPV4: str = "0.0.0.0/0"

# Ports whose exposure to ``0.0.0.0/0`` is treated as CRITICAL rather than HIGH
# (Req 5.3). These front remote-administration and database engines:
#   22    SSH                3389  RDP
#   3306  MySQL/Aurora       5432  PostgreSQL
#   1433  MS SQL Server      27017 MongoDB
#   6379  Redis
_SENSITIVE_PORTS: frozenset[int] = frozenset(
    {22, 3389, 3306, 5432, 1433, 27017, 6379}
)


class SecurityGroupAnalyzer:
    """Detect security group ingress conflicts (Requirement 5).

    Security groups are extracted from each inventory's ``resources`` list by
    filtering for ``resource_type == "AWS::EC2::SecurityGroup"`` (Req 5.6). The
    raw EC2 ``describe_security_groups`` payload is stored on
    :attr:`ResourceEntry.properties` by Module 1's ``SecurityGroupCollector``
    (minus the promoted ``GroupId`` and the flattened ``Tags`` list), so ingress
    rules are read from ``properties["IpPermissions"]`` — the native EC2
    ``IpPermissions`` shape — and the owning VPC from ``properties["VpcId"]``.

    Each ``IpPermissions`` entry has the shape::

        {
            "IpProtocol": "tcp",            # "tcp" | "udp" | "icmp" | "-1" (all)
            "FromPort": 22,                 # absent when IpProtocol == "-1"
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "..."}],
            ...
        }

    The analyzer produces ``SECURITY_GROUP_OVERLAP`` conflicts for:

    * **Open-to-the-world ingress** (Req 5.2, 5.3): any acquired ingress rule
      whose ``IpRanges`` allow ``0.0.0.0/0``. Severity is ``CRITICAL`` when the
      rule's port range covers any sensitive port (22, 3389, 3306, 5432, 1433,
      27017, 6379) — including the "all traffic" protocol ``-1`` which covers
      every port — and ``HIGH`` otherwise (Req 10.1, 10.2).
    * **Asymmetric cross-VPC exposure** (Req 5.1): an acquired ingress rule
      whose (non-world) source CIDR overlaps a parent VPC CIDR block, where no
      parent security group has a matching ingress allowance covering the
      acquired CIDR. Peering the two VPCs would silently grant the acquired
      side inbound access the parent never reciprocally permits.

    Each entry records the security group IDs, the offending rule's protocol /
    port range / source CIDR, and the affected VPC IDs in ``metadata`` (Req
    5.4) plus a restrict-the-source resolution (Req 5.5).

    The analyzer is **defensive** (Req 9.2): a malformed security group or rule
    is skipped with an :class:`AnalysisWarning` rather than raising, and it
    **never calls any AWS API** (Req 9.4).
    """

    #: Analyzer name used in :class:`AnalysisWarning` entries and log records.
    name: str = "SecurityGroupAnalyzer"

    # -- extraction helpers -------------------------------------------------

    @staticmethod
    def _security_groups(
        inventory: EnvironmentInventory,
    ) -> list[ResourceEntry]:
        """Return every ``AWS::EC2::SecurityGroup`` resource in ``inventory``.

        Filters ``inventory.resources`` by ``resource_type`` (Req 5.6). All
        other resource types are ignored.
        """
        return [
            resource
            for resource in inventory.resources
            if resource.resource_type == _SECURITY_GROUP_TYPE
        ]

    def _ingress_rules(
        self,
        sg: ResourceEntry,
        warnings: list[AnalysisWarning] | None = None,
    ) -> list[dict[str, Any]]:
        """Return the ``IpPermissions`` (ingress) rule list for ``sg``.

        Reads the native EC2 ``IpPermissions`` shape from
        ``sg.properties["IpPermissions"]`` (Req 5.6). An **absent** key yields
        an empty list silently — a security group with no ingress rules is
        normal, not an error. A key that is **present but malformed** (not a
        list, or containing non-dict rule items) is genuinely bad data: the
        offending value is skipped and an :class:`AnalysisWarning` is appended
        when ``warnings`` is provided (Req 9.2), never raised.
        """
        if "IpPermissions" not in sg.properties:
            return []
        rules = sg.properties.get("IpPermissions")
        if not isinstance(rules, list):
            if warnings is not None:
                message = (
                    f"security group {sg.resource_id!r} has a non-list "
                    f"'IpPermissions' value; treating ingress as absent"
                )
                logger.warning("SecurityGroupAnalyzer %s", message)
                warnings.append(
                    AnalysisWarning(
                        analyzer=self.name,
                        message=message,
                        skipped_resource=sg.resource_id,
                    )
                )
            return []
        valid: list[dict[str, Any]] = []
        for rule in rules:
            if isinstance(rule, dict):
                valid.append(rule)
            elif warnings is not None:
                message = (
                    f"security group {sg.resource_id!r} has a non-dict ingress "
                    f"rule item; skipping it"
                )
                logger.warning("SecurityGroupAnalyzer %s", message)
                warnings.append(
                    AnalysisWarning(
                        analyzer=self.name,
                        message=message,
                        skipped_resource=sg.resource_id,
                    )
                )
        return valid

    @staticmethod
    def _rule_cidrs(rule: dict[str, Any]) -> list[str]:
        """Return the IPv4 source CIDRs (``IpRanges[*].CidrIp``) of ``rule``.

        Malformed ``IpRanges`` entries (non-dict items, missing ``CidrIp``,
        non-string CIDRs) are skipped so a single bad range never aborts the
        rule (Req 9.2).
        """
        ip_ranges = rule.get("IpRanges")
        if not isinstance(ip_ranges, list):
            return []
        cidrs: list[str] = []
        for entry in ip_ranges:
            if not isinstance(entry, dict):
                continue
            cidr = entry.get("CidrIp")
            if isinstance(cidr, str) and cidr != "":
                cidrs.append(cidr)
        return cidrs

    @staticmethod
    def _port_range(rule: dict[str, Any]) -> tuple[int | None, int | None, str]:
        """Return ``(from_port, to_port, protocol)`` for ``rule``.

        ``IpProtocol`` ``"-1"`` denotes "all protocols / all ports" and, per the
        EC2 API, omits ``FromPort`` / ``ToPort`` — represented here as
        ``(None, None, "-1")``. ``FromPort`` / ``ToPort`` are coerced to ``int``
        when present and integral, else left as ``None``.
        """
        protocol = rule.get("IpProtocol")
        protocol_str = protocol if isinstance(protocol, str) else str(protocol)

        def _coerce(value: Any) -> int | None:
            if isinstance(value, bool):  # guard: bool is an int subclass
                return None
            if isinstance(value, int):
                return value
            return None

        return _coerce(rule.get("FromPort")), _coerce(rule.get("ToPort")), protocol_str

    @classmethod
    def _covers_sensitive_port(
        cls, from_port: int | None, to_port: int | None, protocol: str
    ) -> bool:
        """Return True when the rule's port range exposes a sensitive port.

        The "all traffic" protocol ``"-1"`` covers every port (and therefore
        every sensitive port). A rule with no explicit port bounds is treated
        conservatively as covering all ports. Otherwise the ``[from_port,
        to_port]`` inclusive range is tested against the sensitive-port set
        (Req 5.3).
        """
        if protocol == "-1":
            return True
        if from_port is None or to_port is None:
            # No explicit bounds — conservatively treat as all ports so an
            # under-specified open rule is not mis-classified as low risk.
            return True
        low, high = (from_port, to_port) if from_port <= to_port else (to_port, from_port)
        return any(low <= port <= high for port in _SENSITIVE_PORTS)

    @staticmethod
    def _port_label(
        from_port: int | None, to_port: int | None, protocol: str
    ) -> str:
        """Render a human-readable port-range label for titles / descriptions."""
        if protocol == "-1":
            return "all ports (all protocols)"
        proto = protocol if protocol else "tcp"
        if from_port is None and to_port is None:
            return f"all {proto} ports"
        if from_port == to_port:
            return f"{proto}/{from_port}"
        return f"{proto}/{from_port}-{to_port}"

    @staticmethod
    def _sg_id(sg: ResourceEntry) -> str:
        """Return the security group ID (the promoted ``GroupId``)."""
        return sg.resource_id

    @staticmethod
    def _sg_vpc_id(sg: ResourceEntry) -> str:
        """Return the owning VPC ID from ``properties``; ``''`` when absent."""
        vpc_id = sg.properties.get("VpcId")
        return vpc_id if isinstance(vpc_id, str) else ""

    # -- relational (Req 5.1) helpers --------------------------------------

    def _parent_vpc_networks(
        self,
        parent: EnvironmentInventory,
        warnings: list[AnalysisWarning],
    ) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]]:
        """Return parsed parent VPC CIDRs as ``(network, vpc_id)`` tuples.

        Both the primary ``cidr_block`` and every ``additional_cidr_blocks``
        entry are included. Malformed CIDRs are skipped with an
        :class:`AnalysisWarning` (Req 9.2).
        """
        networks: list[
            tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]
        ] = []
        for vpc in parent.vpcs:
            for cidr in [vpc.cidr_block, *vpc.additional_cidr_blocks]:
                try:
                    networks.append(
                        (ipaddress.ip_network(cidr, strict=False), vpc.vpc_id)
                    )
                except ValueError as exc:
                    message = (
                        f"malformed parent VPC CIDR {cidr!r} on {vpc.vpc_id}: "
                        f"{exc}"
                    )
                    logger.warning("SecurityGroupAnalyzer skipping %s", message)
                    warnings.append(
                        AnalysisWarning(
                            analyzer=self.name,
                            message=message,
                            skipped_resource=vpc.vpc_id,
                        )
                    )
        return networks

    def _parent_ingress_networks(
        self,
        parent: EnvironmentInventory,
        warnings: list[AnalysisWarning],
    ) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """Return every parsed source CIDR allowed by any parent SG ingress.

        Used to decide whether the parent already has a "matching ingress
        allowance" for an acquired source CIDR (Req 5.1). Malformed CIDRs are
        skipped silently here (they are not attributable to an acquired
        resource); the acquired-side scan still surfaces its own warnings.
        """
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for sg in self._security_groups(parent):
            for rule in self._ingress_rules(sg):
                for cidr in self._rule_cidrs(rule):
                    try:
                        networks.append(ipaddress.ip_network(cidr, strict=False))
                    except ValueError:
                        continue
        return networks

    # -- main entry point ---------------------------------------------------

    def analyze(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> tuple[list[ConflictEntry], list[AnalysisWarning]]:
        """Return all SECURITY_GROUP_OVERLAP conflicts plus per-rule warnings.

        See the class docstring and ``design.md`` §"Component 6:
        ``SecurityGroupAnalyzer``" for the full contract. A malformed security
        group or rule is skipped with an :class:`AnalysisWarning` and never
        raised (Req 9.2); no AWS API is called (Req 9.4).
        """
        conflicts: list[ConflictEntry] = []
        warnings: list[AnalysisWarning] = []
        seen_ids: set[str] = set()

        def _add(entry: ConflictEntry) -> None:
            if entry.conflict_id not in seen_ids:
                seen_ids.add(entry.conflict_id)
                conflicts.append(entry)

        # Pre-compute parent context for the relational rule (Req 5.1). Built
        # once so the per-rule scan stays linear in acquired rules.
        parent_vpc_nets = self._parent_vpc_networks(parent, warnings)
        parent_ingress_nets = self._parent_ingress_networks(parent, warnings)

        for sg in self._security_groups(acquired):
            sg_id = self._sg_id(sg)
            vpc_id = self._sg_vpc_id(sg)
            try:
                rules = self._ingress_rules(sg, warnings)
            except Exception as exc:  # pragma: no cover - defensive guard
                message = (
                    f"skipping acquired security group {sg_id!r}: ingress "
                    f"rules could not be read: {exc}"
                )
                logger.warning("SecurityGroupAnalyzer %s", message)
                warnings.append(
                    AnalysisWarning(
                        analyzer=self.name,
                        message=message,
                        skipped_resource=sg_id,
                    )
                )
                continue

            for rule in rules:
                try:
                    from_port, to_port, protocol = self._port_range(rule)
                    port_label = self._port_label(from_port, to_port, protocol)
                    cidrs = self._rule_cidrs(rule)

                    for cidr in cidrs:
                        if cidr == _OPEN_IPV4:
                            # Req 5.2 / 5.3 — open-to-the-world ingress.
                            self._emit_open_world(
                                _add,
                                sg_id=sg_id,
                                vpc_id=vpc_id,
                                from_port=from_port,
                                to_port=to_port,
                                protocol=protocol,
                                port_label=port_label,
                            )
                            continue

                        # Req 5.1 — asymmetric cross-VPC exposure. Skip the
                        # world CIDR (already handled above) and only flag when
                        # the acquired source overlaps a parent VPC CIDR with no
                        # matching parent ingress allowance.
                        self._maybe_emit_cross_vpc(
                            _add,
                            sg_id=sg_id,
                            vpc_id=vpc_id,
                            cidr=cidr,
                            from_port=from_port,
                            to_port=to_port,
                            protocol=protocol,
                            port_label=port_label,
                            parent_vpc_nets=parent_vpc_nets,
                            parent_ingress_nets=parent_ingress_nets,
                            warnings=warnings,
                        )
                except Exception as exc:
                    # Req 9.2 — a malformed rule is skipped with a warning.
                    message = (
                        f"skipping malformed ingress rule on acquired security "
                        f"group {sg_id!r}: {exc}"
                    )
                    logger.warning("SecurityGroupAnalyzer %s", message)
                    warnings.append(
                        AnalysisWarning(
                            analyzer=self.name,
                            message=message,
                            skipped_resource=sg_id,
                        )
                    )
                    continue

        return conflicts, warnings

    # -- conflict builders --------------------------------------------------

    def _emit_open_world(
        self,
        _add: Callable[[ConflictEntry], None],
        *,
        sg_id: str,
        vpc_id: str,
        from_port: int | None,
        to_port: int | None,
        protocol: str,
        port_label: str,
    ) -> None:
        """Build the open-to-``0.0.0.0/0`` conflict (Req 5.2, 5.3, 10.1, 10.2)."""
        sensitive = self._covers_sensitive_port(from_port, to_port, protocol)
        severity = Severity.CRITICAL if sensitive else Severity.HIGH

        conflict_id = _make_conflict_id(
            ConflictType.SECURITY_GROUP_OVERLAP,
            sg_id,
            "open_world",
            protocol,
            str(from_port),
            str(to_port),
            _OPEN_IPV4,
        )

        sensitive_note = (
            " The exposed range includes a sensitive administration/database "
            "port (one of 22, 3389, 3306, 5432, 1433, 27017, 6379), so peering "
            "would expose critical services to the entire internet."
            if sensitive
            else " Peering would expose the parent network to unrestricted "
            "inbound access on these ports."
        )

        _add(
            ConflictEntry(
                conflict_id=conflict_id,
                conflict_type=ConflictType.SECURITY_GROUP_OVERLAP,
                severity=severity,
                title=(
                    f"Security group {sg_id} allows {port_label} from "
                    f"{_OPEN_IPV4}"
                ),
                description=(
                    f"Acquired security group {sg_id}"
                    + (f" (VPC {vpc_id})" if vpc_id else "")
                    + f" has an ingress rule allowing {port_label} from "
                    f"{_OPEN_IPV4} (all IPv4 traffic)." + sensitive_note
                ),
                acquired_resource_id=sg_id,
                parent_resource_id="",
                recommended_resolution=(
                    f"Restrict the source CIDR on security group {sg_id} from "
                    f"{_OPEN_IPV4} to the specific required ranges (e.g. the "
                    f"parent VPC or trusted office CIDRs) before peering, and "
                    f"narrow the port range to only the ports the workload "
                    f"requires."
                ),
                metadata={
                    "security_group_id": sg_id,
                    "vpc_id": vpc_id,
                    "protocol": protocol,
                    "from_port": from_port,
                    "to_port": to_port,
                    "source_cidr": _OPEN_IPV4,
                    "sensitive_port": sensitive,
                    "rule": "open_to_world",
                },
            )
        )

    def _maybe_emit_cross_vpc(
        self,
        _add: Callable[[ConflictEntry], None],
        *,
        sg_id: str,
        vpc_id: str,
        cidr: str,
        from_port: int | None,
        to_port: int | None,
        protocol: str,
        port_label: str,
        parent_vpc_nets: list[
            tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]
        ],
        parent_ingress_nets: list[
            ipaddress.IPv4Network | ipaddress.IPv6Network
        ],
        warnings: list[AnalysisWarning],
    ) -> None:
        """Flag acquired ingress overlapping a parent VPC CIDR (Req 5.1).

        The conflict is raised only when the acquired source CIDR overlaps at
        least one parent VPC CIDR **and** no parent security group has an
        ingress allowance whose source CIDR overlaps the acquired CIDR (no
        matching parent allowance). Severity is ``HIGH``: the asymmetry would
        grant the acquired side inbound access the parent never reciprocally
        permits once the VPCs are peered (Req 10.2).
        """
        try:
            source_net = ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            message = (
                f"malformed source CIDR {cidr!r} on acquired security group "
                f"{sg_id!r}: {exc}"
            )
            logger.warning("SecurityGroupAnalyzer skipping %s", message)
            warnings.append(
                AnalysisWarning(
                    analyzer=self.name,
                    message=message,
                    skipped_resource=sg_id,
                )
            )
            return

        overlapping_vpc_id: str | None = None
        overlapping_vpc_cidr: str | None = None
        for net, parent_vpc_id in parent_vpc_nets:
            if source_net.overlaps(net):
                overlapping_vpc_id = parent_vpc_id
                overlapping_vpc_cidr = str(net)
                break
        if overlapping_vpc_id is None:
            return  # source does not reach any parent VPC — nothing to flag

        # A "matching parent allowance" is any parent SG ingress whose source
        # CIDR overlaps the acquired CIDR. If one exists, the access is mutual
        # and not a conflict.
        if any(source_net.overlaps(net) for net in parent_ingress_nets):
            return

        conflict_id = _make_conflict_id(
            ConflictType.SECURITY_GROUP_OVERLAP,
            sg_id,
            "cross_vpc",
            overlapping_vpc_id,
            protocol,
            str(from_port),
            str(to_port),
            cidr,
        )

        _add(
            ConflictEntry(
                conflict_id=conflict_id,
                conflict_type=ConflictType.SECURITY_GROUP_OVERLAP,
                severity=Severity.HIGH,
                title=(
                    f"Security group {sg_id} ingress {port_label} from {cidr} "
                    f"overlaps parent VPC {overlapping_vpc_id}"
                ),
                description=(
                    f"Acquired security group {sg_id}"
                    + (f" (VPC {vpc_id})" if vpc_id else "")
                    + f" allows {port_label} ingress from {cidr}, which "
                    f"overlaps parent VPC {overlapping_vpc_id} CIDR "
                    f"{overlapping_vpc_cidr}. No parent security group has a "
                    f"matching ingress allowance for this range, so peering the "
                    f"VPCs would grant the acquired side inbound access the "
                    f"parent does not reciprocally permit."
                ),
                acquired_resource_id=sg_id,
                parent_resource_id=overlapping_vpc_id,
                recommended_resolution=(
                    f"Restrict the source CIDR on security group {sg_id} to the "
                    f"specific required ranges before peering, or add a matching "
                    f"scoped ingress allowance on the parent side, so cross-VPC "
                    f"access is explicit and symmetric rather than implicit."
                ),
                metadata={
                    "security_group_id": sg_id,
                    "vpc_id": vpc_id,
                    "protocol": protocol,
                    "from_port": from_port,
                    "to_port": to_port,
                    "source_cidr": cidr,
                    "parent_vpc_id": overlapping_vpc_id,
                    "parent_vpc_cidr": overlapping_vpc_cidr,
                    "rule": "cross_vpc_overlap_no_allowance",
                },
            )
        )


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
                message = (
                    f"skipping malformed {side} {_EIP_TYPE} resource: {exc}"
                )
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


# ---------------------------------------------------------------------------
# BaselineLoader (Requirement 1.6, 1.7, 1.3)
# ---------------------------------------------------------------------------


class BaselineLoader:
    """Load and validate a parent ``EnvironmentInventory`` from a JSON file.

    Per ``design.md`` §"Component 8", the ``BaselineLoader`` reads a parent
    baseline JSON file (from ``src/baselines/`` or any explicit path) and
    validates it as an :class:`EnvironmentInventory` before the
    ``ConflictDetector`` consumes it (Requirement 1.6).

    Two distinct failure conditions are surfaced differently, by design:

    * **Missing or unreadable file** — the path does not exist, points at a
      directory, or cannot be read because of OS-level permissions. This raises
      :class:`BaselineLoadError` with a descriptive message that includes both
      the offending path and the OS-level error message (Requirement 1.7).
    * **Malformed-but-readable content** — the file is readable but its bytes
      are not valid JSON, or the JSON does not satisfy the
      :class:`EnvironmentInventory` schema. This lets the underlying
      ``pydantic.ValidationError`` propagate unwrapped so the caller sees the
      offending field path (Requirement 1.3). ``model_validate_json`` raises a
      ``ValidationError`` for both invalid JSON syntax and schema violations,
      so a single code path covers both.

    The loader is pure with respect to AWS — it touches only the local
    filesystem and never calls any AWS API (Requirement 9.4).
    """

    def load(self, path: str | Path) -> EnvironmentInventory:
        """Read a parent baseline JSON file and validate it as an inventory.

        Args:
            path: Filesystem path to the parent baseline JSON file. Accepts a
                ``str`` or :class:`pathlib.Path`.

        Returns:
            The validated parent :class:`EnvironmentInventory`.

        Raises:
            BaselineLoadError: If the file does not exist, is a directory, or
                is otherwise unreadable at the OS level. The message includes
                the path and the OS-level error message (Requirement 1.7).
            pydantic.ValidationError: If the file is readable but its contents
                are not valid JSON or do not conform to the
                ``EnvironmentInventory`` schema. Propagated unwrapped so the
                field path is preserved (Requirement 1.3).
        """
        baseline_path = Path(path)

        # Read the raw bytes first so that filesystem failures (missing file,
        # directory, permission denied) are cleanly separated from content
        # validation failures. Only OSError-family exceptions become a
        # BaselineLoadError (Req 1.7); a successful read hands off to pydantic.
        try:
            raw = baseline_path.read_bytes()
        except OSError as exc:
            message = (
                f"Unable to read parent baseline file {str(baseline_path)!r}: "
                f"{exc.strerror or exc}"
            )
            logger.error("BaselineLoader %s", message)
            raise BaselineLoadError(message) from exc

        # Readable content: validate as EnvironmentInventory. Invalid JSON
        # syntax and schema violations both raise pydantic.ValidationError with
        # a field path, which we deliberately let propagate unwrapped (Req 1.3).
        return EnvironmentInventory.model_validate_json(raw)


# ---------------------------------------------------------------------------
# Severity ranking (deterministic CRITICAL -> INFO ordering)
# ---------------------------------------------------------------------------

# Lower rank sorts first. CRITICAL is the most severe and therefore sorts
# ahead of everything else; INFO is the least severe and sorts last
# (Requirement 10.1-10.5, and the deterministic sort contract of Req 10.6).
_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


# ---------------------------------------------------------------------------
# Component 2: ConflictDetector (orchestrator)
# ---------------------------------------------------------------------------


class ConflictDetector:
    """Top-level orchestrator for Module 3 conflict detection.

    Runs the five conflict analyzers (CIDR, naming, IAM, security group,
    quota) with per-analyzer fault isolation and assembles the final
    :class:`ConflictReport`. The detector is **strictly read-only and pure**:
    it operates entirely on the in-memory :class:`EnvironmentInventory` models
    handed to it and **never calls any AWS API** (Requirement 9.4).

    Defensive by construction (per ``design.md`` §"Defensive fault-isolation
    pattern"): every analyzer is invoked inside a ``try/except`` boundary. If a
    single analyzer raises, the detector catches the exception, logs it,
    appends exactly one :class:`AnalysisWarning` attributed to that analyzer,
    and proceeds to the next analyzer (Requirement 9.1, 9.3). A degenerate
    report — one analyzer crashed, four succeeded — is still valid output.

    Output is deterministic (Requirement 10.6): the analyzers run in a fixed
    canonical order, ``conflict_id`` values are content-derived (not UUIDs or
    counters), and the final conflict list is deduped and sorted by a stable
    key, so equal inputs always produce equal reports modulo
    ``analysis_timestamp``.
    """

    def __init__(
        self,
        analyzers: list[ConflictAnalyzer] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        """Construct a detector, optionally injecting analyzers / a logger.

        Args:
            analyzers: The ordered list of analyzers to run. When ``None``
                (the default), the canonical five are installed in this exact
                order: ``CIDRAnalyzer``, ``NamingAnalyzer``, ``IAMAnalyzer``,
                ``SecurityGroupAnalyzer``, ``QuotaAnalyzer``. Injection exists
                so tests can substitute stubs (e.g. a raising analyzer to
                exercise fault isolation).
            logger: Logger for per-analyzer failure diagnostics. Defaults to
                this module's logger.
        """
        if analyzers is None:
            analyzers = [
                CIDRAnalyzer(),
                NamingAnalyzer(),
                IAMAnalyzer(),
                SecurityGroupAnalyzer(),
                QuotaAnalyzer(),
            ]
        self.analyzers: list[ConflictAnalyzer] = analyzers
        self._logger = logger or globals()["logger"]
        self._baseline_loader = BaselineLoader()

    def detect(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> ConflictReport:
        """Run every analyzer, aggregate results, and build a ConflictReport.

        Args:
            acquired: The acquired account's ``EnvironmentInventory``.
            parent: The parent company's baseline ``EnvironmentInventory``.

        Returns:
            A fully-assembled :class:`ConflictReport` whose summary is
            guaranteed consistent with its conflict list (the report's own
            ``model_validator`` enforces this).

        Raises:
            pydantic.ValidationError: If either input fails re-validation
                against the ``EnvironmentInventory`` schema, surfacing the
                offending field path (Requirement 1.2, 1.3).

        Notes:
            A single analyzer raising never aborts the run — the exception is
            caught and recorded as an :class:`AnalysisWarning` (Requirement
            9.1, 9.3). No AWS API is ever called (Requirement 9.4).
        """
        # Re-validate both inputs defensively (Requirement 1.1-1.3). Even when
        # callers pass already-constructed models, round-tripping through
        # ``model_validate(model_dump())`` re-runs every field + model
        # validator, so a malformed input surfaces a ``ValidationError`` with a
        # field path here rather than as a confusing downstream failure.
        acquired = EnvironmentInventory.model_validate(acquired.model_dump())
        parent = EnvironmentInventory.model_validate(parent.model_dump())

        conflicts: list[ConflictEntry] = []
        warnings: list[AnalysisWarning] = []

        # Run each analyzer inside its own fault-isolation boundary. The loop
        # invariant: after processing analyzer i, ``conflicts`` holds every
        # conflict from analyzers 0..i that succeeded, and ``warnings`` holds
        # one entry for each analyzer that raised plus all per-resource
        # warnings the successful analyzers returned (Req 9.1, 9.3).
        for analyzer in self.analyzers:
            analyzer_name = getattr(analyzer, "name", analyzer.__class__.__name__)
            try:
                analyzer_conflicts, analyzer_warnings = analyzer.analyze(
                    acquired, parent
                )
                conflicts.extend(analyzer_conflicts)
                warnings.extend(analyzer_warnings)
            except Exception as exc:  # noqa: BLE001 — fault isolation is the point.
                # Per-analyzer isolation (Req 9.1): log, record exactly one
                # AnalysisWarning attributed to this analyzer, and continue.
                self._logger.exception(
                    "Analyzer %s raised; skipping it and continuing",
                    analyzer_name,
                )
                warnings.append(
                    AnalysisWarning(
                        analyzer=analyzer_name,
                        message=f"analyzer raised {type(exc).__name__}: {exc}",
                        skipped_resource=None,
                    )
                )

        # Global dedupe by conflict_id. Analyzers derive ``conflict_id`` from
        # content, so the same conflict surfaced twice (e.g. an identical CIDR
        # owned by multiple resources, or overlap between analyzer scopes)
        # collapses to a single entry, satisfying the report's unique-id
        # invariant (Req 7.11) before assembly.
        deduped: list[ConflictEntry] = []
        seen_ids: set[str] = set()
        for conflict in conflicts:
            if conflict.conflict_id in seen_ids:
                continue
            seen_ids.add(conflict.conflict_id)
            deduped.append(conflict)

        # Deterministic sort (Req 10.6): primary by conflict_type string value,
        # then by severity rank (CRITICAL -> INFO), then by conflict_id as a
        # stable tiebreaker. This makes the output ordering reproducible.
        deduped.sort(
            key=lambda c: (
                c.conflict_type.value,
                _SEVERITY_RANK[c.severity],
                c.conflict_id,
            )
        )

        summary = self._build_summary(deduped)

        return ConflictReport(
            acquired_account_id=acquired.account_id,
            parent_account_id=parent.account_id,
            analysis_timestamp=datetime.now(UTC),
            conflicts=deduped,
            summary=summary,
            analysis_warnings=warnings,
        )

    def detect_from_paths(
        self,
        acquired: EnvironmentInventory,
        parent_path: str | Path,
    ) -> ConflictReport:
        """Load the parent baseline from a JSON path, then run ``detect``.

        Convenience wrapper that defers parent loading + validation to
        :class:`BaselineLoader` (Requirement 1.6, 1.7) and then delegates to
        :meth:`detect`. Like the rest of Module 3 it never calls any AWS API
        (Requirement 9.4).

        Args:
            acquired: The acquired account's ``EnvironmentInventory``.
            parent_path: Filesystem path to the parent baseline JSON file.

        Returns:
            The assembled :class:`ConflictReport`.

        Raises:
            BaselineLoadError: If the baseline file is missing or unreadable
                (Requirement 1.7).
            pydantic.ValidationError: If the baseline content is malformed or
                either input fails schema re-validation (Requirement 1.3).
        """
        parent = self._baseline_loader.load(parent_path)
        return self.detect(acquired, parent)

    @staticmethod
    def _build_summary(conflicts: list[ConflictEntry]) -> ConflictSummary:
        """Build a ``ConflictSummary`` whose counts match ``conflicts`` exactly.

        The resulting summary is constructed to satisfy the
        :class:`ConflictReport` ``model_validator``: ``total_conflicts`` equals
        ``len(conflicts)`` (Req 7.6) and both per-type / per-severity maps
        carry exactly the keys that appear in the conflict list with their true
        counts (Req 7.7, 7.8). Empty maps are correct for an empty conflict
        list.
        """
        by_type: dict[ConflictType, int] = {}
        by_severity: dict[Severity, int] = {}
        for conflict in conflicts:
            by_type[conflict.conflict_type] = (
                by_type.get(conflict.conflict_type, 0) + 1
            )
            by_severity[conflict.severity] = (
                by_severity.get(conflict.severity, 0) + 1
            )

        return ConflictSummary(
            total_conflicts=len(conflicts),
            conflicts_by_type=by_type,
            conflicts_by_severity=by_severity,
        )


# ---------------------------------------------------------------------------
# CLI entry point (task 14.1)
# ---------------------------------------------------------------------------
#
# Allows Module 3 to be run standalone for local testing, exactly as
# ``structure.md`` documents: ``python -m src.agent.tools.conflicts``. The CLI
# is deliberately offline — it loads two ``EnvironmentInventory`` JSON files
# from disk, runs the pure ``ConflictDetector``, and writes the JSON + Markdown
# artifacts via ``ConflictReportRenderer``. It constructs no STS/boto3 session
# and makes no AWS API call (Requirement 9.4), so it is safe to run anywhere.

# Default artifact filenames written under ``--output-dir``.
_DEFAULT_JSON_NAME = "conflict_report.json"
_DEFAULT_MARKDOWN_NAME = "conflict_report.md"

# Process exit codes (documented so callers / tests can assert on them).
_EXIT_OK = 0
_EXIT_INPUT_ERROR = 2  # missing/unreadable/malformed input inventory.
_EXIT_OUTPUT_ERROR = 3  # failed to persist an output artifact.


def _load_acquired_inventory(path: Path) -> EnvironmentInventory:
    """Load and validate the acquired-account inventory from a JSON path.

    Mirrors :meth:`BaselineLoader.load` exactly — OS-level read failures
    become a :class:`BaselineLoadError` carrying the path and OS message, while
    malformed-but-readable content propagates as ``pydantic.ValidationError``
    with the offending field path — but phrases the error for the acquired
    side so a mistyped ``--acquired`` path is unambiguous.

    Args:
        path: Filesystem path to the acquired ``EnvironmentInventory`` JSON.

    Returns:
        The validated acquired :class:`EnvironmentInventory`.

    Raises:
        BaselineLoadError: If the file is missing, a directory, or unreadable.
        pydantic.ValidationError: If the content is invalid JSON or violates
            the ``EnvironmentInventory`` schema.
    """
    try:
        raw = path.read_bytes()
    except OSError as exc:
        message = (
            f"Unable to read acquired inventory file {str(path)!r}: "
            f"{exc.strerror or exc}"
        )
        logger.error("%s", message)
        raise BaselineLoadError(message) from exc
    return EnvironmentInventory.model_validate_json(raw)


def _build_arg_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the standalone conflict-detection CLI."""
    parser = argparse.ArgumentParser(
        prog="python -m src.agent.tools.conflicts",
        description=(
            "Detect integration conflicts between an acquired AWS account "
            "inventory and a parent baseline inventory. Read-only and offline "
            "— this command makes no AWS API calls."
        ),
    )
    parser.add_argument(
        "--acquired",
        required=True,
        type=Path,
        help="Path to the acquired account's EnvironmentInventory JSON file.",
    )
    parser.add_argument(
        "--parent",
        required=True,
        type=Path,
        help="Path to the parent baseline EnvironmentInventory JSON file.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("./outputs"),
        help="Directory for the JSON + Markdown artifacts (default: ./outputs).",
    )
    parser.add_argument(
        "--json-name",
        default=_DEFAULT_JSON_NAME,
        help=f"JSON artifact filename (default: {_DEFAULT_JSON_NAME}).",
    )
    parser.add_argument(
        "--markdown-name",
        default=_DEFAULT_MARKDOWN_NAME,
        help=f"Markdown artifact filename (default: {_DEFAULT_MARKDOWN_NAME}).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable DEBUG-level logging.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point: detect conflicts and write JSON + Markdown artifacts.

    Args:
        argv: Optional argument vector (defaults to ``sys.argv[1:]`` via
            argparse). Accepting it explicitly makes the entry point testable.

    Returns:
        Process exit code: ``0`` on success, ``2`` on an input error
        (missing / unreadable / malformed inventory), ``3`` on an output
        write failure.
    """
    args = _build_arg_parser().parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    # Imported lazily, inside the function, to avoid a circular import:
    # ``conflict_renderer`` imports ``OutputWriteError`` from this module at its
    # top level, so importing the renderer at module scope here would form a
    # cycle while this module is still initialising.
    from src.outputs.conflict_renderer import ConflictReportRenderer

    # --- Load + analyze (input-error boundary) ---------------------------
    try:
        acquired = _load_acquired_inventory(args.acquired)
        detector = ConflictDetector()
        report = detector.detect_from_paths(acquired, args.parent)
    except BaselineLoadError as exc:
        logger.error("Conflict detection aborted: %s", exc)
        return _EXIT_INPUT_ERROR
    except ValidationError as exc:
        logger.error("Conflict detection aborted — input failed validation:\n%s", exc)
        return _EXIT_INPUT_ERROR

    # --- Persist artifacts (output-error boundary) -----------------------
    renderer = ConflictReportRenderer()
    json_path = args.output_dir / args.json_name
    markdown_path = args.output_dir / args.markdown_name
    try:
        renderer.write_json(report, json_path)
        renderer.write_markdown(report, markdown_path)
    except OutputWriteError as exc:
        logger.error("Failed to write conflict report: %s", exc)
        return _EXIT_OUTPUT_ERROR

    logger.info(
        "Detected %d conflict(s) across %d type(s); %d analysis warning(s). "
        "Wrote %s and %s.",
        report.summary.total_conflicts,
        len(report.summary.conflicts_by_type),
        len(report.analysis_warnings),
        json_path,
        markdown_path,
    )
    return _EXIT_OK


# ---------------------------------------------------------------------------
# AgentCore action group entry point
# ---------------------------------------------------------------------------


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AgentCore action group entry point for ``ConflictDetection.detect``.

    Parameters: ``acquired_path`` and ``parent_path`` (required),
    ``output_dir`` (default ``/tmp/outputs``). Makes no AWS API calls.
    """
    from src.agent.lambda_utils import (
        DEFAULT_OUTPUT_DIR,
        build_response,
        parse_parameters,
        require,
    )
    from src.outputs.conflict_renderer import ConflictReportRenderer

    params = parse_parameters(event)
    require(params, "acquired_path", "parent_path")
    output_dir = Path(params.get("output_dir") or DEFAULT_OUTPUT_DIR)
    acquired = _load_acquired_inventory(Path(params["acquired_path"]))
    report = ConflictDetector().detect_from_paths(acquired, params["parent_path"])
    json_path = output_dir / _DEFAULT_JSON_NAME
    markdown_path = output_dir / _DEFAULT_MARKDOWN_NAME
    renderer = ConflictReportRenderer()
    renderer.write_json(report, json_path)
    renderer.write_markdown(report, markdown_path)
    payload = {
        "total_conflicts": report.summary.total_conflicts,
        "analysis_warning_count": len(report.analysis_warnings),
        "json_path": str(json_path),
        "markdown_path": str(markdown_path),
    }
    return build_response(event, "ConflictDetection", "detect", payload)


if __name__ == "__main__":
    raise SystemExit(main())
