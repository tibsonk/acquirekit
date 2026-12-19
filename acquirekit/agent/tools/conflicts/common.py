"""Shared pieces of Module 3: errors, the analyzer protocol and the id and CIDR helpers."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
from typing import Protocol

from acquirekit.outputs.schemas.conflict_schema import AnalysisWarning, ConflictEntry, ConflictType
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory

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
    from the Module 1 ``OutputWriteError`` in ``acquirekit.agent.errors``: Module 3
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
    digest = hashlib.sha1(canonical_key.encode("utf-8"), usedforsecurity=False).hexdigest()[:12]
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
