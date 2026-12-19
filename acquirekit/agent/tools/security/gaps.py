"""Gap id and de-duplication helpers."""

from __future__ import annotations

import hashlib

from acquirekit.outputs.schemas.inventory_schema import Severity
from acquirekit.outputs.schemas.scorecard_schema import SecurityGap

# ---------------------------------------------------------------------------
# Severity ranking and gap ID generation (Requirements 5.7, 12.4)
# ---------------------------------------------------------------------------

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def generate_gap_id(dimension: str, resource_id: str, check_type: str) -> str:
    """Produce a deterministic, collision-resistant gap_id.

    The ID is the first 16 characters of the SHA-256 hex digest of:
        ``dimension + "|" + resource_id + "|" + check_type``

    This ensures:
    - Same (dimension, resource_id, check_type) → same gap_id across runs.
    - Different tuples → distinct gap_ids (collision-resistant).
    - The pipe separator prevents ambiguity between fields.

    Args:
        dimension: Security dimension name (e.g., "IAM").
        resource_id: ARN or identifier of the resource (e.g.,
            "arn:aws:iam::123456789012:role/Foo").
        check_type: Rule check type (e.g., "wildcard_actions").

    Returns:
        A 16-character lowercase hex string.
    """
    content = f"{dimension}|{resource_id}|{check_type}"
    return hashlib.sha256(content.encode()).hexdigest()[:16]


def deduplicate_gaps(gaps: list[SecurityGap]) -> list[SecurityGap]:
    """Merge gaps from all sources by gap_id, retaining highest severity.

    When the same gap is detected by multiple analysis components (e.g.,
    RuleEngine and LiveFindingsCollector), duplicates share the same
    ``gap_id``. This function groups entries by ``gap_id`` and for each
    group retains only the entry with the highest severity (lowest
    ``_SEVERITY_RANK`` value). If two entries in a group share the same
    severity rank, the first encountered is retained.

    The returned list is sorted deterministically by
    ``(dimension.value, severity_rank, gap_id)`` to ensure reproducible
    output ordering (Requirement 3.5).

    Args:
        gaps: Flat list of SecurityGap entries from all analysis sources.

    Returns:
        Deduplicated list of SecurityGap entries in deterministic order.
    """
    # Group by gap_id, keeping the entry with highest severity per group.
    best_by_id: dict[str, SecurityGap] = {}
    for gap in gaps:
        existing = best_by_id.get(gap.gap_id)
        if existing is None:
            best_by_id[gap.gap_id] = gap
        else:
            # Retain the entry with lower severity rank (= higher severity).
            if _SEVERITY_RANK[gap.severity] < _SEVERITY_RANK[existing.severity]:
                best_by_id[gap.gap_id] = gap

    # Sort deterministically: dimension value → severity rank → gap_id.
    deduplicated = sorted(
        best_by_id.values(),
        key=lambda g: (
            g.dimension.value,
            _SEVERITY_RANK[g.severity],
            g.gap_id,
        ),
    )
    return deduplicated
