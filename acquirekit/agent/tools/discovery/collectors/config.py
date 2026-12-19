"""Collector for config resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import (
    _RESOURCE_TYPE_RE,
    _collect_paginated,
    _normalize_to_resource_entry,
)
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry


class ConfigCollector:
    """Regional collector for AWS Config-discovered resources (best-effort).

    AWS Config may not be enabled in every region. Per Requirement 3.6 and
    Property 4 (defensive scan completion), this collector treats Config
    being disabled or otherwise unavailable as a single
    ``PartialDataWarning`` and returns an empty resource list — never an
    exception.

    Algorithm (per task spec)
    -------------------------
    1. ``config.get_discovered_resource_counts`` (paginated) — enumerate
       every CFN-style type Config knows about in the region. The
       ``list_discovered_resources`` API requires a ``resourceType``
       parameter, so this enumeration step is necessary to drive the
       per-type iteration.
    2. For each discovered type, ``config.list_discovered_resources``
       (paginated, ``resourceType=<t>``) — emit one ``ResourceEntry`` per
       returned identifier using the AWS-supplied ``resourceType`` as the
       ``ResourceEntry.resource_type``.

    Per-type calls are independently defensive: an ``AccessDenied`` /
    ``OptInRequired`` / ``EndpointConnectionError`` on a single type emits
    one warning and the loop continues with the next type. Items whose
    upstream ``resourceType`` does not match
    :data:`~acquirekit.outputs.schemas.inventory_schema.RESOURCE_TYPE_PATTERN`
    (e.g., AWS Config sometimes carries non-CFN style identifiers like
    ``AWS::Elasticsearch::Domain``) are silently dropped, since this
    collector exists for cross-validation rather than as the primary
    inventory source — Modules 2 / 3 / 4 read from the per-service
    collectors (ec2, rds, lambda, …) for those types.
    """

    service_name: str = "config"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect Config-discovered resources in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm" any unexpected top-level error is converted
        into a single ``PartialDataWarning`` so the surrounding scan never
        aborts. ``AccessDenied`` / ``OptInRequired`` (Config disabled) at
        the type-enumeration step is converted to a single warning by the
        shared :func:`_collect_paginated` helper.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="config",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("config", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: enumerate every resourceType Config knows about. Each
        # page item has shape {resourceType: str, count: int}; we only
        # need the type strings to drive step 2.
        discovered_types: list[str] = []

        def _capture_type(raw: dict[str, Any]) -> ResourceEntry | None:
            rt = raw.get("resourceType")
            if isinstance(rt, str) and rt != "":
                discovered_types.append(rt)
            return None

        _, type_warnings = _collect_paginated(
            client=client,
            operation="get_discovered_resource_counts",
            items_path=("resourceCounts",),
            service="config",
            region=region,
            normalize=_capture_type,
        )
        warnings.extend(type_warnings)

        if not discovered_types:
            # Either Config is disabled (AccessDenied/OptIn → warning was
            # already appended above) or it is enabled but has discovered
            # nothing in this region. Either way there is nothing to list.
            return (resources, warnings)

        # Step 2: paginate list_discovered_resources per type. Each call is
        # independently defensive via _collect_paginated; one type failing
        # never blocks the rest.
        for rt in discovered_types:
            # Skip types that don't satisfy the CFN-style regex up front so
            # we don't spend an API call on types whose items would all be
            # dropped during normalization.
            if _RESOURCE_TYPE_RE.match(rt) is None:
                continue

            type_resources, list_warnings = _collect_paginated(
                client=client,
                operation="list_discovered_resources",
                items_path=("resourceIdentifiers",),
                service="config",
                region=region,
                normalize=lambda raw, _rt=rt: _config_normalize(  # type: ignore[misc]
                    raw, region, _rt
                ),
                paginate_kwargs={"resourceType": rt},
            )
            resources.extend(type_resources)
            warnings.extend(list_warnings)

        return (resources, warnings)


def _config_normalize(
    raw: dict[str, Any], region: str, requested_type: str
) -> ResourceEntry | None:
    """Normalize a single Config ``ResourceIdentifier`` page item.

    Uses the AWS-supplied ``raw["resourceType"]`` as the resource type
    (which should equal ``requested_type`` since that is the parameter we
    paginated with, but we honour whatever AWS returns to stay faithful to
    the task spec). Items whose ``resourceType`` does not match the
    CFN-style :data:`~_RESOURCE_TYPE_RE` are silently skipped — this
    collector is best-effort cross-validation, not authoritative inventory.

    The Config API uses lower-cased field names (``resourceId``,
    ``resourceType``) which is why we cannot reuse the standard
    ``id_field="ResourceId"`` shape; instead we delegate to
    :func:`_normalize_to_resource_entry` with ``id_field="resourceId"``.
    """
    rt = raw.get("resourceType")
    if not isinstance(rt, str) or rt == "":
        return None
    if _RESOURCE_TYPE_RE.match(rt) is None:
        return None
    entry = _normalize_to_resource_entry(rt, raw, region, "resourceId")
    entry.properties["_source"] = "core"
    return entry
