"""Collector for elasticache resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _collect_paginated
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# ElastiCacheCollector — extended regional collector (task 6.2)
# (design.md §"Per-Collector API Call Table";
#  Requirements 4.1, 4.2, 4.3, 4.4, 4.5)
# ---------------------------------------------------------------------------


class ElastiCacheCollector:
    """Regional collector for ElastiCache clusters and replication groups.

    Issues two paginated calls per region:

    1. ``elasticache.describe_cache_clusters`` → ``AWS::ElastiCache::CacheCluster``
       entries with properties: cluster_id, engine, engine_version, node_type,
       num_nodes.
    2. ``elasticache.describe_replication_groups`` →
       ``AWS::ElastiCache::ReplicationGroup`` entries with properties:
       replication_group_id, description, member_clusters.

    Both calls use :func:`_collect_paginated` so that AccessDenied /
    throttle / endpoint errors are handled defensively (Property 4,
    Property 15). The collector never raises out of ``collect``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 4.5, Property 11: source tagging invariant).
    """

    service_name: str = "elasticache"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect all ElastiCache clusters and replication groups in *region*.

        Postconditions:
            - Every ``ResourceEntry.region`` equals *region*.
            - Cache cluster entries have ``resource_type="AWS::ElastiCache::CacheCluster"``
              with properties: cluster_id, engine, engine_version, node_type, num_nodes.
            - Replication group entries have ``resource_type="AWS::ElastiCache::ReplicationGroup"``
              with properties: replication_group_id, description, member_clusters.
            - All entries have ``properties["_source"] = "extended"``.
            - Never raises (Property 4 / Requirement 4.4).
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="elasticache",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("elasticache", region=region)

        # --- Cache clusters ------------------------------------------------
        def _cluster_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
            cluster_id = raw.get("CacheClusterId", "")
            if not cluster_id:
                return None
            return ResourceEntry(
                resource_type="AWS::ElastiCache::CacheCluster",
                resource_id=cluster_id,
                arn=raw.get("ARN"),
                region=region,
                tags={},
                properties={
                    "cluster_id": cluster_id,
                    "engine": raw.get("Engine", ""),
                    "engine_version": raw.get("EngineVersion", ""),
                    "node_type": raw.get("CacheNodeType", ""),
                    "num_nodes": raw.get("NumCacheNodes", 0),
                    "_source": "extended",
                },
            )

        cluster_resources, cluster_warnings = _collect_paginated(
            client=client,
            operation="describe_cache_clusters",
            items_path=("CacheClusters",),
            service="elasticache",
            region=region,
            normalize=_cluster_normalize,
        )

        # --- Replication groups --------------------------------------------
        def _replication_group_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
            rg_id = raw.get("ReplicationGroupId", "")
            if not rg_id:
                return None
            return ResourceEntry(
                resource_type="AWS::ElastiCache::ReplicationGroup",
                resource_id=rg_id,
                arn=raw.get("ARN"),
                region=region,
                tags={},
                properties={
                    "replication_group_id": rg_id,
                    "description": raw.get("Description", ""),
                    "member_clusters": raw.get("MemberClusters", []),
                    "_source": "extended",
                },
            )

        rg_resources, rg_warnings = _collect_paginated(
            client=client,
            operation="describe_replication_groups",
            items_path=("ReplicationGroups",),
            service="elasticache",
            region=region,
            normalize=_replication_group_normalize,
        )

        return (
            cluster_resources + rg_resources,
            cluster_warnings + rg_warnings,
        )
