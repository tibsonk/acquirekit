"""Collector for rds resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _collect_paginated, _normalize_to_resource_entry
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# RDS / Lambda / ECS / EKS collectors (task 6.2)
# (design.md §"Component 3" — Collector Catalog;
#  Requirements 3.1, 3.5, 3.6)
# ---------------------------------------------------------------------------


class RdsCollector:
    """Regional collector for ``AWS::RDS::DBInstance`` and ``AWS::RDS::DBCluster``.

    Issues two paginated calls per region — ``rds.describe_db_instances`` and
    ``rds.describe_db_clusters`` — and combines the resulting resources and
    warnings into a single ``(resources, warnings)`` pair. Both calls share
    the same defensive surface via :func:`_collect_paginated`, so an
    ``AccessDenied`` (or any other defensive code) on one call still lets
    the other complete.

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 4 (defensive scan completion), every per-call / per-item
    failure is converted into a single ``PartialDataWarning``; this class
    never raises out of ``collect``.
    """

    service_name: str = "rds"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every RDS DB instance and cluster in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm" any unexpected top-level error is converted
        into a single ``PartialDataWarning`` so the surrounding scan never
        aborts.
        """
        try:
            client = self._session.client("rds", region=region)

            def _rds_instance_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                entry = _normalize_to_resource_entry(
                    "AWS::RDS::DBInstance",
                    raw,
                    region,
                    "DBInstanceIdentifier",
                    arn_field="DBInstanceArn",
                )
                entry.properties["_source"] = "core"
                return entry

            def _rds_cluster_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                entry = _normalize_to_resource_entry(
                    "AWS::RDS::DBCluster",
                    raw,
                    region,
                    "DBClusterIdentifier",
                    arn_field="DBClusterArn",
                )
                entry.properties["_source"] = "core"
                return entry

            instance_resources, instance_warnings = _collect_paginated(
                client=client,
                operation="describe_db_instances",
                items_path=("DBInstances",),
                service="rds",
                region=region,
                normalize=_rds_instance_normalize,
            )

            cluster_resources, cluster_warnings = _collect_paginated(
                client=client,
                operation="describe_db_clusters",
                items_path=("DBClusters",),
                service="rds",
                region=region,
                normalize=_rds_cluster_normalize,
            )

            return (
                instance_resources + cluster_resources,
                instance_warnings + cluster_warnings,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="rds",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )
