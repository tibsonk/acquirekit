"""Collector for redshift resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _collect_paginated
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# RedshiftCollector — extended regional collector (task 6.3)
# (design.md §"Per-Collector API Call Table";
#  Requirements 15.1, 15.2, 15.3, 15.4)
# ---------------------------------------------------------------------------


class RedshiftCollector:
    """Regional collector for ``AWS::Redshift::Cluster`` resources.

    Issues a single paginated ``redshift.describe_clusters`` call per region
    and normalizes each cluster into a ``ResourceEntry`` with key Redshift
    properties (cluster identifier, node type, number of nodes, database
    name, status, VPC, encryption).

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 15 (extended collector defensive completion), every per-call /
    per-item failure is converted into a single ``PartialDataWarning``; this
    class never raises out of ``collect``.
    """

    service_name: str = "redshift"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every Redshift cluster in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` and ``properties["_source"] == "extended"``
        (Requirements 15.1–15.4).
        """
        try:
            client = self._session.client("redshift", region=region)

            def _redshift_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                cluster_id = raw.get("ClusterIdentifier", "")
                if not cluster_id:
                    return None

                # Extract VPC ID from VpcId or from the nested
                # ClusterSubnetGroupName context (Redshift returns VpcId
                # directly on the cluster dict).
                vpc_id = raw.get("VpcId", "")

                entry = ResourceEntry(
                    resource_type="AWS::Redshift::Cluster",
                    resource_id=cluster_id,
                    arn=None,
                    region=region,
                    tags={
                        t["Key"]: t.get("Value", "")
                        for t in raw.get("Tags", [])
                        if isinstance(t, dict) and isinstance(t.get("Key"), str)
                    },
                    properties={
                        "cluster_identifier": cluster_id,
                        "node_type": raw.get("NodeType", ""),
                        "number_of_nodes": raw.get("NumberOfNodes", 0),
                        "db_name": raw.get("DBName", ""),
                        "cluster_status": raw.get("ClusterStatus", ""),
                        "vpc_id": vpc_id,
                        "encrypted": raw.get("Encrypted", False),
                        "_source": "extended",
                    },
                )
                return entry

            return _collect_paginated(
                client=client,
                operation="describe_clusters",
                items_path=("Clusters",),
                service="redshift",
                region=region,
                normalize=_redshift_normalize,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="redshift",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )
