"""Collector for ecs resources (Module 1: Discovery)."""

from __future__ import annotations

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import (
    _extract_client_error_code,
    _normalize_to_resource_entry,
    _paginate_string_items,
)
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry


class EcsCollector:
    """Regional collector for ``AWS::ECS::Cluster`` and ``AWS::ECS::Service``.

    Walks ECS in three steps per region:

    1. ``ecs.list_clusters`` (paginated) → flat list of cluster ARNs.
    2. ``ecs.describe_clusters`` (single batched call) → full cluster
       payloads, normalized into ``AWS::ECS::Cluster`` entries.
    3. For each cluster, ``ecs.list_services(cluster=...)`` (paginated) →
       one ``AWS::ECS::Service`` entry per service ARN.

    Per-cluster service enumeration failures emit a single
    ``PartialDataWarning`` and do NOT abort the surrounding cluster /
    region scan (Property 4: defensive scan completion).
    """

    service_name: str = "ecs"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every ECS cluster and service in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm" any unexpected top-level error is converted
        into a single ``PartialDataWarning`` so the surrounding scan never
        aborts.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="ecs",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("ecs", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: paginate list_clusters → flat list of cluster ARNs.
        # The page items are bare ARN strings, not dicts, so we cannot use
        # ``_collect_paginated``'s normalize callback directly. The shared
        # :func:`_paginate_string_items` helper provides the same defensive
        # surface (AccessDenied / OptIn / Endpoint errors → single warning)
        # for the bare-string case.
        cluster_arns: list[str] = []
        _, list_warnings = _paginate_string_items(
            client=client,
            operation="list_clusters",
            page_key="clusterArns",
            service="ecs",
            region=region,
            collected=cluster_arns,
        )
        warnings.extend(list_warnings)

        if not cluster_arns:
            return (resources, warnings)

        # Step 2: ecs.describe_clusters in batches of 100 (the ECS API cap)
        # to fetch full cluster payloads. Each batch is a single non-paged
        # call wrapped in defensive error handling.
        for batch_start in range(0, len(cluster_arns), 100):
            batch = cluster_arns[batch_start : batch_start + 100]
            try:
                response = client.describe_clusters(clusters=batch)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="ecs",
                        region=region,
                        error_code=code or "ClientError",
                        message=f"ecs.describe_clusters failed: {exc}",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="ecs",
                        region=region,
                        error_code="UnexpectedError",
                        message=(
                            f"ecs.describe_clusters unexpected failure "
                            f"({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                continue

            if not isinstance(response, dict):
                continue
            raw_clusters = response.get("clusters")
            if not isinstance(raw_clusters, list):
                continue
            for raw_cluster in raw_clusters:
                if not isinstance(raw_cluster, dict):
                    continue
                try:
                    entry = _normalize_to_resource_entry(
                        "AWS::ECS::Cluster",
                        raw_cluster,
                        region,
                        "clusterName",
                        arn_field="clusterArn",
                    )
                except Exception as exc:  # noqa: BLE001 — defensive collector
                    cluster_id = raw_cluster.get("clusterArn") or raw_cluster.get("clusterName")
                    if cluster_id is not None and not isinstance(cluster_id, str):
                        cluster_id = str(cluster_id)
                    warnings.append(
                        PartialDataWarning(
                            service="ecs",
                            region=region,
                            resource_id=cluster_id,
                            error_code="NormalizationError",
                            message=str(exc) or exc.__class__.__name__,
                        )
                    )
                    continue
                entry.properties["_source"] = "core"
                resources.append(entry)

        # Step 3: per-cluster list_services. Iterate the original
        # ``cluster_arns`` rather than ``resources`` so we still enumerate
        # services for clusters whose describe_clusters payload failed
        # normalization (we have the ARN, that's enough for list_services).
        for cluster_arn in cluster_arns:
            service_arns: list[str] = []
            _, service_warnings = _paginate_string_items(
                client=client,
                operation="list_services",
                page_key="serviceArns",
                service="ecs",
                region=region,
                collected=service_arns,
                paginate_kwargs={"cluster": cluster_arn},
            )
            warnings.extend(service_warnings)

            for service_arn in service_arns:
                # ECS service ARN shape:
                # arn:aws:ecs:<region>:<account>:service/<cluster>/<service>
                # Use the segment after the last '/' as the resource ID.
                service_name_segment = service_arn.rsplit("/", 1)[-1]
                if not service_name_segment:
                    warnings.append(
                        PartialDataWarning(
                            service="ecs",
                            region=region,
                            resource_id=service_arn,
                            error_code="NormalizationError",
                            message=("ECS service ARN missing trailing name segment"),
                        )
                    )
                    continue
                try:
                    resources.append(
                        ResourceEntry(
                            resource_type="AWS::ECS::Service",
                            resource_id=service_name_segment,
                            arn=service_arn,
                            region=region,
                            tags={},
                            properties={
                                "clusterArn": cluster_arn,
                                "serviceArn": service_arn,
                                "_source": "core",
                            },
                        )
                    )
                except Exception as exc:  # noqa: BLE001 — defensive collector
                    warnings.append(
                        PartialDataWarning(
                            service="ecs",
                            region=region,
                            resource_id=service_arn,
                            error_code="NormalizationError",
                            message=(f"Failed to build AWS::ECS::Service ResourceEntry: {exc}"),
                        )
                    )

        return (resources, warnings)
