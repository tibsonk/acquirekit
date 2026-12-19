"""Collector for eks resources (Module 1: Discovery)."""

from __future__ import annotations

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import (
    _extract_client_error_code,
    _normalize_to_resource_entry,
    _paginate_string_items,
)
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry


class EksCollector:
    """Regional collector for ``AWS::EKS::Cluster`` resources.

    Walks EKS in two steps per region:

    1. ``eks.list_clusters`` (paginated) → flat list of cluster names.
    2. For each cluster, ``eks.describe_cluster(name=...)`` → full payload,
       normalized into an ``AWS::EKS::Cluster`` entry with ``arn`` set
       from the describe response.

    Per-cluster describe failures emit a single ``PartialDataWarning`` and
    leave the rest of the region's clusters intact (Property 4: defensive
    scan completion). The collector intentionally does NOT fall back to a
    name-only ResourceEntry when describe fails, because an EKS cluster's
    ARN and properties are the parts Module 3 needs for downstream
    correlation; emitting a stub would be misleading.
    """

    service_name: str = "eks"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every EKS cluster in ``region``.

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
                        service="eks",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("eks", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: paginate list_clusters → list of cluster names (bare
        # strings under the ``clusters`` key).
        cluster_names: list[str] = []
        _, list_warnings = _paginate_string_items(
            client=client,
            operation="list_clusters",
            page_key="clusters",
            service="eks",
            region=region,
            collected=cluster_names,
        )
        warnings.extend(list_warnings)

        if not cluster_names:
            return (resources, warnings)

        # Step 2: per-cluster describe_cluster.
        for cluster_name in cluster_names:
            try:
                response = client.describe_cluster(name=cluster_name)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="eks",
                        region=region,
                        resource_id=cluster_name,
                        error_code=code or "ClientError",
                        message=f"eks.describe_cluster failed: {exc}",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="eks",
                        region=region,
                        resource_id=cluster_name,
                        error_code="UnexpectedError",
                        message=(
                            f"eks.describe_cluster unexpected failure "
                            f"({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                continue

            if not isinstance(response, dict):
                continue
            raw_cluster = response.get("cluster")
            if not isinstance(raw_cluster, dict):
                warnings.append(
                    PartialDataWarning(
                        service="eks",
                        region=region,
                        resource_id=cluster_name,
                        error_code="NormalizationError",
                        message=("eks.describe_cluster returned no 'cluster' payload"),
                    )
                )
                continue
            try:
                entry = _normalize_to_resource_entry(
                    "AWS::EKS::Cluster",
                    raw_cluster,
                    region,
                    "name",
                    arn_field="arn",
                )
            except Exception as exc:  # noqa: BLE001 — defensive collector
                warnings.append(
                    PartialDataWarning(
                        service="eks",
                        region=region,
                        resource_id=cluster_name,
                        error_code="NormalizationError",
                        message=str(exc) or exc.__class__.__name__,
                    )
                )
                continue
            entry.properties["_source"] = "core"
            resources.append(entry)

        return (resources, warnings)
