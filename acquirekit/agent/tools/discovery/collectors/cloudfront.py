"""Collector for cloudfront resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _extract_client_error_code
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# CloudFrontCollector — extended global collector (task 11.2)
# (design.md §"Per-Collector API Call Table";
#  Requirements 6.1, 6.2, 6.3, 6.4, 6.5)
# ---------------------------------------------------------------------------


class CloudFrontCollector:
    """Global collector for ``AWS::CloudFront::Distribution`` resources.

    CloudFront is a global service — distributions have no region affinity.
    All emitted ``ResourceEntry`` instances use ``region="global"``.

    Pagination uses the Marker/NextMarker/IsTruncated pattern specific to
    CloudFront's ``list_distributions`` API (not the standard boto3
    paginator pattern). The response nests items under
    ``DistributionList.Items``.

    Properties captured: ``distribution_id``, ``domain_name``, ``status``,
    ``origin_domain_names`` (list of origin domain names), ``enabled``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 6.5, Property 11: source tagging invariant).
    """

    service_name: str = "cloudfront"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every CloudFront distribution.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``"global"``. The function never raises — any unexpected top-level
        error is converted into a single ``PartialDataWarning``.
        """
        try:
            return self._collect_inner()
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="cloudfront",
                        region="global",
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        # CloudFront is a global service — the client can be region-agnostic.
        client = self._session.client("cloudfront", region=None)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # CloudFront list_distributions uses Marker/NextMarker/IsTruncated
        # pagination. We paginate manually because the response structure is
        # nested under DistributionList.Items.
        marker: str | None = None
        while True:
            try:
                kwargs: dict[str, Any] = {}
                if marker is not None:
                    kwargs["Marker"] = marker

                response = client.list_distributions(**kwargs)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="cloudfront",
                        region="global",
                        error_code=code or "ClientError",
                        message=f"cloudfront.list_distributions failed: {exc}",
                    )
                )
                break
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="cloudfront",
                        region="global",
                        error_code="UnexpectedError",
                        message=(
                            f"cloudfront.list_distributions unexpected failure "
                            f"({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                break

            if not isinstance(response, dict):
                break

            dist_list = response.get("DistributionList")
            if not isinstance(dist_list, dict):
                break

            items = dist_list.get("Items")
            if isinstance(items, list):
                for dist in items:
                    if not isinstance(dist, dict):
                        continue
                    try:
                        dist_id = dist.get("Id", "")
                        if not dist_id:
                            continue

                        domain_name = dist.get("DomainName", "")
                        status = dist.get("Status", "UNKNOWN")
                        enabled = dist.get("Enabled", False)

                        # Extract origin domain names from nested Origins.Items
                        origins = dist.get("Origins", {})
                        origin_items = origins.get("Items", []) if isinstance(origins, dict) else []
                        origin_domain_names: list[str] = []
                        if isinstance(origin_items, list):
                            for origin in origin_items:
                                if isinstance(origin, dict):
                                    origin_dn = origin.get("DomainName", "")
                                    if origin_dn:
                                        origin_domain_names.append(origin_dn)

                        arn = dist.get("ARN")
                        entry = ResourceEntry(
                            resource_type="AWS::CloudFront::Distribution",
                            resource_id=dist_id,
                            arn=arn if isinstance(arn, str) else None,
                            region="global",
                            tags={},
                            properties={
                                "distribution_id": dist_id,
                                "domain_name": domain_name,
                                "status": status,
                                "origin_domain_names": origin_domain_names,
                                "enabled": enabled,
                                "_source": "extended",
                            },
                        )
                        resources.append(entry)
                    except Exception as exc:  # noqa: BLE001 — per-item defensive
                        dist_id_str = dist.get("Id", "unknown")
                        warnings.append(
                            PartialDataWarning(
                                service="cloudfront",
                                region="global",
                                resource_id=str(dist_id_str),
                                error_code="NormalizationError",
                                message=(
                                    f"cloudfront distribution normalization "
                                    f"failed for {dist_id_str}: {exc}"
                                ),
                            )
                        )

            # Check pagination: IsTruncated + NextMarker
            is_truncated = dist_list.get("IsTruncated", False)
            if is_truncated:
                next_marker = dist_list.get("NextMarker")
                if next_marker:
                    marker = next_marker
                else:
                    # IsTruncated=True but no NextMarker — safety exit
                    break
            else:
                break

        return (resources, warnings)
