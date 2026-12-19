"""Collector for resource explorer resources (Module 1: Discovery)."""

from __future__ import annotations

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import (
    _DEFENSIVE_CLIENT_ERROR_CODES,
    _RESOURCE_TYPE_RE,
    _extract_client_error_code,
    _normalize_to_resource_entry,
)
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry


class ResourceExplorerCollector:
    """Regional aggregator collector via Resource Explorer (best-effort).

    Resource Explorer requires a customer-created index per region; if the
    index does not exist, the ``Search`` API returns
    ``ValidationException``. Per Requirement 3.6 and Property 4 (defensive
    scan completion), this collector treats a missing index as a single
    ``PartialDataWarning`` and returns an empty resource list — never an
    exception.

    Per the task spec, the collector issues a single non-paginated
    ``Search(QueryString="*", MaxResults=1000)`` call. Each result has
    ``Arn``, ``ResourceType`` (CFN-style), and ``Region``. Items whose
    ``ResourceType`` does not match the CFN-style regex are silently
    dropped (mirrors :class:`ConfigCollector`'s cross-validation stance).

    Note on boto3 service name
    --------------------------
    boto3's hyphenated form ``"resource-explorer-2"`` is the canonical
    service identifier and is what :class:`SessionManager.client` expects.
    """

    service_name: str = "resource-explorer-2"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect resources via Resource Explorer search in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm":

        * ``ValidationException`` (no index in this region) → one warning,
          empty result.
        * Other defensive ``ClientError`` codes (``AccessDenied`` /
          ``UnauthorizedOperation`` / ``OptInRequired``) → one warning,
          empty result.
        * ``EndpointConnectionError`` and any unexpected exception → one
          warning, empty result.
        """
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        try:
            client = self._session.client("resource-explorer-2", region=region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="resource-explorer-2",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

        # Single non-paginated Search call per task spec. ``MaxResults`` of
        # 1000 is the API's documented per-call cap; a fuller scan would
        # paginate via ``NextToken``, but cross-validation against the
        # per-service collectors does not need exhaustive coverage.
        try:
            response = client.search(QueryString="*", MaxResults=1000)
        except ClientError as exc:
            code = _extract_client_error_code(exc)
            if code == "ValidationException":
                # No Resource Explorer index in this region — expected.
                warnings.append(
                    PartialDataWarning(
                        service="resource-explorer-2",
                        region=region,
                        error_code=code,
                        message=(
                            "resource-explorer-2.search skipped: no index configured in this region"
                        ),
                    )
                )
                return (resources, warnings)
            if code in _DEFENSIVE_CLIENT_ERROR_CODES:
                warnings.append(
                    PartialDataWarning(
                        service="resource-explorer-2",
                        region=region,
                        error_code=code,
                        message=(f"resource-explorer-2.search skipped due to {code}"),
                    )
                )
                return (resources, warnings)
            warnings.append(
                PartialDataWarning(
                    service="resource-explorer-2",
                    region=region,
                    error_code=code or "ClientError",
                    message=f"resource-explorer-2.search failed: {exc}",
                )
            )
            return (resources, warnings)
        except EndpointConnectionError as exc:
            warnings.append(
                PartialDataWarning(
                    service="resource-explorer-2",
                    region=region,
                    error_code="EndpointConnectionError",
                    message=f"resource-explorer-2.search unreachable: {exc}",
                )
            )
            return (resources, warnings)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            warnings.append(
                PartialDataWarning(
                    service="resource-explorer-2",
                    region=region,
                    error_code="UnexpectedError",
                    message=(
                        f"resource-explorer-2.search unexpected failure "
                        f"({exc.__class__.__name__}): {exc}"
                    ),
                )
            )
            return (resources, warnings)

        if not isinstance(response, dict):
            return (resources, warnings)
        raw_results = response.get("Resources")
        if not isinstance(raw_results, list):
            return (resources, warnings)

        for raw in raw_results:
            if not isinstance(raw, dict):
                warnings.append(
                    PartialDataWarning(
                        service="resource-explorer-2",
                        region=region,
                        error_code="NormalizationError",
                        message=(
                            "resource-explorer-2.search produced non-dict "
                            f"item: {type(raw).__name__}"
                        ),
                    )
                )
                continue

            rt = raw.get("ResourceType")
            arn = raw.get("Arn")
            # Skip items missing required fields or with non-CFN types
            # silently — this collector is best-effort cross-validation.
            if not isinstance(rt, str) or rt == "":
                continue
            if _RESOURCE_TYPE_RE.match(rt) is None:
                continue
            if not isinstance(arn, str) or arn == "":
                continue

            try:
                # Resource Explorer's items use ``Arn`` as the canonical
                # identifier; promote it to both ``resource_id`` (since we
                # have nothing better) and ``arn``.
                entry = _normalize_to_resource_entry(rt, raw, region, "Arn", arn_field="Arn")
            except Exception as exc:  # noqa: BLE001 — defensive collector
                warnings.append(
                    PartialDataWarning(
                        service="resource-explorer-2",
                        region=region,
                        resource_id=arn,
                        error_code="NormalizationError",
                        message=str(exc) or exc.__class__.__name__,
                    )
                )
                continue
            entry.properties["_source"] = "core"
            resources.append(entry)

        return (resources, warnings)
