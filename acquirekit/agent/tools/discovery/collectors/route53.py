"""Collector for route53 resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _collect_paginated, _extract_client_error_code
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# Extended global collectors — Route53 (task 11.1)
# (design.md §"Function 5: Route53Collector.collect (GlobalCollector)";
#  Requirements 5.1, 5.2, 5.3, 5.4, 5.5, 5.6)
# ---------------------------------------------------------------------------


class Route53Collector:
    """Global collector for Route 53 hosted zones and record sets.

    Walks Route 53 in two steps:

    1. ``route53.list_hosted_zones`` (paginated via ``Marker``/``IsTruncated``)
       → list of hosted zone dicts. Each zone becomes an
       ``AWS::Route53::HostedZone`` entry with properties: ``zone_name``,
       ``zone_id``, ``record_count``, ``is_private``.
    2. For each zone, ``route53.list_resource_record_sets`` (paginated via
       ``NextRecordName``/``NextRecordType``) → list of record set dicts.
       Each becomes an ``AWS::Route53::RecordSet`` entry with properties:
       ``record_name``, ``record_type``, ``ttl``.

    Per-zone failures emit a single :class:`PartialDataWarning` and the
    collector continues with the next zone (Property 4, Property 15:
    extended collector defensive completion). The collector never raises
    out of ``collect``.

    All emitted entries have ``region="global"`` and
    ``properties["_source"] = "extended"`` (Requirements 5.4, 5.6).
    """

    service_name: str = "route53"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every Route 53 hosted zone and its record sets.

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
                        service="route53",
                        region="global",
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("route53", region=None)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # ------------------------------------------------------------------
        # Step 1: list_hosted_zones (paginated via Marker/IsTruncated).
        # ------------------------------------------------------------------
        zones: list[dict[str, Any]] = []

        def _capture_zone(raw: dict[str, Any]) -> ResourceEntry | None:
            zones.append(raw)
            return None

        _, list_warnings = _collect_paginated(
            client=client,
            operation="list_hosted_zones",
            items_path=("HostedZones",),
            service="route53",
            region="global",
            normalize=_capture_zone,
        )
        warnings.extend(list_warnings)

        # ------------------------------------------------------------------
        # Step 2: For each zone, emit a HostedZone entry and enumerate
        # record sets.
        # ------------------------------------------------------------------
        for zone in zones:
            raw_zone_id = zone.get("Id", "")
            # Zone ID comes as "/hostedzone/Z123..." — strip the prefix for
            # cleaner output.
            zone_id = raw_zone_id
            if isinstance(zone_id, str) and zone_id.startswith("/hostedzone/"):
                zone_id = zone_id[len("/hostedzone/") :]

            zone_name = zone.get("Name", "")
            record_count = zone.get("ResourceRecordSetCount", 0)
            config = zone.get("Config", {})
            is_private = config.get("PrivateZone", False) if isinstance(config, dict) else False

            if not isinstance(zone_id, str) or zone_id == "":
                warnings.append(
                    PartialDataWarning(
                        service="route53",
                        region="global",
                        error_code="NormalizationError",
                        message="route53.list_hosted_zones item missing Id",
                    )
                )
                continue

            # Emit the HostedZone resource entry.
            zone_entry = ResourceEntry(
                resource_type="AWS::Route53::HostedZone",
                resource_id=zone_id,
                arn=None,
                region="global",
                tags={},
                properties={
                    "zone_name": zone_name,
                    "zone_id": zone_id,
                    "record_count": record_count,
                    "is_private": is_private,
                    "_source": "extended",
                },
            )
            resources.append(zone_entry)

            # Step 2b: list_resource_record_sets for this zone.
            # Per-zone failures emit PartialDataWarning and continue to the
            # next zone (Property 4, Property 15).
            try:
                record_resources, record_warnings = self._collect_record_sets(client, zone_id)
                resources.extend(record_resources)
                warnings.extend(record_warnings)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="route53",
                        region="global",
                        resource_id=zone_id,
                        error_code=code or "ClientError",
                        message=(
                            f"route53.list_resource_record_sets failed for zone {zone_id}: {exc}"
                        ),
                    )
                )
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="route53",
                        region="global",
                        resource_id=zone_id,
                        error_code="UnexpectedError",
                        message=(
                            f"route53.list_resource_record_sets unexpected "
                            f"failure for zone {zone_id} "
                            f"({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )

        return (resources, warnings)

    def _collect_record_sets(
        self, client: Any, zone_id: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect all record sets for a single hosted zone.

        Uses ``_collect_paginated`` with ``HostedZoneId`` kwarg. Each record
        set becomes an ``AWS::Route53::RecordSet`` entry.
        """

        def _normalize_record(raw: dict[str, Any]) -> ResourceEntry | None:
            record_name = raw.get("Name", "")
            record_type = raw.get("Type", "")
            ttl = raw.get("TTL")

            if not isinstance(record_name, str) or record_name == "":
                return None

            return ResourceEntry(
                resource_type="AWS::Route53::RecordSet",
                resource_id=f"{zone_id}:{record_name}:{record_type}",
                arn=None,
                region="global",
                tags={},
                properties={
                    "record_name": record_name,
                    "record_type": record_type,
                    "ttl": ttl,
                    "_source": "extended",
                },
            )

        return _collect_paginated(
            client=client,
            operation="list_resource_record_sets",
            items_path=("ResourceRecordSets",),
            service="route53",
            region="global",
            normalize=_normalize_record,
            paginate_kwargs={"HostedZoneId": zone_id},
        )
