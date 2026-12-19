"""Collector for elb resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _collect_paginated, _normalize_to_resource_entry
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# Extended regional collectors — ELBv2 (task 7.1)
# (design.md §"Component 5: Source Tagging"; Requirements 7.1-7.4)
# ---------------------------------------------------------------------------


class ElbCollector:
    """Regional collector for ``AWS::ElasticLoadBalancingV2::LoadBalancer``.

    Issues a paginated ``elbv2.describe_load_balancers`` call per region.
    Collects Application Load Balancers and Network Load Balancers with
    their key properties for disposition planning.

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 4 (defensive scan completion), every per-call / per-item
    failure is converted into a single ``PartialDataWarning``; this class
    never raises out of ``collect``.
    """

    service_name: str = "elbv2"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every ELBv2 load balancer in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Every emitted entry has
        ``properties["_source"] == "extended"``. Per ``design.md``
        §"Defensive Collector Algorithm" any unexpected top-level error is
        converted into a single ``PartialDataWarning`` so the surrounding
        scan never aborts.
        """
        try:
            client = self._session.client("elbv2", region=region)

            def _elb_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                entry = _normalize_to_resource_entry(
                    "AWS::ElasticLoadBalancingV2::LoadBalancer",
                    raw,
                    region,
                    "LoadBalancerArn",
                    arn_field="LoadBalancerArn",
                )
                # Populate the expected properties from the raw response.
                entry.properties["name"] = raw.get("LoadBalancerName", "")
                entry.properties["arn"] = raw.get("LoadBalancerArn", "")
                entry.properties["type"] = raw.get("Type", "unknown")
                entry.properties["scheme"] = raw.get("Scheme", "unknown")
                entry.properties["vpc_id"] = raw.get("VpcId", "")
                entry.properties["state"] = raw.get("State", {}).get("Code", "unknown")
                entry.properties["dns_name"] = raw.get("DNSName", "")
                entry.properties["_source"] = "extended"
                return entry

            resources, warnings = _collect_paginated(
                client=client,
                operation="describe_load_balancers",
                items_path=("LoadBalancers",),
                service="elbv2",
                region=region,
                normalize=_elb_normalize,
            )

            return (resources, warnings)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="elbv2",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )
