"""Collector for ec2 resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import (
    _collect_paginated,
    _flatten_aws_tags,
    _normalize_to_resource_entry,
)
from acquirekit.outputs.schemas.inventory_schema import (
    PartialDataWarning,
    ResourceEntry,
    SubnetSummary,
    VpcSummary,
)

# ---------------------------------------------------------------------------
# EC2 collectors (task 6.1)
# (design.md §"Component 3" — Collector Catalog;
#  Requirements 3.1, 3.5, 3.6, 3.9)
# ---------------------------------------------------------------------------


class Ec2InstanceCollector:
    """Regional collector for ``AWS::EC2::Instance`` resources.

    Issues a single paginated ``ec2.describe_instances`` call per region and
    flattens the ``Reservations[*].Instances[*]`` list into one
    ``ResourceEntry`` per instance. The ``InstanceId`` field is promoted to
    ``ResourceEntry.resource_id``; everything else (state, instance type,
    tags, network interfaces, etc.) lands in ``properties`` so Modules 2 and
    3 can introspect it without refetching.

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 4 (defensive scan completion), every per-call / per-item
    failure is converted into a single ``PartialDataWarning`` by
    :func:`_collect_paginated`; this class never raises out of ``collect``.
    """

    service_name: str = "ec2"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every EC2 instance in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Terminated instances are skipped
        silently per the task 5.2 contract — they describe state that has
        already left the inventory.

        Per ``design.md`` §"Defensive Collector Algorithm" any unexpected
        top-level error (e.g., session/client construction failure outside
        the paginator helper's defensive surface) is converted into a
        single ``PartialDataWarning`` so the surrounding scan never aborts.
        """
        try:
            client = self._session.client("ec2", region=region)
            return _collect_paginated(
                client=client,
                operation="describe_instances",
                items_path=("Reservations", "Instances"),
                service="ec2",
                region=region,
                normalize=lambda raw: _ec2_instance_normalize(raw, region),
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


def _ec2_instance_normalize(raw: dict[str, Any], region: str) -> ResourceEntry | None:
    """Normalize one EC2 instance dict, dropping terminated instances.

    Terminated instances are silently skipped by returning ``None``: their
    state is by definition "no longer in the environment", so including
    them in the inventory would mislead Modules 2 / 3 / 4. Anything else
    (running, stopped, stopping, pending, shutting-down) is kept so the
    scorecard can flag stopped or under-utilized fleets.
    """
    state_block = raw.get("State")
    if isinstance(state_block, dict) and state_block.get("Name") == "terminated":
        return None
    entry = _normalize_to_resource_entry("AWS::EC2::Instance", raw, region, "InstanceId")
    entry.properties["_source"] = "core"
    return entry


class SecurityGroupCollector:
    """Regional collector for ``AWS::EC2::SecurityGroup`` resources.

    Issues a single paginated ``ec2.describe_security_groups`` call per
    region. ``GroupId`` is promoted to ``ResourceEntry.resource_id`` so
    Module 3 can correlate ingress / egress rule findings by group ID.
    """

    service_name: str = "ec2"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every security group in ``region``.

        Per ``design.md`` §"Defensive Collector Algorithm" any unexpected
        top-level error is converted into a single ``PartialDataWarning``
        so the surrounding scan never aborts.
        """
        try:
            client = self._session.client("ec2", region=region)

            def _sg_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                entry = _normalize_to_resource_entry(
                    "AWS::EC2::SecurityGroup", raw, region, "GroupId"
                )
                entry.properties["_source"] = "core"
                return entry

            return _collect_paginated(
                client=client,
                operation="describe_security_groups",
                items_path=("SecurityGroups",),
                service="ec2",
                region=region,
                normalize=_sg_normalize,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


class VpcCollector:
    """Regional collector for ``AWS::EC2::VPC`` plus VPC topology summaries.

    Per Requirement 3.9 the VPC collector does double duty:

    1. Emits one ``ResourceEntry`` of type ``AWS::EC2::VPC`` per VPC for the
       generic resource inventory (this is what
       :func:`RegionalCollector.collect` returns).
    2. Builds one :class:`VpcSummary` per VPC describing its subnets,
       NAT gateways, peering connections, primary + additional CIDRs, and
       per-subnet ``is_public`` status. The summaries are exposed via the
       :attr:`extra_summaries` attribute so :class:`DiscoveryScanner`
       (task 8.2) can populate ``EnvironmentInventory.vpcs`` after each
       ``collect()`` call.

    Topology lookup
    ---------------
    For each VPC discovered by ``ec2.describe_vpcs`` the collector issues
    four follow-up calls:

    * ``ec2.describe_subnets`` (filtered by ``vpc-id``) — populates
      ``VpcSummary.subnets``.
    * ``ec2.describe_route_tables`` (filtered by ``vpc-id``) — used to
      compute ``SubnetSummary.is_public``.
    * ``ec2.describe_nat_gateways`` (filtered by ``vpc-id``) — populates
      ``VpcSummary.nat_gateway_ids``.
    * ``ec2.describe_vpc_peering_connections`` (filtered by both
      ``requester-vpc-info.vpc-id`` and ``accepter-vpc-info.vpc-id``) —
      populates ``VpcSummary.peering_connection_ids``.

    A subnet is classified ``is_public=True`` when the route table
    associated with it (or the VPC's main route table when no explicit
    association exists) carries a default route ``0.0.0.0/0`` whose
    ``GatewayId`` starts with ``igw-``. Anything else (NAT, VGW, missing,
    blackhole) is treated as private.

    Defensive behaviour
    -------------------
    Per ``design.md`` §"Defensive Collector Algorithm" and Property 4, each
    follow-up call is wrapped so that an ``AccessDenied`` /
    ``UnauthorizedOperation`` / ``OptInRequired`` / ``EndpointConnection``
    failure produces a single ``PartialDataWarning`` and the
    ``VpcSummary`` is still emitted with whatever data was successfully
    collected. The top-level ``describe_vpcs`` call is similarly defensive:
    if it fails entirely the collector returns ``([], [warning])`` and
    leaves ``extra_summaries`` empty.
    """

    service_name: str = "ec2"

    def __init__(self, session: SessionManager) -> None:
        self._session = session
        #: Per-call list of :class:`VpcSummary` objects built during the
        #: most recent ``collect(region)`` invocation. The
        #: :class:`DiscoveryScanner` reads this after each call to populate
        #: ``EnvironmentInventory.vpcs`` (Requirement 3.9).
        self.extra_summaries: list[VpcSummary] = []

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every VPC in ``region`` plus its topology summary.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` and every :class:`VpcSummary` in
        :attr:`extra_summaries` has ``region == region`` (Requirement 3.5).
        Per ``design.md`` §"Defensive Collector Algorithm", any unexpected
        top-level exception is converted into a single
        ``PartialDataWarning`` so the surrounding scan never aborts.
        """
        # Reset per-call so re-invoking the collector for a different region
        # doesn't accumulate stale summaries from earlier calls.
        self.extra_summaries = []

        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            # Honour the "collect never raises" contract: convert any
            # unexpected error (e.g., session/client construction failure
            # outside the paginator helper's defensive surface) into a
            # single PartialDataWarning. ``extra_summaries`` is left as the
            # empty list set above so the scanner sees a clean slate.
            return (
                [],
                [
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("ec2", region=region)

        # Capture each raw VPC dict in addition to building a ResourceEntry,
        # because the topology builder below needs CidrBlockAssociationSet
        # and IsDefault to populate VpcSummary fields.
        raw_vpcs: list[dict[str, Any]] = []

        def _vpc_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
            entry = _normalize_to_resource_entry("AWS::EC2::VPC", raw, region, "VpcId")
            entry.properties["_source"] = "core"
            raw_vpcs.append(raw)
            return entry

        resources, warnings = _collect_paginated(
            client=client,
            operation="describe_vpcs",
            items_path=("Vpcs",),
            service="ec2",
            region=region,
            normalize=_vpc_normalize,
        )

        # Build one VpcSummary per VPC. Every follow-up call is wrapped in a
        # defensive helper that emits a PartialDataWarning instead of
        # propagating exceptions, so a broken describe_subnets call against
        # one VPC never aborts the others.
        for raw_vpc in raw_vpcs:
            vpc_id = raw_vpc.get("VpcId")
            if not isinstance(vpc_id, str) or vpc_id == "":
                # ``_collect_paginated`` already emitted a warning for this
                # case via the normalize callback; skip silently here.
                continue

            cidr_block = raw_vpc.get("CidrBlock")
            if not isinstance(cidr_block, str) or cidr_block == "":
                # The pydantic VpcSummary requires a non-empty primary CIDR;
                # a VPC without one is a contract violation we surface as a
                # warning and skip rather than crash.
                warnings.append(
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        resource_id=vpc_id,
                        error_code="NormalizationError",
                        message="VPC missing CidrBlock; skipping VpcSummary",
                    )
                )
                continue

            additional_cidrs = self._extract_additional_cidrs(raw_vpc, cidr_block)

            # Subnets: one describe_subnets call per VPC, filtered.
            subnets_raw, subnet_warnings = self._describe_with_filter(
                client=client,
                operation="describe_subnets",
                items_path=("Subnets",),
                filter_name="vpc-id",
                filter_value=vpc_id,
                region=region,
            )
            warnings.extend(subnet_warnings)

            # Route tables: needed for subnet is_public classification.
            route_tables_raw, rt_warnings = self._describe_with_filter(
                client=client,
                operation="describe_route_tables",
                items_path=("RouteTables",),
                filter_name="vpc-id",
                filter_value=vpc_id,
                region=region,
            )
            warnings.extend(rt_warnings)

            # NAT gateways: filter by vpc-id, collect NatGatewayId.
            nat_raw, nat_warnings = self._describe_with_filter(
                client=client,
                operation="describe_nat_gateways",
                items_path=("NatGateways",),
                filter_name="vpc-id",
                filter_value=vpc_id,
                region=region,
            )
            warnings.extend(nat_warnings)
            nat_gateway_ids = [
                ng["NatGatewayId"]
                for ng in nat_raw
                if isinstance(ng.get("NatGatewayId"), str) and ng["NatGatewayId"] != ""
            ]

            # Peering connections: a peering touches the VPC if it appears
            # in either the requester or accepter slot. We issue two
            # filtered calls and de-duplicate.
            peering_ids: list[str] = []
            seen_peering: set[str] = set()
            for filter_name in (
                "requester-vpc-info.vpc-id",
                "accepter-vpc-info.vpc-id",
            ):
                peer_raw, peer_warnings = self._describe_with_filter(
                    client=client,
                    operation="describe_vpc_peering_connections",
                    items_path=("VpcPeeringConnections",),
                    filter_name=filter_name,
                    filter_value=vpc_id,
                    region=region,
                )
                warnings.extend(peer_warnings)
                for peer in peer_raw:
                    peer_id = peer.get("VpcPeeringConnectionId")
                    if isinstance(peer_id, str) and peer_id != "" and peer_id not in seen_peering:
                        seen_peering.add(peer_id)
                        peering_ids.append(peer_id)

            # Build SubnetSummary list with is_public derived from route
            # tables. A subnet failure (bad CIDR / missing AZ) emits a
            # warning but does not abort the VPC.
            subnets, subnet_norm_warnings = self._build_subnet_summaries(
                subnets_raw=subnets_raw,
                route_tables_raw=route_tables_raw,
                vpc_id=vpc_id,
                region=region,
            )
            warnings.extend(subnet_norm_warnings)

            try:
                summary = VpcSummary(
                    vpc_id=vpc_id,
                    region=region,
                    cidr_block=cidr_block,
                    additional_cidr_blocks=additional_cidrs,
                    is_default=bool(raw_vpc.get("IsDefault", False)),
                    subnets=subnets,
                    nat_gateway_ids=nat_gateway_ids,
                    peering_connection_ids=peering_ids,
                    tags=_flatten_aws_tags(raw_vpc.get("Tags")),
                )
            except Exception as exc:  # noqa: BLE001 — defensive collector
                warnings.append(
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        resource_id=vpc_id,
                        error_code="NormalizationError",
                        message=f"Failed to build VpcSummary: {exc}",
                    )
                )
                continue

            self.extra_summaries.append(summary)

        return (resources, warnings)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_additional_cidrs(raw_vpc: dict[str, Any], primary_cidr: str) -> list[str]:
        """Return secondary IPv4 CIDR associations excluding the primary.

        ``CidrBlockAssociationSet`` always includes the primary CIDR; we
        filter it out so ``additional_cidr_blocks`` reflects only the
        secondaries. Disassociated / failed states are excluded so Module 3
        does not flag conflicts against CIDRs that no longer route traffic.
        """
        association_set = raw_vpc.get("CidrBlockAssociationSet")
        if not isinstance(association_set, list):
            return []
        result: list[str] = []
        for assoc in association_set:
            if not isinstance(assoc, dict):
                continue
            cidr = assoc.get("CidrBlock")
            if not isinstance(cidr, str) or cidr == "" or cidr == primary_cidr:
                continue
            state_block = assoc.get("CidrBlockState")
            if isinstance(state_block, dict):
                state = state_block.get("State")
                # Exclude disassociated / failing CIDRs; only "associated"
                # and "associating" represent currently routable space.
                if isinstance(state, str) and state not in {
                    "associated",
                    "associating",
                }:
                    continue
            result.append(cidr)
        return result

    def _describe_with_filter(
        self,
        *,
        client: Any,
        operation: str,
        items_path: tuple[str, ...],
        filter_name: str,
        filter_value: str,
        region: str,
    ) -> tuple[list[dict[str, Any]], list[PartialDataWarning]]:
        """Run a paginated ``Describe*`` filtered by ``vpc-id`` (or similar).

        Returns the raw item dicts (not normalized to ``ResourceEntry``)
        because the VPC topology builder needs the original AWS shape
        (``Tags``, ``Associations``, ``Routes``, etc.) to compute
        ``is_public`` and to extract IDs. The defensive paginator helper
        is reused via a passthrough ``normalize`` callback that wraps each
        raw dict in a transient ``ResourceEntry``; we then unwrap back to
        the dict by capturing in a closure.

        Why not call ``client.get_paginator(...)`` directly here? Because
        ``_collect_paginated`` centralizes the AccessDenied / OptIn /
        Endpoint-error → PartialDataWarning conversion, and we want every
        sub-call to share the exact same defensive surface.
        """
        captured: list[dict[str, Any]] = []

        def _capture(raw: dict[str, Any]) -> ResourceEntry | None:
            # We intentionally do not build a ResourceEntry — these items
            # are intermediate topology data, not resources for the
            # inventory's flat resource list. Returning ``None`` skips the
            # entry without a warning while letting us harvest the raw dict.
            captured.append(raw)
            return None

        _, warnings = _collect_paginated(
            client=client,
            operation=operation,
            items_path=items_path,
            service="ec2",
            region=region,
            normalize=_capture,
            paginate_kwargs={"Filters": [{"Name": filter_name, "Values": [filter_value]}]},
        )
        return (captured, warnings)

    @staticmethod
    def _build_subnet_summaries(
        *,
        subnets_raw: list[dict[str, Any]],
        route_tables_raw: list[dict[str, Any]],
        vpc_id: str,
        region: str,
    ) -> tuple[list[SubnetSummary], list[PartialDataWarning]]:
        """Build ``SubnetSummary`` list, deriving ``is_public`` from RTs.

        Algorithm: for each subnet, find the route table whose
        ``Associations`` explicitly reference its ``SubnetId``. If none
        exists, fall back to the VPC's main route table (the one whose
        association has ``Main=True``). The subnet is public when the
        chosen route table has a default route (``0.0.0.0/0``) targeting
        an Internet Gateway (``GatewayId`` starts with ``igw-``).
        """
        # Index route tables by explicit subnet associations and find the
        # main RT for the VPC.
        rt_by_subnet: dict[str, dict[str, Any]] = {}
        main_rt: dict[str, Any] | None = None
        for rt in route_tables_raw:
            associations = rt.get("Associations")
            if not isinstance(associations, list):
                continue
            for assoc in associations:
                if not isinstance(assoc, dict):
                    continue
                if assoc.get("Main") is True and main_rt is None:
                    main_rt = rt
                subnet_id = assoc.get("SubnetId")
                if isinstance(subnet_id, str) and subnet_id != "":
                    rt_by_subnet[subnet_id] = rt

        summaries: list[SubnetSummary] = []
        warnings: list[PartialDataWarning] = []

        for raw_subnet in subnets_raw:
            subnet_id = raw_subnet.get("SubnetId")
            cidr = raw_subnet.get("CidrBlock")
            az = raw_subnet.get("AvailabilityZone")

            if (
                not isinstance(subnet_id, str)
                or subnet_id == ""
                or not isinstance(cidr, str)
                or cidr == ""
                or not isinstance(az, str)
                or az == ""
            ):
                warnings.append(
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        resource_id=subnet_id if isinstance(subnet_id, str) else None,
                        error_code="NormalizationError",
                        message=(
                            f"Subnet in VPC {vpc_id!r} missing required "
                            "fields (SubnetId/CidrBlock/AvailabilityZone)"
                        ),
                    )
                )
                continue

            chosen_rt = rt_by_subnet.get(subnet_id) or main_rt
            is_public = _route_table_is_public(chosen_rt)

            try:
                summaries.append(
                    SubnetSummary(
                        subnet_id=subnet_id,
                        cidr_block=cidr,
                        availability_zone=az,
                        is_public=is_public,
                    )
                )
            except Exception as exc:  # noqa: BLE001 — defensive collector
                warnings.append(
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        resource_id=subnet_id,
                        error_code="NormalizationError",
                        message=f"Failed to build SubnetSummary: {exc}",
                    )
                )

        return (summaries, warnings)


def _route_table_is_public(rt: dict[str, Any] | None) -> bool:
    """Return True iff ``rt`` has a default route via an Internet Gateway.

    A subnet is "public" when the route table associated with it (or the
    VPC's main route table when no explicit association exists) carries a
    route whose ``DestinationCidrBlock == "0.0.0.0/0"`` and whose
    ``GatewayId`` starts with ``igw-``. Default routes targeting NAT
    gateways, virtual private gateways, transit gateways, or blackhole
    states are explicitly *not* public.
    """
    if not isinstance(rt, dict):
        return False
    routes = rt.get("Routes")
    if not isinstance(routes, list):
        return False
    for route in routes:
        if not isinstance(route, dict):
            continue
        if route.get("DestinationCidrBlock") != "0.0.0.0/0":
            continue
        gateway_id = route.get("GatewayId")
        if isinstance(gateway_id, str) and gateway_id.startswith("igw-"):
            return True
    return False
