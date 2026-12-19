"""Security group analyzer."""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable
from typing import Any

from acquirekit.agent.tools.conflicts.common import _make_conflict_id
from acquirekit.outputs.schemas.conflict_schema import AnalysisWarning, ConflictEntry, ConflictType
from acquirekit.outputs.schemas.inventory_schema import (
    EnvironmentInventory,
    ResourceEntry,
    Severity,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Analyzer 4: SecurityGroupAnalyzer (Requirement 5)
# ---------------------------------------------------------------------------


# CloudFormation-style resource type the SecurityGroupAnalyzer filters on when
# pulling security groups out of an inventory's ``resources`` list (Req 5.6).
_SECURITY_GROUP_TYPE: str = "AWS::EC2::SecurityGroup"


# The "open to the world" IPv4 source CIDR. An ingress rule allowing this
# source exposes the rule's ports to all inbound traffic (Req 5.2, 5.3).
_OPEN_IPV4: str = "0.0.0.0/0"


# Ports whose exposure to ``0.0.0.0/0`` is treated as CRITICAL rather than HIGH
# (Req 5.3). These front remote-administration and database engines:
#   22    SSH                3389  RDP
#   3306  MySQL/Aurora       5432  PostgreSQL
#   1433  MS SQL Server      27017 MongoDB
#   6379  Redis
_SENSITIVE_PORTS: frozenset[int] = frozenset({22, 3389, 3306, 5432, 1433, 27017, 6379})


class SecurityGroupAnalyzer:
    """Detect security group ingress conflicts (Requirement 5).

    Security groups are extracted from each inventory's ``resources`` list by
    filtering for ``resource_type == "AWS::EC2::SecurityGroup"`` (Req 5.6). The
    raw EC2 ``describe_security_groups`` payload is stored on
    :attr:`ResourceEntry.properties` by Module 1's ``SecurityGroupCollector``
    (minus the promoted ``GroupId`` and the flattened ``Tags`` list), so ingress
    rules are read from ``properties["IpPermissions"]`` — the native EC2
    ``IpPermissions`` shape — and the owning VPC from ``properties["VpcId"]``.

    Each ``IpPermissions`` entry has the shape::

        {
            "IpProtocol": "tcp",            # "tcp" | "udp" | "icmp" | "-1" (all)
            "FromPort": 22,                 # absent when IpProtocol == "-1"
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "..."}],
            ...
        }

    The analyzer produces ``SECURITY_GROUP_OVERLAP`` conflicts for:

    * **Open-to-the-world ingress** (Req 5.2, 5.3): any acquired ingress rule
      whose ``IpRanges`` allow ``0.0.0.0/0``. Severity is ``CRITICAL`` when the
      rule's port range covers any sensitive port (22, 3389, 3306, 5432, 1433,
      27017, 6379) — including the "all traffic" protocol ``-1`` which covers
      every port — and ``HIGH`` otherwise (Req 10.1, 10.2).
    * **Asymmetric cross-VPC exposure** (Req 5.1): an acquired ingress rule
      whose (non-world) source CIDR overlaps a parent VPC CIDR block, where no
      parent security group has a matching ingress allowance covering the
      acquired CIDR. Peering the two VPCs would silently grant the acquired
      side inbound access the parent never reciprocally permits.

    Each entry records the security group IDs, the offending rule's protocol /
    port range / source CIDR, and the affected VPC IDs in ``metadata`` (Req
    5.4) plus a restrict-the-source resolution (Req 5.5).

    The analyzer is **defensive** (Req 9.2): a malformed security group or rule
    is skipped with an :class:`AnalysisWarning` rather than raising, and it
    **never calls any AWS API** (Req 9.4).
    """

    #: Analyzer name used in :class:`AnalysisWarning` entries and log records.
    name: str = "SecurityGroupAnalyzer"

    # -- extraction helpers -------------------------------------------------

    @staticmethod
    def _security_groups(
        inventory: EnvironmentInventory,
    ) -> list[ResourceEntry]:
        """Return every ``AWS::EC2::SecurityGroup`` resource in ``inventory``.

        Filters ``inventory.resources`` by ``resource_type`` (Req 5.6). All
        other resource types are ignored.
        """
        return [
            resource
            for resource in inventory.resources
            if resource.resource_type == _SECURITY_GROUP_TYPE
        ]

    def _ingress_rules(
        self,
        sg: ResourceEntry,
        warnings: list[AnalysisWarning] | None = None,
    ) -> list[dict[str, Any]]:
        """Return the ``IpPermissions`` (ingress) rule list for ``sg``.

        Reads the native EC2 ``IpPermissions`` shape from
        ``sg.properties["IpPermissions"]`` (Req 5.6). An **absent** key yields
        an empty list silently — a security group with no ingress rules is
        normal, not an error. A key that is **present but malformed** (not a
        list, or containing non-dict rule items) is genuinely bad data: the
        offending value is skipped and an :class:`AnalysisWarning` is appended
        when ``warnings`` is provided (Req 9.2), never raised.
        """
        if "IpPermissions" not in sg.properties:
            return []
        rules = sg.properties.get("IpPermissions")
        if not isinstance(rules, list):
            if warnings is not None:
                message = (
                    f"security group {sg.resource_id!r} has a non-list "
                    f"'IpPermissions' value; treating ingress as absent"
                )
                logger.warning("SecurityGroupAnalyzer %s", message)
                warnings.append(
                    AnalysisWarning(
                        analyzer=self.name,
                        message=message,
                        skipped_resource=sg.resource_id,
                    )
                )
            return []
        valid: list[dict[str, Any]] = []
        for rule in rules:
            if isinstance(rule, dict):
                valid.append(rule)
            elif warnings is not None:
                message = (
                    f"security group {sg.resource_id!r} has a non-dict ingress "
                    f"rule item; skipping it"
                )
                logger.warning("SecurityGroupAnalyzer %s", message)
                warnings.append(
                    AnalysisWarning(
                        analyzer=self.name,
                        message=message,
                        skipped_resource=sg.resource_id,
                    )
                )
        return valid

    @staticmethod
    def _rule_cidrs(rule: dict[str, Any]) -> list[str]:
        """Return the IPv4 source CIDRs (``IpRanges[*].CidrIp``) of ``rule``.

        Malformed ``IpRanges`` entries (non-dict items, missing ``CidrIp``,
        non-string CIDRs) are skipped so a single bad range never aborts the
        rule (Req 9.2).
        """
        ip_ranges = rule.get("IpRanges")
        if not isinstance(ip_ranges, list):
            return []
        cidrs: list[str] = []
        for entry in ip_ranges:
            if not isinstance(entry, dict):
                continue
            cidr = entry.get("CidrIp")
            if isinstance(cidr, str) and cidr != "":
                cidrs.append(cidr)
        return cidrs

    @staticmethod
    def _port_range(rule: dict[str, Any]) -> tuple[int | None, int | None, str]:
        """Return ``(from_port, to_port, protocol)`` for ``rule``.

        ``IpProtocol`` ``"-1"`` denotes "all protocols / all ports" and, per the
        EC2 API, omits ``FromPort`` / ``ToPort`` — represented here as
        ``(None, None, "-1")``. ``FromPort`` / ``ToPort`` are coerced to ``int``
        when present and integral, else left as ``None``.
        """
        protocol = rule.get("IpProtocol")
        protocol_str = protocol if isinstance(protocol, str) else str(protocol)

        def _coerce(value: Any) -> int | None:
            if isinstance(value, bool):  # guard: bool is an int subclass
                return None
            if isinstance(value, int):
                return value
            return None

        return _coerce(rule.get("FromPort")), _coerce(rule.get("ToPort")), protocol_str

    @classmethod
    def _covers_sensitive_port(
        cls, from_port: int | None, to_port: int | None, protocol: str
    ) -> bool:
        """Return True when the rule's port range exposes a sensitive port.

        The "all traffic" protocol ``"-1"`` covers every port (and therefore
        every sensitive port). A rule with no explicit port bounds is treated
        conservatively as covering all ports. Otherwise the ``[from_port,
        to_port]`` inclusive range is tested against the sensitive-port set
        (Req 5.3).
        """
        if protocol == "-1":
            return True
        if from_port is None or to_port is None:
            # No explicit bounds — conservatively treat as all ports so an
            # under-specified open rule is not mis-classified as low risk.
            return True
        low, high = (from_port, to_port) if from_port <= to_port else (to_port, from_port)
        return any(low <= port <= high for port in _SENSITIVE_PORTS)

    @staticmethod
    def _port_label(from_port: int | None, to_port: int | None, protocol: str) -> str:
        """Render a human-readable port-range label for titles / descriptions."""
        if protocol == "-1":
            return "all ports (all protocols)"
        proto = protocol if protocol else "tcp"
        if from_port is None and to_port is None:
            return f"all {proto} ports"
        if from_port == to_port:
            return f"{proto}/{from_port}"
        return f"{proto}/{from_port}-{to_port}"

    @staticmethod
    def _sg_id(sg: ResourceEntry) -> str:
        """Return the security group ID (the promoted ``GroupId``)."""
        return sg.resource_id

    @staticmethod
    def _sg_vpc_id(sg: ResourceEntry) -> str:
        """Return the owning VPC ID from ``properties``; ``''`` when absent."""
        vpc_id = sg.properties.get("VpcId")
        return vpc_id if isinstance(vpc_id, str) else ""

    # -- relational (Req 5.1) helpers --------------------------------------

    def _parent_vpc_networks(
        self,
        parent: EnvironmentInventory,
        warnings: list[AnalysisWarning],
    ) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]]:
        """Return parsed parent VPC CIDRs as ``(network, vpc_id)`` tuples.

        Both the primary ``cidr_block`` and every ``additional_cidr_blocks``
        entry are included. Malformed CIDRs are skipped with an
        :class:`AnalysisWarning` (Req 9.2).
        """
        networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
        for vpc in parent.vpcs:
            for cidr in [vpc.cidr_block, *vpc.additional_cidr_blocks]:
                try:
                    networks.append((ipaddress.ip_network(cidr, strict=False), vpc.vpc_id))
                except ValueError as exc:
                    message = f"malformed parent VPC CIDR {cidr!r} on {vpc.vpc_id}: {exc}"
                    logger.warning("SecurityGroupAnalyzer skipping %s", message)
                    warnings.append(
                        AnalysisWarning(
                            analyzer=self.name,
                            message=message,
                            skipped_resource=vpc.vpc_id,
                        )
                    )
        return networks

    def _parent_ingress_networks(
        self,
        parent: EnvironmentInventory,
        warnings: list[AnalysisWarning],
    ) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """Return every parsed source CIDR allowed by any parent SG ingress.

        Used to decide whether the parent already has a "matching ingress
        allowance" for an acquired source CIDR (Req 5.1). Malformed CIDRs are
        skipped silently here (they are not attributable to an acquired
        resource); the acquired-side scan still surfaces its own warnings.
        """
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for sg in self._security_groups(parent):
            for rule in self._ingress_rules(sg):
                for cidr in self._rule_cidrs(rule):
                    try:
                        networks.append(ipaddress.ip_network(cidr, strict=False))
                    except ValueError:
                        continue
        return networks

    # -- main entry point ---------------------------------------------------

    def analyze(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> tuple[list[ConflictEntry], list[AnalysisWarning]]:
        """Return all SECURITY_GROUP_OVERLAP conflicts plus per-rule warnings.

        See the class docstring and ``design.md`` §"Component 6:
        ``SecurityGroupAnalyzer``" for the full contract. A malformed security
        group or rule is skipped with an :class:`AnalysisWarning` and never
        raised (Req 9.2); no AWS API is called (Req 9.4).
        """
        conflicts: list[ConflictEntry] = []
        warnings: list[AnalysisWarning] = []
        seen_ids: set[str] = set()

        def _add(entry: ConflictEntry) -> None:
            if entry.conflict_id not in seen_ids:
                seen_ids.add(entry.conflict_id)
                conflicts.append(entry)

        # Pre-compute parent context for the relational rule (Req 5.1). Built
        # once so the per-rule scan stays linear in acquired rules.
        parent_vpc_nets = self._parent_vpc_networks(parent, warnings)
        parent_ingress_nets = self._parent_ingress_networks(parent, warnings)

        for sg in self._security_groups(acquired):
            sg_id = self._sg_id(sg)
            vpc_id = self._sg_vpc_id(sg)
            try:
                rules = self._ingress_rules(sg, warnings)
            except Exception as exc:  # pragma: no cover - defensive guard
                message = (
                    f"skipping acquired security group {sg_id!r}: ingress "
                    f"rules could not be read: {exc}"
                )
                logger.warning("SecurityGroupAnalyzer %s", message)
                warnings.append(
                    AnalysisWarning(
                        analyzer=self.name,
                        message=message,
                        skipped_resource=sg_id,
                    )
                )
                continue

            for rule in rules:
                try:
                    from_port, to_port, protocol = self._port_range(rule)
                    port_label = self._port_label(from_port, to_port, protocol)
                    cidrs = self._rule_cidrs(rule)

                    for cidr in cidrs:
                        if cidr == _OPEN_IPV4:
                            # Req 5.2 / 5.3 — open-to-the-world ingress.
                            self._emit_open_world(
                                _add,
                                sg_id=sg_id,
                                vpc_id=vpc_id,
                                from_port=from_port,
                                to_port=to_port,
                                protocol=protocol,
                                port_label=port_label,
                            )
                            continue

                        # Req 5.1 — asymmetric cross-VPC exposure. Skip the
                        # world CIDR (already handled above) and only flag when
                        # the acquired source overlaps a parent VPC CIDR with no
                        # matching parent ingress allowance.
                        self._maybe_emit_cross_vpc(
                            _add,
                            sg_id=sg_id,
                            vpc_id=vpc_id,
                            cidr=cidr,
                            from_port=from_port,
                            to_port=to_port,
                            protocol=protocol,
                            port_label=port_label,
                            parent_vpc_nets=parent_vpc_nets,
                            parent_ingress_nets=parent_ingress_nets,
                            warnings=warnings,
                        )
                except Exception as exc:
                    # Req 9.2 — a malformed rule is skipped with a warning.
                    message = (
                        f"skipping malformed ingress rule on acquired security "
                        f"group {sg_id!r}: {exc}"
                    )
                    logger.warning("SecurityGroupAnalyzer %s", message)
                    warnings.append(
                        AnalysisWarning(
                            analyzer=self.name,
                            message=message,
                            skipped_resource=sg_id,
                        )
                    )
                    continue

        return conflicts, warnings

    # -- conflict builders --------------------------------------------------

    def _emit_open_world(
        self,
        _add: Callable[[ConflictEntry], None],
        *,
        sg_id: str,
        vpc_id: str,
        from_port: int | None,
        to_port: int | None,
        protocol: str,
        port_label: str,
    ) -> None:
        """Build the open-to-``0.0.0.0/0`` conflict (Req 5.2, 5.3, 10.1, 10.2)."""
        sensitive = self._covers_sensitive_port(from_port, to_port, protocol)
        severity = Severity.CRITICAL if sensitive else Severity.HIGH

        conflict_id = _make_conflict_id(
            ConflictType.SECURITY_GROUP_OVERLAP,
            sg_id,
            "open_world",
            protocol,
            str(from_port),
            str(to_port),
            _OPEN_IPV4,
        )

        sensitive_note = (
            " The exposed range includes a sensitive administration/database "
            "port (one of 22, 3389, 3306, 5432, 1433, 27017, 6379), so peering "
            "would expose critical services to the entire internet."
            if sensitive
            else " Peering would expose the parent network to unrestricted "
            "inbound access on these ports."
        )

        _add(
            ConflictEntry(
                conflict_id=conflict_id,
                conflict_type=ConflictType.SECURITY_GROUP_OVERLAP,
                severity=severity,
                title=(f"Security group {sg_id} allows {port_label} from {_OPEN_IPV4}"),
                description=(
                    f"Acquired security group {sg_id}"
                    + (f" (VPC {vpc_id})" if vpc_id else "")
                    + f" has an ingress rule allowing {port_label} from "
                    f"{_OPEN_IPV4} (all IPv4 traffic)." + sensitive_note
                ),
                acquired_resource_id=sg_id,
                parent_resource_id="",
                recommended_resolution=(
                    f"Restrict the source CIDR on security group {sg_id} from "
                    f"{_OPEN_IPV4} to the specific required ranges (e.g. the "
                    f"parent VPC or trusted office CIDRs) before peering, and "
                    f"narrow the port range to only the ports the workload "
                    f"requires."
                ),
                metadata={
                    "security_group_id": sg_id,
                    "vpc_id": vpc_id,
                    "protocol": protocol,
                    "from_port": from_port,
                    "to_port": to_port,
                    "source_cidr": _OPEN_IPV4,
                    "sensitive_port": sensitive,
                    "rule": "open_to_world",
                },
            )
        )

    def _maybe_emit_cross_vpc(
        self,
        _add: Callable[[ConflictEntry], None],
        *,
        sg_id: str,
        vpc_id: str,
        cidr: str,
        from_port: int | None,
        to_port: int | None,
        protocol: str,
        port_label: str,
        parent_vpc_nets: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]],
        parent_ingress_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
        warnings: list[AnalysisWarning],
    ) -> None:
        """Flag acquired ingress overlapping a parent VPC CIDR (Req 5.1).

        The conflict is raised only when the acquired source CIDR overlaps at
        least one parent VPC CIDR **and** no parent security group has an
        ingress allowance whose source CIDR overlaps the acquired CIDR (no
        matching parent allowance). Severity is ``HIGH``: the asymmetry would
        grant the acquired side inbound access the parent never reciprocally
        permits once the VPCs are peered (Req 10.2).
        """
        try:
            source_net = ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            message = f"malformed source CIDR {cidr!r} on acquired security group {sg_id!r}: {exc}"
            logger.warning("SecurityGroupAnalyzer skipping %s", message)
            warnings.append(
                AnalysisWarning(
                    analyzer=self.name,
                    message=message,
                    skipped_resource=sg_id,
                )
            )
            return

        overlapping_vpc_id: str | None = None
        overlapping_vpc_cidr: str | None = None
        for net, parent_vpc_id in parent_vpc_nets:
            if source_net.overlaps(net):
                overlapping_vpc_id = parent_vpc_id
                overlapping_vpc_cidr = str(net)
                break
        if overlapping_vpc_id is None:
            return  # source does not reach any parent VPC — nothing to flag

        # A "matching parent allowance" is any parent SG ingress whose source
        # CIDR overlaps the acquired CIDR. If one exists, the access is mutual
        # and not a conflict.
        if any(source_net.overlaps(net) for net in parent_ingress_nets):
            return

        conflict_id = _make_conflict_id(
            ConflictType.SECURITY_GROUP_OVERLAP,
            sg_id,
            "cross_vpc",
            overlapping_vpc_id,
            protocol,
            str(from_port),
            str(to_port),
            cidr,
        )

        _add(
            ConflictEntry(
                conflict_id=conflict_id,
                conflict_type=ConflictType.SECURITY_GROUP_OVERLAP,
                severity=Severity.HIGH,
                title=(
                    f"Security group {sg_id} ingress {port_label} from {cidr} "
                    f"overlaps parent VPC {overlapping_vpc_id}"
                ),
                description=(
                    f"Acquired security group {sg_id}"
                    + (f" (VPC {vpc_id})" if vpc_id else "")
                    + f" allows {port_label} ingress from {cidr}, which "
                    f"overlaps parent VPC {overlapping_vpc_id} CIDR "
                    f"{overlapping_vpc_cidr}. No parent security group has a "
                    f"matching ingress allowance for this range, so peering the "
                    f"VPCs would grant the acquired side inbound access the "
                    f"parent does not reciprocally permit."
                ),
                acquired_resource_id=sg_id,
                parent_resource_id=overlapping_vpc_id,
                recommended_resolution=(
                    f"Restrict the source CIDR on security group {sg_id} to the "
                    f"specific required ranges before peering, or add a matching "
                    f"scoped ingress allowance on the parent side, so cross-VPC "
                    f"access is explicit and symmetric rather than implicit."
                ),
                metadata={
                    "security_group_id": sg_id,
                    "vpc_id": vpc_id,
                    "protocol": protocol,
                    "from_port": from_port,
                    "to_port": to_port,
                    "source_cidr": cidr,
                    "parent_vpc_id": overlapping_vpc_id,
                    "parent_vpc_cidr": overlapping_vpc_cidr,
                    "rule": "cross_vpc_overlap_no_allowance",
                },
            )
        )
