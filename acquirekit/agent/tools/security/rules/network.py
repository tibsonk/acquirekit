"""Network rules."""

from __future__ import annotations

from acquirekit.agent.tools.security.baseline import BaselineRule, DimensionBaseline
from acquirekit.agent.tools.security.gaps import generate_gap_id
from acquirekit.agent.tools.security.rules.base import _RuleBase
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.scorecard_schema import SecurityDimension, SecurityGap


class NetworkRules(_RuleBase):
    """Network dimension rules (and the port helpers they use)."""

    # ------------------------------------------------------------------
    # Network dimension (Requirement 2.4)
    # ------------------------------------------------------------------

    def _evaluate_network(
        self,
        inventory: EnvironmentInventory,
        dim_baseline: DimensionBaseline,
    ) -> list[SecurityGap]:
        """Detect network security gaps: unrestricted ingress on sensitive
        ports (CRITICAL) and unrestricted ingress on other ports (HIGH).

        Checks Security Group resources for IpPermissions entries that allow
        0.0.0.0/0 ingress. Sensitive ports are defined in the baseline rule's
        ``sensitive_ports`` field.

        Per-resource fault isolation: if a single resource raises during
        evaluation, it is logged and skipped (Requirement 3.4, 9.1).

        Args:
            inventory: The validated environment inventory.
            dim_baseline: The Network dimension's baseline rules.

        Returns:
            List of ``SecurityGap`` entries for detected Network violations.
        """
        gaps: list[SecurityGap] = []
        skipped = 0

        # Build a lookup of rules by check_type for easy access.
        rules_by_type: dict[str, BaselineRule] = {
            rule.check_type: rule for rule in dim_baseline.rules
        }

        # Get sensitive ports from the baseline rule.
        sensitive_rule = rules_by_type.get("unrestricted_ingress_sensitive")
        other_rule = rules_by_type.get("unrestricted_ingress_other")

        sensitive_ports: list[int] = []
        if sensitive_rule and sensitive_rule.sensitive_ports:
            sensitive_ports = sensitive_rule.sensitive_ports

        for resource in inventory.resources:
            try:
                if resource.resource_type != "AWS::EC2::SecurityGroup":
                    continue

                resource_id = resource.arn or resource.resource_id
                ip_permissions = resource.properties.get("IpPermissions", [])

                for perm in ip_permissions:
                    # Check if any IpRange has 0.0.0.0/0 (unrestricted).
                    ip_ranges = perm.get("IpRanges", [])
                    has_open_cidr = any(r.get("CidrIp") == "0.0.0.0/0" for r in ip_ranges)

                    if not has_open_cidr:
                        continue

                    from_port = perm.get("FromPort")
                    to_port = perm.get("ToPort")

                    # Determine if this rule exposes sensitive ports.
                    exposes_sensitive = self._exposes_sensitive_port(
                        from_port, to_port, sensitive_ports
                    )

                    if exposes_sensitive and sensitive_rule:
                        rule = sensitive_rule
                        port_desc = self._describe_port_range(from_port, to_port)
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id(
                                    "Network",
                                    resource_id,
                                    f"{rule.check_type}_{from_port}_{to_port}",
                                ),
                                dimension=SecurityDimension.NETWORK,
                                finding=(
                                    f"Security group '{resource.resource_id}' "
                                    f"allows unrestricted ingress (0.0.0.0/0) "
                                    f"on sensitive port(s) {port_desc}."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"Security group '{resource.resource_id}' "
                                    f"has inbound rule allowing 0.0.0.0/0 on "
                                    f"port(s) {port_desc}."
                                ),
                                required_state=(
                                    rule.required_state
                                    or "No unrestricted ingress on sensitive ports"
                                ),
                                remediation=(
                                    "Restrict the ingress rule to specific "
                                    "CIDR blocks or security groups that "
                                    "require access. For SSH (22), use a "
                                    "bastion host or AWS Systems Manager "
                                    "Session Manager instead."
                                ),
                                estimated_effort_hours=1.0,
                                resource_id=resource_id,
                                metadata={
                                    "check_type": rule.check_type,
                                    "security_group_id": resource.resource_id,
                                    "from_port": from_port,
                                    "to_port": to_port,
                                    "cidr": "0.0.0.0/0",
                                },
                            )
                        )
                    elif not exposes_sensitive and other_rule:
                        rule = other_rule
                        port_desc = self._describe_port_range(from_port, to_port)
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id(
                                    "Network",
                                    resource_id,
                                    f"{rule.check_type}_{from_port}_{to_port}",
                                ),
                                dimension=SecurityDimension.NETWORK,
                                finding=(
                                    f"Security group '{resource.resource_id}' "
                                    f"allows unrestricted ingress (0.0.0.0/0) "
                                    f"on port(s) {port_desc}."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"Security group '{resource.resource_id}' "
                                    f"has inbound rule allowing 0.0.0.0/0 on "
                                    f"port(s) {port_desc}."
                                ),
                                required_state=(
                                    rule.required_state
                                    or "No unrestricted ingress from 0.0.0.0/0 on any port"
                                ),
                                remediation=(
                                    "Restrict the ingress rule to specific "
                                    "CIDR blocks or security groups that "
                                    "require access. Use VPC endpoints for "
                                    "AWS service access where possible."
                                ),
                                estimated_effort_hours=1.0,
                                resource_id=resource_id,
                                metadata={
                                    "check_type": rule.check_type,
                                    "security_group_id": resource.resource_id,
                                    "from_port": from_port,
                                    "to_port": to_port,
                                    "cidr": "0.0.0.0/0",
                                },
                            )
                        )

            except Exception as exc:
                # Per-resource fault isolation (Requirement 3.4, 9.1).
                skipped += 1
                self._logger.warning(
                    "Network evaluation: skipped resource '%s' due to %s: %s",
                    getattr(resource, "resource_id", "<unknown>"),
                    type(exc).__name__,
                    exc,
                )

        if skipped > 0:
            self._logger.info(
                "Network dimension: %d resource(s) skipped due to errors.",
                skipped,
            )

        return gaps

    # ------------------------------------------------------------------
    # Network helper methods
    # ------------------------------------------------------------------

    @staticmethod
    def _exposes_sensitive_port(
        from_port: int | None,
        to_port: int | None,
        sensitive_ports: list[int],
    ) -> bool:
        """Check if a port range includes any sensitive port.

        A rule with from_port=None and to_port=None (or -1) indicates all
        traffic (all ports), which always exposes sensitive ports.

        Args:
            from_port: Start of port range (inclusive), or None for all.
            to_port: End of port range (inclusive), or None for all.
            sensitive_ports: List of ports considered sensitive.

        Returns:
            True if the port range overlaps with any sensitive port.
        """
        if not sensitive_ports:
            return False

        # All-traffic rules (protocol=-1) often have from_port/to_port as
        # None or -1; they expose everything including sensitive ports.
        if from_port is None or to_port is None:
            return True
        if from_port == -1 or to_port == -1:
            return True

        # Check if any sensitive port falls within [from_port, to_port].
        for port in sensitive_ports:
            if from_port <= port <= to_port:
                return True
        return False

    @staticmethod
    def _describe_port_range(from_port: int | None, to_port: int | None) -> str:
        """Produce a human-readable description of a port range.

        Args:
            from_port: Start of port range, or None for all.
            to_port: End of port range, or None for all.

        Returns:
            Formatted string like "22", "80-443", or "ALL".
        """
        if from_port is None or to_port is None:
            return "ALL"
        if from_port == -1 or to_port == -1:
            return "ALL"
        if from_port == to_port:
            return str(from_port)
        return f"{from_port}-{to_port}"
