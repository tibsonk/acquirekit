"""Logging rules."""

from __future__ import annotations

from acquirekit.agent.tools.security.baseline import BaselineRule, DimensionBaseline
from acquirekit.agent.tools.security.gaps import generate_gap_id
from acquirekit.agent.tools.security.rules.base import _RuleBase
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.scorecard_schema import SecurityDimension, SecurityGap


class LoggingRules(_RuleBase):
    """Logging dimension rules."""

    # ------------------------------------------------------------------
    # Logging dimension (Requirement 2.5)
    # ------------------------------------------------------------------

    def _evaluate_logging(
        self,
        inventory: EnvironmentInventory,
        dim_baseline: DimensionBaseline,
    ) -> list[SecurityGap]:
        """Detect logging gaps: missing CloudTrail and missing VPC Flow Logs.

        CloudTrail check is account-level: if no resource of type
        ``AWS::CloudTrail::Trail`` exists in the inventory, a CRITICAL gap
        is produced.

        VPC Flow Logs check is per-VPC: for each VPC in
        ``inventory.vpcs``, we check if a matching
        ``AWS::EC2::FlowLog`` resource exists. VPCs without flow logs
        produce a HIGH gap each.

        Per-resource fault isolation: if a single VPC raises during
        evaluation, it is logged and skipped (Requirement 3.4, 9.1).

        Args:
            inventory: The validated environment inventory.
            dim_baseline: The Logging dimension's baseline rules.

        Returns:
            List of ``SecurityGap`` entries for detected Logging violations.
        """
        gaps: list[SecurityGap] = []
        skipped = 0

        # Build a lookup of rules by check_type for easy access.
        rules_by_type: dict[str, BaselineRule] = {
            rule.check_type: rule for rule in dim_baseline.rules
        }

        # --- Check 1: CloudTrail enabled (CRITICAL) ---
        if "cloudtrail_enabled" in rules_by_type:
            rule = rules_by_type["cloudtrail_enabled"]
            has_cloudtrail = any(
                r.resource_type == "AWS::CloudTrail::Trail" for r in inventory.resources
            )
            if not has_cloudtrail:
                # Account-level finding — use account_id as resource_id.
                resource_id = inventory.account_id
                gaps.append(
                    SecurityGap(
                        gap_id=generate_gap_id("Logging", resource_id, rule.check_type),
                        dimension=SecurityDimension.LOGGING,
                        finding=(
                            "No CloudTrail trail detected in the account. "
                            "Audit logging is not configured."
                        ),
                        severity=rule.severity,
                        current_state=(
                            "No AWS::CloudTrail::Trail resource found in the environment inventory."
                        ),
                        required_state=(
                            rule.required_state or "CloudTrail enabled with multi-region trail"
                        ),
                        remediation=(
                            "Enable CloudTrail with a multi-region trail "
                            "and configure log file validation. Store logs "
                            "in an S3 bucket with appropriate lifecycle policies."
                        ),
                        estimated_effort_hours=1.0,
                        resource_id=resource_id,
                        metadata={"check_type": rule.check_type},
                    )
                )

        # --- Check 2: VPC Flow Logs (HIGH) ---
        if "vpc_flow_logs" in rules_by_type:
            rule = rules_by_type["vpc_flow_logs"]

            # Collect all flow log resource IDs that reference VPCs.
            # Flow logs typically have properties like ResourceId pointing
            # to the VPC. We collect all VPC IDs that have flow logs.
            flow_log_vpc_ids: set[str] = set()
            for r in inventory.resources:
                if r.resource_type == "AWS::EC2::FlowLog":
                    # The flow log's properties may contain ResourceId
                    # (the VPC ID it's attached to).
                    resource_ref = r.properties.get("ResourceId", "")
                    if resource_ref:
                        flow_log_vpc_ids.add(resource_ref)
                    # Also check if the resource_id itself references a VPC.
                    if r.resource_id.startswith("vpc-"):
                        flow_log_vpc_ids.add(r.resource_id)

            for vpc in inventory.vpcs:
                try:
                    if vpc.vpc_id not in flow_log_vpc_ids:
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id("Logging", vpc.vpc_id, rule.check_type),
                                dimension=SecurityDimension.LOGGING,
                                finding=(
                                    f"VPC '{vpc.vpc_id}' does not have VPC Flow Logs enabled."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"VPC '{vpc.vpc_id}' in region "
                                    f"'{vpc.region}' has no associated "
                                    "AWS::EC2::FlowLog resource."
                                ),
                                required_state=(
                                    rule.required_state or "All VPCs have Flow Logs enabled"
                                ),
                                remediation=(
                                    "Enable VPC Flow Logs for this VPC. "
                                    "Configure delivery to CloudWatch Logs "
                                    "or S3 for network traffic analysis."
                                ),
                                estimated_effort_hours=0.5,
                                resource_id=vpc.vpc_id,
                                metadata={
                                    "check_type": rule.check_type,
                                    "vpc_id": vpc.vpc_id,
                                    "region": vpc.region,
                                },
                            )
                        )
                except Exception as exc:
                    skipped += 1
                    self._logger.warning(
                        "Logging evaluation: skipped VPC '%s' due to %s: %s",
                        getattr(vpc, "vpc_id", "<unknown>"),
                        type(exc).__name__,
                        exc,
                    )

        if skipped > 0:
            self._logger.info("Logging dimension: %d VPC(s) skipped due to errors.", skipped)

        return gaps
