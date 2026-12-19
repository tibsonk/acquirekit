"""Compliance rules."""

from __future__ import annotations

from acquirekit.agent.tools.security.baseline import BaselineRule, DimensionBaseline
from acquirekit.agent.tools.security.gaps import generate_gap_id
from acquirekit.agent.tools.security.rules.base import _RuleBase
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.scorecard_schema import SecurityDimension, SecurityGap


class ComplianceRules(_RuleBase):
    """Compliance dimension rules."""

    # ------------------------------------------------------------------
    # Compliance dimension (Requirement 2.9)
    # ------------------------------------------------------------------

    def _evaluate_compliance(
        self,
        inventory: EnvironmentInventory,
        dim_baseline: DimensionBaseline,
    ) -> list[SecurityGap]:
        """Detect missing AWS Config recording and Trusted Advisor access.

        These are account-level checks: if the corresponding resource type
        is absent from the inventory, the service is not enabled or
        accessible.

        Per-resource fault isolation: if a single check raises, it is
        logged and skipped (Requirement 3.4, 9.1).

        Args:
            inventory: The validated environment inventory.
            dim_baseline: The Compliance dimension's baseline rules.

        Returns:
            List of ``SecurityGap`` entries for detected violations.
        """
        gaps: list[SecurityGap] = []
        skipped = 0

        # Build a lookup of rules by check_type for easy access.
        rules_by_type: dict[str, BaselineRule] = {
            rule.check_type: rule for rule in dim_baseline.rules
        }

        account_resource_id = inventory.account_id

        # --- Check 1: AWS Config recording (HIGH) ---
        if "config_recording" in rules_by_type:
            try:
                rule = rules_by_type["config_recording"]
                has_config = any(
                    r.resource_type == "AWS::Config::ConfigurationRecorder"
                    for r in inventory.resources
                )
                if not has_config:
                    gaps.append(
                        SecurityGap(
                            gap_id=generate_gap_id(
                                "Compliance",
                                account_resource_id,
                                rule.check_type,
                            ),
                            dimension=SecurityDimension.COMPLIANCE,
                            finding=(
                                "AWS Config is not recording resource "
                                "configuration changes in the acquired account."
                            ),
                            severity=rule.severity,
                            current_state=(
                                "No AWS Config configuration recorder found in the account."
                            ),
                            required_state=(
                                rule.required_state
                                or "AWS Config recorder enabled and recording all resource types"
                            ),
                            remediation=(
                                "Enable AWS Config with a configuration "
                                "recorder to track resource configuration "
                                "changes and evaluate compliance rules."
                            ),
                            estimated_effort_hours=2.0,
                            resource_id=account_resource_id,
                            metadata={
                                "check_type": rule.check_type,
                                "account_id": inventory.account_id,
                            },
                        )
                    )
            except Exception as exc:
                skipped += 1
                self._logger.warning(
                    "Compliance evaluation: skipped config_recording check due to %s: %s",
                    type(exc).__name__,
                    exc,
                )

        # --- Check 2: Trusted Advisor (MEDIUM) ---
        if "trusted_advisor" in rules_by_type:
            try:
                rule = rules_by_type["trusted_advisor"]
                has_trusted_advisor = any(
                    r.resource_type == "AWS::TrustedAdvisor::Check" for r in inventory.resources
                )
                if not has_trusted_advisor:
                    gaps.append(
                        SecurityGap(
                            gap_id=generate_gap_id(
                                "Compliance",
                                account_resource_id,
                                rule.check_type,
                            ),
                            dimension=SecurityDimension.COMPLIANCE,
                            finding=(
                                "AWS Trusted Advisor checks are not accessible "
                                "in the acquired account."
                            ),
                            severity=rule.severity,
                            current_state=(
                                "No Trusted Advisor check resources found in the account."
                            ),
                            required_state=(
                                rule.required_state
                                or "Trusted Advisor accessible with Business or Enterprise support"
                            ),
                            remediation=(
                                "Ensure the account has Business or Enterprise "
                                "support plan to access Trusted Advisor checks "
                                "for cost optimization and security recommendations."
                            ),
                            estimated_effort_hours=0.5,
                            resource_id=account_resource_id,
                            metadata={
                                "check_type": rule.check_type,
                                "account_id": inventory.account_id,
                            },
                        )
                    )
            except Exception as exc:
                skipped += 1
                self._logger.warning(
                    "Compliance evaluation: skipped trusted_advisor check due to %s: %s",
                    type(exc).__name__,
                    exc,
                )

        if skipped > 0:
            self._logger.info(
                "Compliance dimension: %d check(s) skipped due to errors.",
                skipped,
            )

        return gaps
