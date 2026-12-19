"""Incident response rules."""

from __future__ import annotations

from acquirekit.agent.tools.security.baseline import BaselineRule, DimensionBaseline
from acquirekit.agent.tools.security.gaps import generate_gap_id
from acquirekit.agent.tools.security.rules.base import _RuleBase
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.scorecard_schema import SecurityDimension, SecurityGap


class IncidentResponseRules(_RuleBase):
    """IncidentResponse dimension rules."""

    # ------------------------------------------------------------------
    # IncidentResponse dimension (Requirement 2.8)
    # ------------------------------------------------------------------

    def _evaluate_incident_response(
        self,
        inventory: EnvironmentInventory,
        dim_baseline: DimensionBaseline,
    ) -> list[SecurityGap]:
        """Detect missing GuardDuty and Security Hub enablement.

        These are account-level checks: if the corresponding resource type
        is absent from the inventory, the service is not enabled.

        Per-resource fault isolation: if a single check raises, it is
        logged and skipped (Requirement 3.4, 9.1).

        Args:
            inventory: The validated environment inventory.
            dim_baseline: The IncidentResponse dimension's baseline rules.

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

        # --- Check 1: GuardDuty enabled (HIGH) ---
        if "guardduty_enabled" in rules_by_type:
            try:
                rule = rules_by_type["guardduty_enabled"]
                has_guardduty = any(
                    r.resource_type == "AWS::GuardDuty::Detector" for r in inventory.resources
                )
                if not has_guardduty:
                    gaps.append(
                        SecurityGap(
                            gap_id=generate_gap_id(
                                "IncidentResponse",
                                account_resource_id,
                                rule.check_type,
                            ),
                            dimension=SecurityDimension.INCIDENT_RESPONSE,
                            finding=("Amazon GuardDuty is not enabled in the acquired account."),
                            severity=rule.severity,
                            current_state=("No GuardDuty detector found in the account."),
                            required_state=(
                                rule.required_state or "GuardDuty enabled in all active regions"
                            ),
                            remediation=(
                                "Enable Amazon GuardDuty to provide continuous "
                                "threat detection and monitoring for malicious "
                                "activity and unauthorized behavior."
                            ),
                            estimated_effort_hours=1.0,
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
                    "IncidentResponse evaluation: skipped guardduty_enabled check due to %s: %s",
                    type(exc).__name__,
                    exc,
                )

        # --- Check 2: Security Hub enabled (HIGH) ---
        if "security_hub_enabled" in rules_by_type:
            try:
                rule = rules_by_type["security_hub_enabled"]
                has_security_hub = any(
                    r.resource_type == "AWS::SecurityHub::Hub" for r in inventory.resources
                )
                if not has_security_hub:
                    gaps.append(
                        SecurityGap(
                            gap_id=generate_gap_id(
                                "IncidentResponse",
                                account_resource_id,
                                rule.check_type,
                            ),
                            dimension=SecurityDimension.INCIDENT_RESPONSE,
                            finding=("AWS Security Hub is not active in the acquired account."),
                            severity=rule.severity,
                            current_state=("No Security Hub instance found in the account."),
                            required_state=(
                                rule.required_state or "Security Hub enabled with standards active"
                            ),
                            remediation=(
                                "Enable AWS Security Hub to centralize and "
                                "prioritize security findings from multiple "
                                "AWS services and partner tools."
                            ),
                            estimated_effort_hours=1.0,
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
                    "IncidentResponse evaluation: skipped security_hub_enabled check due to %s: %s",
                    type(exc).__name__,
                    exc,
                )

        if skipped > 0:
            self._logger.info(
                "IncidentResponse dimension: %d check(s) skipped due to errors.",
                skipped,
            )

        return gaps
