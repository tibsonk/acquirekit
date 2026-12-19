"""IAM rules."""

from __future__ import annotations

from datetime import UTC, datetime

from acquirekit.agent.tools.security.baseline import BaselineRule, DimensionBaseline
from acquirekit.agent.tools.security.gaps import generate_gap_id
from acquirekit.agent.tools.security.rules.base import _RuleBase
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory, IamRoleSummary
from acquirekit.outputs.schemas.scorecard_schema import SecurityDimension, SecurityGap


class IamRules(_RuleBase):
    """IAM dimension rules (and the role helpers they use)."""

    # ------------------------------------------------------------------
    # IAM dimension (Requirement 2.2)
    # ------------------------------------------------------------------

    def _evaluate_iam(
        self,
        inventory: EnvironmentInventory,
        dim_baseline: DimensionBaseline,
    ) -> list[SecurityGap]:
        """Detect IAM security gaps: wildcard actions, wildcard resources,
        missing MFA enforcement, and stale credentials (>90 days).

        Per-resource fault isolation: if a single role raises during
        evaluation, it is logged and skipped (Requirement 3.4, 9.1).

        Args:
            inventory: The validated environment inventory.
            dim_baseline: The IAM dimension's baseline rules.

        Returns:
            List of ``SecurityGap`` entries for detected IAM violations.
        """
        gaps: list[SecurityGap] = []
        skipped = 0

        # Build a lookup of rules by check_type for easy access.
        rules_by_type: dict[str, BaselineRule] = {
            rule.check_type: rule for rule in dim_baseline.rules
        }

        for role in inventory.iam_roles:
            try:
                resource_id = role.arn or role.role_name

                # --- Check 1: Wildcard actions (CRITICAL) ---
                if "wildcard_actions" in rules_by_type:
                    rule = rules_by_type["wildcard_actions"]
                    if self._has_wildcard_actions(role):
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id("IAM", resource_id, rule.check_type),
                                dimension=SecurityDimension.IAM,
                                finding=(
                                    f"IAM role '{role.role_name}' has policies "
                                    "with wildcard actions ('Action': '*')."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"Role '{role.role_name}' has policies "
                                    "granting all actions via '*'."
                                ),
                                required_state=(
                                    rule.required_state
                                    or "No IAM policies should use wildcard actions"
                                ),
                                remediation=(
                                    "Replace wildcard action with explicit, "
                                    "least-privilege action list. Use IAM Access "
                                    "Analyzer to identify used actions."
                                ),
                                estimated_effort_hours=2.0,
                                resource_id=resource_id,
                                metadata={
                                    "check_type": rule.check_type,
                                    "role_name": role.role_name,
                                },
                            )
                        )

                # --- Check 2: Wildcard resources (HIGH) ---
                if "wildcard_resources" in rules_by_type:
                    rule = rules_by_type["wildcard_resources"]
                    if self._has_wildcard_resources(role):
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id("IAM", resource_id, rule.check_type),
                                dimension=SecurityDimension.IAM,
                                finding=(
                                    f"IAM role '{role.role_name}' has trust "
                                    "policy with wildcard resource "
                                    "('Resource': '*')."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"Role '{role.role_name}' trust policy "
                                    "grants access to all resources via '*'."
                                ),
                                required_state=(
                                    rule.required_state
                                    or "Policies should specify explicit resource ARNs"
                                ),
                                remediation=(
                                    "Restrict the Resource field to specific "
                                    "ARNs that the role actually needs access to."
                                ),
                                estimated_effort_hours=1.5,
                                resource_id=resource_id,
                                metadata={
                                    "check_type": rule.check_type,
                                    "role_name": role.role_name,
                                },
                            )
                        )

                # --- Check 3: MFA enforcement (HIGH) ---
                if "mfa_enforcement" in rules_by_type:
                    rule = rules_by_type["mfa_enforcement"]
                    if self._lacks_mfa(role):
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id("IAM", resource_id, rule.check_type),
                                dimension=SecurityDimension.IAM,
                                finding=(
                                    f"IAM role '{role.role_name}' does not "
                                    "enforce MFA in its trust policy."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"Role '{role.role_name}' trust policy "
                                    "does not require MFA for assumption."
                                ),
                                required_state=(
                                    rule.required_state or "All IAM users have MFA enabled"
                                ),
                                remediation=(
                                    "Add an MFA condition "
                                    "(aws:MultiFactorAuthPresent) to the "
                                    "role's trust policy."
                                ),
                                estimated_effort_hours=0.5,
                                resource_id=resource_id,
                                metadata={
                                    "check_type": rule.check_type,
                                    "role_name": role.role_name,
                                },
                            )
                        )

                # --- Check 4: Stale credentials (MEDIUM) ---
                if "stale_credentials" in rules_by_type:
                    rule = rules_by_type["stale_credentials"]
                    if self._is_stale(role):
                        days_unused = "never used"
                        if role.last_used_at is not None:
                            delta = datetime.now(UTC) - role.last_used_at
                            days_unused = f"{delta.days} days"

                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id("IAM", resource_id, rule.check_type),
                                dimension=SecurityDimension.IAM,
                                finding=(
                                    f"IAM role '{role.role_name}' has stale "
                                    f"credentials ({days_unused} since last use)."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"Role '{role.role_name}' last used {days_unused} ago."
                                ),
                                required_state=(
                                    rule.required_state
                                    or "All credentials used within 90 days or deactivated"
                                ),
                                remediation=(
                                    "Review whether this role is still needed. "
                                    "If not, delete it. If so, rotate its "
                                    "credentials and document the use case."
                                ),
                                estimated_effort_hours=1.0,
                                resource_id=resource_id,
                                metadata={
                                    "check_type": rule.check_type,
                                    "role_name": role.role_name,
                                    "days_since_last_use": days_unused,
                                },
                            )
                        )

            except Exception as exc:
                # Per-resource fault isolation (Requirement 3.4, 9.1).
                skipped += 1
                self._logger.warning(
                    "IAM evaluation: skipped role '%s' due to %s: %s",
                    getattr(role, "role_name", "<unknown>"),
                    type(exc).__name__,
                    exc,
                )

        if skipped > 0:
            self._logger.info("IAM dimension: %d role(s) skipped due to errors.", skipped)

        return gaps

    # ------------------------------------------------------------------
    # IAM helper methods
    # ------------------------------------------------------------------

    @staticmethod
    def _has_wildcard_actions(role: IamRoleSummary) -> bool:
        """Check if the role has policies with 'Action': '*'.

        Inspects the trust_policy statements for wildcard actions. Also flags
        roles with managed policies that are known admin policies (contains
        'AdministratorAccess').
        """
        # Check trust policy statements for Action: "*"
        trust = role.trust_policy
        for statement in trust.get("Statement", []):
            action = statement.get("Action", "")
            if action == "*":
                return True
            if isinstance(action, list) and "*" in action:
                return True

        # Check attached managed policies for admin access
        for policy_arn in role.attached_managed_policies:
            if "AdministratorAccess" in policy_arn:
                return True

        return False

    @staticmethod
    def _has_wildcard_resources(role: IamRoleSummary) -> bool:
        """Check if the role's trust policy has 'Resource': '*'."""
        trust = role.trust_policy
        for statement in trust.get("Statement", []):
            resource = statement.get("Resource", "")
            if resource == "*":
                return True
            if isinstance(resource, list) and "*" in resource:
                return True
        return False

    @staticmethod
    def _lacks_mfa(role: IamRoleSummary) -> bool:
        """Check if the role's trust policy does NOT enforce MFA.

        Returns True (= gap) when there is no condition requiring
        ``aws:MultiFactorAuthPresent`` in any trust policy statement.
        Only flags roles that have a trust policy with user-assumable
        principals (i.e., not purely service roles).
        """
        trust = role.trust_policy
        statements = trust.get("Statement", [])

        if not statements:
            return False

        # Only check roles that can be assumed by IAM users (not pure
        # service roles). Service principals look like "xxx.amazonaws.com".
        has_user_principal = False
        for statement in statements:
            principal = statement.get("Principal", {})
            if isinstance(principal, str):
                if not principal.endswith(".amazonaws.com"):
                    has_user_principal = True
            elif isinstance(principal, dict):
                aws_principals = principal.get("AWS", [])
                if isinstance(aws_principals, str):
                    aws_principals = [aws_principals]
                if aws_principals:
                    has_user_principal = True

        if not has_user_principal:
            return False

        # Check if any statement has an MFA condition.
        for statement in statements:
            condition = statement.get("Condition", {})
            # Common MFA condition patterns.
            for cond_op in ("Bool", "BoolIfExists", "StringEquals"):
                cond_block = condition.get(cond_op, {})
                if "aws:MultiFactorAuthPresent" in cond_block:
                    return False
        return True

    @staticmethod
    def _is_stale(role: IamRoleSummary) -> bool:
        """Check if role credentials are stale (>90 days or never used)."""
        if role.last_used_at is None:
            return True
        delta = datetime.now(UTC) - role.last_used_at
        return delta.days > 90
