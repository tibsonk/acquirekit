"""Tagging rules."""

from __future__ import annotations

from acquirekit.agent.tools.security.baseline import BaselineRule, DimensionBaseline
from acquirekit.agent.tools.security.gaps import generate_gap_id
from acquirekit.agent.tools.security.rules.base import _RuleBase
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.scorecard_schema import SecurityDimension, SecurityGap


class TaggingRules(_RuleBase):
    """Tagging dimension rules."""

    # ------------------------------------------------------------------
    # Tagging dimension (Requirement 2.6)
    # ------------------------------------------------------------------

    def _evaluate_tagging(
        self,
        inventory: EnvironmentInventory,
        dim_baseline: DimensionBaseline,
    ) -> list[SecurityGap]:
        """Detect resources missing required tags as defined in the baseline.

        Gets ``required_tags`` from ``dim_baseline.required_tags`` (e.g.,
        ["Environment", "Owner", "CostCenter"]). For each resource in
        ``inventory.resources``, checks ``resource.tags`` for the presence
        of all required tag keys. If any required tag is missing, one gap
        per resource is produced listing the missing tags.

        Per-resource fault isolation: if a single resource raises during
        evaluation, it is logged and skipped (Requirement 3.4, 9.1).

        Args:
            inventory: The validated environment inventory.
            dim_baseline: The Tagging dimension's baseline rules.

        Returns:
            List of ``SecurityGap`` entries for detected Tagging violations.
        """
        gaps: list[SecurityGap] = []
        skipped = 0

        required_tags = dim_baseline.required_tags
        if not required_tags:
            # No required tags defined — nothing to check.
            return gaps

        # Build a lookup of rules by check_type.
        rules_by_type: dict[str, BaselineRule] = {
            rule.check_type: rule for rule in dim_baseline.rules
        }
        rule = rules_by_type.get("missing_required_tags")
        if rule is None:
            # No rule defined for missing tags — skip.
            return gaps

        for resource in inventory.resources:
            try:
                resource_tags = resource.tags or {}
                missing = [tag for tag in required_tags if tag not in resource_tags]

                if missing:
                    resource_id = resource.arn or resource.resource_id
                    gaps.append(
                        SecurityGap(
                            gap_id=generate_gap_id("Tagging", resource_id, rule.check_type),
                            dimension=SecurityDimension.TAGGING,
                            finding=(
                                f"Resource '{resource.resource_id}' "
                                f"({resource.resource_type}) is missing "
                                f"required tags: {', '.join(missing)}."
                            ),
                            severity=rule.severity,
                            current_state=(
                                f"Resource '{resource.resource_id}' has tags: "
                                f"{list(resource_tags.keys()) if resource_tags else '(none)'}. "
                                f"Missing: {missing}."
                            ),
                            required_state=(
                                rule.required_state
                                or f"All resources have required tags: {', '.join(required_tags)}"
                            ),
                            remediation=(
                                f"Add the missing tags ({', '.join(missing)}) "
                                f"to resource '{resource.resource_id}'. Use AWS "
                                "Tag Editor for bulk tagging operations."
                            ),
                            estimated_effort_hours=0.25,
                            resource_id=resource_id,
                            metadata={
                                "check_type": rule.check_type,
                                "resource_type": resource.resource_type,
                                "missing_tags": missing,
                            },
                        )
                    )

            except Exception as exc:
                skipped += 1
                self._logger.warning(
                    "Tagging evaluation: skipped resource '%s' due to %s: %s",
                    getattr(resource, "resource_id", "<unknown>"),
                    type(exc).__name__,
                    exc,
                )

        if skipped > 0:
            self._logger.info(
                "Tagging dimension: %d resource(s) skipped due to errors.",
                skipped,
            )

        return gaps
