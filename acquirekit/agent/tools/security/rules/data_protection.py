"""Data protection rules."""

from __future__ import annotations

from typing import Any

from acquirekit.agent.tools.security.baseline import BaselineRule, DimensionBaseline
from acquirekit.agent.tools.security.gaps import generate_gap_id
from acquirekit.agent.tools.security.rules.base import _RuleBase
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory, ResourceEntry
from acquirekit.outputs.schemas.scorecard_schema import SecurityDimension, SecurityGap


class DataProtectionRules(_RuleBase):
    """DataProtection dimension rules (and the bucket helpers they use)."""

    # ------------------------------------------------------------------
    # DataProtection dimension (Requirement 2.7)
    # ------------------------------------------------------------------

    def _evaluate_data_protection(
        self,
        inventory: EnvironmentInventory,
        dim_baseline: DimensionBaseline,
    ) -> list[SecurityGap]:
        """Detect data protection gaps: S3 public access and wildcard principals.

        S3 public access: checks resources of type ``AWS::S3::Bucket`` for
        ``PublicAccessBlockConfiguration`` missing or disabled, or
        ``public_access`` property set to True → CRITICAL.

        S3 wildcard principal: checks S3 bucket resources for bucket policies
        with ``"Principal": "*"`` → HIGH.

        Per-resource fault isolation: if a single resource raises during
        evaluation, it is logged and skipped (Requirement 3.4, 9.1).

        Args:
            inventory: The validated environment inventory.
            dim_baseline: The DataProtection dimension's baseline rules.

        Returns:
            List of ``SecurityGap`` entries for detected DataProtection
            violations.
        """
        gaps: list[SecurityGap] = []
        skipped = 0

        # Build a lookup of rules by check_type.
        rules_by_type: dict[str, BaselineRule] = {
            rule.check_type: rule for rule in dim_baseline.rules
        }

        # Filter to S3 bucket resources.
        s3_buckets = [r for r in inventory.resources if r.resource_type == "AWS::S3::Bucket"]

        for bucket in s3_buckets:
            try:
                resource_id = bucket.arn or bucket.resource_id

                # --- Check 1: S3 public access (CRITICAL) ---
                if "s3_public_access" in rules_by_type:
                    rule = rules_by_type["s3_public_access"]
                    if self._has_public_access(bucket):
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id(
                                    "DataProtection",
                                    resource_id,
                                    rule.check_type,
                                ),
                                dimension=SecurityDimension.DATA_PROTECTION,
                                finding=(
                                    f"S3 bucket '{bucket.resource_id}' has "
                                    "public access enabled or Block Public "
                                    "Access is not fully configured."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"Bucket '{bucket.resource_id}' does not "
                                    "have Block Public Access fully enabled."
                                ),
                                required_state=(
                                    rule.required_state
                                    or "S3 Block Public Access enabled on all buckets"
                                ),
                                remediation=(
                                    "Enable S3 Block Public Access on bucket "
                                    f"'{bucket.resource_id}'. Set all four "
                                    "Block Public Access settings to True: "
                                    "BlockPublicAcls, IgnorePublicAcls, "
                                    "BlockPublicPolicy, RestrictPublicBuckets."
                                ),
                                estimated_effort_hours=0.5,
                                resource_id=resource_id,
                                metadata={
                                    "check_type": rule.check_type,
                                    "bucket_name": bucket.resource_id,
                                },
                            )
                        )

                # --- Check 2: S3 wildcard principal (HIGH) ---
                if "s3_wildcard_principal" in rules_by_type:
                    rule = rules_by_type["s3_wildcard_principal"]
                    if self._has_wildcard_principal_policy(bucket):
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id(
                                    "DataProtection",
                                    resource_id,
                                    rule.check_type,
                                ),
                                dimension=SecurityDimension.DATA_PROTECTION,
                                finding=(
                                    f"S3 bucket '{bucket.resource_id}' has a "
                                    "bucket policy granting access to "
                                    "wildcard principal ('Principal': '*')."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"Bucket '{bucket.resource_id}' policy "
                                    "contains 'Principal': '*' allowing "
                                    "access from any AWS account or "
                                    "anonymous user."
                                ),
                                required_state=(
                                    rule.required_state
                                    or "No S3 bucket policies with "
                                    "Principal: '*' without conditions"
                                ),
                                remediation=(
                                    "Review and restrict the bucket policy "
                                    f"on '{bucket.resource_id}'. Replace "
                                    "wildcard principal with specific AWS "
                                    "account IDs or IAM principals. If "
                                    "public access is intended, add explicit "
                                    "conditions (e.g., IP-based)."
                                ),
                                estimated_effort_hours=1.0,
                                resource_id=resource_id,
                                metadata={
                                    "check_type": rule.check_type,
                                    "bucket_name": bucket.resource_id,
                                },
                            )
                        )

            except Exception as exc:
                skipped += 1
                self._logger.warning(
                    "DataProtection evaluation: skipped bucket '%s' due to %s: %s",
                    getattr(bucket, "resource_id", "<unknown>"),
                    type(exc).__name__,
                    exc,
                )

        if skipped > 0:
            self._logger.info(
                "DataProtection dimension: %d bucket(s) skipped due to errors.",
                skipped,
            )

        return gaps

    # ------------------------------------------------------------------
    # DataProtection helper methods
    # ------------------------------------------------------------------

    @staticmethod
    def _has_public_access(bucket: ResourceEntry) -> bool:
        """Check if an S3 bucket has public access enabled.

        Checks for:
        1. ``properties.public_access`` explicitly set to True.
        2. ``properties.PublicAccessBlockConfiguration`` missing or with
           any of the four settings set to False/missing.

        Returns True if the bucket is potentially publicly accessible.
        """
        props = bucket.properties

        # Explicit public_access flag.
        if props.get("public_access", False):
            return True

        # Check PublicAccessBlockConfiguration.
        pab_config = props.get("PublicAccessBlockConfiguration")
        if pab_config is None:
            # No public access block configured — considered public risk.
            return True

        # All four settings must be True for the bucket to be considered
        # properly protected.
        required_blocks = [
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        ]
        for block_setting in required_blocks:
            if not pab_config.get(block_setting, False):
                return True

        return False

    @staticmethod
    def _has_wildcard_principal_policy(bucket: ResourceEntry) -> bool:
        """Check if an S3 bucket's policy has 'Principal': '*'.

        Inspects ``properties.Policy`` or ``properties.BucketPolicy`` for
        statements containing a wildcard principal.

        Returns True if a wildcard principal is found in the bucket policy.
        """
        props = bucket.properties

        # Look for the policy in common property keys.
        policy = props.get("Policy") or props.get("BucketPolicy")
        if not policy:
            return False

        # Policy can be a dict (parsed) or a list of statements.
        statements: list[dict[str, Any]] = []
        if isinstance(policy, dict):
            statements = policy.get("Statement", [])
        elif isinstance(policy, list):
            statements = policy

        for statement in statements:
            if not isinstance(statement, dict):
                continue
            principal = statement.get("Principal", "")
            if principal == "*":
                return True
            if isinstance(principal, dict):
                aws_principal = principal.get("AWS", "")
                if aws_principal == "*":
                    return True
                if isinstance(aws_principal, list) and "*" in aws_principal:
                    return True

        return False
