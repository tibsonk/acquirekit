"""Encryption rules."""

from __future__ import annotations

from acquirekit.agent.tools.security.baseline import BaselineRule, DimensionBaseline
from acquirekit.agent.tools.security.gaps import generate_gap_id
from acquirekit.agent.tools.security.rules.base import _RuleBase
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.scorecard_schema import SecurityDimension, SecurityGap


class EncryptionRules(_RuleBase):
    """Encryption dimension rules."""

    # ------------------------------------------------------------------
    # Encryption dimension (Requirement 2.3)
    # ------------------------------------------------------------------

    def _evaluate_encryption(
        self,
        inventory: EnvironmentInventory,
        dim_baseline: DimensionBaseline,
    ) -> list[SecurityGap]:
        """Detect encryption gaps: unencrypted EBS volumes, S3 buckets
        without default encryption, and RDS instances without storage
        encryption.

        Per-resource fault isolation: if a single resource raises during
        evaluation, it is logged and skipped (Requirement 3.4, 9.1).

        Args:
            inventory: The validated environment inventory.
            dim_baseline: The Encryption dimension's baseline rules.

        Returns:
            List of ``SecurityGap`` entries for detected Encryption violations.
        """
        gaps: list[SecurityGap] = []
        skipped = 0

        # Build a lookup of rules by check_type for easy access.
        rules_by_type: dict[str, BaselineRule] = {
            rule.check_type: rule for rule in dim_baseline.rules
        }

        for resource in inventory.resources:
            try:
                # --- Check 1: Unencrypted EBS volumes (HIGH) ---
                if (
                    resource.resource_type == "AWS::EC2::Volume"
                    and "ebs_encryption" in rules_by_type
                ):
                    rule = rules_by_type["ebs_encryption"]
                    encrypted = resource.properties.get("Encrypted", False)
                    if not encrypted:
                        resource_id = resource.arn or resource.resource_id
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id("Encryption", resource_id, rule.check_type),
                                dimension=SecurityDimension.ENCRYPTION,
                                finding=(
                                    f"EBS volume '{resource.resource_id}' is not encrypted at rest."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"EBS volume '{resource.resource_id}' has Encrypted=false."
                                ),
                                required_state=(
                                    rule.required_state or "All EBS volumes encrypted with KMS"
                                ),
                                remediation=(
                                    "Create an encrypted snapshot of the volume, "
                                    "then create a new encrypted volume from the "
                                    "snapshot. Enable default EBS encryption in "
                                    "the account settings to prevent future "
                                    "unencrypted volumes."
                                ),
                                estimated_effort_hours=1.0,
                                resource_id=resource_id,
                                metadata={
                                    "check_type": rule.check_type,
                                    "volume_id": resource.resource_id,
                                },
                            )
                        )

                # --- Check 2: S3 buckets without default encryption (MEDIUM) ---
                if resource.resource_type == "AWS::S3::Bucket" and "s3_encryption" in rules_by_type:
                    rule = rules_by_type["s3_encryption"]
                    # Check for encryption config in properties.
                    # A bucket is considered unencrypted if it lacks a
                    # BucketEncryption or ServerSideEncryptionConfiguration key.
                    has_encryption = bool(
                        resource.properties.get("BucketEncryption")
                        or resource.properties.get("ServerSideEncryptionConfiguration")
                    )
                    if not has_encryption:
                        resource_id = resource.arn or resource.resource_id
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id("Encryption", resource_id, rule.check_type),
                                dimension=SecurityDimension.ENCRYPTION,
                                finding=(
                                    f"S3 bucket '{resource.resource_id}' does "
                                    "not have default encryption enabled."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"S3 bucket '{resource.resource_id}' has no "
                                    "default encryption configuration."
                                ),
                                required_state=(
                                    rule.required_state
                                    or "All S3 buckets have default encryption enabled"
                                ),
                                remediation=(
                                    "Enable default encryption on the bucket "
                                    "using SSE-S3 (AES-256) or SSE-KMS. Use "
                                    "aws s3api put-bucket-encryption to apply."
                                ),
                                estimated_effort_hours=0.5,
                                resource_id=resource_id,
                                metadata={
                                    "check_type": rule.check_type,
                                    "bucket_name": resource.resource_id,
                                },
                            )
                        )

                # --- Check 3: RDS without storage encryption (HIGH) ---
                if (
                    resource.resource_type == "AWS::RDS::DBInstance"
                    and "rds_encryption" in rules_by_type
                ):
                    rule = rules_by_type["rds_encryption"]
                    storage_encrypted = resource.properties.get("StorageEncrypted", False)
                    if not storage_encrypted:
                        resource_id = resource.arn or resource.resource_id
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id("Encryption", resource_id, rule.check_type),
                                dimension=SecurityDimension.ENCRYPTION,
                                finding=(
                                    f"RDS instance '{resource.resource_id}' "
                                    "does not have storage encryption enabled."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"RDS instance '{resource.resource_id}' has "
                                    "StorageEncrypted=false."
                                ),
                                required_state=(
                                    rule.required_state
                                    or "All RDS instances have StorageEncrypted=true"
                                ),
                                remediation=(
                                    "Create an encrypted snapshot of the RDS "
                                    "instance, then restore from the encrypted "
                                    "snapshot. Note: encryption cannot be "
                                    "enabled on an existing RDS instance "
                                    "in-place."
                                ),
                                estimated_effort_hours=2.0,
                                resource_id=resource_id,
                                metadata={
                                    "check_type": rule.check_type,
                                    "db_instance_id": resource.resource_id,
                                },
                            )
                        )

            except Exception as exc:
                # Per-resource fault isolation (Requirement 3.4, 9.1).
                skipped += 1
                self._logger.warning(
                    "Encryption evaluation: skipped resource '%s' due to %s: %s",
                    getattr(resource, "resource_id", "<unknown>"),
                    type(exc).__name__,
                    exc,
                )

        if skipped > 0:
            self._logger.info(
                "Encryption dimension: %d resource(s) skipped due to errors.",
                skipped,
            )

        return gaps
