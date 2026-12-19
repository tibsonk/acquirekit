"""Module 2: Security Posture Assessment.

Compares an EnvironmentInventory against a SecurityBaseline and optionally live
AWS security service findings (Security Hub, GuardDuty). Produces a typed
SecurityScorecard containing SecurityGap entries across eight security
dimensions.

The module follows a hybrid connectivity model:
- RuleEngine: fully deterministic and offline (no AWS calls)
- ClaudeAnalyzer: requires Bedrock (graceful degradation)
- LiveFindingsCollector: requires Security Hub/GuardDuty access (optional)

All components gracefully degrade on failure — partial results are still valid
output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from src.agent.session import SessionManager

import jinja2
from pydantic import BaseModel, ConfigDict, Field

from src.outputs.schemas.inventory_schema import (
    EnvironmentInventory,
    IamRoleSummary,
    ResourceEntry,
    Severity,
)
from src.outputs.schemas.scorecard_schema import (
    ScorecardSummary,
    ScorecardWarning,
    SecurityDimension,
    SecurityGap,
    SecurityScorecard,
)

# ---------------------------------------------------------------------------
# Module-level logger
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# SecurityBaseline models (loaded from src/baselines/security_baseline.json)
# ---------------------------------------------------------------------------


class BaselineRule(BaseModel):
    """A single security rule in the baseline.

    Each rule defines what to check (check_type), the severity to assign when
    violated, and optionally the required state and sensitive ports (for
    Network dimension rules).
    """

    model_config = ConfigDict(extra="forbid")

    check_type: str = Field(
        ...,
        min_length=1,
        description="Rule identifier, e.g., 'wildcard_actions'.",
    )
    description: str = Field(
        ...,
        min_length=1,
        description="Human-readable description of what is checked.",
    )
    severity: Severity = Field(
        ...,
        description="Severity to assign when this rule is violated.",
    )
    required_state: str = Field(
        default="",
        description="What the baseline expects. Empty when not applicable.",
    )
    sensitive_ports: list[int] | None = Field(
        default=None,
        description="For Network dimension rules: ports considered sensitive.",
    )


class DimensionBaseline(BaseModel):
    """Rules for one security dimension.

    The ``required_tags`` field is used exclusively by the Tagging dimension
    to define the set of cost-allocation tags every resource must carry.
    """

    model_config = ConfigDict(extra="forbid")

    rules: list[BaselineRule] = Field(
        default_factory=list,
        description="Security rules for this dimension.",
    )
    required_tags: list[str] = Field(
        default_factory=list,
        description="For Tagging dimension: required tag keys.",
    )


class SecurityBaseline(BaseModel):
    """The full security baseline loaded from JSON.

    Defines the expected security posture rules that an acquired account is
    evaluated against. The ``dimensions`` dict is keyed by dimension name
    (matching SecurityDimension enum values): IAM, Encryption, Network,
    Logging, Tagging, DataProtection, IncidentResponse, Compliance.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(
        default="1.0",
        description="Baseline schema version; pinned at '1.0' for Phase 1.",
    )
    dimensions: dict[str, DimensionBaseline] = Field(
        default_factory=dict,
        description="Keyed by SecurityDimension value (e.g., 'IAM', 'Network').",
    )


# ---------------------------------------------------------------------------
# Custom exceptions
# ---------------------------------------------------------------------------


class BaselineLoadError(Exception):
    """Raised when the SecurityBaseline JSON file cannot be read or validated.

    Carries a descriptive message including the file path and underlying
    error, enabling the SecurityAssessor to exit with code 2 and log the
    failure context (Requirements 1.2, 1.4).
    """


class OutputWriteError(Exception):
    """Raised when the ScorecardRenderer cannot write to the output directory.

    Carries the target path and OS-level error message, enabling the
    SecurityAssessor to exit with code 3 and log the failure context
    (Requirement 7.5).
    """


# ---------------------------------------------------------------------------
# Severity ranking and gap ID generation (Requirements 5.7, 12.4)
# ---------------------------------------------------------------------------

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def generate_gap_id(dimension: str, resource_id: str, check_type: str) -> str:
    """Produce a deterministic, collision-resistant gap_id.

    The ID is the first 16 characters of the SHA-256 hex digest of:
        ``dimension + "|" + resource_id + "|" + check_type``

    This ensures:
    - Same (dimension, resource_id, check_type) → same gap_id across runs.
    - Different tuples → distinct gap_ids (collision-resistant).
    - The pipe separator prevents ambiguity between fields.

    Args:
        dimension: Security dimension name (e.g., "IAM").
        resource_id: ARN or identifier of the resource (e.g.,
            "arn:aws:iam::123456789012:role/Foo").
        check_type: Rule check type (e.g., "wildcard_actions").

    Returns:
        A 16-character lowercase hex string.
    """
    content = f"{dimension}|{resource_id}|{check_type}"
    return hashlib.sha256(content.encode()).hexdigest()[:16]


def deduplicate_gaps(gaps: list[SecurityGap]) -> list[SecurityGap]:
    """Merge gaps from all sources by gap_id, retaining highest severity.

    When the same gap is detected by multiple analysis components (e.g.,
    RuleEngine and LiveFindingsCollector), duplicates share the same
    ``gap_id``. This function groups entries by ``gap_id`` and for each
    group retains only the entry with the highest severity (lowest
    ``_SEVERITY_RANK`` value). If two entries in a group share the same
    severity rank, the first encountered is retained.

    The returned list is sorted deterministically by
    ``(dimension.value, severity_rank, gap_id)`` to ensure reproducible
    output ordering (Requirement 3.5).

    Args:
        gaps: Flat list of SecurityGap entries from all analysis sources.

    Returns:
        Deduplicated list of SecurityGap entries in deterministic order.
    """
    # Group by gap_id, keeping the entry with highest severity per group.
    best_by_id: dict[str, SecurityGap] = {}
    for gap in gaps:
        existing = best_by_id.get(gap.gap_id)
        if existing is None:
            best_by_id[gap.gap_id] = gap
        else:
            # Retain the entry with lower severity rank (= higher severity).
            if _SEVERITY_RANK[gap.severity] < _SEVERITY_RANK[existing.severity]:
                best_by_id[gap.gap_id] = gap

    # Sort deterministically: dimension value → severity rank → gap_id.
    deduplicated = sorted(
        best_by_id.values(),
        key=lambda g: (
            g.dimension.value,
            _SEVERITY_RANK[g.severity],
            g.gap_id,
        ),
    )
    return deduplicated


# ---------------------------------------------------------------------------
# RuleEngine — deterministic offline evaluation (Requirements 2.2, 3.1–3.5)
# ---------------------------------------------------------------------------


class RuleEngine:
    """Deterministic local evaluation engine across 8 security dimensions.

    Evaluates resources in an ``EnvironmentInventory`` against rules defined
    in a ``SecurityBaseline``. Never calls AWS APIs or AI services — all
    logic is mechanical and reproducible (Requirement 3.1).

    Fault isolation (Requirements 3.4, 9.1, 9.2):
    - Per-dimension: if a dimension handler raises, the engine logs a
      warning, records a ``ScorecardWarning``, and continues to the next
      dimension.
    - Per-resource: within each ``_evaluate_*`` method, individual resource
      failures are caught, logged, and counted as skipped.
    """

    # Maps SecurityDimension enum values to _evaluate_* method names.
    _DIMENSION_HANDLERS: dict[str, str] = {
        "IAM": "_evaluate_iam",
        "Encryption": "_evaluate_encryption",
        "Network": "_evaluate_network",
        "Logging": "_evaluate_logging",
        "Tagging": "_evaluate_tagging",
        "DataProtection": "_evaluate_data_protection",
        "IncidentResponse": "_evaluate_incident_response",
        "Compliance": "_evaluate_compliance",
    }

    def __init__(
        self,
        baseline: SecurityBaseline,
        logger: logging.Logger | None = None,
    ) -> None:
        """Initialize the RuleEngine with a baseline and optional logger.

        Args:
            baseline: The ``SecurityBaseline`` model loaded from JSON.
            logger: Optional logger instance; defaults to the module logger.
        """
        self._baseline = baseline
        self._logger = logger or logging.getLogger(__name__)

    def evaluate(
        self,
        inventory: EnvironmentInventory,
    ) -> tuple[list[SecurityGap], list[ScorecardWarning]]:
        """Evaluate all dimensions defined in the baseline.

        Iterates over each dimension present in ``self._baseline.dimensions``,
        dispatching to the appropriate ``_evaluate_*`` handler. Applies
        per-dimension fault isolation: if the handler raises, a
        ``ScorecardWarning`` is appended and evaluation continues.

        Results are sorted deterministically by
        ``(dimension.value, _SEVERITY_RANK[severity], gap_id)`` before
        returning (Requirement 3.5).

        Args:
            inventory: The validated ``EnvironmentInventory`` to assess.

        Returns:
            A tuple of ``(gaps, warnings)`` where gaps are in deterministic
            order.
        """
        all_gaps: list[SecurityGap] = []
        all_warnings: list[ScorecardWarning] = []

        for dim_name, dim_baseline in self._baseline.dimensions.items():
            handler_name = self._DIMENSION_HANDLERS.get(dim_name)

            if handler_name is None:
                # Unrecognized dimension in baseline — skip with warning.
                self._logger.warning(
                    "Unrecognized dimension '%s' in baseline; skipping.",
                    dim_name,
                )
                all_warnings.append(
                    ScorecardWarning(
                        dimension=SecurityDimension(dim_name)
                        if dim_name in SecurityDimension._value2member_map_
                        else SecurityDimension.IAM,  # fallback; shouldn't happen
                        message=(
                            f"Unrecognized dimension '{dim_name}' in baseline; "
                            "no handler available."
                        ),
                        resources_skipped=0,
                    )
                )
                continue

            try:
                handler = getattr(self, handler_name)
                gaps = handler(inventory, dim_baseline)
                all_gaps.extend(gaps)
            except Exception as exc:
                # Per-dimension fault isolation (Requirement 9.2).
                self._logger.warning(
                    "Dimension '%s' handler raised %s: %s; skipping dimension.",
                    dim_name,
                    type(exc).__name__,
                    exc,
                )
                # Determine the SecurityDimension enum for the warning.
                dim_enum = (
                    SecurityDimension(dim_name)
                    if dim_name in SecurityDimension._value2member_map_
                    else SecurityDimension.IAM
                )
                all_warnings.append(
                    ScorecardWarning(
                        dimension=dim_enum,
                        message=(
                            f"Dimension '{dim_name}' evaluation failed: "
                            f"{type(exc).__name__}: {exc}"
                        ),
                        resources_skipped=0,
                    )
                )

        # Deterministic ordering (Requirement 3.5).
        all_gaps.sort(
            key=lambda g: (
                g.dimension.value,
                _SEVERITY_RANK[g.severity],
                g.gap_id,
            )
        )

        return all_gaps, all_warnings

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
                                gap_id=generate_gap_id(
                                    "IAM", resource_id, rule.check_type
                                ),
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
                                gap_id=generate_gap_id(
                                    "IAM", resource_id, rule.check_type
                                ),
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
                                    or "Policies should specify explicit "
                                    "resource ARNs"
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
                                gap_id=generate_gap_id(
                                    "IAM", resource_id, rule.check_type
                                ),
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
                                    rule.required_state
                                    or "All IAM users have MFA enabled"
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
                                gap_id=generate_gap_id(
                                    "IAM", resource_id, rule.check_type
                                ),
                                dimension=SecurityDimension.IAM,
                                finding=(
                                    f"IAM role '{role.role_name}' has stale "
                                    f"credentials ({days_unused} since last use)."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"Role '{role.role_name}' last used "
                                    f"{days_unused} ago."
                                ),
                                required_state=(
                                    rule.required_state
                                    or "All credentials used within 90 days "
                                    "or deactivated"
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
            self._logger.info(
                "IAM dimension: %d role(s) skipped due to errors.", skipped
            )

        return gaps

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
                                gap_id=generate_gap_id(
                                    "Encryption", resource_id, rule.check_type
                                ),
                                dimension=SecurityDimension.ENCRYPTION,
                                finding=(
                                    f"EBS volume '{resource.resource_id}' is "
                                    "not encrypted at rest."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"EBS volume '{resource.resource_id}' has "
                                    "Encrypted=false."
                                ),
                                required_state=(
                                    rule.required_state
                                    or "All EBS volumes encrypted with KMS"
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
                if (
                    resource.resource_type == "AWS::S3::Bucket"
                    and "s3_encryption" in rules_by_type
                ):
                    rule = rules_by_type["s3_encryption"]
                    # Check for encryption config in properties.
                    # A bucket is considered unencrypted if it lacks a
                    # BucketEncryption or ServerSideEncryptionConfiguration key.
                    has_encryption = bool(
                        resource.properties.get("BucketEncryption")
                        or resource.properties.get(
                            "ServerSideEncryptionConfiguration"
                        )
                    )
                    if not has_encryption:
                        resource_id = resource.arn or resource.resource_id
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id(
                                    "Encryption", resource_id, rule.check_type
                                ),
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
                                    or "All S3 buckets have default encryption "
                                    "enabled"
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
                    storage_encrypted = resource.properties.get(
                        "StorageEncrypted", False
                    )
                    if not storage_encrypted:
                        resource_id = resource.arn or resource.resource_id
                        gaps.append(
                            SecurityGap(
                                gap_id=generate_gap_id(
                                    "Encryption", resource_id, rule.check_type
                                ),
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
                                    or "All RDS instances have "
                                    "StorageEncrypted=true"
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
                    has_open_cidr = any(
                        r.get("CidrIp") == "0.0.0.0/0" for r in ip_ranges
                    )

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
                                    or "No unrestricted ingress on sensitive "
                                    "ports"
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
                                    or "No unrestricted ingress from 0.0.0.0/0 "
                                    "on any port"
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
    def _describe_port_range(
        from_port: int | None, to_port: int | None
    ) -> str:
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
                    r.resource_type == "AWS::GuardDuty::Detector"
                    for r in inventory.resources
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
                            finding=(
                                "Amazon GuardDuty is not enabled in the "
                                "acquired account."
                            ),
                            severity=rule.severity,
                            current_state=(
                                "No GuardDuty detector found in the account."
                            ),
                            required_state=(
                                rule.required_state
                                or "GuardDuty enabled in all active regions"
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
                    "IncidentResponse evaluation: skipped guardduty_enabled "
                    "check due to %s: %s",
                    type(exc).__name__,
                    exc,
                )

        # --- Check 2: Security Hub enabled (HIGH) ---
        if "security_hub_enabled" in rules_by_type:
            try:
                rule = rules_by_type["security_hub_enabled"]
                has_security_hub = any(
                    r.resource_type == "AWS::SecurityHub::Hub"
                    for r in inventory.resources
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
                            finding=(
                                "AWS Security Hub is not active in the "
                                "acquired account."
                            ),
                            severity=rule.severity,
                            current_state=(
                                "No Security Hub instance found in the account."
                            ),
                            required_state=(
                                rule.required_state
                                or "Security Hub enabled with standards active"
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
                    "IncidentResponse evaluation: skipped security_hub_enabled "
                    "check due to %s: %s",
                    type(exc).__name__,
                    exc,
                )

        if skipped > 0:
            self._logger.info(
                "IncidentResponse dimension: %d check(s) skipped due to errors.",
                skipped,
            )

        return gaps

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
                                "No AWS Config configuration recorder found "
                                "in the account."
                            ),
                            required_state=(
                                rule.required_state
                                or "AWS Config recorder enabled and recording "
                                "all resource types"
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
                    "Compliance evaluation: skipped config_recording "
                    "check due to %s: %s",
                    type(exc).__name__,
                    exc,
                )

        # --- Check 2: Trusted Advisor (MEDIUM) ---
        if "trusted_advisor" in rules_by_type:
            try:
                rule = rules_by_type["trusted_advisor"]
                has_trusted_advisor = any(
                    r.resource_type == "AWS::TrustedAdvisor::Check"
                    for r in inventory.resources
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
                                "No Trusted Advisor check resources found "
                                "in the account."
                            ),
                            required_state=(
                                rule.required_state
                                or "Trusted Advisor accessible with Business "
                                "or Enterprise support"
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
                    "Compliance evaluation: skipped trusted_advisor "
                    "check due to %s: %s",
                    type(exc).__name__,
                    exc,
                )

        if skipped > 0:
            self._logger.info(
                "Compliance dimension: %d check(s) skipped due to errors.",
                skipped,
            )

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
                r.resource_type == "AWS::CloudTrail::Trail"
                for r in inventory.resources
            )
            if not has_cloudtrail:
                # Account-level finding — use account_id as resource_id.
                resource_id = inventory.account_id
                gaps.append(
                    SecurityGap(
                        gap_id=generate_gap_id(
                            "Logging", resource_id, rule.check_type
                        ),
                        dimension=SecurityDimension.LOGGING,
                        finding=(
                            "No CloudTrail trail detected in the account. "
                            "Audit logging is not configured."
                        ),
                        severity=rule.severity,
                        current_state=(
                            "No AWS::CloudTrail::Trail resource found "
                            "in the environment inventory."
                        ),
                        required_state=(
                            rule.required_state
                            or "CloudTrail enabled with multi-region trail"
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
                                gap_id=generate_gap_id(
                                    "Logging", vpc.vpc_id, rule.check_type
                                ),
                                dimension=SecurityDimension.LOGGING,
                                finding=(
                                    f"VPC '{vpc.vpc_id}' does not have "
                                    "VPC Flow Logs enabled."
                                ),
                                severity=rule.severity,
                                current_state=(
                                    f"VPC '{vpc.vpc_id}' in region "
                                    f"'{vpc.region}' has no associated "
                                    "AWS::EC2::FlowLog resource."
                                ),
                                required_state=(
                                    rule.required_state
                                    or "All VPCs have Flow Logs enabled"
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
            self._logger.info(
                "Logging dimension: %d VPC(s) skipped due to errors.", skipped
            )

        return gaps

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
                missing = [
                    tag for tag in required_tags
                    if tag not in resource_tags
                ]

                if missing:
                    resource_id = resource.arn or resource.resource_id
                    gaps.append(
                        SecurityGap(
                            gap_id=generate_gap_id(
                                "Tagging", resource_id, rule.check_type
                            ),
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
                                or f"All resources have required tags: "
                                f"{', '.join(required_tags)}"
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
        s3_buckets = [
            r for r in inventory.resources
            if r.resource_type == "AWS::S3::Bucket"
        ]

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
                                    or "S3 Block Public Access enabled on "
                                    "all buckets"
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
                    "DataProtection evaluation: skipped bucket '%s' due to "
                    "%s: %s",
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


# ---------------------------------------------------------------------------
# ClaudeAnalyzer — Tier 2: Complex findings via Amazon Bedrock (Claude Sonnet)
# ---------------------------------------------------------------------------


class ClaudeAnalyzer:
    """Invokes Claude Sonnet on Amazon Bedrock for complex security findings
    requiring reasoning beyond deterministic rule matching.

    Focus areas:
    - Trust policy contradictions (conflicting Allow/Deny across roles)
    - Complex IAM permission chains (role chaining, privilege escalation paths)
    - Cross-service risk correlations (e.g., public S3 + overly permissive IAM)

    Gracefully degrades if Bedrock is unavailable — returns empty gaps plus a
    warning so the scorecard is still valid (Req 4.4).

    The system prompt enforces read-only semantics: no mutation recommendations
    for immediate execution against the acquired account (Req 10.3, 4.5).
    """

    MODEL_ID: str = "anthropic.claude-sonnet-4-20250514"
    TIMEOUT_SECONDS: int = 60

    # System prompt enforcing read-only analysis semantics (Req 10.3, 4.5).
    _SYSTEM_PROMPT: str = (
        "You are a security assessment analyst. Your role is READ-ONLY.\n"
        "You must NEVER recommend actions that require write access to the "
        "acquired account for immediate execution. All remediation "
        "recommendations are advisory for future planning only.\n\n"
        "Analyze the provided IAM trust policies, cross-account references, "
        "and security configurations for:\n"
        "1. Trust policy contradictions (conflicting Allow/Deny across roles)\n"
        "2. Complex IAM permission chains (role chaining, privilege "
        "escalation paths)\n"
        "3. Cross-service risk correlations (e.g., public S3 + overly "
        "permissive IAM)\n\n"
        "Respond with a JSON array of findings. Each finding must include:\n"
        '- dimension: one of ["IAM", "Encryption", "Network", "Logging", '
        '"Tagging", "DataProtection", "IncidentResponse", "Compliance"]\n'
        "- finding: human-readable description of the issue\n"
        '- severity: one of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]\n'
        "- current_state: what was found\n"
        "- required_state: what the baseline or best practice expects\n"
        "- remediation: specific actionable recommendation (advisory only)\n"
        "- estimated_effort_hours: positive float\n"
        "- resource_id: the ARN or identifier of the affected resource\n"
        "- check_type: a short snake_case label for the finding type\n\n"
        "Return ONLY the JSON array. No markdown, no explanation outside "
        "the array."
    )

    def __init__(
        self,
        session_manager: SessionManager | None = None,
        logger_instance: logging.Logger | None = None,
    ) -> None:
        """Initialize ClaudeAnalyzer with optional dependency injection.

        Args:
            session_manager: Optional SessionManager for obtaining Bedrock
                credentials. If None, a default boto3 client is used
                (suitable for local testing with default credentials).
            logger_instance: Optional logger. Falls back to the module logger.
        """
        self._session_manager = session_manager
        self._logger = logger_instance or logger

    def analyze(
        self,
        inventory: EnvironmentInventory,
        baseline: SecurityBaseline,
    ) -> tuple[list[SecurityGap], list[ScorecardWarning]]:
        """Invoke Claude on Bedrock to identify complex security findings.

        Extracts the relevant subset of the inventory, builds the prompt,
        calls Bedrock, and parses the response into SecurityGap entries.

        On any Bedrock failure (timeout, throttling, service error), logs the
        error and returns ([], [warning]) so the overall assessment can
        continue with RuleEngine-only findings (Req 4.4).

        Args:
            inventory: The validated EnvironmentInventory from Module 1.
            baseline: The loaded SecurityBaseline.

        Returns:
            A tuple of (gaps, warnings). On success, gaps contains the
            parsed SecurityGap entries. On failure, gaps is empty and
            warnings contains one degradation warning.
        """
        import json as _json

        try:
            system_prompt, user_prompt = self._build_prompt(inventory, baseline)

            # Build the Bedrock request using the Messages API format.
            request_body = _json.dumps(
                {
                    "anthropic_version": "bedrock-2023-05-31",
                    "max_tokens": 4096,
                    "system": system_prompt,
                    "messages": [
                        {"role": "user", "content": user_prompt},
                    ],
                }
            )

            # Obtain the bedrock-runtime client.
            client = self._get_bedrock_client()

            # Invoke the model (Req 4.6).

            response = client.invoke_model(
                modelId=os.environ.get("ACQUIREKIT_MODEL_ID") or self.MODEL_ID,
                contentType="application/json",
                accept="application/json",
                body=request_body,
            )

            # Parse the Bedrock response.
            response_body = _json.loads(response["body"].read())
            response_text = response_body.get("content", [{}])[0].get("text", "")

            if not response_text.strip():
                self._logger.warning(
                    "ClaudeAnalyzer received empty response from Bedrock"
                )
                return [], [
                    ScorecardWarning(
                        dimension=SecurityDimension.IAM,
                        message="Claude returned an empty response; complex analysis skipped.",
                        resources_skipped=0,
                    )
                ]

            # Parse the JSON response into SecurityGap entries (Req 4.3).
            gaps = self._parse_response(response_text)
            self._logger.info(
                "ClaudeAnalyzer produced %d findings from Bedrock", len(gaps)
            )
            return gaps, []

        except Exception as exc:
            # Graceful degradation: log failure and return warning (Req 4.4).
            self._logger.warning(
                "ClaudeAnalyzer Bedrock invocation failed: %s — "
                "complex analysis degraded",
                str(exc),
            )
            return [], [
                ScorecardWarning(
                    dimension=SecurityDimension.IAM,
                    message=(
                        f"Bedrock invocation failed ({type(exc).__name__}): "
                        f"{str(exc)[:200]}. Complex security analysis skipped; "
                        "scorecard contains rule-engine findings only."
                    ),
                    resources_skipped=0,
                )
            ]

    def _build_prompt(
        self,
        inventory: EnvironmentInventory,
        baseline: SecurityBaseline,
    ) -> tuple[str, str]:
        """Build (system_prompt, user_prompt) for the Bedrock invocation.

        The system prompt enforces read-only semantics (Req 10.3).
        The user prompt contains only the relevant subset of inventory data
        to minimize token consumption (Req 4.2).

        Args:
            inventory: The validated EnvironmentInventory.
            baseline: The loaded SecurityBaseline.

        Returns:
            A tuple of (system_prompt, user_prompt).
        """
        import json as _json

        relevant_data = self._extract_relevant_subset(inventory)

        # Build the user prompt with the extracted data.
        user_prompt_parts = [
            "Analyze the following AWS environment data for complex security "
            "findings. Focus on trust policy contradictions, IAM permission "
            "chains, and cross-service risk correlations.\n\n",
            "## IAM Roles with Complex Trust Policies\n\n",
            _json.dumps(relevant_data.get("complex_roles", []), indent=2),
            "\n\n## Cross-Account References\n\n",
            _json.dumps(relevant_data.get("cross_account_refs", []), indent=2),
            "\n\n## Security-Relevant Resource Configurations\n\n",
            _json.dumps(
                relevant_data.get("security_relevant_resources", []), indent=2
            ),
            "\n\n## Baseline Expected State\n\n",
            _json.dumps(
                relevant_data.get("baseline_context", {}), indent=2
            ),
        ]

        return self._SYSTEM_PROMPT, "".join(user_prompt_parts)

    def _extract_relevant_subset(
        self, inventory: EnvironmentInventory
    ) -> dict[str, Any]:
        """Extract only security-relevant data to minimize token consumption.

        Selects (Req 4.2):
        - IAM roles with complex trust policies (more than single-service
          principal, or with conditions, or with multiple statements)
        - Cross-account references
        - Security groups with complex rule sets (many rules or wide CIDR)
        - S3 buckets with public access or wildcard principals

        Estimated budget: ~4000 tokens input, leaving room for analysis output.

        Args:
            inventory: The validated EnvironmentInventory.

        Returns:
            A dict with keys: complex_roles, cross_account_refs,
            security_relevant_resources, baseline_context.
        """
        result: dict[str, Any] = {
            "complex_roles": [],
            "cross_account_refs": [],
            "security_relevant_resources": [],
            "baseline_context": {},
        }

        # --- Extract IAM roles with complex trust policies ---
        for role in inventory.iam_roles:
            if self._is_complex_trust_policy(role):
                role_data = {
                    "role_name": role.role_name,
                    "arn": role.arn,
                    "trust_policy": role.trust_policy,
                    "attached_managed_policies": role.attached_managed_policies[:5],
                    "inline_policy_names": role.inline_policy_names[:5],
                }
                result["complex_roles"].append(role_data)

        # Cap to limit token usage.
        result["complex_roles"] = result["complex_roles"][:10]

        # --- Extract cross-account references ---
        for ref in inventory.cross_account_references:
            ref_data = {
                "source_resource": ref.source_resource_arn,
                "foreign_account_id": ref.foreign_account_id,
                "reference_type": ref.relationship,
            }
            result["cross_account_refs"].append(ref_data)

        result["cross_account_refs"] = result["cross_account_refs"][:15]

        # --- Extract security-relevant resources ---
        # Security groups with many rules or wide-open CIDR
        for resource in inventory.resources:
            if resource.resource_type == "AWS::EC2::SecurityGroup":
                ip_perms = resource.properties.get("IpPermissions", [])
                # Include if many rules or has 0.0.0.0/0
                if len(ip_perms) > 5 or self._has_wide_open_cidr(ip_perms):
                    result["security_relevant_resources"].append(
                        {
                            "resource_id": resource.resource_id,
                            "resource_type": resource.resource_type,
                            "properties": {
                                "IpPermissions": ip_perms[:10],
                            },
                        }
                    )

            # S3 buckets with public access
            elif resource.resource_type == "AWS::S3::Bucket" and resource.properties.get(
                "public_access", False
            ):
                result["security_relevant_resources"].append(
                    {
                        "resource_id": resource.resource_id,
                        "resource_type": resource.resource_type,
                        "properties": {
                            "public_access": True,
                            "Policy": resource.properties.get("Policy"),
                        },
                    }
                )

        result["security_relevant_resources"] = result[
            "security_relevant_resources"
        ][:10]

        return result

    def _parse_response(self, response_text: str) -> list[SecurityGap]:
        """Parse Claude's JSON response into SecurityGap entries.

        Expects a JSON array of finding objects. Each finding must include
        all required fields to produce a valid SecurityGap (Req 4.3).

        Malformed entries are logged and skipped — partial results are still
        returned.

        Args:
            response_text: The raw text response from Claude.

        Returns:
            A list of SecurityGap entries parsed from the response.
        """
        import json as _json

        gaps: list[SecurityGap] = []

        # Strip any markdown code fences if present.
        text = response_text.strip()
        if text.startswith("```"):
            # Remove opening fence (possibly ```json)
            first_newline = text.find("\n")
            if first_newline != -1:
                text = text[first_newline + 1 :]
            # Remove closing fence
            if text.endswith("```"):
                text = text[:-3].strip()

        try:
            findings = _json.loads(text)
        except _json.JSONDecodeError as exc:
            self._logger.warning(
                "ClaudeAnalyzer failed to parse JSON response: %s", str(exc)
            )
            return []

        if not isinstance(findings, list):
            self._logger.warning(
                "ClaudeAnalyzer expected JSON array, got %s",
                type(findings).__name__,
            )
            return []

        # Valid dimension and severity values for validation.
        valid_dimensions = {d.value for d in SecurityDimension}
        valid_severities = {s.value for s in Severity}

        for i, finding in enumerate(findings):
            if not isinstance(finding, dict):
                self._logger.warning(
                    "ClaudeAnalyzer: finding %d is not a dict, skipping", i
                )
                continue

            try:
                # Extract and validate required fields.
                dimension_str = str(finding.get("dimension", ""))
                if dimension_str not in valid_dimensions:
                    self._logger.warning(
                        "ClaudeAnalyzer: finding %d has invalid dimension %r, "
                        "skipping",
                        i,
                        dimension_str,
                    )
                    continue

                severity_str = str(finding.get("severity", ""))
                if severity_str not in valid_severities:
                    self._logger.warning(
                        "ClaudeAnalyzer: finding %d has invalid severity %r, "
                        "skipping",
                        i,
                        severity_str,
                    )
                    continue

                finding_text = str(finding.get("finding", "")).strip()
                current_state = str(finding.get("current_state", "")).strip()
                required_state = str(finding.get("required_state", "")).strip()
                remediation = str(finding.get("remediation", "")).strip()
                resource_id = str(
                    finding.get("resource_id", "unknown")
                ).strip()
                check_type = str(
                    finding.get("check_type", "claude_analysis")
                ).strip()

                # Validate non-empty required fields.
                if not finding_text:
                    self._logger.warning(
                        "ClaudeAnalyzer: finding %d has empty 'finding', "
                        "skipping",
                        i,
                    )
                    continue
                if not current_state:
                    current_state = "Identified by AI analysis"
                if not required_state:
                    required_state = "Security best practice"
                if not remediation:
                    remediation = "Review and remediate (advisory only)"

                # Parse estimated_effort_hours with fallback.
                try:
                    effort_hours = float(
                        finding.get("estimated_effort_hours", 2.0)
                    )
                    if effort_hours <= 0:
                        effort_hours = 2.0
                except (TypeError, ValueError):
                    effort_hours = 2.0

                # Generate deterministic gap_id.
                gap_id = generate_gap_id(
                    dimension_str, resource_id, check_type
                )

                gap = SecurityGap(
                    gap_id=gap_id,
                    dimension=SecurityDimension(dimension_str),
                    finding=finding_text,
                    severity=Severity(severity_str),
                    current_state=current_state,
                    required_state=required_state,
                    remediation=remediation,
                    estimated_effort_hours=effort_hours,
                    resource_id=resource_id,
                )
                gaps.append(gap)

            except Exception as exc:
                self._logger.warning(
                    "ClaudeAnalyzer: failed to parse finding %d: %s",
                    i,
                    str(exc),
                )
                continue

        self._logger.info(
            "ClaudeAnalyzer parsed %d/%d findings successfully",
            len(gaps),
            len(findings),
        )
        return gaps

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _get_bedrock_client(self) -> Any:
        """Obtain the bedrock-runtime boto3 client.

        Uses the SessionManager if available (Req 4.6), otherwise falls back
        to a default boto3 client (for local testing).

        Returns:
            A boto3 bedrock-runtime client.
        """
        import boto3 as _boto3
        from botocore.config import Config as _Config

        timeout_config = _Config(
            read_timeout=self.TIMEOUT_SECONDS,
            connect_timeout=10,
            retries={"mode": "standard", "max_attempts": 3},
        )

        if self._session_manager is not None:
            # Use SessionManager's client method for cross-account access.
            return self._session_manager.client("bedrock-runtime")
        else:
            # Fallback: use default credentials (local testing).
            return _boto3.client("bedrock-runtime", config=timeout_config)

    @staticmethod
    def _is_complex_trust_policy(role: IamRoleSummary) -> bool:
        """Determine if a role's trust policy is complex enough to warrant
        AI analysis.

        A trust policy is considered complex if it has:
        - Multiple statements
        - Non-service principals (cross-account, federated)
        - Conditions beyond simple service trust
        - Wildcard principals

        Args:
            role: An IamRoleSummary from the inventory.

        Returns:
            True if the trust policy is complex.
        """
        trust_policy = role.trust_policy
        if not trust_policy:
            return False

        statements = trust_policy.get("Statement", [])
        if not isinstance(statements, list):
            return False

        # Multiple statements → complex.
        if len(statements) > 1:
            return True

        for statement in statements:
            if not isinstance(statement, dict):
                continue

            # Check for conditions (beyond simple service trust).
            if statement.get("Condition"):
                return True

            # Check principal type.
            principal = statement.get("Principal", {})
            if isinstance(principal, str):
                if principal == "*":
                    return True
            elif isinstance(principal, dict):
                # Multiple principal types → complex.
                if len(principal) > 1:
                    return True
                # Non-service principals (AWS account, federated).
                if "AWS" in principal or "Federated" in principal:
                    return True

        return False

    @staticmethod
    def _has_wide_open_cidr(ip_permissions: list[Any]) -> bool:
        """Check if any IP permission has 0.0.0.0/0 or ::/0 CIDR.

        Args:
            ip_permissions: List of IpPermission dicts from a security group.

        Returns:
            True if any permission has a wide-open CIDR range.
        """
        for perm in ip_permissions:
            if not isinstance(perm, dict):
                continue
            for ip_range in perm.get("IpRanges", []):
                if isinstance(ip_range, dict):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        return True
                elif ip_range == "0.0.0.0/0":
                    return True
            for ipv6_range in perm.get("Ipv6Ranges", []):
                if isinstance(ipv6_range, dict):
                    if ipv6_range.get("CidrIpv6") == "::/0":
                        return True
                elif ipv6_range == "::/0":
                    return True
        return False


# ---------------------------------------------------------------------------
# LiveFindingsCollector — Security Hub + GuardDuty integration (Requirements
# 5.1, 5.2, 5.3, 5.4, 5.5, 5.6)
# ---------------------------------------------------------------------------


class LiveFindingsCollector:
    """Retrieves active findings from Security Hub and GuardDuty via
    SessionManager. Only active when the ``--live`` flag is set.

    Graceful degradation per service (Req 5.5, 5.6): if either Security Hub
    or GuardDuty is unavailable (not enabled, access denied, or any API
    error), the collector logs a warning, records a ``SecurityGap`` in the
    IncidentResponse dimension noting the service is unavailable, and
    continues collecting from the other service.

    Per-service fault isolation: each service is collected in its own
    try/except so a failure in one does not block the other.
    """

    def __init__(
        self,
        session_manager: SessionManager,
        logger: logging.Logger | None = None,
    ) -> None:
        """Initialize the collector with a SessionManager for AWS access.

        Args:
            session_manager: An already-assumed SessionManager instance
                providing boto3 clients for securityhub and guardduty.
            logger: Optional logger; falls back to module-level logger.
        """
        self._session = session_manager
        self._log = logger or globals().get("logger") or logging.getLogger(__name__)

    def collect(self) -> tuple[list[SecurityGap], list[ScorecardWarning]]:
        """Retrieve and map findings from both Security Hub and GuardDuty.

        Returns:
            A tuple of (gaps, warnings). Each service that fails produces
            a warning and a SecurityGap in the IncidentResponse dimension.
        """
        gaps: list[SecurityGap] = []
        warnings: list[ScorecardWarning] = []

        # --- Security Hub (per-service fault isolation) ---
        try:
            hub_gaps = self._collect_security_hub()
            gaps.extend(hub_gaps)
        except Exception as exc:
            self._log.warning(
                "Security Hub collection failed: %s", exc, exc_info=True
            )
            warnings.append(
                ScorecardWarning(
                    dimension=SecurityDimension.INCIDENT_RESPONSE,
                    message=(
                        f"Security Hub is unavailable or returned an error: {exc}"
                    ),
                    resources_skipped=0,
                )
            )
            # Record a SecurityGap noting that Security Hub is unavailable
            # (Req 5.5).
            gaps.append(
                SecurityGap(
                    gap_id=generate_gap_id(
                        "IncidentResponse", "securityhub", "service_unavailable"
                    ),
                    dimension=SecurityDimension.INCIDENT_RESPONSE,
                    finding="Security Hub is not enabled or not accessible",
                    severity=Severity.HIGH,
                    current_state=(
                        f"Security Hub API call failed: {exc}"
                    ),
                    required_state=(
                        "Security Hub should be enabled and accessible for "
                        "continuous security monitoring"
                    ),
                    remediation=(
                        "Enable Security Hub in the acquired account and grant "
                        "securityhub:GetFindings permission to the assessment role"
                    ),
                    estimated_effort_hours=1.0,
                    resource_id="securityhub",
                )
            )

        # --- GuardDuty (per-service fault isolation) ---
        try:
            gd_gaps = self._collect_guardduty()
            gaps.extend(gd_gaps)
        except Exception as exc:
            self._log.warning(
                "GuardDuty collection failed: %s", exc, exc_info=True
            )
            warnings.append(
                ScorecardWarning(
                    dimension=SecurityDimension.INCIDENT_RESPONSE,
                    message=(
                        f"GuardDuty is unavailable or returned an error: {exc}"
                    ),
                    resources_skipped=0,
                )
            )
            # Record a SecurityGap noting that GuardDuty is unavailable
            # (Req 5.6).
            gaps.append(
                SecurityGap(
                    gap_id=generate_gap_id(
                        "IncidentResponse", "guardduty", "service_unavailable"
                    ),
                    dimension=SecurityDimension.INCIDENT_RESPONSE,
                    finding="GuardDuty is not enabled or not accessible",
                    severity=Severity.HIGH,
                    current_state=(
                        f"GuardDuty API call failed: {exc}"
                    ),
                    required_state=(
                        "GuardDuty should be enabled and accessible for "
                        "threat detection"
                    ),
                    remediation=(
                        "Enable GuardDuty in the acquired account and grant "
                        "guardduty:ListDetectors, guardduty:ListFindings, and "
                        "guardduty:GetFindings permissions to the assessment role"
                    ),
                    estimated_effort_hours=1.0,
                    resource_id="guardduty",
                )
            )

        return gaps, warnings

    def _collect_security_hub(self) -> list[SecurityGap]:
        """Call securityhub:GetFindings with ACTIVE filter and map results.

        Retrieves all active (non-archived) findings from Security Hub
        using pagination, then maps each finding to a SecurityGap entry
        (Req 5.3).

        Returns:
            List of SecurityGap entries derived from Security Hub findings.
        """
        client = self._session.client("securityhub")
        gaps: list[SecurityGap] = []

        # Filter for ACTIVE findings only.
        filters = {
            "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
            "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"}],
        }

        paginator_token: str | None = None
        while True:
            kwargs: dict[str, Any] = {"Filters": filters, "MaxResults": 100}
            if paginator_token:
                kwargs["NextToken"] = paginator_token

            response = client.get_findings(**kwargs)
            findings = response.get("Findings", [])

            for finding in findings:
                gap = self._map_hub_finding_to_gap(finding)
                if gap is not None:
                    gaps.append(gap)

            paginator_token = response.get("NextToken")
            if not paginator_token:
                break

        self._log.info(
            "Security Hub: collected %d findings mapped to %d gaps",
            len(gaps),
            len(gaps),
        )
        return gaps

    def _map_hub_finding_to_gap(self, finding: dict[str, Any]) -> SecurityGap | None:
        """Map a single Security Hub finding to a SecurityGap entry.

        Args:
            finding: A single finding dict from the GetFindings response.

        Returns:
            A SecurityGap, or None if the finding cannot be mapped.
        """
        try:
            # Extract key fields from the finding.
            title = finding.get("Title", "Unknown finding")
            description = finding.get("Description", "No description available")
            severity_label = (
                finding.get("Severity", {}).get("Label", "INFORMATIONAL")
            )
            finding_type = finding.get("Types", ["Unknown"])[0] if finding.get("Types") else "Unknown"
            product_name = finding.get("ProductName", "SecurityHub")

            # Extract resource ARN from the first resource in the finding.
            resources = finding.get("Resources", [])
            resource_arn = resources[0].get("Id", "unknown") if resources else "unknown"

            # Extract recommendation.
            remediation_data = finding.get("Remediation", {})
            recommendation = remediation_data.get("Recommendation", {})
            remediation_text = recommendation.get("Text", "")
            remediation_url = recommendation.get("Url", "")
            remediation_str = remediation_text or remediation_url or (
                f"Review finding: {title}"
            )

            # Map severity and dimension.
            severity = self._map_hub_severity(severity_label)
            dimension = self._map_hub_dimension(product_name, finding_type)

            return SecurityGap(
                gap_id=generate_gap_id(dimension.value, resource_arn, finding_type),
                dimension=dimension,
                finding=title,
                severity=severity,
                current_state=description,
                required_state=(
                    recommendation.get("Text", "")
                    or "Resource should comply with security best practices"
                ),
                remediation=remediation_str,
                estimated_effort_hours=1.0,
                resource_id=resource_arn,
                metadata={"source": "SecurityHub", "finding_type": finding_type},
            )
        except Exception as exc:
            self._log.warning(
                "Failed to map Security Hub finding: %s", exc, exc_info=True
            )
            return None

    def _collect_guardduty(self) -> list[SecurityGap]:
        """Call guardduty:ListDetectors + ListFindings + GetFindings.

        Retrieves all active GuardDuty findings by:
        1. Listing detectors to get the detector ID.
        2. Listing finding IDs for that detector.
        3. Getting full finding details in batches of 50.
        Then maps each finding to a SecurityGap entry (Req 5.4).

        Returns:
            List of SecurityGap entries derived from GuardDuty findings.
        """
        client = self._session.client("guardduty")
        gaps: list[SecurityGap] = []

        # Step 1: List detectors.
        detectors_response = client.list_detectors()
        detector_ids = detectors_response.get("DetectorIds", [])

        if not detector_ids:
            self._log.info("GuardDuty: no detectors found in account")
            return gaps

        # Process each detector (typically just one per region).
        for detector_id in detector_ids:
            # Step 2: List finding IDs with pagination.
            finding_ids: list[str] = []
            paginator_token: str | None = None

            while True:
                kwargs: dict[str, Any] = {
                    "DetectorId": detector_id,
                    "FindingCriteria": {
                        "Criterion": {
                            "service.archived": {
                                "Eq": ["false"],
                            }
                        }
                    },
                    "MaxResults": 50,
                }
                if paginator_token:
                    kwargs["NextToken"] = paginator_token

                list_response = client.list_findings(**kwargs)
                finding_ids.extend(list_response.get("FindingIds", []))

                paginator_token = list_response.get("NextToken")
                if not paginator_token:
                    break

            if not finding_ids:
                continue

            # Step 3: Get full finding details in batches of 50.
            for i in range(0, len(finding_ids), 50):
                batch = finding_ids[i : i + 50]
                get_response = client.get_findings(
                    DetectorId=detector_id,
                    FindingIds=batch,
                )
                findings = get_response.get("Findings", [])

                for finding in findings:
                    gap = self._map_guardduty_finding_to_gap(finding)
                    if gap is not None:
                        gaps.append(gap)

        self._log.info("GuardDuty: collected %d gaps", len(gaps))
        return gaps

    def _map_guardduty_finding_to_gap(self, finding: dict[str, Any]) -> SecurityGap | None:
        """Map a single GuardDuty finding to a SecurityGap entry.

        Args:
            finding: A single finding dict from the GetFindings response.

        Returns:
            A SecurityGap, or None if the finding cannot be mapped.
        """
        try:
            title = finding.get("Title", "Unknown GuardDuty finding")
            description = finding.get("Description", "No description available")
            severity_value = finding.get("Severity", 0.0)
            finding_type = finding.get("Type", "Unknown")

            # Extract resource ARN from the finding's resource.
            resource_data = finding.get("Resource", {})
            resource_type = resource_data.get("ResourceType", "Other")
            # GuardDuty resource identifiers vary by type; try common patterns.
            resource_arn = (
                resource_data.get("InstanceDetails", {}).get(
                    "InstanceId", ""
                )
                or resource_data.get("AccessKeyDetails", {}).get(
                    "UserName", ""
                )
                or finding.get("Arn", "unknown")
            )

            severity = self._map_guardduty_severity(severity_value)
            dimension = self._map_guardduty_dimension(finding_type)

            return SecurityGap(
                gap_id=generate_gap_id(dimension.value, resource_arn, finding_type),
                dimension=dimension,
                finding=title,
                severity=severity,
                current_state=description,
                required_state="No active GuardDuty threats expected",
                remediation=(
                    f"Investigate and remediate GuardDuty finding: {finding_type}"
                ),
                estimated_effort_hours=1.0,
                resource_id=resource_arn,
                metadata={
                    "source": "GuardDuty",
                    "finding_type": finding_type,
                    "resource_type": resource_type,
                },
            )
        except Exception as exc:
            self._log.warning(
                "Failed to map GuardDuty finding: %s", exc, exc_info=True
            )
            return None

    @staticmethod
    def _map_hub_severity(label: str) -> Severity:
        """Map Security Hub severity label to shared Severity enum.

        Security Hub labels: CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL.
        Maps INFORMATIONAL → INFO; all others map directly.

        Args:
            label: The severity label from a Security Hub finding.

        Returns:
            The corresponding Severity enum value.
        """
        mapping: dict[str, Severity] = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW,
            "INFORMATIONAL": Severity.INFO,
        }
        return mapping.get(label.upper(), Severity.INFO)

    @staticmethod
    def _map_guardduty_severity(severity: float) -> Severity:
        """Map GuardDuty numeric severity (0–8.9) to shared Severity enum.

        Mapping ranges per design:
        - 7.0–8.9 → CRITICAL
        - 4.0–6.9 → HIGH
        - 2.0–3.9 → MEDIUM
        - 0.1–1.9 → LOW
        - 0        → INFO

        Args:
            severity: Numeric severity value from a GuardDuty finding.

        Returns:
            The corresponding Severity enum value.
        """
        if severity >= 7.0:
            return Severity.CRITICAL
        if severity >= 4.0:
            return Severity.HIGH
        if severity >= 2.0:
            return Severity.MEDIUM
        if severity > 0:
            return Severity.LOW
        return Severity.INFO

    @staticmethod
    def _map_hub_dimension(product_name: str, type_str: str) -> SecurityDimension:
        """Map Security Hub finding type to SecurityDimension.

        Uses prefix matching on the finding type hierarchy. Security Hub
        types follow the format: "namespace/category/classifier" (e.g.,
        "Software and Configuration Checks/AWS Security Best Practices").

        Args:
            product_name: The product name from the finding (e.g.,
                "Security Hub", "GuardDuty", "IAM Access Analyzer").
            type_str: The finding type string.

        Returns:
            The most appropriate SecurityDimension for the finding.
        """
        type_lower = type_str.lower()
        product_lower = product_name.lower()

        # IAM-related findings.
        if any(
            kw in type_lower
            for kw in ("iam", "access", "permission", "privilege", "credential")
        ):
            return SecurityDimension.IAM

        # Encryption-related findings.
        if any(
            kw in type_lower
            for kw in ("encrypt", "kms", "crypto", "tls", "ssl", "certificate")
        ):
            return SecurityDimension.ENCRYPTION

        # Network-related findings.
        if any(
            kw in type_lower
            for kw in (
                "network", "vpc", "security group", "firewall", "ingress",
                "egress", "port", "reachability",
            )
        ):
            return SecurityDimension.NETWORK

        # Logging/monitoring-related findings.
        if any(
            kw in type_lower
            for kw in ("log", "trail", "monitor", "cloudwatch", "flow")
        ):
            return SecurityDimension.LOGGING

        # Data protection findings.
        if any(
            kw in type_lower
            for kw in ("s3", "bucket", "data", "public", "exposure", "leak")
        ):
            return SecurityDimension.DATA_PROTECTION

        # Incident response findings.
        if any(
            kw in type_lower
            for kw in ("guardduty", "security hub", "incident", "threat", "detective")
        ):
            return SecurityDimension.INCIDENT_RESPONSE

        # Compliance findings.
        if any(
            kw in type_lower
            for kw in ("compliance", "config", "rule", "benchmark", "cis", "standard")
        ):
            return SecurityDimension.COMPLIANCE

        # Product-name-based fallback.
        if "iam" in product_lower or "access analyzer" in product_lower:
            return SecurityDimension.IAM
        if "guardduty" in product_lower:
            return SecurityDimension.INCIDENT_RESPONSE
        if "inspector" in product_lower:
            return SecurityDimension.NETWORK

        # Default: Compliance as the catch-all dimension.
        return SecurityDimension.COMPLIANCE

    @staticmethod
    def _map_guardduty_dimension(finding_type: str) -> SecurityDimension:
        """Map a GuardDuty finding type to SecurityDimension.

        GuardDuty types follow the format: "ThreatPurpose:ResourceType/ThreatFamily"
        (e.g., "UnauthorizedAccess:EC2/SSHBruteForce").

        Args:
            finding_type: The GuardDuty finding type string.

        Returns:
            The most appropriate SecurityDimension for the finding.
        """
        type_lower = finding_type.lower()

        # Cryptomining and resource abuse (check before network/EC2 to avoid
        # false matches on "EC2" prefix in crypto finding types).
        if any(kw in type_lower for kw in ("crypto", "mining", "bitcoin")):
            return SecurityDimension.COMPLIANCE

        # IAM-related threats.
        if any(
            kw in type_lower
            for kw in ("iam", "credential", "policy", "unauthorized")
        ):
            return SecurityDimension.IAM

        # Data exfiltration / S3 threats (check before network to catch S3
        # findings that may also contain "ec2" in context).
        if any(kw in type_lower for kw in ("s3", "exfiltration", "data")):
            return SecurityDimension.DATA_PROTECTION

        # Network-related threats.
        if any(
            kw in type_lower
            for kw in (
                "ec2", "network", "port", "dns", "trojan", "backdoor",
                "bruteforce", "portscan",
            )
        ):
            return SecurityDimension.NETWORK

        # Default for GuardDuty findings: Incident Response.
        return SecurityDimension.INCIDENT_RESPONSE


# ---------------------------------------------------------------------------
# ScorecardRenderer — JSON + Jinja2 Markdown output (Requirements 7.1–7.5)
# ---------------------------------------------------------------------------


class ScorecardRenderer:
    """Renders a :class:`SecurityScorecard` to JSON and Markdown outputs.

    The renderer is stateless apart from the Jinja2 template directory,
    resolved once at construction time so tests can inject a custom path
    without monkeypatching the file system.

    JSON output uses ``model_dump(mode="json")`` with ``json.dump(indent=2)``
    for human-readable output. Pydantic v2's ``mode="json"`` ensures enum
    values serialize as bare strings (e.g., ``"HIGH"`` not
    ``"Severity.HIGH"``) and datetime fields as ISO 8601 UTC strings
    (Requirement 6.8, 7.1).

    Markdown output loads ``scorecard_template.md`` from the template
    directory via Jinja2 and renders it with ``model_dump(mode="json")``
    data so template interpolations get bare-string enums and ISO timestamps
    (Requirement 7.4).

    Both writers raise :class:`OutputWriteError` on ``OSError`` so the
    ``SecurityAssessor`` can translate to exit code 3 (Requirement 7.5).

    Args:
        template_dir: Directory containing Jinja2 templates. Defaults to
            ``src/outputs/templates/`` resolved relative to this file's
            parent hierarchy.
    """

    def __init__(self, template_dir: Path | None = None) -> None:
        """Initialize the renderer with an optional custom template directory.

        Args:
            template_dir: Path to the directory containing
                ``scorecard_template.md``. Defaults to
                ``src/outputs/templates/`` (three levels up from this file:
                ``tools/ → agent/ → src/ → outputs/templates/``).
        """
        if template_dir is None:
            # Resolve: src/agent/tools/security.py → src/outputs/templates/
            template_dir = (
                Path(__file__).parent.parent.parent / "outputs" / "templates"
            )
        self._template_dir = template_dir

    def write_json(self, scorecard: SecurityScorecard, output_dir: Path) -> Path:
        """Serialize ``scorecard`` to JSON and write to ``output_dir/scorecard.json``.

        Uses ``scorecard.model_dump(mode="json")`` for serialization, which
        ensures:
        - Enum values render as bare strings (``"CRITICAL"``, ``"IAM"``)
        - Datetime fields render as ISO 8601 UTC strings
        - All Pydantic field types are JSON-safe

        The output is formatted with ``json.dump(indent=2)`` for
        human-readability (Requirement 7.1).

        ``output_dir`` is created with ``parents=True, exist_ok=True`` before
        writing, so callers can pass a previously unseen directory.

        Args:
            scorecard: The validated ``SecurityScorecard`` to persist.
            output_dir: Directory where ``scorecard.json`` will be written.

        Returns:
            The ``Path`` to the written JSON file.

        Raises:
            OutputWriteError: If directory creation or file writing raises
                ``OSError``. The message includes the target path and
                OS-level error (Requirement 7.5).
        """
        output_path = output_dir / "scorecard.json"
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
            data = scorecard.model_dump(mode="json")
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except OSError as exc:
            raise OutputWriteError(
                f"Failed to write scorecard JSON to {output_path}: {exc}"
            ) from exc
        return output_path

    def write_markdown(
        self, scorecard: SecurityScorecard, output_dir: Path
    ) -> Path:
        """Render scorecard Markdown via Jinja2 and write to ``output_dir/scorecard.md``.

        Loads ``scorecard_template.md`` from ``self._template_dir`` using a
        Jinja2 ``Environment`` with ``FileSystemLoader``. The template
        receives ``scorecard.model_dump(mode="json")`` as its data context,
        so all template interpolations get bare-string enum values and
        ISO 8601 timestamps (Requirement 7.4).

        ``autoescape=False`` because the output is Markdown, not HTML.
        ``undefined=jinja2.StrictUndefined`` ensures template typos or
        schema renames fail loudly at render time.

        ``output_dir`` is created with ``parents=True, exist_ok=True``
        before writing.

        Args:
            scorecard: The validated ``SecurityScorecard`` to render.
            output_dir: Directory where ``scorecard.md`` will be written.

        Returns:
            The ``Path`` to the written Markdown file.

        Raises:
            OutputWriteError: If directory creation, template rendering, or
                file writing raises ``OSError``. The message includes the
                target path and OS-level error (Requirement 7.5).
        """
        output_path = output_dir / "scorecard.md"
        try:
            output_dir.mkdir(parents=True, exist_ok=True)

            env = jinja2.Environment(
                loader=jinja2.FileSystemLoader(str(self._template_dir)),
                autoescape=False,
                undefined=jinja2.StrictUndefined,
            )
            template = env.get_template("scorecard_template.md")

            rendered = template.render(**scorecard.model_dump(mode="json"))

            with open(output_path, "w", encoding="utf-8") as f:
                f.write(rendered)
        except OSError as exc:
            raise OutputWriteError(
                f"Failed to write scorecard Markdown to {output_path}: {exc}"
            ) from exc
        return output_path


# ---------------------------------------------------------------------------
# SecurityAssessor — Top-level orchestrator (Requirements 1.1–1.5, 5.7, 8.5,
# 9.2, 9.4)
# ---------------------------------------------------------------------------


class SecurityAssessor:
    """Top-level orchestrator for Module 2.

    Coordinates baseline loading, rule engine evaluation, Claude analysis,
    live findings, deduplication, and output rendering. Uses dependency
    injection for testability — defaults construct production instances.

    Exit codes (Req 8.5):
        0 = success (including partial success with warnings)
        2 = input error (missing/malformed inventory or baseline file)
        3 = output write error (cannot write JSON/Markdown to output dir)
    """

    def __init__(
        self,
        rule_engine: RuleEngine | None = None,
        claude_analyzer: ClaudeAnalyzer | None = None,
        live_collector: LiveFindingsCollector | None = None,
        renderer: ScorecardRenderer | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        """Initialize the SecurityAssessor with optional dependency injection.

        If components are not provided, production instances are constructed
        when ``assess()`` is called (RuleEngine requires the baseline loaded
        at assess-time; ClaudeAnalyzer and ScorecardRenderer can be
        constructed with defaults).

        Args:
            rule_engine: Optional pre-configured RuleEngine instance.
            claude_analyzer: Optional pre-configured ClaudeAnalyzer instance.
            live_collector: Optional pre-configured LiveFindingsCollector.
            renderer: Optional ScorecardRenderer instance.
            logger: Optional logger; falls back to the module-level logger.
        """
        self._rule_engine = rule_engine
        self._claude_analyzer = claude_analyzer
        self._live_collector = live_collector
        self._renderer = renderer or ScorecardRenderer()
        self._logger = logger or logging.getLogger(__name__)

    def assess(
        self,
        inventory_path: Path,
        baseline_path: Path,
        output_dir: Path = Path("./outputs/"),
        live: bool = False,
        profile: str | None = None,
    ) -> SecurityScorecard:
        """Full assessment pipeline.

        Steps:
            1. Load + validate inventory JSON → EnvironmentInventory
            2. Load + validate baseline JSON → SecurityBaseline
            3. Create/use RuleEngine with baseline
            4. Run RuleEngine.evaluate(inventory) → (gaps, warnings)
            5. Run ClaudeAnalyzer.analyze(inventory, baseline) → (gaps, warnings)
            6. If live=True: run LiveFindingsCollector.collect() → (gaps, warnings)
            7. Merge all gaps, call deduplicate_gaps()
            8. Build SecurityScorecard with computed summary
            9. Call ScorecardRenderer.write_json() and write_markdown()
            10. Return the scorecard

        Args:
            inventory_path: Path to the EnvironmentInventory JSON file.
            baseline_path: Path to the SecurityBaseline JSON file.
            output_dir: Directory for JSON and Markdown output files.
            live: Whether to enable live findings from Security Hub/GuardDuty.
            profile: Optional AWS profile name for live mode.

        Returns:
            The populated SecurityScorecard.

        Raises:
            SystemExit: With code 2 on input errors, code 3 on output errors.
        """
        # --- Step 1: Load and validate inventory (Req 1.1, 1.3, 1.5) ---
        inventory = self._load_inventory(inventory_path)

        # --- Step 2: Load and validate baseline (Req 1.2, 1.4) ---
        baseline = self._load_baseline(baseline_path)

        # --- Step 3: Create/use RuleEngine ---
        rule_engine = self._rule_engine or RuleEngine(
            baseline=baseline, logger=self._logger
        )

        # --- Steps 4–6: Run all analysis components ---
        all_gaps: list[SecurityGap] = []
        all_warnings: list[ScorecardWarning] = []

        # Step 4: RuleEngine (per-dimension fault isolation handled
        # internally by RuleEngine — Req 9.2)
        try:
            re_gaps, re_warnings = rule_engine.evaluate(inventory)
            all_gaps.extend(re_gaps)
            all_warnings.extend(re_warnings)
            self._logger.info(
                "RuleEngine produced %d gaps and %d warnings",
                len(re_gaps),
                len(re_warnings),
            )
        except Exception as exc:
            # Catastrophic RuleEngine failure — record warning and continue
            self._logger.error(
                "RuleEngine raised unexpected error: %s", exc, exc_info=True
            )
            all_warnings.append(
                ScorecardWarning(
                    dimension=SecurityDimension.IAM,
                    message=(
                        f"RuleEngine failed entirely: {type(exc).__name__}: "
                        f"{str(exc)[:200]}"
                    ),
                    resources_skipped=0,
                )
            )

        # Step 5: ClaudeAnalyzer (graceful degradation — Req 4.4)
        claude_analyzer = self._claude_analyzer or ClaudeAnalyzer(
            logger_instance=self._logger
        )
        try:
            ca_gaps, ca_warnings = claude_analyzer.analyze(inventory, baseline)
            all_gaps.extend(ca_gaps)
            all_warnings.extend(ca_warnings)
            self._logger.info(
                "ClaudeAnalyzer produced %d gaps and %d warnings",
                len(ca_gaps),
                len(ca_warnings),
            )
        except Exception as exc:
            # Unexpected failure beyond ClaudeAnalyzer's internal handling
            self._logger.warning(
                "ClaudeAnalyzer raised unexpected error: %s", exc, exc_info=True
            )
            all_warnings.append(
                ScorecardWarning(
                    dimension=SecurityDimension.IAM,
                    message=(
                        f"ClaudeAnalyzer failed: {type(exc).__name__}: "
                        f"{str(exc)[:200]}. Complex analysis skipped."
                    ),
                    resources_skipped=0,
                )
            )

        # Step 6: LiveFindingsCollector (only if live=True)
        if live:
            live_collector = self._live_collector
            if live_collector is None:
                # Construct with SessionManager
                try:
                    from src.agent.session import SessionManager

                    session = SessionManager()
                    live_collector = LiveFindingsCollector(
                        session_manager=session, logger=self._logger
                    )
                except Exception as exc:
                    self._logger.warning(
                        "Failed to create LiveFindingsCollector: %s",
                        exc,
                        exc_info=True,
                    )
                    all_warnings.append(
                        ScorecardWarning(
                            dimension=SecurityDimension.INCIDENT_RESPONSE,
                            message=(
                                f"LiveFindingsCollector creation failed: "
                                f"{type(exc).__name__}: {str(exc)[:200]}. "
                                "Live findings skipped."
                            ),
                            resources_skipped=0,
                        )
                    )

            if live_collector is not None:
                try:
                    lf_gaps, lf_warnings = live_collector.collect()
                    all_gaps.extend(lf_gaps)
                    all_warnings.extend(lf_warnings)
                    self._logger.info(
                        "LiveFindingsCollector produced %d gaps and %d warnings",
                        len(lf_gaps),
                        len(lf_warnings),
                    )
                except Exception as exc:
                    self._logger.warning(
                        "LiveFindingsCollector raised unexpected error: %s",
                        exc,
                        exc_info=True,
                    )
                    all_warnings.append(
                        ScorecardWarning(
                            dimension=SecurityDimension.INCIDENT_RESPONSE,
                            message=(
                                f"LiveFindingsCollector failed: "
                                f"{type(exc).__name__}: {str(exc)[:200]}. "
                                "Live findings skipped."
                            ),
                            resources_skipped=0,
                        )
                    )

        # --- Step 7: Deduplicate all gaps (Req 5.7) ---
        deduped_gaps = deduplicate_gaps(all_gaps)
        self._logger.info(
            "Deduplication: %d gaps → %d unique gaps",
            len(all_gaps),
            len(deduped_gaps),
        )

        # --- Step 8: Build SecurityScorecard with computed summary ---
        summary = self._build_summary(deduped_gaps)
        scorecard = SecurityScorecard(
            schema_version="1.0",
            account_id=inventory.account_id,
            assessment_timestamp=datetime.now(UTC),
            inventory_path=inventory_path.name,  # file name only: reports must not leak local paths
            baseline_path=baseline_path.name,
            gaps=deduped_gaps,
            summary=summary,
            warnings=all_warnings,
        )

        # --- Step 9: Render JSON + Markdown (Req 7.1, 7.2) ---
        try:
            json_path = self._renderer.write_json(scorecard, output_dir)
            self._logger.info("Scorecard JSON written to %s", json_path)
        except OutputWriteError as exc:
            self._logger.error("Output write error (JSON): %s", exc)
            sys.exit(3)

        try:
            md_path = self._renderer.write_markdown(scorecard, output_dir)
            self._logger.info("Scorecard Markdown written to %s", md_path)
        except OutputWriteError as exc:
            self._logger.error("Output write error (Markdown): %s", exc)
            sys.exit(3)

        # --- Step 10: Return the scorecard (exit 0 implicit) ---
        return scorecard

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _load_inventory(self, inventory_path: Path) -> EnvironmentInventory:
        """Load and validate EnvironmentInventory from JSON (Req 1.1, 1.3, 1.5).

        Args:
            inventory_path: Path to the inventory JSON file.

        Returns:
            A validated EnvironmentInventory instance.

        Raises:
            SystemExit: With code 2 on read or validation failure.
        """
        try:
            raw = inventory_path.read_text(encoding="utf-8")
        except (OSError, FileNotFoundError) as exc:
            self._logger.error(
                "Failed to read inventory file '%s': %s", inventory_path, exc
            )
            sys.exit(2)

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            self._logger.error(
                "Inventory file '%s' contains invalid JSON: %s",
                inventory_path,
                exc,
            )
            sys.exit(2)

        try:
            return EnvironmentInventory.model_validate(data)
        except Exception as exc:
            self._logger.error(
                "Inventory validation failed for '%s': %s", inventory_path, exc
            )
            sys.exit(2)

    def _load_baseline(self, baseline_path: Path) -> SecurityBaseline:
        """Load and validate SecurityBaseline from JSON (Req 1.2, 1.4).

        Args:
            baseline_path: Path to the baseline JSON file.

        Returns:
            A validated SecurityBaseline instance.

        Raises:
            SystemExit: With code 2 on read or validation failure.
        """
        try:
            raw = baseline_path.read_text(encoding="utf-8")
        except (OSError, FileNotFoundError) as exc:
            self._logger.error(
                "Failed to read baseline file '%s': %s", baseline_path, exc
            )
            sys.exit(2)

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            self._logger.error(
                "Baseline file '%s' contains invalid JSON: %s",
                baseline_path,
                exc,
            )
            sys.exit(2)

        try:
            return SecurityBaseline.model_validate(data)
        except Exception as exc:
            self._logger.error(
                "Baseline validation failed for '%s': %s", baseline_path, exc
            )
            sys.exit(2)

    @staticmethod
    def _build_summary(gaps: list[SecurityGap]) -> ScorecardSummary:
        """Compute summary aggregates from the deduplicated gaps list.

        Args:
            gaps: The deduplicated list of SecurityGap entries.

        Returns:
            A ScorecardSummary with total_gaps, gaps_by_dimension,
            and gaps_by_severity.
        """
        total_gaps = len(gaps)

        dim_counter: Counter[SecurityDimension] = Counter()
        sev_counter: Counter[Severity] = Counter()
        for gap in gaps:
            dim_counter[gap.dimension] += 1
            sev_counter[gap.severity] += 1

        return ScorecardSummary(
            total_gaps=total_gaps,
            gaps_by_dimension=dict(dim_counter),
            gaps_by_severity=dict(sev_counter),
        )


# ---------------------------------------------------------------------------
# CLI Entry Point (Req 8.1, 8.2, 8.3, 8.4, 8.5)
# ---------------------------------------------------------------------------


def main() -> None:
    """CLI entry point for standalone Module 2 invocation.

    Parses command-line arguments and runs the SecurityAssessor pipeline.
    Supports both offline mode (baseline + rule engine only) and live mode
    (adds Security Hub + GuardDuty findings via SessionManager).

    Exit codes:
        0 — successful assessment
        2 — input error (missing/malformed inventory or baseline)
        3 — output write error
    """
    parser = argparse.ArgumentParser(
        prog="security-posture-assessment",
        description=(
            "Module 2: Security Posture Assessment — compares an "
            "EnvironmentInventory against a SecurityBaseline and optionally "
            "live AWS security findings."
        ),
    )
    parser.add_argument(
        "--inventory",
        "-i",
        required=True,
        type=str,
        help="Path to the EnvironmentInventory JSON file (from Module 1).",
    )
    parser.add_argument(
        "--baseline",
        "-b",
        required=True,
        type=str,
        help="Path to the SecurityBaseline JSON file.",
    )
    parser.add_argument(
        "--output-dir",
        "-o",
        type=str,
        default="./outputs/",
        help="Output directory for scorecard JSON and Markdown (default: ./outputs/).",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        default=False,
        help="Enable live mode: retrieve findings from Security Hub and GuardDuty.",
    )
    parser.add_argument(
        "--profile",
        "-p",
        type=str,
        default=None,
        help="AWS profile name for live mode (used by SessionManager).",
    )

    args = parser.parse_args()

    # Configure logging for CLI invocation
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    # Construct the assessor with default (production) components.
    # No AWS session is needed for offline mode; SessionManager is only
    # created internally by LiveFindingsCollector when --live is set.
    assessor = SecurityAssessor()

    # Run the assessment pipeline — handles exit codes internally
    # (sys.exit(2) for input errors, sys.exit(3) for output errors)
    assessor.assess(
        inventory_path=Path(args.inventory),
        baseline_path=Path(args.baseline),
        output_dir=Path(args.output_dir),
        live=args.live,
        profile=args.profile,
    )

    # On success, report output location and exit 0
    output_dir = Path(args.output_dir)
    print(f"Assessment complete. Output files written to: {output_dir.resolve()}")
    sys.exit(0)


# ---------------------------------------------------------------------------
# AgentCore action group entry point
# ---------------------------------------------------------------------------


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AgentCore action group entry point for ``SecurityAssessment.assess``.

    Parameters: ``inventory_path`` and ``baseline_path`` (required),
    ``output_dir`` (default ``/tmp/outputs``). Live mode is not exposed.
    Input and output errors raise ``ValueError`` / ``RuntimeError``.
    """
    from src.agent.lambda_utils import (
        DEFAULT_OUTPUT_DIR,
        build_response,
        parse_parameters,
        require,
    )

    params = parse_parameters(event)
    require(params, "inventory_path", "baseline_path")
    output_dir = Path(params.get("output_dir") or DEFAULT_OUTPUT_DIR)
    try:
        scorecard = SecurityAssessor().assess(
            inventory_path=Path(params["inventory_path"]),
            baseline_path=Path(params["baseline_path"]),
            output_dir=output_dir,
        )
    except SystemExit as exc:
        raise RuntimeError(f"security assessment failed (exit code {exc.code})") from exc
    payload = {
        "total_gaps": scorecard.summary.total_gaps,
        "gaps_by_severity": {str(k): v for k, v in scorecard.summary.gaps_by_severity.items()},
        "output_dir": str(output_dir),
    }
    return build_response(event, "SecurityAssessment", "assess", payload)


if __name__ == "__main__":
    main()
