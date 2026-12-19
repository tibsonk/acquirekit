"""Naming collision analyzer."""

from __future__ import annotations

import logging
from collections.abc import Sequence

from acquirekit.agent.tools.conflicts.common import _make_conflict_id
from acquirekit.agent.tools.conflicts.expected import (
    is_expected_role,
    patterns_from_env,
    summarize_names,
)
from acquirekit.outputs.schemas.conflict_schema import AnalysisWarning, ConflictEntry, ConflictType
from acquirekit.outputs.schemas.inventory_schema import (
    EnvironmentInventory,
    IamRoleSummary,
    Severity,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Analyzer 2: NamingAnalyzer (Requirement 3)
# ---------------------------------------------------------------------------


# AWS CloudFormation-style resource types the NamingAnalyzer filters on when
# pulling S3 buckets and Lambda functions out of an inventory's ``resources``
# list (Requirements 3.2, 3.3).
_S3_BUCKET_TYPE: str = "AWS::S3::Bucket"


_LAMBDA_FUNCTION_TYPE: str = "AWS::Lambda::Function"


class NamingAnalyzer:
    """Detect naming collisions across IAM roles, S3 buckets, and Lambdas.

    Implements the :class:`ConflictAnalyzer` protocol. Compares names that
    appear in **both** the acquired and parent inventories, per resource class,
    with the per-class case and scope rules required by Requirement 3:

    * **IAM roles** — compares every ``role_name`` in ``iam_roles`` across both
      inventories **case-sensitively** (Requirement 3.1, 3.9). A collision is
      ``HIGH`` because IAM role names are unique within an account and must be
      resolved before account merger (Requirement 3.4, 10.2).
    * **S3 buckets** — compares bucket names (the ``resource_id`` of resources
      whose ``resource_type == "AWS::S3::Bucket"``) **case-insensitively**
      because S3 bucket names are globally unique and case-folded
      (Requirement 3.2, 3.9). A collision is ``CRITICAL`` (Requirement 3.5,
      10.1).
    * **Lambda functions** — compares function names (the ``resource_id`` of
      resources whose ``resource_type == "AWS::Lambda::Function"``)
      **case-sensitively**, and only flags a collision when both sides are in
      the **same region** (Requirement 3.3, 3.6, 3.9). A same-region collision
      is ``MEDIUM`` (Requirement 3.6, 10.3).

    Each emitted :class:`ConflictEntry` carries both sides' ARNs — falling back
    to the resource ID when an ARN is unavailable (Requirement 3.7) — and a
    ``recommended_resolution`` suggesting an ``acquired-<original-name>`` prefix
    convention or namespace strategy (Requirement 3.8).

    A name that appears in only one inventory never produces a collision. The
    analyzer is pure and never calls any AWS API; per-item data problems are
    isolated as :class:`AnalysisWarning` entries rather than raised.
    """

    #: Analyzer name used in :class:`AnalysisWarning` entries and log records.
    name: str = "NamingAnalyzer"

    def __init__(self, expected_roles: Sequence[str] = ()) -> None:
        """Roles that match ``expected_roles`` (``fnmatch`` patterns) or
        ``ACQUIREKIT_EXPECTED_ROLES`` are not raised, on top of the built-in AWS list."""
        self._expected_patterns = (*expected_roles, *patterns_from_env())

    @staticmethod
    def _iam_role_index(
        inventory: EnvironmentInventory,
    ) -> dict[str, IamRoleSummary]:
        """Map each IAM role name to its role (case-sensitive; Requirement 3.9)."""
        return {role.role_name: role for role in inventory.iam_roles}

    def _resource_index(
        self,
        inventory: EnvironmentInventory,
        resource_type: str,
        side: str,
        warnings: list[AnalysisWarning],
        *,
        case_insensitive: bool = False,
        by_region: bool = False,
    ) -> dict[str, tuple[str, str | None, str]]:
        """Index resources of one type by collision key → ``(id, arn, region)``.

        Filters ``inventory.resources`` to those whose ``resource_type``
        matches (Requirements 3.2, 3.3) and builds a lookup keyed by:

        * the lower-cased ``resource_id`` when ``case_insensitive`` (S3 —
          Requirement 3.9), else the raw ``resource_id`` (Lambda — case
          sensitive, Requirement 3.9); optionally
        * suffixed with the region when ``by_region`` so Lambda collisions are
          scoped to the same region (Requirement 3.6).

        Per-resource problems are isolated as :class:`AnalysisWarning` entries
        and skipped rather than raised (defensive contract).
        """
        index: dict[str, tuple[str, str | None, str]] = {}
        for resource in inventory.resources:
            try:
                if resource.resource_type != resource_type:
                    continue
                name = resource.resource_id
                key = name.lower() if case_insensitive else name
                if by_region:
                    key = f"{key}@{resource.region}"
                index[key] = (name, resource.arn, resource.region)
            except Exception as exc:  # pragma: no cover - defensive guard
                message = f"skipping malformed {side} {resource_type} resource: {exc}"
                logger.warning("NamingAnalyzer %s", message)
                warnings.append(
                    AnalysisWarning(
                        analyzer=self.name,
                        message=message,
                        skipped_resource=getattr(resource, "resource_id", None),
                    )
                )
        return index

    @staticmethod
    def _ref(resource_id: str, arn: str | None) -> str:
        """Return the ARN when present, else fall back to the resource ID.

        Implements the ARN-or-resource-ID rule (Requirement 3.7): the
        :class:`ConflictEntry` carries the ARN when one is available and the
        bare resource ID (role name / bucket name / function name) when it is
        not.
        """
        return arn if arn else resource_id

    def _make_entry(
        self,
        *,
        resource_class: str,
        display_name: str,
        severity: Severity,
        acquired_id: str,
        acquired_arn: str | None,
        parent_id: str,
        parent_arn: str | None,
        key_parts: list[str],
        extra_metadata: dict[str, str] | None = None,
    ) -> ConflictEntry:
        """Build a single ``NAMING_COLLISION`` :class:`ConflictEntry`.

        Centralizes ID generation (order-independent via
        :func:`_make_conflict_id`), the prefix-convention resolution string
        (Requirement 3.8), and the ARN-or-ID resource references
        (Requirement 3.7) so the three resource classes stay consistent.
        """
        conflict_id = _make_conflict_id(ConflictType.NAMING_COLLISION, *key_parts)
        resolution = (
            f"Apply a naming prefix convention before integration: rename the "
            f"acquired {resource_class} to 'acquired-{display_name}' (or adopt "
            f"an equivalent namespace strategy) so the acquired and parent "
            f"resources no longer collide."
        )
        metadata: dict[str, str] = {
            "resource_class": resource_class,
            "colliding_name": display_name,
            "acquired_resource_id": acquired_id,
            "parent_resource_id": parent_id,
            "acquired_arn": acquired_arn or "",
            "parent_arn": parent_arn or "",
        }
        if extra_metadata:
            metadata.update(extra_metadata)
        return ConflictEntry(
            conflict_id=conflict_id,
            conflict_type=ConflictType.NAMING_COLLISION,
            severity=severity,
            title=(
                f"Naming collision ({resource_class}): '{display_name}' exists in both accounts"
            ),
            description=(
                f"The {resource_class} name '{display_name}' is present in both "
                f"the acquired and parent accounts. Acquired resource "
                f"{self._ref(acquired_id, acquired_arn)} collides with parent "
                f"resource {self._ref(parent_id, parent_arn)}. The duplicate "
                f"name must be resolved before the accounts are merged."
            ),
            acquired_resource_id=self._ref(acquired_id, acquired_arn),
            parent_resource_id=self._ref(parent_id, parent_arn),
            recommended_resolution=resolution,
            metadata=metadata,
        )

    @staticmethod
    def _role_summary(expected: list[str]) -> ConflictEntry:
        """One INFO entry for the role names that exist on both sides by design."""
        return ConflictEntry(
            conflict_id=_make_conflict_id(ConflictType.NAMING_COLLISION, "iam_role_summary"),
            conflict_type=ConflictType.NAMING_COLLISION,
            severity=Severity.INFO,
            title=f"{len(expected)} IAM role name(s) exist in both accounts and need no action",
            description=(
                "These roles are AWS service-linked, reserved, Control Tower, Organizations, "
                "StackSets, CDK bootstrap or AcquireKit roles, or match an expected-role "
                f"pattern, so they exist in every account: {summarize_names(expected)}."
            ),
            acquired_resource_id="",
            parent_resource_id="",
            recommended_resolution=(
                "No action. Add your own always-present roles (for example the operator "
                "sign-in role) with --expected-role or ACQUIREKIT_EXPECTED_ROLES."
            ),
            metadata={"resource_class": "IAM role", "expected_count": str(len(expected))},
        )

    def analyze(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> tuple[list[ConflictEntry], list[AnalysisWarning]]:
        """Return all NAMING_COLLISION conflicts plus any per-resource warnings.

        See the class docstring and ``design.md`` §"Function 3:
        ``NamingAnalyzer.analyze``" for the full contract. A name present in
        only one inventory never produces a collision; empty inventories yield
        zero conflicts rather than an error.
        """
        conflicts: list[ConflictEntry] = []
        warnings: list[AnalysisWarning] = []
        seen_ids: set[str] = set()

        # --- IAM roles: case-sensitive role_name match → HIGH (Req 3.1/3.4) ---
        acq_roles = self._iam_role_index(acquired)
        par_roles = self._iam_role_index(parent)
        expected_names: list[str] = []
        for name in sorted(acq_roles.keys() & par_roles.keys()):
            acq_role, par_role = acq_roles[name], par_roles[name]
            # Roles that exist in every account by design leave nothing to resolve: one
            # INFO entry below. A same-named role with the same definition is still a collision.
            if is_expected_role(name, acq_role.arn, self._expected_patterns):
                expected_names.append(name)
                continue
            entry = self._make_entry(
                resource_class="IAM role",
                display_name=name,
                severity=Severity.HIGH,
                acquired_id=acq_role.role_name,
                acquired_arn=acq_role.arn,
                parent_id=par_role.role_name,
                parent_arn=par_role.arn,
                key_parts=["iam_role", name],
            )
            if entry.conflict_id not in seen_ids:
                seen_ids.add(entry.conflict_id)
                conflicts.append(entry)

        if expected_names:
            conflicts.append(self._role_summary(expected_names))

        # --- S3 buckets: case-INSENSITIVE name match → CRITICAL (Req 3.2/3.5) -
        acq_buckets = self._resource_index(
            acquired,
            _S3_BUCKET_TYPE,
            "acquired",
            warnings,
            case_insensitive=True,
        )
        par_buckets = self._resource_index(
            parent,
            _S3_BUCKET_TYPE,
            "parent",
            warnings,
            case_insensitive=True,
        )
        for key in acq_buckets.keys() & par_buckets.keys():
            acq_id, acq_arn, _ = acq_buckets[key]
            par_id, par_arn, _ = par_buckets[key]
            entry = self._make_entry(
                resource_class="S3 bucket",
                display_name=acq_id,
                severity=Severity.CRITICAL,
                acquired_id=acq_id,
                acquired_arn=acq_arn,
                parent_id=par_id,
                parent_arn=par_arn,
                # Lower-cased key keeps the ID order- and case-independent so
                # buckets differing only in case collapse to one conflict.
                key_parts=["s3_bucket", key],
            )
            if entry.conflict_id not in seen_ids:
                seen_ids.add(entry.conflict_id)
                conflicts.append(entry)

        # --- Lambda: case-sensitive, SAME-region name match → MEDIUM (3.3/3.6)
        acq_lambdas = self._resource_index(
            acquired,
            _LAMBDA_FUNCTION_TYPE,
            "acquired",
            warnings,
            by_region=True,
        )
        par_lambdas = self._resource_index(
            parent,
            _LAMBDA_FUNCTION_TYPE,
            "parent",
            warnings,
            by_region=True,
        )
        for key in acq_lambdas.keys() & par_lambdas.keys():
            acq_id, acq_arn, acq_region = acq_lambdas[key]
            par_id, par_arn, par_region = par_lambdas[key]
            entry = self._make_entry(
                resource_class="Lambda function",
                display_name=acq_id,
                severity=Severity.MEDIUM,
                acquired_id=acq_id,
                acquired_arn=acq_arn,
                parent_id=par_id,
                parent_arn=par_arn,
                # Region is part of the key so same-name/different-region
                # functions never collide (Req 3.6).
                key_parts=["lambda", key],
                extra_metadata={"region": acq_region},
            )
            if entry.conflict_id not in seen_ids:
                seen_ids.add(entry.conflict_id)
                conflicts.append(entry)

        return conflicts, warnings
