"""Finds references to other AWS accounts in resource policies (Module 1: Discovery)."""

from __future__ import annotations

import re
from typing import Any

from acquirekit.outputs.schemas.inventory_schema import (
    CrossAccountReference,
    IamRoleSummary,
    PartialDataWarning,
)

# ---------------------------------------------------------------------------
# CrossAccountReferenceCollector — pure derivation collector (task 7.4)
# (design.md §"Component 3" CrossAccountReferenceCollector row;
#  Requirements 4.1, 4.2, 4.3, 4.4)
# ---------------------------------------------------------------------------


# 12-digit account ID embedded in an IAM-style ARN (e.g.
# ``arn:aws:iam::123456789012:root`` or ``arn:aws:iam::123456789012:role/X``).
_ARN_ACCOUNT_ID_RE: re.Pattern[str] = re.compile(r"^arn:aws:[^:]*::(\d{12}):")


# Bare 12-digit account ID literal (the "compact" form AWS accepts in
# ``Principal.AWS``: ``"Principal": {"AWS": "123456789012"}``).
_BARE_ACCOUNT_ID_RE: re.Pattern[str] = re.compile(r"^\d{12}$")


def _extract_account_id_from_principal(principal: str) -> str | None:
    """Return the 12-digit account ID embedded in an AWS principal string.

    Per Requirements 4.1 / 4.2, ``Principal.AWS`` may be either the bare
    account ID (``"123456789012"``) or any IAM ARN whose second-to-last
    colon-delimited segment carries the account ID
    (``arn:aws:iam::123456789012:root``,
    ``arn:aws:iam::123456789012:role/Foo``, etc.). Wildcards (``"*"``) and
    every other principal shape (Service, Federated, Canonical, malformed)
    are silently ignored — they are not foreign account references.
    """
    if not isinstance(principal, str) or principal == "":
        return None
    bare = _BARE_ACCOUNT_ID_RE.match(principal)
    if bare is not None:
        return principal
    match = _ARN_ACCOUNT_ID_RE.match(principal)
    if match is not None:
        return match.group(1)
    return None


def _principal_aws_values(principal: Any) -> list[str]:
    """Return the list of ``Principal.AWS`` strings from one Statement.

    AWS allows ``Principal`` to be a string wildcard (``"*"``) or a dict.
    When it's a dict, the ``AWS`` key may be a single string or a list of
    strings. Non-conforming shapes are flattened to an empty list so the
    caller can keep its loop linear and never raises (Requirement 4.4 —
    silent skip on malformed shapes; underlying collector already warned).
    """
    if not isinstance(principal, dict):
        return []
    aws = principal.get("AWS")
    if aws is None:
        return []
    if isinstance(aws, str):
        return [aws]
    if isinstance(aws, list):
        return [item for item in aws if isinstance(item, str)]
    return []


def _statements(policy: Any) -> list[dict[str, Any]]:
    """Return the ``Statement`` array of an IAM-style policy dict.

    AWS allows ``Statement`` to be a single object or a list of objects.
    Non-conforming shapes are flattened to an empty list per Requirement
    4.4 (skip silently — the underlying collector already warned about the
    malformed policy).
    """
    if not isinstance(policy, dict):
        return []
    raw = policy.get("Statement")
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [s for s in raw if isinstance(s, dict)]
    return []


class CrossAccountReferenceCollector:
    """Pure derivation collector for cross-account principals.

    Unlike every other collector, this class does **not** call AWS APIs.
    It consumes the IAM role summaries already produced by
    :class:`IamCollector` (via ``IamCollector.last_role_summaries``) and
    the bucket policy map already produced by :class:`S3BucketCollector`
    (via ``S3BucketCollector.last_bucket_policies``) and walks each
    policy's ``Statement[*].Principal.AWS`` for any 12-digit account ID
    that differs from the scanned ``account_id``.

    Per Requirement 4 acceptance criteria:

    * 4.1 — One :class:`CrossAccountReference` is emitted for every
      foreign principal in an IAM role's trust policy. ``relationship``
      is set to ``"iam_trust_principal"``.
    * 4.2 — One :class:`CrossAccountReference` is emitted for every
      foreign principal in an S3 bucket policy. ``relationship`` is set
      to ``"s3_bucket_policy_principal"``.
    * 4.3 — ``foreign_account_id`` carries the extracted 12-digit ID.
    * 4.4 — Roles whose ``trust_policy`` was not collected (i.e. left as
      the empty default ``{}`` by :class:`IamCollector`) are skipped
      silently. The :class:`IamCollector` already emitted a
      :class:`PartialDataWarning` for the failed ``get_role`` call, so
      duplicating one here would only add noise.

    De-duplication
    --------------
    The collector emits at most one :class:`CrossAccountReference` per
    ``(source_resource_arn, foreign_account_id, relationship)`` triple,
    even if the same foreign principal appears across multiple policy
    statements on the same resource. This keeps the
    ``cross_account_references`` list small and the property test in
    task 7.5 ("foreign-account principal appears exactly once") happy.

    Failure semantics
    -----------------
    Per the :class:`GlobalCollector` protocol, ``collect()`` is total: it
    never raises. The returned ``warnings`` list is empty in the normal
    case; an unexpected per-record exception during derivation (e.g., a
    ``ValueError`` while constructing a :class:`CrossAccountReference`)
    is converted into a single :class:`PartialDataWarning` and the loop
    continues to the next record. The catch-all is necessary to preserve
    Property 4 (defensive scan completion).
    """

    service_name: str = "cross-account"

    def __init__(
        self,
        account_id: str,
        iam_roles: list[IamRoleSummary],
        bucket_policies: dict[str, dict[str, Any]],
    ) -> None:
        self._account_id = account_id
        self._iam_roles = iam_roles
        self._bucket_policies = bucket_policies

    def collect(
        self,
    ) -> tuple[list[CrossAccountReference], list[PartialDataWarning]]:
        """Derive :class:`CrossAccountReference` rows from the inputs.

        Returns
        -------
        tuple[list[CrossAccountReference], list[PartialDataWarning]]
            The list of foreign-principal references discovered in IAM
            trust policies and S3 bucket policies, plus any warnings
            emitted during derivation. The warnings list is empty in the
            normal case.
        """
        references: list[CrossAccountReference] = []
        warnings: list[PartialDataWarning] = []

        # Track (source_resource_arn, foreign_account_id, relationship)
        # triples to de-duplicate references. The same foreign principal
        # appearing across multiple statements on one resource is one
        # reference, not many.
        seen: set[tuple[str, str, str]] = set()

        # --- 1. IAM trust policies --------------------------------------
        # Requirement 4.1: scan every collected role's trust policy and
        # emit one CrossAccountReference per foreign principal.
        # Requirement 4.4: skip roles whose trust_policy is the empty
        # default {} (IamCollector failed to fetch it; warning already
        # emitted there) without re-warning.
        for role in self._iam_roles:
            trust_policy = role.trust_policy
            if not trust_policy:
                # Empty dict signals the IamCollector did not collect a
                # trust policy for this role — Requirement 4.4 says skip
                # silently. Note: an empty dict is also the Pydantic
                # default, so we cannot distinguish "policy was {}"
                # from "policy was not collected" here. Either way the
                # only sane interpretation is "no foreign principals".
                continue

            try:
                for statement in _statements(trust_policy):
                    principal = statement.get("Principal")
                    for raw_principal in _principal_aws_values(principal):
                        foreign = _extract_account_id_from_principal(raw_principal)
                        if foreign is None or foreign == self._account_id:
                            continue
                        key = (role.arn, foreign, "iam_trust_principal")
                        if key in seen:
                            continue
                        seen.add(key)
                        references.append(
                            CrossAccountReference(
                                source_resource_arn=role.arn,
                                source_resource_type="AWS::IAM::Role",
                                foreign_account_id=foreign,
                                relationship="iam_trust_principal",
                                detail=(
                                    f"IAM role {role.role_name!r} trust "
                                    f"policy grants AssumeRole to "
                                    f"principal in account {foreign}"
                                ),
                            )
                        )
            except Exception as exc:  # noqa: BLE001 — defensive contract
                # Property 4 (defensive scan completion): never raise.
                # An unexpected derivation failure for one role becomes
                # one warning and the loop continues to the next role.
                warnings.append(
                    PartialDataWarning(
                        service="cross-account",
                        region="global",
                        resource_id=role.role_name,
                        error_code="DerivationError",
                        message=(
                            "Unexpected error scanning trust policy for "
                            f"{role.arn}: {exc.__class__.__name__}: {exc}"
                        ),
                    )
                )

        # --- 2. S3 bucket policies --------------------------------------
        # Requirement 4.2: scan every collected bucket policy and emit
        # one CrossAccountReference per foreign principal.
        for bucket_name, policy in self._bucket_policies.items():
            bucket_arn = f"arn:aws:s3:::{bucket_name}"
            try:
                for statement in _statements(policy):
                    principal = statement.get("Principal")
                    for raw_principal in _principal_aws_values(principal):
                        foreign = _extract_account_id_from_principal(raw_principal)
                        if foreign is None or foreign == self._account_id:
                            continue
                        key = (
                            bucket_arn,
                            foreign,
                            "s3_bucket_policy_principal",
                        )
                        if key in seen:
                            continue
                        seen.add(key)
                        references.append(
                            CrossAccountReference(
                                source_resource_arn=bucket_arn,
                                source_resource_type="AWS::S3::Bucket",
                                foreign_account_id=foreign,
                                relationship="s3_bucket_policy_principal",
                                detail=(
                                    f"S3 bucket {bucket_name!r} policy "
                                    f"grants access to principal in "
                                    f"account {foreign}"
                                ),
                            )
                        )
            except Exception as exc:  # noqa: BLE001 — defensive contract
                # Property 4 (defensive scan completion): never raise.
                warnings.append(
                    PartialDataWarning(
                        service="cross-account",
                        region="global",
                        resource_id=bucket_name,
                        error_code="DerivationError",
                        message=(
                            "Unexpected error scanning bucket policy for "
                            f"{bucket_arn}: {exc.__class__.__name__}: "
                            f"{exc}"
                        ),
                    )
                )

        return (references, warnings)
