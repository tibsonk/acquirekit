"""IAM contradiction analyzer."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any

from acquirekit.agent.tools.conflicts.common import _make_conflict_id
from acquirekit.agent.tools.conflicts.expected import (
    is_expected_role,
    patterns_from_env,
    summarize_names,
)
from acquirekit.outputs.schemas.conflict_schema import AnalysisWarning, ConflictEntry, ConflictType
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory, Severity

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Analyzer 3: IAMAnalyzer (Requirement 4)
# ---------------------------------------------------------------------------


# Managed-policy names that grant overly broad permissions. The
# ``attached_managed_policies`` field on :class:`IamRoleSummary` carries full
# ARNs (e.g. ``arn:aws:iam::aws:policy/AdministratorAccess``); the comparison is
# made against the final path segment (the policy name) so both AWS-managed and
# customer-managed copies of these names are caught (Requirement 4.3).
_OVERLY_PERMISSIVE_POLICY_NAMES: frozenset[str] = frozenset(
    {"AdministratorAccess", "PowerUserAccess"}
)


class IAMAnalyzer:
    """Detect IAM policy contradictions on acquired-side roles (Requirement 4).

    Implements the :class:`ConflictAnalyzer` protocol. For every role in the
    **acquired** inventory's ``iam_roles`` it inspects the role's trust policy
    (the raw ``AssumeRolePolicyDocument`` preserved on
    :class:`IamRoleSummary.trust_policy`) and its attached managed policies, and
    emits a ``IAM_CONTRADICTION`` :class:`ConflictEntry` for each of:

    * **Wildcard principal** — a trust-policy ``Allow`` statement whose
      ``Principal`` is ``"*"`` or ``{"AWS": "*"}`` (any principal may assume the
      role) → ``CRITICAL`` (Requirement 4.5, 10.1).
    * **External-account trust** — a trust-policy ``Allow`` statement that
      grants trust to an AWS account ID **outside** the set
      ``{acquired.account_id, parent.account_id}`` → ``HIGH`` (Requirement 4.1,
      4.2, 10.2). One entry per distinct external account.
    * **Overly permissive policy** — an attached managed policy named
      ``AdministratorAccess`` / ``PowerUserAccess``, or a policy-document
      statement granting ``"Effect": "Allow"`` on ``"Action": "*"`` and
      ``"Resource": "*"`` → ``HIGH`` (Requirement 4.3, 4.4, 10.2).

    Each entry includes the role name, the role ARN, and the specific offending
    clause in its ``description`` and ``metadata`` (Requirement 4.6), and a
    ``recommended_resolution`` scoped to the contradiction type (e.g.
    least-privilege scope-down for permissive policies).

    **Acquired-only**: only acquired-side roles produce entries — the parent
    baseline supplies the trusted-account allowlist
    (``{acquired, parent}`` account IDs) and never generates findings of its own
    (per ``design.md`` §"Function 4: ``IAMAnalyzer.analyze``"). Consequently
    ``parent_resource_id`` is always ``""`` on these entries.

    **Defensive** (Requirement 4.7): a role whose trust policy cannot be parsed
    (a malformed JSON string, or a structurally invalid document) is skipped
    with an :class:`AnalysisWarning`; the analyzer never raises for per-role
    data problems and continues with the remaining roles. The analyzer is pure
    and never calls any AWS API.

    .. note::
       Module 1's :class:`IamRoleSummary` captures inline policies by **name
       only** (``inline_policy_names``), not by document, so the
       ``Allow Action:* Resource:*`` statement scan (Requirement 4.3) is applied
       to the policy document that *is* available on the role — the trust
       policy. Attached **managed** policies are matched by name. This keeps the
       check faithful to the data the schema actually carries.
    """

    #: Analyzer name used in :class:`AnalysisWarning` entries and log records.
    name: str = "IAMAnalyzer"

    def __init__(self, expected_roles: Sequence[str] = ()) -> None:
        """Roles that match ``expected_roles`` (``fnmatch`` patterns) or
        ``ACQUIREKIT_EXPECTED_ROLES`` are not raised, on top of the built-in AWS list.

        Only a wildcard trust principal is always raised. An external-account trust or a
        broad policy is not raised when the role is expected, or when the parent role with
        the same name has the same trust or policy (the parent already carries it).
        """
        self._expected_patterns = (*expected_roles, *patterns_from_env())

    # -- parsing helpers ----------------------------------------------------

    @staticmethod
    def _coerce_policy_doc(raw: object) -> dict[str, Any]:
        """Coerce a trust/policy document into a ``dict``.

        ``IamRoleSummary.trust_policy`` is typed as a ``dict`` (the raw
        ``AssumeRolePolicyDocument``), but this helper is defensive about the
        shape it actually receives so Requirement 4.7 is honored end-to-end:

        * a ``dict`` is returned as-is;
        * a ``str`` is parsed as JSON (IAM sometimes URL-decodes the document
          into a JSON string) — a malformed string raises
          :class:`json.JSONDecodeError` (a subclass of :class:`ValueError`);
        * any other type raises :class:`ValueError`.

        The caller converts any raised error into an :class:`AnalysisWarning`
        and skips the role.
        """
        import json

        if isinstance(raw, dict):
            return raw
        if isinstance(raw, str):
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError(f"trust policy JSON is not an object: {type(parsed).__name__}")
            return parsed
        raise ValueError(f"unsupported trust policy type: {type(raw).__name__}")

    @staticmethod
    def _as_list(value: object) -> list[Any]:
        """Normalize a scalar-or-list policy field into a list.

        IAM policy elements (``Statement``, ``Action``, ``Resource``) may each
        be a single value or a list. ``None`` collapses to the empty list.
        """
        if value is None:
            return []
        if isinstance(value, list):
            return value
        return [value]

    @classmethod
    def _statements(cls, policy_doc: dict[str, Any]) -> list[dict[str, Any]]:
        """Return the policy document's ``Statement`` entries as dicts.

        Tolerates a single-statement document (``Statement`` is a dict) and a
        multi-statement document (``Statement`` is a list); non-dict members are
        ignored so a malformed individual statement cannot abort the scan.
        """
        statements: list[dict[str, Any]] = []
        for stmt in cls._as_list(policy_doc.get("Statement")):
            if isinstance(stmt, dict):
                statements.append(stmt)
        return statements

    @staticmethod
    def _account_id_from_principal_value(value: str) -> str | None:
        """Extract a 12-digit account ID from one AWS principal string.

        Handles the two AWS-principal forms that name an account:

        * a bare account ID (``"123456789012"``);
        * an ARN whose 5th colon-delimited field is the account
          (``"arn:aws:iam::123456789012:root"`` →  ``"123456789012"``).

        Returns ``None`` for anything else (e.g. a service principal, a
        federated principal, or an ARN without an account field).
        """
        if not isinstance(value, str):
            return None
        stripped = value.strip()
        if stripped.isdigit() and len(stripped) == 12:
            return stripped
        if stripped.startswith("arn:"):
            parts = stripped.split(":")
            if len(parts) >= 5 and parts[4].isdigit() and len(parts[4]) == 12:
                return parts[4]
        return None

    @classmethod
    def _classify_principal(cls, principal: object) -> tuple[bool, set[str]]:
        """Inspect a statement ``Principal`` for wildcards and account IDs.

        Returns ``(has_wildcard, account_ids)`` where:

        * ``has_wildcard`` is ``True`` when the principal is ``"*"`` or an
          ``{"AWS": "*"}`` / ``{"AWS": ["*", ...]}`` form (any principal may
          assume the role — Requirement 4.5);
        * ``account_ids`` is the set of distinct 12-digit AWS account IDs named
          by the principal's ``AWS`` entries (Requirement 4.1).

        Only the ``AWS`` principal type contributes account IDs; ``Service`` and
        ``Federated`` principals are not account-scoped and are ignored for the
        external-account check.
        """
        has_wildcard = False
        account_ids: set[str] = set()

        # Principal: "*"  (bare wildcard string)
        if principal == "*":
            return True, account_ids

        if isinstance(principal, dict):
            aws_entries = cls._as_list(principal.get("AWS"))
            for entry in aws_entries:
                if entry == "*":
                    has_wildcard = True
                    continue
                acct = cls._account_id_from_principal_value(entry)
                if acct is not None:
                    account_ids.add(acct)

        return has_wildcard, account_ids

    @classmethod
    def _statement_is_allow_all(cls, stmt: dict[str, Any]) -> bool:
        """Return ``True`` for an ``Allow`` on ``Action:* Resource:*`` (Req 4.3).

        A statement is "allow-all" when its ``Effect`` is ``Allow`` and the
        wildcard ``"*"`` appears in both its ``Action`` and its ``Resource``
        (each of which may be a scalar or a list).
        """
        if stmt.get("Effect") != "Allow":
            return False
        actions = cls._as_list(stmt.get("Action"))
        resources = cls._as_list(stmt.get("Resource"))
        return "*" in actions and "*" in resources

    @staticmethod
    def _policy_name_from_arn(arn: str) -> str:
        """Return the policy name (final path segment) of a managed-policy ARN.

        ``arn:aws:iam::aws:policy/AdministratorAccess`` → ``AdministratorAccess``;
        ``arn:aws:iam::aws:policy/job-function/Billing`` → ``Billing``. A bare
        name (no ``/``) is returned unchanged.
        """
        return arn.rsplit("/", 1)[-1] if isinstance(arn, str) else str(arn)

    # -- main entry point ---------------------------------------------------

    def analyze(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> tuple[list[ConflictEntry], list[AnalysisWarning]]:
        """Return all IAM_CONTRADICTION conflicts plus any per-role warnings.

        See the class docstring and ``design.md`` §"Function 4:
        ``IAMAnalyzer.analyze``" for the full contract. Only acquired-side roles
        produce entries; a role with an unparseable trust policy is skipped with
        an :class:`AnalysisWarning` and the remaining roles are still analyzed
        (Requirement 4.7).
        """
        conflicts: list[ConflictEntry] = []
        warnings: list[AnalysisWarning] = []
        seen_ids: set[str] = set()

        # The allowlist of "internal" accounts is the acquired + parent account
        # IDs; trust to anything outside this set is external (Req 4.1, 4.2).
        allowed_accounts = {acquired.account_id, parent.account_id}

        def _add(entry: ConflictEntry) -> None:
            if entry.conflict_id not in seen_ids:
                seen_ids.add(entry.conflict_id)
                conflicts.append(entry)

        parent_roles = {r.role_name: r for r in parent.iam_roles}
        skipped_names: set[str] = set()

        for role in acquired.iam_roles:
            role_name = role.role_name
            role_arn = role.arn
            expected = is_expected_role(role_name, role_arn, self._expected_patterns)
            parent_role = parent_roles.get(role_name)
            parent_accounts: set[str] = set()
            parent_policies: set[str] = set(
                parent_role.attached_managed_policies if parent_role else []
            )
            parent_allow_all = False
            if parent_role is not None:
                try:
                    parent_doc = self._coerce_policy_doc(parent_role.trust_policy)
                    for pstmt in self._statements(parent_doc):
                        if pstmt.get("Effect") != "Allow":
                            continue
                        parent_accounts |= self._classify_principal(pstmt.get("Principal"))[1]
                        parent_allow_all = parent_allow_all or self._statement_is_allow_all(pstmt)
                except Exception:  # noqa: BLE001 - a bad parent document means no match
                    parent_accounts = set()
            try:
                # --- Trust policy: parse defensively (Req 4.7) -------------
                trust_doc = self._coerce_policy_doc(role.trust_policy)
                statements = self._statements(trust_doc)

                role_has_wildcard = False
                external_accounts: set[str] = set()
                trust_allow_all = False

                for stmt in statements:
                    # Only ``Allow`` statements can grant trust; a ``Deny`` with
                    # a wildcard principal is not a contradiction.
                    if stmt.get("Effect") != "Allow":
                        continue
                    has_wildcard, account_ids = self._classify_principal(stmt.get("Principal"))
                    role_has_wildcard = role_has_wildcard or has_wildcard
                    external_accounts |= {
                        acct for acct in account_ids if acct not in allowed_accounts
                    }
                    if self._statement_is_allow_all(stmt):
                        trust_allow_all = True

                # --- Wildcard principal → CRITICAL (Req 4.5, 10.1) ---------
                if role_has_wildcard:
                    _add(
                        ConflictEntry(
                            conflict_id=_make_conflict_id(
                                ConflictType.IAM_CONTRADICTION,
                                "wildcard_principal",
                                role_arn,
                            ),
                            conflict_type=ConflictType.IAM_CONTRADICTION,
                            severity=Severity.CRITICAL,
                            title=(f"Wildcard trust principal on IAM role '{role_name}'"),
                            description=(
                                f"Acquired IAM role '{role_name}' ({role_arn}) "
                                f"has a trust policy statement that allows "
                                f'`"Principal": "*"` — any AWS principal may '
                                f"assume this role. This is a critical "
                                f"contradiction that must be remediated before "
                                f"any cross-account trust is granted during "
                                f"integration."
                            ),
                            acquired_resource_id=role_arn,
                            parent_resource_id="",
                            recommended_resolution=(
                                "Replace the wildcard principal with the "
                                "specific AWS account(s), role(s), or service "
                                "principal(s) that legitimately need to assume "
                                f"role '{role_name}', and add a condition (e.g. "
                                "an ExternalId or aws:PrincipalOrgID) to scope "
                                "trust tightly before integration."
                            ),
                            metadata={
                                "role_name": role_name,
                                "role_arn": role_arn,
                                "offending_clause": ('trust policy Allow with "Principal": "*"'),
                                "contradiction": "wildcard_principal",
                            },
                        )
                    )

                # --- External-account trust → HIGH (Req 4.1, 4.2, 10.2) ----
                known_accounts = (
                    external_accounts if expected else external_accounts & parent_accounts
                )
                if known_accounts:
                    skipped_names.add(role_name)
                for account_id in sorted(external_accounts - known_accounts):
                    _add(
                        ConflictEntry(
                            conflict_id=_make_conflict_id(
                                ConflictType.IAM_CONTRADICTION,
                                "external_trust",
                                role_arn,
                                account_id,
                            ),
                            conflict_type=ConflictType.IAM_CONTRADICTION,
                            severity=Severity.HIGH,
                            title=(
                                f"External-account trust on IAM role "
                                f"'{role_name}' (account {account_id})"
                            ),
                            description=(
                                f"Acquired IAM role '{role_name}' ({role_arn}) "
                                f"trusts AWS account {account_id}, which is "
                                f"outside both the acquired "
                                f"({acquired.account_id}) and parent "
                                f"({parent.account_id}) accounts. This "
                                f"pre-existing third-party trust relationship "
                                f"should be reviewed and re-authorized (or "
                                f"removed) before the accounts are integrated."
                            ),
                            acquired_resource_id=role_arn,
                            parent_resource_id="",
                            recommended_resolution=(
                                f"Confirm whether external account "
                                f"{account_id} still requires access. If so, "
                                f"re-document and constrain the trust (add an "
                                f"ExternalId / condition keys); otherwise remove "
                                f"the external principal from role "
                                f"'{role_name}' before integration."
                            ),
                            metadata={
                                "role_name": role_name,
                                "role_arn": role_arn,
                                "external_account_id": account_id,
                                "offending_clause": (
                                    f"trust policy Allow to AWS account {account_id}"
                                ),
                                "contradiction": "external_account_trust",
                            },
                        )
                    )

                # --- Overly permissive policies → HIGH (Req 4.3, 4.4, 10.2)
                # (a) Attached managed policies named Admin / PowerUser.
                for policy_arn in role.attached_managed_policies:
                    policy_name = self._policy_name_from_arn(policy_arn)
                    if policy_name not in _OVERLY_PERMISSIVE_POLICY_NAMES:
                        continue
                    if expected or policy_arn in parent_policies:
                        skipped_names.add(role_name)
                        continue
                    _add(
                        ConflictEntry(
                            conflict_id=_make_conflict_id(
                                ConflictType.IAM_CONTRADICTION,
                                "permissive_managed",
                                role_arn,
                                policy_name,
                            ),
                            conflict_type=ConflictType.IAM_CONTRADICTION,
                            severity=Severity.HIGH,
                            title=(
                                f"Overly permissive policy '{policy_name}' on "
                                f"IAM role '{role_name}'"
                            ),
                            description=(
                                f"Acquired IAM role '{role_name}' ({role_arn}) "
                                f"has the overly permissive managed policy "
                                f"'{policy_name}' attached ({policy_arn}). "
                                f"Broad administrative grants contradict "
                                f"least-privilege standards and should be "
                                f"scoped down before integration."
                            ),
                            acquired_resource_id=role_arn,
                            parent_resource_id="",
                            recommended_resolution=(
                                f"Scope role '{role_name}' down to "
                                f"least-privilege: replace '{policy_name}' with "
                                f"a policy granting only the specific actions "
                                f"and resources the role actually needs."
                            ),
                            metadata={
                                "role_name": role_name,
                                "role_arn": role_arn,
                                "policy_arn": policy_arn,
                                "policy_name": policy_name,
                                "offending_clause": (f"attached managed policy {policy_name}"),
                                "contradiction": "overly_permissive_policy",
                            },
                        )
                    )

                # (b) A policy-document statement granting Allow Action:*
                #     Resource:* (applied to the available trust document; see
                #     the class note on inline-policy data availability).
                if trust_allow_all and (expected or parent_allow_all):
                    skipped_names.add(role_name)
                elif trust_allow_all:
                    _add(
                        ConflictEntry(
                            conflict_id=_make_conflict_id(
                                ConflictType.IAM_CONTRADICTION,
                                "permissive_allow_all",
                                role_arn,
                            ),
                            conflict_type=ConflictType.IAM_CONTRADICTION,
                            severity=Severity.HIGH,
                            title=(f"Allow-all policy statement on IAM role '{role_name}'"),
                            description=(
                                f"Acquired IAM role '{role_name}' ({role_arn}) "
                                f"has a policy statement granting "
                                f'`"Effect": "Allow"` on `"Action": "*"` '
                                f'and `"Resource": "*"`. This unrestricted '
                                f"grant contradicts least-privilege standards "
                                f"and should be scoped down before integration."
                            ),
                            acquired_resource_id=role_arn,
                            parent_resource_id="",
                            recommended_resolution=(
                                f"Scope role '{role_name}' down to "
                                f"least-privilege: replace the wildcard "
                                f"Action:* / Resource:* statement with explicit "
                                f"actions and resource ARNs the role requires."
                            ),
                            metadata={
                                "role_name": role_name,
                                "role_arn": role_arn,
                                "offending_clause": ('Allow on "Action": "*", "Resource": "*"'),
                                "contradiction": "overly_permissive_policy",
                            },
                        )
                    )

            except Exception as exc:
                # Req 4.7 — an unparseable trust policy (or otherwise malformed
                # role data) is skipped with a warning; never raised.
                message = (
                    f"skipping acquired IAM role {role_name!r} ({role_arn}): "
                    f"trust policy / role data could not be parsed: {exc}"
                )
                logger.warning("IAMAnalyzer %s", message)
                warnings.append(
                    AnalysisWarning(
                        analyzer=self.name,
                        message=message,
                        skipped_resource=role_arn or role_name,
                    )
                )
                continue

        if skipped_names:
            conflicts.append(self._summary(skipped_names))
        return conflicts, warnings

    @staticmethod
    def _summary(names: set[str]) -> ConflictEntry:
        """One INFO entry for the roles whose trust or policy findings were left out."""
        return ConflictEntry(
            conflict_id=_make_conflict_id(ConflictType.IAM_CONTRADICTION, "role_summary"),
            conflict_type=ConflictType.IAM_CONTRADICTION,
            severity=Severity.INFO,
            title=f"{len(names)} IAM role(s) have trust or policy findings that need no action",
            description=(
                "These roles are AWS-created or expected roles, or the parent role with the "
                "same name has the same external-account trust or broad policy, so the "
                "acquisition adds no new exposure: " + summarize_names(names) + "."
            ),
            acquired_resource_id="",
            parent_resource_id="",
            recommended_resolution=(
                "No action. Review the list once. Add your own always-present roles with "
                "--expected-role or ACQUIREKIT_EXPECTED_ROLES."
            ),
            metadata={"role_count": str(len(names))},
        )
