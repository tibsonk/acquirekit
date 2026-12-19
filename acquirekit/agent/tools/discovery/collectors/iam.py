"""Collector for IAM roles and their policies (Module 1: Discovery)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import (
    _collect_paginated,
    _extract_client_error_code,
    _flatten_aws_tags,
    _normalize_to_resource_entry,
    _paginate_string_items,
)
from acquirekit.outputs.schemas.inventory_schema import (
    IamRoleSummary,
    PartialDataWarning,
    ResourceEntry,
)

_REDACTED = "[REDACTED]"


def _redact_external_ids(value: Any) -> Any:
    """Return a copy of a trust policy with every ``sts:ExternalId`` value replaced.

    An ExternalId is a shared secret. The role AcquireKit assumes carries it in its own
    trust policy, and other roles may carry one for a third party. The condition key stays,
    so the analyzers still see that the role requires an ExternalId.
    """
    if isinstance(value, dict):
        return {
            key: (
                _REDACTED
                if isinstance(key, str) and key.lower() == "sts:externalid"
                else _redact_external_ids(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_external_ids(item) for item in value]
    return value


# ---------------------------------------------------------------------------
# IAM collector (task 7.1)
# (design.md §"Component 3" — Collector Catalog;
#  Requirements 3.2, 3.6, 3.8)
# ---------------------------------------------------------------------------


class IamCollector:
    """Global collector for ``AWS::IAM::Role`` and ``AWS::IAM::Policy``.

    Walks IAM in two top-level steps:

    1. ``iam.list_roles`` (paginated) → flat list of role payloads. Each
       role is then enriched with three per-role calls:

       * ``iam.get_role`` — also returns ``RoleLastUsed`` (``LastUsedDate``, ``Region``).
         It returns ``AssumeRolePolicyDocument`` as a dict
         (``list_roles`` returns it URL-encoded), plus role tags and
         metadata. Calling ``get_role`` is the simplest way to obtain the
         decoded trust policy without ``urllib.parse.unquote`` /
         ``json.loads`` plumbing.
       * ``iam.list_attached_role_policies`` — managed-policy ARNs.
       * ``iam.list_role_policies`` — inline-policy names.

       Each enrichment call is independently defensive: a failure emits one
       :class:`PartialDataWarning` and leaves the corresponding fields
       empty. The :class:`IamRoleSummary` is still appended.
    2. ``iam.list_policies(Scope='Local')`` (paginated) → one
       ``AWS::IAM::Policy`` :class:`ResourceEntry` per customer-managed
       policy. AWS-managed policies are deliberately skipped (they do not
       represent customer configuration to migrate).

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" /
    ``GlobalCollector`` and Property 4 (defensive scan completion), this
    class never raises out of ``collect``: any unexpected top-level error
    is converted into a single ``PartialDataWarning`` (Requirement 3.6).

    Public attributes
    -----------------
    last_role_summaries
        Per-call list of :class:`IamRoleSummary` objects built during the
        most recent ``collect()`` invocation. The :class:`DiscoveryScanner`
        (task 8.2) reads this to populate
        ``EnvironmentInventory.iam_roles``; the
        :class:`CrossAccountReferenceCollector` (task 7.4) reads it to
        scan trust policies for foreign-account principals (Requirement
        3.8).
    """

    service_name: str = "iam"

    def __init__(self, session: SessionManager) -> None:
        self._session = session
        #: Per-call list of :class:`IamRoleSummary` built during the most
        #: recent ``collect()`` invocation. Reset at the start of every
        #: ``collect()`` call so re-running the collector does not leak
        #: stale data into the next scan (Requirement 3.8).
        self.last_role_summaries: list[IamRoleSummary] = []

    def collect(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every IAM role and customer-managed policy.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``"global"`` (IAM is a global service per Requirement 3.2). Per
        ``design.md`` §"Defensive Collector Algorithm", any unexpected
        top-level error is converted into a single
        ``PartialDataWarning`` so the surrounding scan never aborts.
        """
        # Reset per-call so re-invocation does not accumulate stale roles.
        self.last_role_summaries = []

        try:
            return self._collect_inner()
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="iam",
                        region="global",
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        # IAM is a global service — boto3 routes to the partition's global
        # endpoint regardless of region, but ``SessionManager.client``
        # accepts ``region=None`` for the canonical "no region" call.
        client = self._session.client("iam", region=None)

        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # ------------------------------------------------------------------
        # Step 1: list_roles (paginated) → raw role dicts.
        # ------------------------------------------------------------------
        # Capture each raw role dict during normalization so the per-role
        # enrichment loop below can issue the four follow-up calls without
        # re-iterating the paginator. The normalize callback returns
        # ``None`` so ``_collect_paginated`` does not append the half-built
        # entry to ``resources`` — we build the canonical
        # ``ResourceEntry`` ourselves once enrichment has populated the
        # ``IamRoleSummary``.
        raw_roles: list[dict[str, Any]] = []

        def _capture_role(raw: dict[str, Any]) -> ResourceEntry | None:
            raw_roles.append(raw)
            return None

        _, list_warnings = _collect_paginated(
            client=client,
            operation="list_roles",
            items_path=("Roles",),
            service="iam",
            region="global",
            normalize=_capture_role,
        )
        warnings.extend(list_warnings)

        # ------------------------------------------------------------------
        # Step 2: per-role enrichment + IamRoleSummary + ResourceEntry build.
        # ------------------------------------------------------------------
        for raw_role in raw_roles:
            role_name = raw_role.get("RoleName")
            role_arn = raw_role.get("Arn")

            if (
                not isinstance(role_name, str)
                or role_name == ""
                or not isinstance(role_arn, str)
                or role_arn == ""
            ):
                # ``list_roles`` page item missing required identifiers — a
                # contract violation we surface as one warning rather than
                # crash. We cannot build a ResourceEntry or summary without
                # both fields.
                warnings.append(
                    PartialDataWarning(
                        service="iam",
                        region="global",
                        resource_id=role_name if isinstance(role_name, str) else None,
                        error_code="NormalizationError",
                        message=("iam.list_roles item missing RoleName or Arn"),
                    )
                )
                continue

            # Per-role enrichment. Each call is wrapped in ``_iam_safe_call``
            # so a single failure produces one warning and leaves the
            # corresponding field at its default (empty list / None / {}).
            trust_policy: dict[str, Any] = {}
            attached_managed_policies: list[str] = []
            inline_policy_names: list[str] = []
            last_used_at: datetime | None = None
            last_used_region: str | None = None
            tags: dict[str, str] = _flatten_aws_tags(raw_role.get("Tags"))
            if "AssumeRolePolicyDocument" in raw_role:
                raw_role = {
                    **raw_role,
                    "AssumeRolePolicyDocument": _redact_external_ids(
                        raw_role["AssumeRolePolicyDocument"]
                    ),
                }

            # 2a. get_role → decoded AssumeRolePolicyDocument + tags.
            #
            # ``list_roles`` returns ``AssumeRolePolicyDocument`` as a
            # URL-encoded string; ``get_role`` returns it as a dict, which
            # is the shape ``IamRoleSummary.trust_policy`` expects. The
            # task spec calls out using ``get_role`` to avoid the
            # ``urllib.parse.unquote`` + ``json.loads`` round trip.
            get_role_response = _iam_safe_call(
                client=client,
                operation="get_role",
                kwargs={"RoleName": role_name},
                resource_id=role_name,
                warnings=warnings,
            )
            if isinstance(get_role_response, dict):
                role_block = get_role_response.get("Role")
                if isinstance(role_block, dict):
                    candidate_doc = role_block.get("AssumeRolePolicyDocument")
                    if isinstance(candidate_doc, dict):
                        trust_policy = _redact_external_ids(candidate_doc)
                    # ``get_role`` may return a fresher tag list than
                    # ``list_roles``; prefer it when present.
                    fresh_tags = role_block.get("Tags")
                    if isinstance(fresh_tags, list):
                        tags = _flatten_aws_tags(fresh_tags)

            # 2b. list_attached_role_policies → managed policy ARNs.
            #
            # The API is paginated; reuse ``_collect_paginated`` with a
            # capture-only normalize callback so we get the same defensive
            # surface (AccessDenied / OptIn / Endpoint → single warning)
            # without polluting the resource list.
            _, attached_warnings = _collect_paginated(
                client=client,
                operation="list_attached_role_policies",
                items_path=("AttachedPolicies",),
                service="iam",
                region="global",
                normalize=lambda raw, _ids=attached_managed_policies: (  # type: ignore[misc]
                    _iam_capture_attached_policy(raw, _ids)
                ),
                paginate_kwargs={"RoleName": role_name},
            )
            warnings.extend(attached_warnings)

            # 2c. list_role_policies → inline policy names.
            #
            # Page items under ``PolicyNames`` are bare strings, so use
            # the dedicated string-pagination helper rather than
            # :func:`_collect_paginated` (which is dict-only and would
            # warn on every name).
            _, inline_warnings = _paginate_string_items(
                client=client,
                operation="list_role_policies",
                page_key="PolicyNames",
                service="iam",
                region="global",
                collected=inline_policy_names,
                paginate_kwargs={"RoleName": role_name},
            )
            warnings.extend(inline_warnings)

            # 2d. LastUsedDate + Region come from ``get_role`` (``Role.RoleLastUsed``).
            # There is no ``iam.get_role_last_used`` API.
            if isinstance(get_role_response, dict):
                role_block = get_role_response.get("Role")
                last_used_block = (
                    role_block.get("RoleLastUsed") if isinstance(role_block, dict) else None
                )
                if isinstance(last_used_block, dict):
                    raw_date = last_used_block.get("LastUsedDate")
                    if isinstance(raw_date, datetime):
                        last_used_at = raw_date
                    raw_region = last_used_block.get("Region")
                    if isinstance(raw_region, str) and raw_region != "":
                        last_used_region = raw_region

            # Build the IamRoleSummary. Pydantic validation failures here
            # are unexpected (we just populated typed fields), but we
            # remain defensive per Property 4.
            try:
                summary = IamRoleSummary(
                    role_name=role_name,
                    arn=role_arn,
                    trust_policy=trust_policy,
                    attached_managed_policies=attached_managed_policies,
                    inline_policy_names=inline_policy_names,
                    last_used_at=last_used_at,
                    last_used_region=last_used_region,
                    tags=tags,
                )
            except Exception as exc:  # noqa: BLE001 — defensive collector
                warnings.append(
                    PartialDataWarning(
                        service="iam",
                        region="global",
                        resource_id=role_name,
                        error_code="NormalizationError",
                        message=f"Failed to build IamRoleSummary: {exc}",
                    )
                )
                # Still try to emit a base ResourceEntry below so the
                # generic resource list reflects the role's existence.
            else:
                self.last_role_summaries.append(summary)

            # Build the canonical ResourceEntry for the flat resource list.
            try:
                entry = _normalize_to_resource_entry(
                    "AWS::IAM::Role",
                    raw_role,
                    "global",
                    "RoleName",
                    arn_field="Arn",
                )
            except Exception as exc:  # noqa: BLE001 — defensive collector
                warnings.append(
                    PartialDataWarning(
                        service="iam",
                        region="global",
                        resource_id=role_name,
                        error_code="NormalizationError",
                        message=str(exc) or exc.__class__.__name__,
                    )
                )
                continue
            entry.properties["_source"] = "core"
            resources.append(entry)

        # ------------------------------------------------------------------
        # Step 3: list_policies(Scope='Local') (paginated) → AWS::IAM::Policy.
        # ------------------------------------------------------------------
        # Customer-managed policies only — AWS-managed policies represent
        # AWS configuration, not customer configuration to migrate.
        def _iam_policy_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
            entry = _normalize_to_resource_entry(
                "AWS::IAM::Policy",
                raw,
                "global",
                "PolicyName",
                arn_field="Arn",
            )
            entry.properties["_source"] = "core"
            return entry

        policy_resources, policy_warnings = _collect_paginated(
            client=client,
            operation="list_policies",
            items_path=("Policies",),
            service="iam",
            region="global",
            normalize=_iam_policy_normalize,
            paginate_kwargs={"Scope": "Local"},
        )
        resources.extend(policy_resources)
        warnings.extend(policy_warnings)

        return (resources, warnings)


def _iam_capture_attached_policy(raw: dict[str, Any], collected: list[str]) -> ResourceEntry | None:
    """Append a managed policy ARN from ``list_attached_role_policies``.

    Page items have shape ``{PolicyName, PolicyArn}``. We only need the
    ARN for :class:`IamRoleSummary.attached_managed_policies`; missing or
    non-string ARNs are skipped silently — the surrounding paginator
    helper's defensive surface already reports systemic failures.
    """
    arn = raw.get("PolicyArn")
    if isinstance(arn, str) and arn != "":
        collected.append(arn)
    return None


def _iam_safe_call(
    *,
    client: Any,
    operation: str,
    kwargs: dict[str, Any],
    resource_id: str,
    warnings: list[PartialDataWarning],
) -> Any:
    """Invoke a non-paginated IAM API call defensively.

    The per-role enrichment calls (``get_role`` and any future addition) are all single-shot ``Describe`` / ``Get``
    operations. Wrap them so failures convert to one
    :class:`PartialDataWarning` per call and leave the calling field at
    its default value. Returns the raw API response on success or
    ``None`` on failure.

    This mirrors the defensive wrapping pattern used elsewhere in this
    module (e.g., the per-Lambda ``get_function_configuration`` block) and
    satisfies Property 4 (defensive scan completion).
    """
    try:
        return getattr(client, operation)(**kwargs)
    except ClientError as exc:
        code = _extract_client_error_code(exc)
        warnings.append(
            PartialDataWarning(
                service="iam",
                region="global",
                resource_id=resource_id,
                error_code=code or "ClientError",
                message=f"iam.{operation} failed: {exc}",
            )
        )
        return None
    except EndpointConnectionError as exc:
        warnings.append(
            PartialDataWarning(
                service="iam",
                region="global",
                resource_id=resource_id,
                error_code="EndpointConnectionError",
                message=f"iam.{operation} unreachable: {exc}",
            )
        )
        return None
    except Exception as exc:  # noqa: BLE001 — defensive contract
        warnings.append(
            PartialDataWarning(
                service="iam",
                region="global",
                resource_id=resource_id,
                error_code="UnexpectedError",
                message=(f"iam.{operation} unexpected failure ({exc.__class__.__name__}): {exc}"),
            )
        )
        return None
