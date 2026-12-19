"""Collector for S3 buckets (Module 1: Discovery)."""

from __future__ import annotations

import json
from typing import Any

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _extract_client_error_code, _flatten_aws_tags
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# S3 collector (task 7.2)
# (design.md §"Component 3" — Collector Catalog and §"S3-specific algorithm";
#  Requirements 3.2, 3.7)
# ---------------------------------------------------------------------------


# AWS S3 ``GetBucket*`` "expected absence" error codes. These are the API's
# way of saying "this bucket has no foo configured" — not an actual failure.
# Treat them as silent ``None`` results rather than emitting a warning per
# bucket per call (most buckets in real fleets carry at least one of these
# codes, so warning-on-default-state would drown the warnings list).
_S3_EXPECTED_ABSENCE_CODES: frozenset[str] = frozenset(
    {
        # get_bucket_encryption — bucket has no SSE configuration.
        "ServerSideEncryptionConfigurationNotFoundError",
        # get_public_access_block — bucket has no PublicAccessBlock config.
        "NoSuchPublicAccessBlockConfiguration",
        # get_bucket_policy — bucket has no resource policy.
        "NoSuchBucketPolicy",
        # get_bucket_tagging — bucket has no tag set.
        "NoSuchTagSet",
    }
)


class S3BucketCollector:
    """Global collector for ``AWS::S3::Bucket`` resources.

    Walks S3 in three steps:

    1. ``s3.list_buckets()`` (single non-paginated call against the global
       endpoint, anchored at us-east-1). Failure of this call is the only
       fatal-for-S3 path — without it we have nothing to enumerate, so we
       emit one ``PartialDataWarning`` and return early.
    2. For each bucket, ``get_bucket_location`` to learn its region. The
       AWS contract is that ``LocationConstraint`` is one of: ``None``,
       the empty string ``""``, or a region name. ``None`` / ``""`` MUST
       be normalized to ``"us-east-1"`` per Requirement 3.7. A failed
       ``get_bucket_location`` is fatal for the bucket — without a region
       we cannot construct a regional client or stamp the
       ``ResourceEntry.region`` field — so we emit one warning and skip
       the bucket.
    3. Per-bucket enrichment: ``get_bucket_encryption``,
       ``get_public_access_block``, ``get_bucket_policy``, and
       ``get_bucket_tagging``. Each call is wrapped in
       :func:`_s3_safe_call` so a failure converts to one
       :class:`PartialDataWarning` and the corresponding field stays at
       its default. The four AWS "expected absence" codes
       (``ServerSideEncryptionConfigurationNotFoundError``,
       ``NoSuchPublicAccessBlockConfiguration``, ``NoSuchBucketPolicy``,
       ``NoSuchTagSet``) are silently swallowed — they're the API's way
       of saying "no foo configured" rather than a real failure.

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" /
    ``GlobalCollector`` and Property 4 (defensive scan completion), this
    class never raises out of ``collect``: any unexpected top-level error
    is converted into a single ``PartialDataWarning``.

    Public attributes
    -----------------
    last_bucket_policies
        Per-call mapping of ``bucket_name -> parsed bucket policy dict``,
        populated on each ``collect()`` call. The
        :class:`CrossAccountReferenceCollector` (task 7.4) reads this to
        scan bucket policies for foreign-account principals (Requirement
        4.2). Buckets without a policy (``NoSuchBucketPolicy``) or whose
        policy fetch failed are absent from the mapping. The mapping is
        reset at the start of every ``collect()`` call so re-running the
        collector does not leak stale data into the next scan.
    """

    service_name: str = "s3"

    def __init__(self, session: SessionManager) -> None:
        self._session = session
        #: Per-call mapping of bucket name to parsed bucket policy dict.
        #: See class docstring; consumed by task 7.4.
        self.last_bucket_policies: dict[str, dict[str, Any]] = {}

    def collect(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every S3 bucket in the account.

        Postcondition: every emitted ``ResourceEntry.region`` equals the
        bucket's actual location with the ``LocationConstraint`` of
        ``None`` / ``""`` normalized to ``"us-east-1"`` (Requirement
        3.7). Per ``design.md`` §"Defensive Collector Algorithm", any
        unexpected top-level error is converted into a single
        ``PartialDataWarning`` so the surrounding scan never aborts.
        """
        # Reset per-call so re-invocation does not accumulate stale
        # policies across scans.
        self.last_bucket_policies = {}

        try:
            return self._collect_inner()
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="s3",
                        region="global",
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # ------------------------------------------------------------------
        # Step 1: list_buckets (single non-paginated call, global endpoint).
        # ------------------------------------------------------------------
        # S3's global endpoint is anchored at us-east-1 in the AWS partition;
        # that's where ``list_buckets`` and ``get_bucket_location`` are
        # routed regardless of the bucket's actual region.
        s3_global = self._session.client("s3", region="us-east-1")

        try:
            response = s3_global.list_buckets()
        except ClientError as exc:
            code = _extract_client_error_code(exc)
            warnings.append(
                PartialDataWarning(
                    service="s3",
                    region="global",
                    error_code=code or "ClientError",
                    message=f"s3.list_buckets failed: {exc}",
                )
            )
            return (resources, warnings)
        except EndpointConnectionError as exc:
            warnings.append(
                PartialDataWarning(
                    service="s3",
                    region="global",
                    error_code="EndpointConnectionError",
                    message=f"s3.list_buckets unreachable: {exc}",
                )
            )
            return (resources, warnings)
        except Exception as exc:  # noqa: BLE001 — defensive contract
            warnings.append(
                PartialDataWarning(
                    service="s3",
                    region="global",
                    error_code="UnexpectedError",
                    message=(
                        f"s3.list_buckets unexpected failure ({exc.__class__.__name__}): {exc}"
                    ),
                )
            )
            return (resources, warnings)

        if not isinstance(response, dict):
            return (resources, warnings)
        raw_buckets = response.get("Buckets")
        if not isinstance(raw_buckets, list):
            return (resources, warnings)

        # ------------------------------------------------------------------
        # Step 2 + 3: per-bucket region discovery + enrichment.
        # ------------------------------------------------------------------
        # Cache regional clients so a 1000-bucket account doesn't construct
        # 1000 redundant clients per region. ``us-east-1`` always reuses
        # the global client to avoid a no-op second construction.
        regional_clients: dict[str, Any] = {"us-east-1": s3_global}

        for raw_bucket in raw_buckets:
            if not isinstance(raw_bucket, dict):
                warnings.append(
                    PartialDataWarning(
                        service="s3",
                        region="global",
                        error_code="NormalizationError",
                        message=(
                            f"s3.list_buckets produced non-dict item: {type(raw_bucket).__name__}"
                        ),
                    )
                )
                continue

            bucket_name = raw_bucket.get("Name")
            if not isinstance(bucket_name, str) or bucket_name == "":
                warnings.append(
                    PartialDataWarning(
                        service="s3",
                        region="global",
                        error_code="NormalizationError",
                        message="s3.list_buckets item missing Name",
                    )
                )
                continue

            # --- Step 2: get_bucket_location -----------------------------
            # Use the global client; ``get_bucket_location`` is region-
            # routing-aware on the AWS side and works against any bucket
            # in the account from us-east-1.
            try:
                location_response = s3_global.get_bucket_location(Bucket=bucket_name)
            except ClientError as exc:
                code = _extract_client_error_code(exc)
                warnings.append(
                    PartialDataWarning(
                        service="s3",
                        region="global",
                        resource_id=bucket_name,
                        error_code=code or "ClientError",
                        message=f"s3.get_bucket_location failed: {exc}",
                    )
                )
                continue
            except EndpointConnectionError as exc:
                warnings.append(
                    PartialDataWarning(
                        service="s3",
                        region="global",
                        resource_id=bucket_name,
                        error_code="EndpointConnectionError",
                        message=(f"s3.get_bucket_location unreachable: {exc}"),
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="s3",
                        region="global",
                        resource_id=bucket_name,
                        error_code="UnexpectedError",
                        message=(
                            f"s3.get_bucket_location unexpected failure "
                            f"({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                continue

            raw_constraint = (
                location_response.get("LocationConstraint")
                if isinstance(location_response, dict)
                else None
            )
            # Requirement 3.7: ``None`` or empty string MUST normalize to
            # ``us-east-1``. The S3 API returns ``None`` for buckets in
            # us-east-1 because that region predates LocationConstraint;
            # some boto3 versions return ``""`` for the same case.
            if raw_constraint is None or raw_constraint == "":
                normalized_region = "us-east-1"
            elif isinstance(raw_constraint, str):
                # ``EU`` is a legacy alias for ``eu-west-1``; AWS still
                # returns it for buckets created before regional codes
                # existed. Map it so ``ResourceEntry.region`` matches the
                # standard region code regex.
                normalized_region = "eu-west-1" if raw_constraint == "EU" else raw_constraint
            else:
                # Unexpected type — emit a warning and skip the bucket.
                warnings.append(
                    PartialDataWarning(
                        service="s3",
                        region="global",
                        resource_id=bucket_name,
                        error_code="NormalizationError",
                        message=(
                            "s3.get_bucket_location returned non-string "
                            f"LocationConstraint: {type(raw_constraint).__name__}"
                        ),
                    )
                )
                continue

            # --- Build a regional client (cached) ------------------------
            # boto3 typically routes from us-east-1 transparently for most
            # bucket operations, but explicit per-region clients make
            # request signing / endpoint resolution deterministic and
            # match the design.md "global list, per-bucket regional
            # follow-up" pattern.
            regional_client = regional_clients.get(normalized_region)
            if regional_client is None:
                try:
                    regional_client = self._session.client("s3", region=normalized_region)
                except Exception as exc:  # noqa: BLE001 — defensive
                    warnings.append(
                        PartialDataWarning(
                            service="s3",
                            region=normalized_region,
                            resource_id=bucket_name,
                            error_code="ClientConstructionError",
                            message=(f"failed to build s3 client for {normalized_region}: {exc}"),
                        )
                    )
                    # Fall back to the global client. ``us-east-1`` works
                    # against any bucket for the four enrichment APIs.
                    regional_client = s3_global
                else:
                    regional_clients[normalized_region] = regional_client

            # --- Step 3: enrichment loop ---------------------------------
            # Build the ``properties`` dict incrementally; each call
            # contributes one key (or stays absent on
            # "expected-absence" / failure).
            properties: dict[str, Any] = {}

            # ``CreationDate`` is already on the ``list_buckets`` payload
            # for every bucket; carry it forward verbatim.
            creation_date = raw_bucket.get("CreationDate")
            if creation_date is not None:
                properties["creation_date"] = creation_date

            # 3a. get_bucket_encryption.
            encryption = _s3_safe_call(
                client=regional_client,
                operation="get_bucket_encryption",
                kwargs={"Bucket": bucket_name},
                bucket_name=bucket_name,
                region=normalized_region,
                warnings=warnings,
            )
            if isinstance(encryption, dict):
                # Drop the ResponseMetadata envelope to keep
                # ``ResourceEntry.properties`` focused on the actual
                # AWS payload.
                properties["encryption"] = {
                    k: v for k, v in encryption.items() if k != "ResponseMetadata"
                }

            # 3b. get_public_access_block.
            pab = _s3_safe_call(
                client=regional_client,
                operation="get_public_access_block",
                kwargs={"Bucket": bucket_name},
                bucket_name=bucket_name,
                region=normalized_region,
                warnings=warnings,
            )
            if isinstance(pab, dict):
                properties["public_access_block"] = {
                    k: v for k, v in pab.items() if k != "ResponseMetadata"
                }

            # 3c. get_bucket_policy.
            policy_response = _s3_safe_call(
                client=regional_client,
                operation="get_bucket_policy",
                kwargs={"Bucket": bucket_name},
                bucket_name=bucket_name,
                region=normalized_region,
                warnings=warnings,
            )
            if isinstance(policy_response, dict):
                policy_text = policy_response.get("Policy")
                if isinstance(policy_text, str) and policy_text != "":
                    properties["policy"] = policy_text
                    # Parse the policy JSON for the cross-account
                    # collector. A malformed policy is a real failure
                    # we surface as one warning rather than swallow,
                    # because a bucket with an unparseable policy is a
                    # real Module 3 / 4 finding.
                    try:
                        parsed = json.loads(policy_text)
                    except (ValueError, TypeError) as exc:
                        warnings.append(
                            PartialDataWarning(
                                service="s3",
                                region=normalized_region,
                                resource_id=bucket_name,
                                error_code="NormalizationError",
                                message=(f"s3.get_bucket_policy returned unparseable JSON: {exc}"),
                            )
                        )
                    else:
                        if isinstance(parsed, dict):
                            self.last_bucket_policies[bucket_name] = parsed

            # 3d. get_bucket_tagging.
            tagging_response = _s3_safe_call(
                client=regional_client,
                operation="get_bucket_tagging",
                kwargs={"Bucket": bucket_name},
                bucket_name=bucket_name,
                region=normalized_region,
                warnings=warnings,
            )
            tags: dict[str, str] = {}
            if isinstance(tagging_response, dict):
                tags = _flatten_aws_tags(tagging_response.get("TagSet"))

            # --- Build the ResourceEntry --------------------------------
            try:
                entry = ResourceEntry(
                    resource_type="AWS::S3::Bucket",
                    resource_id=bucket_name,
                    arn=f"arn:aws:s3:::{bucket_name}",
                    region=normalized_region,
                    tags=tags,
                    properties=properties,
                )
            except Exception as exc:  # noqa: BLE001 — defensive collector
                warnings.append(
                    PartialDataWarning(
                        service="s3",
                        region=normalized_region,
                        resource_id=bucket_name,
                        error_code="NormalizationError",
                        message=(f"Failed to build AWS::S3::Bucket ResourceEntry: {exc}"),
                    )
                )
                continue
            entry.properties["_source"] = "core"
            resources.append(entry)

        return (resources, warnings)


def _s3_safe_call(
    *,
    client: Any,
    operation: str,
    kwargs: dict[str, Any],
    bucket_name: str,
    region: str,
    warnings: list[PartialDataWarning],
) -> Any:
    """Invoke a non-paginated S3 ``GetBucket*`` call defensively.

    The four per-bucket enrichment calls (``get_bucket_encryption``,
    ``get_public_access_block``, ``get_bucket_policy``,
    ``get_bucket_tagging``) are all single-shot operations whose default
    "no foo configured" state surfaces as a specific
    :class:`botocore.exceptions.ClientError` code rather than an empty
    response. We swallow those "expected absence" codes silently so the
    warnings list stays focused on real issues; everything else (real
    permission denials, throttling, network failures) emits one
    :class:`PartialDataWarning` per bucket per call and returns ``None``.

    This mirrors the defensive wrapping pattern used by
    :func:`_iam_safe_call` (task 7.1) and satisfies Property 4 (defensive
    scan completion).
    """
    try:
        return getattr(client, operation)(**kwargs)
    except ClientError as exc:
        code = _extract_client_error_code(exc)
        # Expected absence: bucket simply has no foo configured. Not a
        # failure, not a warning — return ``None`` and let the caller
        # leave the corresponding field absent.
        if code in _S3_EXPECTED_ABSENCE_CODES:
            return None
        warnings.append(
            PartialDataWarning(
                service="s3",
                region=region,
                resource_id=bucket_name,
                error_code=code or "ClientError",
                message=f"s3.{operation} failed: {exc}",
            )
        )
        return None
    except EndpointConnectionError as exc:
        warnings.append(
            PartialDataWarning(
                service="s3",
                region=region,
                resource_id=bucket_name,
                error_code="EndpointConnectionError",
                message=f"s3.{operation} unreachable: {exc}",
            )
        )
        return None
    except Exception as exc:  # noqa: BLE001 — defensive contract
        warnings.append(
            PartialDataWarning(
                service="s3",
                region=region,
                resource_id=bucket_name,
                error_code="UnexpectedError",
                message=(f"s3.{operation} unexpected failure ({exc.__class__.__name__}): {exc}"),
            )
        )
        return None
