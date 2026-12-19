"""Collector contract and the defensive helpers every collector shares: paginator, normalizer, tag flattening."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any, Protocol

from botocore.exceptions import ClientError, EndpointConnectionError, OperationNotPageableError

from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# Defensive-collector constants (task 5.2)
# ---------------------------------------------------------------------------

# ClientError codes the defensive paginator helper converts to a single
# ``PartialDataWarning`` at the paginator-construction level rather than
# letting them bubble. These represent "permission / opt-in did not allow this
# call" — the scan must continue against every other service / region per
# Requirement 5.1 / 5.4 / 5.5 (Property 4: defensive scan completion).
_DEFENSIVE_CLIENT_ERROR_CODES: frozenset[str] = frozenset(
    {"AccessDenied", "UnauthorizedOperation", "OptInRequired"}
)


# ---------------------------------------------------------------------------
# Collector protocols — structural contract every collector class implements
# (design.md §"Component 3"; Requirement 3.6)
# ---------------------------------------------------------------------------


class RegionalCollector(Protocol):
    """Structural contract for a regional resource collector.

    Implementing classes own one AWS service surface in one region per
    ``collect`` call. They MUST satisfy the postconditions in ``design.md``
    §"Function 4: ``RegionalCollector.collect``":

    * Every emitted ``ResourceEntry.region`` equals the input ``region`` (or
      ``"global"`` for resources that genuinely have no region — the regional
      collector pattern itself is region-scoped, so this exception only
      applies to the ``GlobalCollector`` variant below).
    * Every per-resource API failure is converted into exactly one
      ``PartialDataWarning``; no exception is allowed to propagate.
    * No mutating verb is ever invoked. Only ``Describe*`` / ``Get*`` /
      ``List*`` / ``Search*`` / ``Lookup*`` (Requirement 6.2, Property 1).

    Implementers expose ``service_name`` as a class attribute so the
    ``DiscoveryScanner`` can attribute region-level failures back to a
    collector when wrapping a top-level exception in a ``PartialDataWarning``
    (per ``design.md`` §"Main Discovery Algorithm" step 3).
    """

    service_name: str

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every resource of ``self.service_name`` in ``region``.

        Returns a pair ``(resources, warnings)``. The function is total: it
        never raises for per-resource or per-page failures.
        """
        ...


class GlobalCollector(Protocol):
    """Structural contract for a global (non-regional) resource collector.

    Used for IAM, S3 bucket listing, Cost Explorer (us-east-1-anchored), and
    the derived cross-account-reference collector. The ``ResourceEntry``
    instances returned MUST set ``region="global"`` for IAM and Cost Explorer
    aggregates; the S3 collector follows up per-bucket and stamps the
    discovered bucket region on each entry (see ``design.md`` §"S3-specific
    algorithm").

    The same defensive postconditions as ``RegionalCollector`` apply: per-API
    failures emit a single ``PartialDataWarning`` and never propagate.
    """

    service_name: str

    def collect(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every resource of ``self.service_name``.

        Returns a pair ``(resources, warnings)``. The function is total: it
        never raises for per-resource or per-page failures.
        """
        ...


# ---------------------------------------------------------------------------
# _normalize_to_resource_entry — boto3 dict → ResourceEntry helper
# (design.md §"Function 5"; Requirements 3.6, 3.7)
# ---------------------------------------------------------------------------


def _normalize_to_resource_entry(
    resource_type: str,
    raw: dict[str, Any],
    region: str,
    id_field: str,
    arn_field: str | None = None,
) -> ResourceEntry:
    """Convert a raw boto3 response dict into a typed ``ResourceEntry``.

    Per ``design.md`` §"Function 5":

    Preconditions
        * ``raw[id_field]`` exists and is a non-empty string.
        * ``resource_type`` matches the ``RESOURCE_TYPE_PATTERN`` regex
          (validated downstream by ``ResourceEntry``).

    Postconditions
        * Returned ``ResourceEntry.tags`` is a flat ``{key: value}`` dict
          built from the AWS ``Tags=[{Key, Value}]`` list shape. Malformed
          tag entries (missing ``Key``, non-string values) are skipped
          rather than raising — collectors must remain defensive
          (Requirement 5.5, Property 4).
        * ``resource_id`` is ``raw[id_field]``. ``arn`` is ``raw[arn_field]``
          when ``arn_field`` is provided and present in ``raw``; otherwise
          ``None``.
        * ``properties`` contains a shallow copy of ``raw`` minus
          ``id_field``, ``arn_field`` (if provided), and the ``Tags`` list.
        * The function raises only when a precondition is violated. Pydantic
          validation errors from ``ResourceEntry(...)`` propagate to the
          caller, which is expected — a malformed ``resource_type`` is a
          collector bug, not a transient AWS condition, and the calling
          collector wraps it in a ``PartialDataWarning`` (see
          ``design.md`` §"Defensive Collector Algorithm").
    """
    # --- Precondition: id_field is present and non-empty -------------------
    raw_id = raw.get(id_field)
    if not isinstance(raw_id, str) or raw_id == "":
        raise ValueError(
            f"_normalize_to_resource_entry: raw[{id_field!r}] must be a "
            f"non-empty string, got {raw_id!r}"
        )

    # --- Promote arn (optional) -------------------------------------------
    arn: str | None = None
    if arn_field is not None:
        candidate = raw.get(arn_field)
        # Only treat string values as a real ARN; anything else stays None
        # so that downstream consumers don't see e.g. ``arn=42``.
        if isinstance(candidate, str) and candidate != "":
            arn = candidate

    # --- Flatten Tags=[{Key, Value}] → {Key: Value} -----------------------
    tags: dict[str, str] = {}
    raw_tags = raw.get("Tags")
    if isinstance(raw_tags, list):
        for entry in raw_tags:
            # Skip malformed entries silently; the surrounding collector is
            # responsible for emitting a warning if needed. We do NOT want a
            # single bad tag to break normalization of the whole resource.
            if not isinstance(entry, dict):
                continue
            key = entry.get("Key")
            value = entry.get("Value")
            if not isinstance(key, str) or key == "":
                continue
            # Coerce values to str so we honour the ``dict[str, str]`` type
            # on ``ResourceEntry.tags``. Non-string values can occur in
            # downstream payloads (e.g. boolean tags from older APIs); we
            # stringify them for consistency.
            tags[key] = value if isinstance(value, str) else str(value) if value is not None else ""

    # --- Build properties = raw - {id_field, arn_field, "Tags"} -----------
    excluded: set[str] = {id_field, "Tags"}
    if arn_field is not None:
        excluded.add(arn_field)
    properties: dict[str, Any] = {k: v for k, v in raw.items() if k not in excluded}

    return ResourceEntry(
        resource_type=resource_type,
        resource_id=raw_id,
        arn=arn,
        region=region,
        tags=tags,
        properties=properties,
    )


# ---------------------------------------------------------------------------
# _collect_paginated — defensive boto3 paginator helper
# (design.md §"Defensive Collector Algorithm"; Requirements 3.5, 5.1-5.5;
# Property 4: defensive scan completion)
# ---------------------------------------------------------------------------


def _extract_client_error_code(error: ClientError) -> str:
    """Return the ``Error.Code`` from a botocore ``ClientError``, or ``""``.

    ``ClientError.response`` is occasionally missing or non-dict on exotic
    code paths (e.g., handcrafted exceptions in tests), so we defend against
    every level rather than chaining attribute access.
    """
    response = getattr(error, "response", None)
    if not isinstance(response, dict):
        return ""
    error_block = response.get("Error")
    if not isinstance(error_block, dict):
        return ""
    code = error_block.get("Code")
    return code if isinstance(code, str) else ""


def _items_at_path(page: Any, items_path: tuple[str, ...]) -> list[dict[str, Any]] | None:
    """Walk ``items_path`` through ``page`` to extract the list of raw items.

    Supports the boto3 fan-out pattern where a key mid-path yields a list of
    dicts, each of which contains the next key's nested list. The canonical
    example is ``ec2.describe_instances``: ``page["Reservations"]`` is a
    list of reservations, and each reservation has its own ``Instances``
    list. The flattened items at path ``("Reservations", "Instances")`` are
    every instance across every reservation.

    Algorithm
        At each path step, the helper holds a *list of cursor dicts*. The
        next key is read from each dict. If the value is a dict, the cursor
        list shrinks to that single dict; if it's a list of dicts, every
        element joins the cursor list; anything else (None, scalar, list of
        non-dicts, or a list at the final step) is the terminal accumulator.

    Returns
        The flat ``list[dict[str, Any]]`` of raw items found at the end of
        the path, or ``None`` when the path cannot be resolved (any
        intermediate key is missing) or the terminal value is not a list of
        dicts. ``None`` signals "skip this page silently" per the task spec.
    """
    if not items_path:
        return None

    # Start with the page itself in the cursor list. Pages from boto3
    # paginators are always dicts, but we defend against non-dicts anyway.
    cursors: list[dict[str, Any]] = [page] if isinstance(page, dict) else []
    if not cursors:
        return None

    # Walk all but the last key, fan-out through any list-of-dicts we hit.
    for key in items_path[:-1]:
        next_cursors: list[dict[str, Any]] = []
        for cur in cursors:
            value = cur.get(key)
            if isinstance(value, dict):
                next_cursors.append(value)
            elif isinstance(value, list):
                for elem in value:
                    if isinstance(elem, dict):
                        next_cursors.append(elem)
                    # Non-dict elements at an intermediate step are dropped
                    # silently — they cannot satisfy the next key lookup.
            # Missing keys / scalars at an intermediate step contribute
            # nothing to the next layer.
        cursors = next_cursors
        if not cursors:
            return None

    # Terminal step: collect all items at items_path[-1] across every
    # remaining cursor dict, flattening lists.
    final_key = items_path[-1]
    items: list[dict[str, Any]] = []
    found_any = False
    for cur in cursors:
        value = cur.get(final_key)
        if value is None:
            continue
        found_any = True
        if isinstance(value, list):
            items.extend(item for item in value if isinstance(item, dict))
        # A non-list, non-None terminal value is treated as "no items here".
    if not found_any:
        return None
    return items


def _collect_paginated(
    *,
    client: Any,
    operation: str,
    items_path: tuple[str, ...],
    service: str,
    region: str,
    normalize: Callable[[dict[str, Any]], ResourceEntry | None],
    paginate_kwargs: dict[str, Any] | None = None,
) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
    """Iterate a boto3 paginator defensively and collect ``ResourceEntry``s.

    This is the template every regional / global collector reuses (per
    ``design.md`` §"Defensive Collector Algorithm"). The helper turns AWS API
    failures into ``PartialDataWarning``s rather than exceptions so that the
    overall scan completes even when individual services / regions / items
    fail (Requirement 5.1, Property 4).

    Behaviour
    ---------
    1. **Paginator construction.** Calls ``client.get_paginator(operation)``.
       If the operation is not pageable (``OperationNotPageableError`` or a
       moto-style ``NotImplementedError``), falls back to a one-element
       iterator that wraps a direct call to ``getattr(client, operation)``.

    2. **Construction-level errors.** ``EndpointConnectionError`` and any
       ``ClientError`` whose code is in ``_DEFENSIVE_CLIENT_ERROR_CODES``
       (``AccessDenied`` / ``UnauthorizedOperation`` / ``OptInRequired``) are
       caught **once** at construction and converted to a single
       ``PartialDataWarning``. The function returns ``([], [warning])`` —
       the scan continues against every other collector.

    3. **Page iteration.** For each page, walks ``items_path`` (e.g.,
       ``("Reservations", "Instances")`` for EC2) to extract the raw items.
       An empty path or non-list value at the path skips that page silently.

    4. **Per-item normalization.** Each raw item is passed to
       ``normalize(raw)`` inside a ``try/except``. Any exception (including
       ``pydantic.ValidationError`` from ``_normalize_to_resource_entry``)
       produces one ``PartialDataWarning`` and the loop continues with the
       next item — the page is never aborted (Requirement 5.5).

    5. **None-result skip.** ``normalize(raw)`` returning ``None`` is a
       silent skip (no warning). Collectors use this for items they
       intentionally drop (e.g., terminated EC2 instances).

    6. **Mid-iteration errors.** ``ClientError`` and
       ``EndpointConnectionError`` raised *during* page iteration emit one
       page-level warning and stop iterating that paginator. Earlier pages'
       results are preserved (Requirement 5.4).

    Parameters
    ----------
    client
        A boto3 service client constructed by ``SessionManager.client``.
    operation
        boto3 method name on the client, e.g., ``"describe_instances"``.
    items_path
        Nested key path into each page locating the raw-item list. For
        ``ec2.describe_instances`` this is ``("Reservations", "Instances")``;
        for ``rds.describe_db_instances`` it is ``("DBInstances",)``.
    service
        Short AWS service name used on emitted ``PartialDataWarning``s
        (e.g., ``"ec2"``, ``"s3"``).
    region
        AWS region (or the literal ``"global"``) the call targets — copied
        onto every warning.
    normalize
        Function mapping a raw item dict to a ``ResourceEntry`` or
        ``None``. Typically a closure over ``_normalize_to_resource_entry``.
    paginate_kwargs
        Optional kwargs forwarded to ``paginator.paginate(...)`` (or to the
        direct call in the non-pageable fallback). Defaults to ``{}``.

    Returns
    -------
    tuple[list[ResourceEntry], list[PartialDataWarning]]
        Successfully normalized resources, plus one warning per failure
        (per-item, per-page, or per-construction).
    """
    resources: list[ResourceEntry] = []
    warnings: list[PartialDataWarning] = []
    paginate_kwargs = paginate_kwargs or {}

    # ------------------------------------------------------------------
    # 1 + 2. Paginator construction with defensive recovery.
    # ------------------------------------------------------------------
    pages: Any  # iterable of dict pages
    try:
        try:
            paginator = client.get_paginator(operation)
        except (OperationNotPageableError, NotImplementedError):
            # Non-pageable operation: emulate a single-page paginator so the
            # iteration code below stays uniform.
            single_page = getattr(client, operation)(**paginate_kwargs)
            pages = iter([single_page])
        else:
            pages = paginator.paginate(**paginate_kwargs)
    except EndpointConnectionError as exc:
        warnings.append(
            PartialDataWarning(
                service=service,
                region=region,
                error_code="EndpointConnectionError",
                message=f"{service}.{operation} unreachable: {exc}",
            )
        )
        return ([], warnings)
    except ClientError as exc:
        code = _extract_client_error_code(exc)
        if code in _DEFENSIVE_CLIENT_ERROR_CODES:
            warnings.append(
                PartialDataWarning(
                    service=service,
                    region=region,
                    error_code=code,
                    message=f"{service}.{operation} skipped due to {code}",
                )
            )
            return ([], warnings)
        # Anything else (throttling, validation, server) is unexpected at
        # construction — surface as a single warning and abort this
        # paginator. The overall scan continues.
        warnings.append(
            PartialDataWarning(
                service=service,
                region=region,
                error_code=code or "ClientError",
                message=f"{service}.{operation} failed: {exc}",
            )
        )
        return ([], warnings)
    except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
        # Unexpected non-AWS exception at paginator construction (e.g.,
        # AttributeError from a malformed client stub, RuntimeError from a
        # broken plugin). Property 4 ("never raises") demands universal
        # coverage, so we emit a single PartialDataWarning rather than
        # propagating.
        warnings.append(
            PartialDataWarning(
                service=service,
                region=region,
                error_code="UnexpectedError",
                message=(
                    f"{service}.{operation} unexpected construction failure "
                    f"({exc.__class__.__name__}): {exc}"
                ),
            )
        )
        return ([], warnings)

    # ------------------------------------------------------------------
    # 3 + 4 + 5 + 6. Iterate pages defensively.
    # ------------------------------------------------------------------
    # The page iterator itself can raise ClientError / EndpointConnectionError
    # mid-stream (between successful pages). We wrap the ``for`` loop so that
    # earlier pages' resources are preserved when later pages fail.
    page_iterator = iter(pages)
    while True:
        try:
            page = next(page_iterator)
        except StopIteration:
            break
        except EndpointConnectionError as exc:
            warnings.append(
                PartialDataWarning(
                    service=service,
                    region=region,
                    error_code="EndpointConnectionError",
                    message=(f"{service}.{operation} page iteration unreachable: {exc}"),
                )
            )
            break
        except ClientError as exc:
            code = _extract_client_error_code(exc)
            warnings.append(
                PartialDataWarning(
                    service=service,
                    region=region,
                    error_code=code or "ClientError",
                    message=(f"{service}.{operation} page iteration failed: {exc}"),
                )
            )
            break
        except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
            # Unexpected non-AWS exception during page iteration. Property 4
            # demands the helper never raises, so we convert to one warning
            # and stop iterating this paginator while preserving earlier
            # pages' resources.
            warnings.append(
                PartialDataWarning(
                    service=service,
                    region=region,
                    error_code="UnexpectedError",
                    message=(
                        f"{service}.{operation} unexpected page iteration "
                        f"failure ({exc.__class__.__name__}): {exc}"
                    ),
                )
            )
            break

        # Extract items from the configured nested path. A missing path or a
        # non-list value at the path is treated as "no items on this page" —
        # silent skip per task spec.
        items = _items_at_path(page, items_path)
        if items is None:
            continue

        for raw in items:
            # Defensive: only dict items are supported. A non-dict is a
            # collector / boto3 contract violation; emit a warning and move
            # on rather than letting ``normalize`` blow up on attribute
            # access.
            if not isinstance(raw, dict):
                warnings.append(
                    PartialDataWarning(
                        service=service,
                        region=region,
                        error_code="NormalizationError",
                        message=(
                            f"{service}.{operation} produced non-dict item: {type(raw).__name__}"
                        ),
                    )
                )
                continue
            try:
                entry = normalize(raw)
            except Exception as exc:  # noqa: BLE001 — defensive collector
                # Any failure in normalization (including pydantic
                # ValidationError from ResourceEntry) is converted to a
                # single warning. The page continues. This is the core of
                # Property 4 (defensive scan completion).
                resource_id = raw.get("Id") or raw.get("Arn")
                if resource_id is not None and not isinstance(resource_id, str):
                    resource_id = str(resource_id)
                warnings.append(
                    PartialDataWarning(
                        service=service,
                        region=region,
                        resource_id=resource_id,
                        error_code="NormalizationError",
                        message=str(exc) or exc.__class__.__name__,
                    )
                )
                continue

            # ``normalize`` is allowed to return None to mean "skip this
            # item silently" (e.g., terminated EC2 instances).
            if entry is None:
                continue
            resources.append(entry)

    return (resources, warnings)


def _flatten_aws_tags(raw_tags: Any) -> dict[str, str]:
    """Flatten an AWS ``Tags=[{Key, Value}]`` list to a ``{key: value}`` dict.

    Mirrors the rules used inside :func:`_normalize_to_resource_entry`:
    malformed entries (non-dict, missing/blank ``Key``) are skipped
    silently; non-string values are stringified (``None`` becomes ``""``)
    so the result satisfies ``dict[str, str]``.
    """
    tags: dict[str, str] = {}
    if not isinstance(raw_tags, list):
        return tags
    for entry in raw_tags:
        if not isinstance(entry, dict):
            continue
        key = entry.get("Key")
        if not isinstance(key, str) or key == "":
            continue
        value = entry.get("Value")
        if isinstance(value, str):
            tags[key] = value
        elif value is None:
            tags[key] = ""
        else:
            tags[key] = str(value)
    return tags


def _paginate_string_items(
    *,
    client: Any,
    operation: str,
    page_key: str,
    service: str,
    region: str,
    collected: list[str],
    paginate_kwargs: dict[str, Any] | None = None,
) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
    """Defensive paginator for operations whose page items are bare strings.

    AWS APIs like ``ecs.list_clusters`` (clusterArns), ``ecs.list_services``
    (serviceArns), and ``eks.list_clusters`` (clusters) return lists of
    strings, not dicts. :func:`_collect_paginated` is built around dict
    items, so this helper provides the same defensive surface for the
    string case: construction-level ``AccessDenied`` /
    ``UnauthorizedOperation`` / ``OptInRequired`` / ``EndpointConnection``
    errors are caught once and converted into a single
    ``PartialDataWarning``; mid-iteration ``ClientError`` /
    ``EndpointConnectionError`` exceptions emit one warning and stop
    iterating that paginator while preserving earlier pages' results.

    The helper appends discovered strings to ``collected`` (in-place) and
    returns ``([], warnings)`` so callers can keep their normal
    ``(resources, warnings)`` shape.
    """
    paginate_kwargs = paginate_kwargs or {}
    warnings: list[PartialDataWarning] = []
    pages: Any
    try:
        try:
            paginator = client.get_paginator(operation)
        except (OperationNotPageableError, NotImplementedError):
            single_page = getattr(client, operation)(**paginate_kwargs)
            pages = iter([single_page])
        else:
            pages = paginator.paginate(**paginate_kwargs)
    except EndpointConnectionError as exc:
        warnings.append(
            PartialDataWarning(
                service=service,
                region=region,
                error_code="EndpointConnectionError",
                message=f"{service}.{operation} unreachable: {exc}",
            )
        )
        return ([], warnings)
    except ClientError as exc:
        code = _extract_client_error_code(exc)
        if code in _DEFENSIVE_CLIENT_ERROR_CODES:
            warnings.append(
                PartialDataWarning(
                    service=service,
                    region=region,
                    error_code=code,
                    message=f"{service}.{operation} skipped due to {code}",
                )
            )
            return ([], warnings)
        warnings.append(
            PartialDataWarning(
                service=service,
                region=region,
                error_code=code or "ClientError",
                message=f"{service}.{operation} failed: {exc}",
            )
        )
        return ([], warnings)
    except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
        warnings.append(
            PartialDataWarning(
                service=service,
                region=region,
                error_code="UnexpectedError",
                message=(
                    f"{service}.{operation} unexpected construction failure "
                    f"({exc.__class__.__name__}): {exc}"
                ),
            )
        )
        return ([], warnings)

    page_iterator = iter(pages)
    while True:
        try:
            page = next(page_iterator)
        except StopIteration:
            break
        except EndpointConnectionError as exc:
            warnings.append(
                PartialDataWarning(
                    service=service,
                    region=region,
                    error_code="EndpointConnectionError",
                    message=(f"{service}.{operation} page iteration unreachable: {exc}"),
                )
            )
            break
        except ClientError as exc:
            code = _extract_client_error_code(exc)
            warnings.append(
                PartialDataWarning(
                    service=service,
                    region=region,
                    error_code=code or "ClientError",
                    message=(f"{service}.{operation} page iteration failed: {exc}"),
                )
            )
            break
        except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
            warnings.append(
                PartialDataWarning(
                    service=service,
                    region=region,
                    error_code="UnexpectedError",
                    message=(
                        f"{service}.{operation} unexpected page iteration "
                        f"failure ({exc.__class__.__name__}): {exc}"
                    ),
                )
            )
            break

        if not isinstance(page, dict):
            continue
        items = page.get(page_key)
        if not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, str) and item != "":
                collected.append(item)

    return ([], warnings)


# ---------------------------------------------------------------------------
# CloudFormation / Config / ResourceExplorer collectors (task 6.3)
# (design.md §"Component 3" — Collector Catalog;
#  Requirements 3.1, 3.5, 3.6)
# ---------------------------------------------------------------------------

# Compiled form of inventory_schema.RESOURCE_TYPE_PATTERN. Used by the
# ConfigCollector and ResourceExplorerCollector to validate the AWS-supplied
# ``resourceType`` strings before passing them to ``ResourceEntry``. Items
# whose upstream type does not match the CFN-style pattern (e.g., a service
# emitting a malformed entry) are silently dropped — these aggregator APIs
# are "best-effort" by design and a single bad row must not poison the rest.
_RESOURCE_TYPE_RE: re.Pattern[str] = re.compile(r"^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$")
