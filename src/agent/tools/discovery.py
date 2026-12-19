"""Module 1: Discovery.

Read-only scan of an acquired AWS account. Produces an
``EnvironmentInventory`` (the contract defined in
``src/outputs/schemas/inventory_schema.py``) and a Jinja2-rendered Markdown
report.

This file is built incrementally across spec tasks 4 / 5 / 6 / 7 / 8 / 11.
Task 4.1 introduces the request and result Pydantic v2 models that bound the
scanner's input and output:

* ``DiscoveryRequest`` — Pydantic-validated input. A ``model_validator``
  enforces (a) ``external_id.strip() != ""`` (Requirement 1.7, Property 5)
  and (b) the 12-digit account ID embedded in ``role_arn`` equals
  ``target_account_id`` (Requirements 10.1 / 10.2, Property 7). Both checks
  fire **before** any AWS API call is made.
* ``DiscoveryResult`` — Pydantic-validated output that wraps the
  ``EnvironmentInventory`` together with the JSON path, Markdown path,
  duration, and a human-readable warning summary (per ``design.md``
  §"Component 2").

Task 5.1 adds the collector contract and a small normalization helper:

* ``RegionalCollector`` / ``GlobalCollector`` — ``typing.Protocol`` classes
  that define the structural interface every collector implements (per
  ``design.md`` §"Component 3"). Each collector exposes a class-level
  ``service_name`` attribute and a ``collect(...)`` method that returns
  ``(list[ResourceEntry], list[PartialDataWarning])``. ``RegionalCollector``
  takes a ``region`` argument; ``GlobalCollector`` does not.
* ``_normalize_to_resource_entry`` — module-private helper that converts a
  raw boto3 response dict into a typed ``ResourceEntry``. It flattens the
  AWS ``Tags=[{Key, Value}]`` list shape into a ``{key: value}`` dict
  (skipping malformed entries defensively per Requirement 5.5), promotes
  ``raw[id_field]`` to ``resource_id`` and (optionally) ``raw[arn_field]``
  to ``arn``, and parks the remainder of ``raw`` (minus those promoted
  fields and the ``Tags`` list) into ``properties``. Per ``design.md``
  §"Function 5", the helper raises only when its preconditions are
  violated; collectors decide whether to wrap that in a
  ``PartialDataWarning``.

The ``DiscoveryScanner``, concrete collector implementations,
``lambda_handler``, and CLI entry point are out of scope for this task and
are added in tasks 5.2-8 and 11.
"""

# Task 5.2 adds ``_collect_paginated``, the defensive paginator helper that
# every regional / global collector reuses (per ``design.md`` §"Defensive
# Collector Algorithm"). The helper:
#
# * Constructs a boto3 paginator (or falls back to a one-shot iterator when
#   the operation is not pageable).
# * Catches ``EndpointConnectionError`` and ``ClientError`` codes
#   ``AccessDenied`` / ``UnauthorizedOperation`` / ``OptInRequired`` once at
#   the construction level and converts each into a single
#   ``PartialDataWarning`` instead of letting the scan abort.
# * Iterates pages, traverses ``items_path`` to extract raw items, and runs
#   each item through a ``normalize`` callback inside a ``try/except``. A
#   single normalization failure produces one warning and the page
#   continues — the central guarantee behind Correctness Property 4
#   (defensive scan completion).

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Callable
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal, Protocol, Self, TypeVar

from botocore.exceptions import (
    ClientError,
    EndpointConnectionError,
    OperationNotPageableError,
)
from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.agent.errors import RegionEnumerationError
from src.agent.session import SessionManager
from src.outputs.renderer import InventoryRenderer
from src.outputs.schemas.inventory_schema import (
    CostSummary,
    CrossAccountReference,
    EnvironmentInventory,
    IamRoleSummary,
    MonthlyCostEntry,
    PartialDataWarning,
    ResourceEntry,
    SubnetSummary,
    VpcSummary,
)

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
# Regex constants
# ---------------------------------------------------------------------------

# 12-digit AWS account ID.
ACCOUNT_ID_PATTERN: str = r"^\d{12}$"

# IAM role ARN — captures the embedded 12-digit account ID for the
# DiscoveryRequest cross-field consistency check.
ROLE_ARN_PATTERN: str = r"^arn:aws:iam::\d{12}:role/.+$"

# Same shape as ROLE_ARN_PATTERN but with the account ID captured so the
# model validator can compare it against ``target_account_id``.
_ROLE_ARN_ACCOUNT_RE: re.Pattern[str] = re.compile(r"^arn:aws:iam::(\d{12}):role/.+$")


# ---------------------------------------------------------------------------
# DiscoveryRequest — scanner input
# ---------------------------------------------------------------------------


class DiscoveryRequest(BaseModel):
    """Pydantic-validated input to ``DiscoveryScanner.run``.

    Validation strategy:

    * Field-level regex constraints catch syntactically invalid account IDs
      and role ARNs.
    * ``cost_lookback_months`` is clamped to ``[1, 12]`` so a malformed
      request cannot trigger an oversized Cost Explorer call.
    * The ``_validate_consistency`` ``model_validator`` enforces two
      cross-field invariants that protect the scanner from being pointed at
      the wrong account:

      1. ``external_id.strip() != ""`` — Requirement 1.7 / Property 5
         (ExternalId enforcement). An all-whitespace ExternalId would slip
         past the trust policy check on the other side, so we reject it
         here before any STS call.
      2. The 12-digit account ID embedded in ``role_arn`` equals
         ``target_account_id`` — Requirements 10.1 / 10.2 / Property 7
         (account-id consistency). Module 2/3/4 consumers correlate
         findings by ``account_id``; a mismatch would silently corrupt
         that correlation.

    Both invariants fire **before** any AWS client is constructed, satisfying
    Requirement 1.7's "before any AWS API call is made" clause.
    """

    model_config = ConfigDict(extra="forbid")

    target_account_id: str = Field(
        ...,
        pattern=ACCOUNT_ID_PATTERN,
        description="12-digit AWS account ID of the acquired account to scan.",
    )
    role_arn: str = Field(
        ...,
        pattern=ROLE_ARN_PATTERN,
        description=(
            "ARN of the customer-deployed AcquireKitReadOnlyRole, "
            "shaped 'arn:aws:iam::<account-id>:role/<role-name>'."
        ),
    )
    external_id: str = Field(
        ...,
        description=(
            "Shared secret required by the role's trust policy. Must be "
            "non-empty and non-whitespace; never logged."
        ),
    )
    regions: list[str] | None = Field(
        default=None,
        description=(
            "Explicit region list; ``None`` lets the scanner enumerate every "
            "enabled region of the acquired account."
        ),
    )
    output_dir: str = Field(
        default="./outputs",
        description="Directory where ``inventory.json`` and ``inventory.md`` are written.",
    )
    include_cost_data: bool = Field(
        default=True,
        description="When True, the scanner runs the CostExplorerCollector once.",
    )
    cost_lookback_months: int = Field(
        default=3,
        ge=1,
        le=12,
        description="Number of calendar months covered by the Cost Explorer query.",
    )
    scan_profile: Literal["core", "full"] = Field(
        default="core",
        description=(
            "Controls collector scope. 'core' runs the original 13 collectors; "
            "'full' adds 14 extended service collectors."
        ),
    )

    @model_validator(mode="after")
    def _validate_consistency(self) -> Self:
        """Enforce ExternalId non-emptiness and ARN/account-id agreement.

        Combined into one validator so a single ``ValidationError`` surfaces
        every violation, which keeps test failure messages readable.
        """
        # (a) Non-empty / non-whitespace external_id.
        # Requirement 1.7, Correctness Property 5 (ExternalId enforcement).
        if self.external_id.strip() == "":
            raise ValueError("external_id must be non-empty / non-whitespace")

        # (b) Account ID embedded in role_arn must match target_account_id.
        # Requirements 10.1 / 10.2, Correctness Property 7
        # (account-id consistency).
        match = _ROLE_ARN_ACCOUNT_RE.match(self.role_arn)
        if match is None:
            # The field-level pattern should already have rejected this, but
            # defend against an upstream pattern change drifting away from
            # this validator.
            raise ValueError(
                f"Could not extract account ID from role_arn: {self.role_arn!r}"
            )
        embedded = match.group(1)
        if embedded != self.target_account_id:
            raise ValueError(
                f"role_arn account ID {embedded!r} does not match "
                f"target_account_id {self.target_account_id!r}"
            )

        return self


# ---------------------------------------------------------------------------
# DiscoveryResult — scanner output
# ---------------------------------------------------------------------------


class DiscoveryResult(BaseModel):
    """Pydantic-validated output of a successful ``DiscoveryScanner.run``.

    Wraps the ``EnvironmentInventory`` (the cross-module contract) with the
    on-disk artifact paths and a flat list of human-readable warning
    messages. The duration is duplicated here (also present on
    ``inventory.scan_duration_seconds``) so the Lambda / CLI entry points
    can include it in their response without re-reading the inventory.
    """

    model_config = ConfigDict(extra="forbid")

    inventory: EnvironmentInventory = Field(
        ...,
        description="The fully populated EnvironmentInventory contract.",
    )
    json_path: str = Field(
        ...,
        min_length=1,
        description="Filesystem path to the written ``inventory.json``.",
    )
    markdown_path: str = Field(
        ...,
        min_length=1,
        description="Filesystem path to the written ``inventory.md``.",
    )
    duration_seconds: float = Field(
        ...,
        ge=0.0,
        description="Wall-clock duration of the scan in seconds.",
    )
    warnings: list[str] = Field(
        default_factory=list,
        description="Human-readable summary of every PartialDataWarning emitted.",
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

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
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


def _items_at_path(
    page: Any, items_path: tuple[str, ...]
) -> list[dict[str, Any]] | None:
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
                    message=(
                        f"{service}.{operation} page iteration unreachable: {exc}"
                    ),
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
                    message=(
                        f"{service}.{operation} page iteration failed: {exc}"
                    ),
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
                            f"{service}.{operation} produced non-dict item: "
                            f"{type(raw).__name__}"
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


# ---------------------------------------------------------------------------
# EC2 collectors (task 6.1)
# (design.md §"Component 3" — Collector Catalog;
#  Requirements 3.1, 3.5, 3.6, 3.9)
# ---------------------------------------------------------------------------


class Ec2InstanceCollector:
    """Regional collector for ``AWS::EC2::Instance`` resources.

    Issues a single paginated ``ec2.describe_instances`` call per region and
    flattens the ``Reservations[*].Instances[*]`` list into one
    ``ResourceEntry`` per instance. The ``InstanceId`` field is promoted to
    ``ResourceEntry.resource_id``; everything else (state, instance type,
    tags, network interfaces, etc.) lands in ``properties`` so Modules 2 and
    3 can introspect it without refetching.

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 4 (defensive scan completion), every per-call / per-item
    failure is converted into a single ``PartialDataWarning`` by
    :func:`_collect_paginated`; this class never raises out of ``collect``.
    """

    service_name: str = "ec2"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every EC2 instance in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Terminated instances are skipped
        silently per the task 5.2 contract — they describe state that has
        already left the inventory.

        Per ``design.md`` §"Defensive Collector Algorithm" any unexpected
        top-level error (e.g., session/client construction failure outside
        the paginator helper's defensive surface) is converted into a
        single ``PartialDataWarning`` so the surrounding scan never aborts.
        """
        try:
            client = self._session.client("ec2", region=region)
            return _collect_paginated(
                client=client,
                operation="describe_instances",
                items_path=("Reservations", "Instances"),
                service="ec2",
                region=region,
                normalize=lambda raw: _ec2_instance_normalize(raw, region),
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


def _ec2_instance_normalize(
    raw: dict[str, Any], region: str
) -> ResourceEntry | None:
    """Normalize one EC2 instance dict, dropping terminated instances.

    Terminated instances are silently skipped by returning ``None``: their
    state is by definition "no longer in the environment", so including
    them in the inventory would mislead Modules 2 / 3 / 4. Anything else
    (running, stopped, stopping, pending, shutting-down) is kept so the
    scorecard can flag stopped or under-utilized fleets.
    """
    state_block = raw.get("State")
    if isinstance(state_block, dict) and state_block.get("Name") == "terminated":
        return None
    entry = _normalize_to_resource_entry(
        "AWS::EC2::Instance", raw, region, "InstanceId"
    )
    entry.properties["_source"] = "core"
    return entry


class SecurityGroupCollector:
    """Regional collector for ``AWS::EC2::SecurityGroup`` resources.

    Issues a single paginated ``ec2.describe_security_groups`` call per
    region. ``GroupId`` is promoted to ``ResourceEntry.resource_id`` so
    Module 3 can correlate ingress / egress rule findings by group ID.
    """

    service_name: str = "ec2"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every security group in ``region``.

        Per ``design.md`` §"Defensive Collector Algorithm" any unexpected
        top-level error is converted into a single ``PartialDataWarning``
        so the surrounding scan never aborts.
        """
        try:
            client = self._session.client("ec2", region=region)

            def _sg_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                entry = _normalize_to_resource_entry(
                    "AWS::EC2::SecurityGroup", raw, region, "GroupId"
                )
                entry.properties["_source"] = "core"
                return entry

            return _collect_paginated(
                client=client,
                operation="describe_security_groups",
                items_path=("SecurityGroups",),
                service="ec2",
                region=region,
                normalize=_sg_normalize,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


class VpcCollector:
    """Regional collector for ``AWS::EC2::VPC`` plus VPC topology summaries.

    Per Requirement 3.9 the VPC collector does double duty:

    1. Emits one ``ResourceEntry`` of type ``AWS::EC2::VPC`` per VPC for the
       generic resource inventory (this is what
       :func:`RegionalCollector.collect` returns).
    2. Builds one :class:`VpcSummary` per VPC describing its subnets,
       NAT gateways, peering connections, primary + additional CIDRs, and
       per-subnet ``is_public`` status. The summaries are exposed via the
       :attr:`extra_summaries` attribute so :class:`DiscoveryScanner`
       (task 8.2) can populate ``EnvironmentInventory.vpcs`` after each
       ``collect()`` call.

    Topology lookup
    ---------------
    For each VPC discovered by ``ec2.describe_vpcs`` the collector issues
    four follow-up calls:

    * ``ec2.describe_subnets`` (filtered by ``vpc-id``) — populates
      ``VpcSummary.subnets``.
    * ``ec2.describe_route_tables`` (filtered by ``vpc-id``) — used to
      compute ``SubnetSummary.is_public``.
    * ``ec2.describe_nat_gateways`` (filtered by ``vpc-id``) — populates
      ``VpcSummary.nat_gateway_ids``.
    * ``ec2.describe_vpc_peering_connections`` (filtered by both
      ``requester-vpc-info.vpc-id`` and ``accepter-vpc-info.vpc-id``) —
      populates ``VpcSummary.peering_connection_ids``.

    A subnet is classified ``is_public=True`` when the route table
    associated with it (or the VPC's main route table when no explicit
    association exists) carries a default route ``0.0.0.0/0`` whose
    ``GatewayId`` starts with ``igw-``. Anything else (NAT, VGW, missing,
    blackhole) is treated as private.

    Defensive behaviour
    -------------------
    Per ``design.md`` §"Defensive Collector Algorithm" and Property 4, each
    follow-up call is wrapped so that an ``AccessDenied`` /
    ``UnauthorizedOperation`` / ``OptInRequired`` / ``EndpointConnection``
    failure produces a single ``PartialDataWarning`` and the
    ``VpcSummary`` is still emitted with whatever data was successfully
    collected. The top-level ``describe_vpcs`` call is similarly defensive:
    if it fails entirely the collector returns ``([], [warning])`` and
    leaves ``extra_summaries`` empty.
    """

    service_name: str = "ec2"

    def __init__(self, session: SessionManager) -> None:
        self._session = session
        #: Per-call list of :class:`VpcSummary` objects built during the
        #: most recent ``collect(region)`` invocation. The
        #: :class:`DiscoveryScanner` reads this after each call to populate
        #: ``EnvironmentInventory.vpcs`` (Requirement 3.9).
        self.extra_summaries: list[VpcSummary] = []

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every VPC in ``region`` plus its topology summary.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` and every :class:`VpcSummary` in
        :attr:`extra_summaries` has ``region == region`` (Requirement 3.5).
        Per ``design.md`` §"Defensive Collector Algorithm", any unexpected
        top-level exception is converted into a single
        ``PartialDataWarning`` so the surrounding scan never aborts.
        """
        # Reset per-call so re-invoking the collector for a different region
        # doesn't accumulate stale summaries from earlier calls.
        self.extra_summaries = []

        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            # Honour the "collect never raises" contract: convert any
            # unexpected error (e.g., session/client construction failure
            # outside the paginator helper's defensive surface) into a
            # single PartialDataWarning. ``extra_summaries`` is left as the
            # empty list set above so the scanner sees a clean slate.
            return (
                [],
                [
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("ec2", region=region)

        # Capture each raw VPC dict in addition to building a ResourceEntry,
        # because the topology builder below needs CidrBlockAssociationSet
        # and IsDefault to populate VpcSummary fields.
        raw_vpcs: list[dict[str, Any]] = []

        def _vpc_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
            entry = _normalize_to_resource_entry(
                "AWS::EC2::VPC", raw, region, "VpcId"
            )
            entry.properties["_source"] = "core"
            raw_vpcs.append(raw)
            return entry

        resources, warnings = _collect_paginated(
            client=client,
            operation="describe_vpcs",
            items_path=("Vpcs",),
            service="ec2",
            region=region,
            normalize=_vpc_normalize,
        )

        # Build one VpcSummary per VPC. Every follow-up call is wrapped in a
        # defensive helper that emits a PartialDataWarning instead of
        # propagating exceptions, so a broken describe_subnets call against
        # one VPC never aborts the others.
        for raw_vpc in raw_vpcs:
            vpc_id = raw_vpc.get("VpcId")
            if not isinstance(vpc_id, str) or vpc_id == "":
                # ``_collect_paginated`` already emitted a warning for this
                # case via the normalize callback; skip silently here.
                continue

            cidr_block = raw_vpc.get("CidrBlock")
            if not isinstance(cidr_block, str) or cidr_block == "":
                # The pydantic VpcSummary requires a non-empty primary CIDR;
                # a VPC without one is a contract violation we surface as a
                # warning and skip rather than crash.
                warnings.append(
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        resource_id=vpc_id,
                        error_code="NormalizationError",
                        message="VPC missing CidrBlock; skipping VpcSummary",
                    )
                )
                continue

            additional_cidrs = self._extract_additional_cidrs(
                raw_vpc, cidr_block
            )

            # Subnets: one describe_subnets call per VPC, filtered.
            subnets_raw, subnet_warnings = self._describe_with_filter(
                client=client,
                operation="describe_subnets",
                items_path=("Subnets",),
                filter_name="vpc-id",
                filter_value=vpc_id,
                region=region,
            )
            warnings.extend(subnet_warnings)

            # Route tables: needed for subnet is_public classification.
            route_tables_raw, rt_warnings = self._describe_with_filter(
                client=client,
                operation="describe_route_tables",
                items_path=("RouteTables",),
                filter_name="vpc-id",
                filter_value=vpc_id,
                region=region,
            )
            warnings.extend(rt_warnings)

            # NAT gateways: filter by vpc-id, collect NatGatewayId.
            nat_raw, nat_warnings = self._describe_with_filter(
                client=client,
                operation="describe_nat_gateways",
                items_path=("NatGateways",),
                filter_name="vpc-id",
                filter_value=vpc_id,
                region=region,
            )
            warnings.extend(nat_warnings)
            nat_gateway_ids = [
                ng["NatGatewayId"]
                for ng in nat_raw
                if isinstance(ng.get("NatGatewayId"), str)
                and ng["NatGatewayId"] != ""
            ]

            # Peering connections: a peering touches the VPC if it appears
            # in either the requester or accepter slot. We issue two
            # filtered calls and de-duplicate.
            peering_ids: list[str] = []
            seen_peering: set[str] = set()
            for filter_name in (
                "requester-vpc-info.vpc-id",
                "accepter-vpc-info.vpc-id",
            ):
                peer_raw, peer_warnings = self._describe_with_filter(
                    client=client,
                    operation="describe_vpc_peering_connections",
                    items_path=("VpcPeeringConnections",),
                    filter_name=filter_name,
                    filter_value=vpc_id,
                    region=region,
                )
                warnings.extend(peer_warnings)
                for peer in peer_raw:
                    peer_id = peer.get("VpcPeeringConnectionId")
                    if (
                        isinstance(peer_id, str)
                        and peer_id != ""
                        and peer_id not in seen_peering
                    ):
                        seen_peering.add(peer_id)
                        peering_ids.append(peer_id)

            # Build SubnetSummary list with is_public derived from route
            # tables. A subnet failure (bad CIDR / missing AZ) emits a
            # warning but does not abort the VPC.
            subnets, subnet_norm_warnings = self._build_subnet_summaries(
                subnets_raw=subnets_raw,
                route_tables_raw=route_tables_raw,
                vpc_id=vpc_id,
                region=region,
            )
            warnings.extend(subnet_norm_warnings)

            try:
                summary = VpcSummary(
                    vpc_id=vpc_id,
                    region=region,
                    cidr_block=cidr_block,
                    additional_cidr_blocks=additional_cidrs,
                    is_default=bool(raw_vpc.get("IsDefault", False)),
                    subnets=subnets,
                    nat_gateway_ids=nat_gateway_ids,
                    peering_connection_ids=peering_ids,
                    tags=_flatten_aws_tags(raw_vpc.get("Tags")),
                )
            except Exception as exc:  # noqa: BLE001 — defensive collector
                warnings.append(
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        resource_id=vpc_id,
                        error_code="NormalizationError",
                        message=f"Failed to build VpcSummary: {exc}",
                    )
                )
                continue

            self.extra_summaries.append(summary)

        return (resources, warnings)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_additional_cidrs(
        raw_vpc: dict[str, Any], primary_cidr: str
    ) -> list[str]:
        """Return secondary IPv4 CIDR associations excluding the primary.

        ``CidrBlockAssociationSet`` always includes the primary CIDR; we
        filter it out so ``additional_cidr_blocks`` reflects only the
        secondaries. Disassociated / failed states are excluded so Module 3
        does not flag conflicts against CIDRs that no longer route traffic.
        """
        association_set = raw_vpc.get("CidrBlockAssociationSet")
        if not isinstance(association_set, list):
            return []
        result: list[str] = []
        for assoc in association_set:
            if not isinstance(assoc, dict):
                continue
            cidr = assoc.get("CidrBlock")
            if not isinstance(cidr, str) or cidr == "" or cidr == primary_cidr:
                continue
            state_block = assoc.get("CidrBlockState")
            if isinstance(state_block, dict):
                state = state_block.get("State")
                # Exclude disassociated / failing CIDRs; only "associated"
                # and "associating" represent currently routable space.
                if isinstance(state, str) and state not in {
                    "associated",
                    "associating",
                }:
                    continue
            result.append(cidr)
        return result

    def _describe_with_filter(
        self,
        *,
        client: Any,
        operation: str,
        items_path: tuple[str, ...],
        filter_name: str,
        filter_value: str,
        region: str,
    ) -> tuple[list[dict[str, Any]], list[PartialDataWarning]]:
        """Run a paginated ``Describe*`` filtered by ``vpc-id`` (or similar).

        Returns the raw item dicts (not normalized to ``ResourceEntry``)
        because the VPC topology builder needs the original AWS shape
        (``Tags``, ``Associations``, ``Routes``, etc.) to compute
        ``is_public`` and to extract IDs. The defensive paginator helper
        is reused via a passthrough ``normalize`` callback that wraps each
        raw dict in a transient ``ResourceEntry``; we then unwrap back to
        the dict by capturing in a closure.

        Why not call ``client.get_paginator(...)`` directly here? Because
        ``_collect_paginated`` centralizes the AccessDenied / OptIn /
        Endpoint-error → PartialDataWarning conversion, and we want every
        sub-call to share the exact same defensive surface.
        """
        captured: list[dict[str, Any]] = []

        def _capture(raw: dict[str, Any]) -> ResourceEntry | None:
            # We intentionally do not build a ResourceEntry — these items
            # are intermediate topology data, not resources for the
            # inventory's flat resource list. Returning ``None`` skips the
            # entry without a warning while letting us harvest the raw dict.
            captured.append(raw)
            return None

        _, warnings = _collect_paginated(
            client=client,
            operation=operation,
            items_path=items_path,
            service="ec2",
            region=region,
            normalize=_capture,
            paginate_kwargs={
                "Filters": [{"Name": filter_name, "Values": [filter_value]}]
            },
        )
        return (captured, warnings)

    @staticmethod
    def _build_subnet_summaries(
        *,
        subnets_raw: list[dict[str, Any]],
        route_tables_raw: list[dict[str, Any]],
        vpc_id: str,
        region: str,
    ) -> tuple[list[SubnetSummary], list[PartialDataWarning]]:
        """Build ``SubnetSummary`` list, deriving ``is_public`` from RTs.

        Algorithm: for each subnet, find the route table whose
        ``Associations`` explicitly reference its ``SubnetId``. If none
        exists, fall back to the VPC's main route table (the one whose
        association has ``Main=True``). The subnet is public when the
        chosen route table has a default route (``0.0.0.0/0``) targeting
        an Internet Gateway (``GatewayId`` starts with ``igw-``).
        """
        # Index route tables by explicit subnet associations and find the
        # main RT for the VPC.
        rt_by_subnet: dict[str, dict[str, Any]] = {}
        main_rt: dict[str, Any] | None = None
        for rt in route_tables_raw:
            associations = rt.get("Associations")
            if not isinstance(associations, list):
                continue
            for assoc in associations:
                if not isinstance(assoc, dict):
                    continue
                if assoc.get("Main") is True and main_rt is None:
                    main_rt = rt
                subnet_id = assoc.get("SubnetId")
                if isinstance(subnet_id, str) and subnet_id != "":
                    rt_by_subnet[subnet_id] = rt

        summaries: list[SubnetSummary] = []
        warnings: list[PartialDataWarning] = []

        for raw_subnet in subnets_raw:
            subnet_id = raw_subnet.get("SubnetId")
            cidr = raw_subnet.get("CidrBlock")
            az = raw_subnet.get("AvailabilityZone")

            if (
                not isinstance(subnet_id, str)
                or subnet_id == ""
                or not isinstance(cidr, str)
                or cidr == ""
                or not isinstance(az, str)
                or az == ""
            ):
                warnings.append(
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        resource_id=subnet_id
                        if isinstance(subnet_id, str)
                        else None,
                        error_code="NormalizationError",
                        message=(
                            f"Subnet in VPC {vpc_id!r} missing required "
                            "fields (SubnetId/CidrBlock/AvailabilityZone)"
                        ),
                    )
                )
                continue

            chosen_rt = rt_by_subnet.get(subnet_id) or main_rt
            is_public = _route_table_is_public(chosen_rt)

            try:
                summaries.append(
                    SubnetSummary(
                        subnet_id=subnet_id,
                        cidr_block=cidr,
                        availability_zone=az,
                        is_public=is_public,
                    )
                )
            except Exception as exc:  # noqa: BLE001 — defensive collector
                warnings.append(
                    PartialDataWarning(
                        service="ec2",
                        region=region,
                        resource_id=subnet_id,
                        error_code="NormalizationError",
                        message=f"Failed to build SubnetSummary: {exc}",
                    )
                )

        return (summaries, warnings)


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


def _route_table_is_public(rt: dict[str, Any] | None) -> bool:
    """Return True iff ``rt`` has a default route via an Internet Gateway.

    A subnet is "public" when the route table associated with it (or the
    VPC's main route table when no explicit association exists) carries a
    route whose ``DestinationCidrBlock == "0.0.0.0/0"`` and whose
    ``GatewayId`` starts with ``igw-``. Default routes targeting NAT
    gateways, virtual private gateways, transit gateways, or blackhole
    states are explicitly *not* public.
    """
    if not isinstance(rt, dict):
        return False
    routes = rt.get("Routes")
    if not isinstance(routes, list):
        return False
    for route in routes:
        if not isinstance(route, dict):
            continue
        if route.get("DestinationCidrBlock") != "0.0.0.0/0":
            continue
        gateway_id = route.get("GatewayId")
        if isinstance(gateway_id, str) and gateway_id.startswith("igw-"):
            return True
    return False


# ---------------------------------------------------------------------------
# RDS / Lambda / ECS / EKS collectors (task 6.2)
# (design.md §"Component 3" — Collector Catalog;
#  Requirements 3.1, 3.5, 3.6)
# ---------------------------------------------------------------------------


class RdsCollector:
    """Regional collector for ``AWS::RDS::DBInstance`` and ``AWS::RDS::DBCluster``.

    Issues two paginated calls per region — ``rds.describe_db_instances`` and
    ``rds.describe_db_clusters`` — and combines the resulting resources and
    warnings into a single ``(resources, warnings)`` pair. Both calls share
    the same defensive surface via :func:`_collect_paginated`, so an
    ``AccessDenied`` (or any other defensive code) on one call still lets
    the other complete.

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 4 (defensive scan completion), every per-call / per-item
    failure is converted into a single ``PartialDataWarning``; this class
    never raises out of ``collect``.
    """

    service_name: str = "rds"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every RDS DB instance and cluster in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm" any unexpected top-level error is converted
        into a single ``PartialDataWarning`` so the surrounding scan never
        aborts.
        """
        try:
            client = self._session.client("rds", region=region)

            def _rds_instance_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                entry = _normalize_to_resource_entry(
                    "AWS::RDS::DBInstance",
                    raw,
                    region,
                    "DBInstanceIdentifier",
                    arn_field="DBInstanceArn",
                )
                entry.properties["_source"] = "core"
                return entry

            def _rds_cluster_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                entry = _normalize_to_resource_entry(
                    "AWS::RDS::DBCluster",
                    raw,
                    region,
                    "DBClusterIdentifier",
                    arn_field="DBClusterArn",
                )
                entry.properties["_source"] = "core"
                return entry

            instance_resources, instance_warnings = _collect_paginated(
                client=client,
                operation="describe_db_instances",
                items_path=("DBInstances",),
                service="rds",
                region=region,
                normalize=_rds_instance_normalize,
            )

            cluster_resources, cluster_warnings = _collect_paginated(
                client=client,
                operation="describe_db_clusters",
                items_path=("DBClusters",),
                service="rds",
                region=region,
                normalize=_rds_cluster_normalize,
            )

            return (
                instance_resources + cluster_resources,
                instance_warnings + cluster_warnings,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="rds",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


class LambdaCollector:
    """Regional collector for ``AWS::Lambda::Function`` resources.

    Issues a paginated ``lambda.list_functions`` call per region. For each
    function whose raw payload carries a ``VpcConfig`` block with a
    non-empty ``SubnetIds`` list, the collector follows up with a
    ``lambda.get_function_configuration`` call so Module 3 (conflict
    detection) can correlate VPC-attached Lambdas to subnets without a
    second pass.

    Selective enrichment keeps the API budget tight: VPC-less Lambdas are
    the common case and ``list_functions`` already returns enough metadata
    for them. The ``get_function_configuration`` call is only useful when
    we need the fully resolved VPC routing details.

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 4 (defensive scan completion), every per-call / per-item
    failure is converted into a single ``PartialDataWarning``; this class
    never raises out of ``collect``.
    """

    service_name: str = "lambda"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every Lambda function in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm" any unexpected top-level error is converted
        into a single ``PartialDataWarning`` so the surrounding scan never
        aborts.

        Selective enrichment: when the raw ``list_functions`` payload
        carries a ``VpcConfig`` block with a non-empty ``SubnetIds`` list,
        the collector calls ``get_function_configuration`` and merges the
        returned dict into ``ResourceEntry.properties``. Enrichment failures
        emit one ``PartialDataWarning`` per function and leave the base
        entry intact.
        """
        try:
            client = self._session.client("lambda", region=region)

            # Capture (entry, raw) pairs during normalization so the
            # follow-up enrichment loop can decide which functions need a
            # ``get_function_configuration`` call without re-iterating the
            # paginator.
            captured: list[tuple[ResourceEntry, dict[str, Any]]] = []

            def _lambda_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                entry = _normalize_to_resource_entry(
                    "AWS::Lambda::Function",
                    raw,
                    region,
                    "FunctionName",
                    arn_field="FunctionArn",
                )
                entry.properties["_source"] = "core"
                captured.append((entry, raw))
                return entry

            resources, warnings = _collect_paginated(
                client=client,
                operation="list_functions",
                items_path=("Functions",),
                service="lambda",
                region=region,
                normalize=_lambda_normalize,
            )

            # Selective enrichment: only Lambdas with a populated VpcConfig
            # warrant the extra ``get_function_configuration`` call. The
            # raw ``list_functions`` payload is sufficient for everything
            # else.
            for entry, raw in captured:
                if not _lambda_has_vpc_config(raw):
                    continue
                function_name = raw.get("FunctionName")
                if not isinstance(function_name, str) or function_name == "":
                    # ``_normalize_to_resource_entry`` would have already
                    # rejected this in the page loop; defensive belt for
                    # downstream paths.
                    continue
                try:
                    config = client.get_function_configuration(
                        FunctionName=function_name
                    )
                except (ClientError, EndpointConnectionError) as exc:
                    code = (
                        _extract_client_error_code(exc)
                        if isinstance(exc, ClientError)
                        else "EndpointConnectionError"
                    )
                    warnings.append(
                        PartialDataWarning(
                            service="lambda",
                            region=region,
                            resource_id=function_name,
                            error_code=code or "ClientError",
                            message=(
                                f"lambda.get_function_configuration failed: "
                                f"{exc}"
                            ),
                        )
                    )
                    continue
                except Exception as exc:  # noqa: BLE001 — defensive contract
                    warnings.append(
                        PartialDataWarning(
                            service="lambda",
                            region=region,
                            resource_id=function_name,
                            error_code="UnexpectedError",
                            message=(
                                f"lambda.get_function_configuration "
                                f"unexpected failure "
                                f"({exc.__class__.__name__}): {exc}"
                            ),
                        )
                    )
                    continue

                if isinstance(config, dict):
                    # Merge the full configuration into ``properties`` so
                    # downstream consumers see VpcConfig.SubnetIds /
                    # SecurityGroupIds, environment variables, runtime, etc.
                    # We avoid clobbering the AWS service envelope's
                    # ``ResponseMetadata`` field.
                    config_payload = {
                        k: v
                        for k, v in config.items()
                        if k != "ResponseMetadata"
                    }
                    merged_properties = {
                        **entry.properties,
                        **config_payload,
                    }
                    # ``ResourceEntry`` is a Pydantic BaseModel without
                    # ``frozen=True``, so direct field assignment is
                    # permitted; the model_config only forbids extra fields.
                    entry.properties = merged_properties

            return (resources, warnings)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="lambda",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


def _lambda_has_vpc_config(raw: dict[str, Any]) -> bool:
    """Return True iff the raw Lambda payload carries a populated VpcConfig.

    Lambda's ``list_functions`` response always includes a ``VpcConfig``
    block for VPC-attached functions, but functions without VPC routing
    either omit the block entirely or include it with empty list fields.
    Selective enrichment skips the no-VPC case to stay within API budget.
    """
    vpc_config = raw.get("VpcConfig")
    if not isinstance(vpc_config, dict):
        return False
    subnet_ids = vpc_config.get("SubnetIds")
    if not isinstance(subnet_ids, list):
        return False
    return any(isinstance(sid, str) and sid != "" for sid in subnet_ids)


class EcsCollector:
    """Regional collector for ``AWS::ECS::Cluster`` and ``AWS::ECS::Service``.

    Walks ECS in three steps per region:

    1. ``ecs.list_clusters`` (paginated) → flat list of cluster ARNs.
    2. ``ecs.describe_clusters`` (single batched call) → full cluster
       payloads, normalized into ``AWS::ECS::Cluster`` entries.
    3. For each cluster, ``ecs.list_services(cluster=...)`` (paginated) →
       one ``AWS::ECS::Service`` entry per service ARN.

    Per-cluster service enumeration failures emit a single
    ``PartialDataWarning`` and do NOT abort the surrounding cluster /
    region scan (Property 4: defensive scan completion).
    """

    service_name: str = "ecs"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every ECS cluster and service in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm" any unexpected top-level error is converted
        into a single ``PartialDataWarning`` so the surrounding scan never
        aborts.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="ecs",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("ecs", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: paginate list_clusters → flat list of cluster ARNs.
        # The page items are bare ARN strings, not dicts, so we cannot use
        # ``_collect_paginated``'s normalize callback directly. The shared
        # :func:`_paginate_string_items` helper provides the same defensive
        # surface (AccessDenied / OptIn / Endpoint errors → single warning)
        # for the bare-string case.
        cluster_arns: list[str] = []
        _, list_warnings = _paginate_string_items(
            client=client,
            operation="list_clusters",
            page_key="clusterArns",
            service="ecs",
            region=region,
            collected=cluster_arns,
        )
        warnings.extend(list_warnings)

        if not cluster_arns:
            return (resources, warnings)

        # Step 2: ecs.describe_clusters in batches of 100 (the ECS API cap)
        # to fetch full cluster payloads. Each batch is a single non-paged
        # call wrapped in defensive error handling.
        for batch_start in range(0, len(cluster_arns), 100):
            batch = cluster_arns[batch_start : batch_start + 100]
            try:
                response = client.describe_clusters(clusters=batch)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="ecs",
                        region=region,
                        error_code=code or "ClientError",
                        message=f"ecs.describe_clusters failed: {exc}",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="ecs",
                        region=region,
                        error_code="UnexpectedError",
                        message=(
                            f"ecs.describe_clusters unexpected failure "
                            f"({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                continue

            if not isinstance(response, dict):
                continue
            raw_clusters = response.get("clusters")
            if not isinstance(raw_clusters, list):
                continue
            for raw_cluster in raw_clusters:
                if not isinstance(raw_cluster, dict):
                    continue
                try:
                    entry = _normalize_to_resource_entry(
                        "AWS::ECS::Cluster",
                        raw_cluster,
                        region,
                        "clusterName",
                        arn_field="clusterArn",
                    )
                except Exception as exc:  # noqa: BLE001 — defensive collector
                    cluster_id = raw_cluster.get("clusterArn") or raw_cluster.get(
                        "clusterName"
                    )
                    if cluster_id is not None and not isinstance(cluster_id, str):
                        cluster_id = str(cluster_id)
                    warnings.append(
                        PartialDataWarning(
                            service="ecs",
                            region=region,
                            resource_id=cluster_id,
                            error_code="NormalizationError",
                            message=str(exc) or exc.__class__.__name__,
                        )
                    )
                    continue
                entry.properties["_source"] = "core"
                resources.append(entry)

        # Step 3: per-cluster list_services. Iterate the original
        # ``cluster_arns`` rather than ``resources`` so we still enumerate
        # services for clusters whose describe_clusters payload failed
        # normalization (we have the ARN, that's enough for list_services).
        for cluster_arn in cluster_arns:
            service_arns: list[str] = []
            _, service_warnings = _paginate_string_items(
                client=client,
                operation="list_services",
                page_key="serviceArns",
                service="ecs",
                region=region,
                collected=service_arns,
                paginate_kwargs={"cluster": cluster_arn},
            )
            warnings.extend(service_warnings)

            for service_arn in service_arns:
                # ECS service ARN shape:
                # arn:aws:ecs:<region>:<account>:service/<cluster>/<service>
                # Use the segment after the last '/' as the resource ID.
                service_name_segment = service_arn.rsplit("/", 1)[-1]
                if not service_name_segment:
                    warnings.append(
                        PartialDataWarning(
                            service="ecs",
                            region=region,
                            resource_id=service_arn,
                            error_code="NormalizationError",
                            message=(
                                "ECS service ARN missing trailing name "
                                "segment"
                            ),
                        )
                    )
                    continue
                try:
                    resources.append(
                        ResourceEntry(
                            resource_type="AWS::ECS::Service",
                            resource_id=service_name_segment,
                            arn=service_arn,
                            region=region,
                            tags={},
                            properties={
                                "clusterArn": cluster_arn,
                                "serviceArn": service_arn,
                                "_source": "core",
                            },
                        )
                    )
                except Exception as exc:  # noqa: BLE001 — defensive collector
                    warnings.append(
                        PartialDataWarning(
                            service="ecs",
                            region=region,
                            resource_id=service_arn,
                            error_code="NormalizationError",
                            message=(
                                f"Failed to build AWS::ECS::Service "
                                f"ResourceEntry: {exc}"
                            ),
                        )
                    )

        return (resources, warnings)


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
                    message=(
                        f"{service}.{operation} page iteration unreachable: "
                        f"{exc}"
                    ),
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
                    message=(
                        f"{service}.{operation} page iteration failed: {exc}"
                    ),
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


class EksCollector:
    """Regional collector for ``AWS::EKS::Cluster`` resources.

    Walks EKS in two steps per region:

    1. ``eks.list_clusters`` (paginated) → flat list of cluster names.
    2. For each cluster, ``eks.describe_cluster(name=...)`` → full payload,
       normalized into an ``AWS::EKS::Cluster`` entry with ``arn`` set
       from the describe response.

    Per-cluster describe failures emit a single ``PartialDataWarning`` and
    leave the rest of the region's clusters intact (Property 4: defensive
    scan completion). The collector intentionally does NOT fall back to a
    name-only ResourceEntry when describe fails, because an EKS cluster's
    ARN and properties are the parts Module 3 needs for downstream
    correlation; emitting a stub would be misleading.
    """

    service_name: str = "eks"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every EKS cluster in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm" any unexpected top-level error is converted
        into a single ``PartialDataWarning`` so the surrounding scan never
        aborts.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="eks",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("eks", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: paginate list_clusters → list of cluster names (bare
        # strings under the ``clusters`` key).
        cluster_names: list[str] = []
        _, list_warnings = _paginate_string_items(
            client=client,
            operation="list_clusters",
            page_key="clusters",
            service="eks",
            region=region,
            collected=cluster_names,
        )
        warnings.extend(list_warnings)

        if not cluster_names:
            return (resources, warnings)

        # Step 2: per-cluster describe_cluster.
        for cluster_name in cluster_names:
            try:
                response = client.describe_cluster(name=cluster_name)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="eks",
                        region=region,
                        resource_id=cluster_name,
                        error_code=code or "ClientError",
                        message=f"eks.describe_cluster failed: {exc}",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="eks",
                        region=region,
                        resource_id=cluster_name,
                        error_code="UnexpectedError",
                        message=(
                            f"eks.describe_cluster unexpected failure "
                            f"({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                continue

            if not isinstance(response, dict):
                continue
            raw_cluster = response.get("cluster")
            if not isinstance(raw_cluster, dict):
                warnings.append(
                    PartialDataWarning(
                        service="eks",
                        region=region,
                        resource_id=cluster_name,
                        error_code="NormalizationError",
                        message=(
                            "eks.describe_cluster returned no 'cluster' "
                            "payload"
                        ),
                    )
                )
                continue
            try:
                entry = _normalize_to_resource_entry(
                    "AWS::EKS::Cluster",
                    raw_cluster,
                    region,
                    "name",
                    arn_field="arn",
                )
            except Exception as exc:  # noqa: BLE001 — defensive collector
                warnings.append(
                    PartialDataWarning(
                        service="eks",
                        region=region,
                        resource_id=cluster_name,
                        error_code="NormalizationError",
                        message=str(exc) or exc.__class__.__name__,
                    )
                )
                continue
            entry.properties["_source"] = "core"
            resources.append(entry)

        return (resources, warnings)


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
_RESOURCE_TYPE_RE: re.Pattern[str] = re.compile(
    r"^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$"
)


class CloudFormationCollector:
    """Regional collector for ``AWS::CloudFormation::Stack`` resources.

    Issues a single paginated ``cloudformation.describe_stacks`` call per
    region. ``StackName`` is promoted to ``ResourceEntry.resource_id`` and
    ``StackId`` (the stack ARN) is promoted to ``ResourceEntry.arn`` so
    Module 3 can correlate cross-stack references and Module 4 can suggest
    reusing existing stacks.

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 4 (defensive scan completion), every per-call / per-item
    failure is converted into a single ``PartialDataWarning`` by
    :func:`_collect_paginated`; this class never raises out of ``collect``.
    """

    service_name: str = "cloudformation"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every CloudFormation stack in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm" any unexpected top-level error is converted
        into a single ``PartialDataWarning`` so the surrounding scan never
        aborts.
        """
        try:
            client = self._session.client("cloudformation", region=region)

            def _cfn_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                entry = _normalize_to_resource_entry(
                    "AWS::CloudFormation::Stack",
                    raw,
                    region,
                    "StackName",
                    arn_field="StackId",
                )
                entry.properties["_source"] = "core"
                return entry

            return _collect_paginated(
                client=client,
                operation="describe_stacks",
                items_path=("Stacks",),
                service="cloudformation",
                region=region,
                normalize=_cfn_normalize,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="cloudformation",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


class ConfigCollector:
    """Regional collector for AWS Config-discovered resources (best-effort).

    AWS Config may not be enabled in every region. Per Requirement 3.6 and
    Property 4 (defensive scan completion), this collector treats Config
    being disabled or otherwise unavailable as a single
    ``PartialDataWarning`` and returns an empty resource list — never an
    exception.

    Algorithm (per task spec)
    -------------------------
    1. ``config.get_discovered_resource_counts`` (paginated) — enumerate
       every CFN-style type Config knows about in the region. The
       ``list_discovered_resources`` API requires a ``resourceType``
       parameter, so this enumeration step is necessary to drive the
       per-type iteration.
    2. For each discovered type, ``config.list_discovered_resources``
       (paginated, ``resourceType=<t>``) — emit one ``ResourceEntry`` per
       returned identifier using the AWS-supplied ``resourceType`` as the
       ``ResourceEntry.resource_type``.

    Per-type calls are independently defensive: an ``AccessDenied`` /
    ``OptInRequired`` / ``EndpointConnectionError`` on a single type emits
    one warning and the loop continues with the next type. Items whose
    upstream ``resourceType`` does not match
    :data:`~src.outputs.schemas.inventory_schema.RESOURCE_TYPE_PATTERN`
    (e.g., AWS Config sometimes carries non-CFN style identifiers like
    ``AWS::Elasticsearch::Domain``) are silently dropped, since this
    collector exists for cross-validation rather than as the primary
    inventory source — Modules 2 / 3 / 4 read from the per-service
    collectors (ec2, rds, lambda, …) for those types.
    """

    service_name: str = "config"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect Config-discovered resources in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm" any unexpected top-level error is converted
        into a single ``PartialDataWarning`` so the surrounding scan never
        aborts. ``AccessDenied`` / ``OptInRequired`` (Config disabled) at
        the type-enumeration step is converted to a single warning by the
        shared :func:`_collect_paginated` helper.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="config",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("config", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: enumerate every resourceType Config knows about. Each
        # page item has shape {resourceType: str, count: int}; we only
        # need the type strings to drive step 2.
        discovered_types: list[str] = []

        def _capture_type(raw: dict[str, Any]) -> ResourceEntry | None:
            rt = raw.get("resourceType")
            if isinstance(rt, str) and rt != "":
                discovered_types.append(rt)
            return None

        _, type_warnings = _collect_paginated(
            client=client,
            operation="get_discovered_resource_counts",
            items_path=("resourceCounts",),
            service="config",
            region=region,
            normalize=_capture_type,
        )
        warnings.extend(type_warnings)

        if not discovered_types:
            # Either Config is disabled (AccessDenied/OptIn → warning was
            # already appended above) or it is enabled but has discovered
            # nothing in this region. Either way there is nothing to list.
            return (resources, warnings)

        # Step 2: paginate list_discovered_resources per type. Each call is
        # independently defensive via _collect_paginated; one type failing
        # never blocks the rest.
        for rt in discovered_types:
            # Skip types that don't satisfy the CFN-style regex up front so
            # we don't spend an API call on types whose items would all be
            # dropped during normalization.
            if _RESOURCE_TYPE_RE.match(rt) is None:
                continue

            type_resources, list_warnings = _collect_paginated(
                client=client,
                operation="list_discovered_resources",
                items_path=("resourceIdentifiers",),
                service="config",
                region=region,
                normalize=lambda raw, _rt=rt: _config_normalize(  # type: ignore[misc]
                    raw, region, _rt
                ),
                paginate_kwargs={"resourceType": rt},
            )
            resources.extend(type_resources)
            warnings.extend(list_warnings)

        return (resources, warnings)


def _config_normalize(
    raw: dict[str, Any], region: str, requested_type: str
) -> ResourceEntry | None:
    """Normalize a single Config ``ResourceIdentifier`` page item.

    Uses the AWS-supplied ``raw["resourceType"]`` as the resource type
    (which should equal ``requested_type`` since that is the parameter we
    paginated with, but we honour whatever AWS returns to stay faithful to
    the task spec). Items whose ``resourceType`` does not match the
    CFN-style :data:`~_RESOURCE_TYPE_RE` are silently skipped — this
    collector is best-effort cross-validation, not authoritative inventory.

    The Config API uses lower-cased field names (``resourceId``,
    ``resourceType``) which is why we cannot reuse the standard
    ``id_field="ResourceId"`` shape; instead we delegate to
    :func:`_normalize_to_resource_entry` with ``id_field="resourceId"``.
    """
    rt = raw.get("resourceType")
    if not isinstance(rt, str) or rt == "":
        return None
    if _RESOURCE_TYPE_RE.match(rt) is None:
        return None
    entry = _normalize_to_resource_entry(rt, raw, region, "resourceId")
    entry.properties["_source"] = "core"
    return entry


class ResourceExplorerCollector:
    """Regional aggregator collector via Resource Explorer (best-effort).

    Resource Explorer requires a customer-created index per region; if the
    index does not exist, the ``Search`` API returns
    ``ValidationException``. Per Requirement 3.6 and Property 4 (defensive
    scan completion), this collector treats a missing index as a single
    ``PartialDataWarning`` and returns an empty resource list — never an
    exception.

    Per the task spec, the collector issues a single non-paginated
    ``Search(QueryString="*", MaxResults=1000)`` call. Each result has
    ``Arn``, ``ResourceType`` (CFN-style), and ``Region``. Items whose
    ``ResourceType`` does not match the CFN-style regex are silently
    dropped (mirrors :class:`ConfigCollector`'s cross-validation stance).

    Note on boto3 service name
    --------------------------
    boto3's hyphenated form ``"resource-explorer-2"`` is the canonical
    service identifier and is what :class:`SessionManager.client` expects.
    """

    service_name: str = "resource-explorer-2"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect resources via Resource Explorer search in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm":

        * ``ValidationException`` (no index in this region) → one warning,
          empty result.
        * Other defensive ``ClientError`` codes (``AccessDenied`` /
          ``UnauthorizedOperation`` / ``OptInRequired``) → one warning,
          empty result.
        * ``EndpointConnectionError`` and any unexpected exception → one
          warning, empty result.
        """
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        try:
            client = self._session.client("resource-explorer-2", region=region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="resource-explorer-2",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

        # Single non-paginated Search call per task spec. ``MaxResults`` of
        # 1000 is the API's documented per-call cap; a fuller scan would
        # paginate via ``NextToken``, but cross-validation against the
        # per-service collectors does not need exhaustive coverage.
        try:
            response = client.search(QueryString="*", MaxResults=1000)
        except ClientError as exc:
            code = _extract_client_error_code(exc)
            if code == "ValidationException":
                # No Resource Explorer index in this region — expected.
                warnings.append(
                    PartialDataWarning(
                        service="resource-explorer-2",
                        region=region,
                        error_code=code,
                        message=(
                            "resource-explorer-2.search skipped: no index "
                            "configured in this region"
                        ),
                    )
                )
                return (resources, warnings)
            if code in _DEFENSIVE_CLIENT_ERROR_CODES:
                warnings.append(
                    PartialDataWarning(
                        service="resource-explorer-2",
                        region=region,
                        error_code=code,
                        message=(
                            f"resource-explorer-2.search skipped due to {code}"
                        ),
                    )
                )
                return (resources, warnings)
            warnings.append(
                PartialDataWarning(
                    service="resource-explorer-2",
                    region=region,
                    error_code=code or "ClientError",
                    message=f"resource-explorer-2.search failed: {exc}",
                )
            )
            return (resources, warnings)
        except EndpointConnectionError as exc:
            warnings.append(
                PartialDataWarning(
                    service="resource-explorer-2",
                    region=region,
                    error_code="EndpointConnectionError",
                    message=f"resource-explorer-2.search unreachable: {exc}",
                )
            )
            return (resources, warnings)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            warnings.append(
                PartialDataWarning(
                    service="resource-explorer-2",
                    region=region,
                    error_code="UnexpectedError",
                    message=(
                        f"resource-explorer-2.search unexpected failure "
                        f"({exc.__class__.__name__}): {exc}"
                    ),
                )
            )
            return (resources, warnings)

        if not isinstance(response, dict):
            return (resources, warnings)
        raw_results = response.get("Resources")
        if not isinstance(raw_results, list):
            return (resources, warnings)

        for raw in raw_results:
            if not isinstance(raw, dict):
                warnings.append(
                    PartialDataWarning(
                        service="resource-explorer-2",
                        region=region,
                        error_code="NormalizationError",
                        message=(
                            "resource-explorer-2.search produced non-dict "
                            f"item: {type(raw).__name__}"
                        ),
                    )
                )
                continue

            rt = raw.get("ResourceType")
            arn = raw.get("Arn")
            # Skip items missing required fields or with non-CFN types
            # silently — this collector is best-effort cross-validation.
            if not isinstance(rt, str) or rt == "":
                continue
            if _RESOURCE_TYPE_RE.match(rt) is None:
                continue
            if not isinstance(arn, str) or arn == "":
                continue

            try:
                # Resource Explorer's items use ``Arn`` as the canonical
                # identifier; promote it to both ``resource_id`` (since we
                # have nothing better) and ``arn``.
                entry = _normalize_to_resource_entry(
                    rt, raw, region, "Arn", arn_field="Arn"
                )
            except Exception as exc:  # noqa: BLE001 — defensive collector
                warnings.append(
                    PartialDataWarning(
                        service="resource-explorer-2",
                        region=region,
                        resource_id=arn,
                        error_code="NormalizationError",
                        message=str(exc) or exc.__class__.__name__,
                    )
                )
                continue
            entry.properties["_source"] = "core"
            resources.append(entry)

        return (resources, warnings)


# ---------------------------------------------------------------------------
# IAM collector (task 7.1)
# (design.md §"Component 3" — Collector Catalog;
#  Requirements 3.2, 3.6, 3.8)
# ---------------------------------------------------------------------------


class IamCollector:
    """Global collector for ``AWS::IAM::Role`` and ``AWS::IAM::Policy``.

    Walks IAM in two top-level steps:

    1. ``iam.list_roles`` (paginated) → flat list of role payloads. Each
       role is then enriched with four per-role calls:

       * ``iam.get_role`` — returns ``AssumeRolePolicyDocument`` as a dict
         (``list_roles`` returns it URL-encoded), plus role tags and
         metadata. Calling ``get_role`` is the simplest way to obtain the
         decoded trust policy without ``urllib.parse.unquote`` /
         ``json.loads`` plumbing.
       * ``iam.list_attached_role_policies`` — managed-policy ARNs.
       * ``iam.list_role_policies`` — inline-policy names.
       * ``iam.get_role_last_used`` — ``RoleLastUsed.LastUsedDate`` and
         ``Region`` for the security scorecard.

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
                        resource_id=role_name
                        if isinstance(role_name, str)
                        else None,
                        error_code="NormalizationError",
                        message=(
                            "iam.list_roles item missing RoleName or Arn"
                        ),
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
                    candidate_doc = role_block.get(
                        "AssumeRolePolicyDocument"
                    )
                    if isinstance(candidate_doc, dict):
                        trust_policy = candidate_doc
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

            # 2d. get_role_last_used → LastUsedDate + Region.
            last_used_response = _iam_safe_call(
                client=client,
                operation="get_role_last_used",
                kwargs={"RoleName": role_name},
                resource_id=role_name,
                warnings=warnings,
            )
            if isinstance(last_used_response, dict):
                last_used_block = last_used_response.get("RoleLastUsed")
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


def _iam_capture_attached_policy(
    raw: dict[str, Any], collected: list[str]
) -> ResourceEntry | None:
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

    The four per-role enrichment calls (``get_role``, ``get_role_last_used``,
    plus any future addition) are all single-shot ``Describe`` / ``Get``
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
                message=(
                    f"iam.{operation} unexpected failure "
                    f"({exc.__class__.__name__}): {exc}"
                ),
            )
        )
        return None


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
                        f"s3.list_buckets unexpected failure "
                        f"({exc.__class__.__name__}): {exc}"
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
                            "s3.list_buckets produced non-dict item: "
                            f"{type(raw_bucket).__name__}"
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
                location_response = s3_global.get_bucket_location(
                    Bucket=bucket_name
                )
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
                        message=(
                            f"s3.get_bucket_location unreachable: {exc}"
                        ),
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
                normalized_region = (
                    "eu-west-1" if raw_constraint == "EU" else raw_constraint
                )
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
                    regional_client = self._session.client(
                        "s3", region=normalized_region
                    )
                except Exception as exc:  # noqa: BLE001 — defensive
                    warnings.append(
                        PartialDataWarning(
                            service="s3",
                            region=normalized_region,
                            resource_id=bucket_name,
                            error_code="ClientConstructionError",
                            message=(
                                f"failed to build s3 client for "
                                f"{normalized_region}: {exc}"
                            ),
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
                                message=(
                                    f"s3.get_bucket_policy returned "
                                    f"unparseable JSON: {exc}"
                                ),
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
                        message=(
                            f"Failed to build AWS::S3::Bucket "
                            f"ResourceEntry: {exc}"
                        ),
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
                message=(
                    f"s3.{operation} unexpected failure "
                    f"({exc.__class__.__name__}): {exc}"
                ),
            )
        )
        return None


# ---------------------------------------------------------------------------
# CostExplorerCollector — global Cost Explorer roll-up (task 7.3)
# (design.md §"Component 3" Cost Explorer row; Requirements 3.3, 3.4, 12.3)
# ---------------------------------------------------------------------------


def _first_of_month(d: date) -> date:
    """Return ``d`` rounded down to the first day of its calendar month."""
    return d.replace(day=1)


def _first_of_next_month(d: date) -> date:
    """Return the first day of the calendar month after ``d``.

    Used to compute the *exclusive* ``End`` boundary of the Cost Explorer
    ``TimePeriod`` so that the current (in-progress) month is included in
    the response.
    """
    if d.month == 12:
        return date(d.year + 1, 1, 1)
    return date(d.year, d.month + 1, 1)


def _months_back(d: date, months: int) -> date:
    """Return the first day of the calendar month ``months`` months before ``d``.

    Pure stdlib calendar arithmetic — no ``dateutil`` dependency. Subtracts
    whole calendar months (NOT 30-day windows) so that the resulting
    Cost Explorer ``TimePeriod`` aligns to month boundaries regardless of
    today's day-of-month.

    Examples (with ``today = 2025-03-15``)::

        _months_back(today, 0) == date(2025, 3, 1)
        _months_back(today, 3) == date(2024, 12, 1)
        _months_back(today, 12) == date(2024, 3, 1)
    """
    if months < 0:
        raise ValueError("months must be non-negative")
    base = _first_of_month(d)
    # Compute zero-based month index then walk back ``months`` months.
    total_months = base.year * 12 + (base.month - 1) - months
    year, month0 = divmod(total_months, 12)
    return date(year, month0 + 1, 1)


class CostExplorerCollector:
    """Global collector for the acquired account's Cost Explorer roll-up.

    Cost Explorer is a global service anchored at us-east-1 in the AWS
    partition. Per Requirements 3.3, 3.4, and 12.3, this collector issues
    **exactly one** ``ce.get_cost_and_usage`` call with:

    * ``Granularity = "MONTHLY"``
    * ``TimePeriod`` = first day of the month ``lookback_months`` calendar
      months before the current month, through the first day of the current
      month (Cost Explorer's ``End`` date is exclusive)
    * ``Metrics = ["UnblendedCost"]``
    * ``GroupBy = [{"Type": "DIMENSION", "Key": "SERVICE"}]``

    The single-call constraint exists because Cost Explorer charges $0.01
    per paginated request (see ``design.md`` §"Performance Considerations")
    and because Module 1's MVP scope only needs one snapshot of the
    monthly-by-service breakdown.

    Output shape
    ------------
    Unlike the standard collectors, this class does **not** return
    ``(list[ResourceEntry], list[PartialDataWarning])``. Cost Explorer
    output is not a per-resource artifact — it is a typed
    :class:`CostSummary` aggregate that lives at
    ``EnvironmentInventory.cost_summary``. The scanner consumes the result
    of :meth:`collect` accordingly.

    Defensive contract
    ------------------
    Per ``design.md`` §"Function 4" / Property 4 (defensive scan
    completion), this collector never raises out of :meth:`collect`. Any
    construction-, network-, or normalization-level failure converts to a
    single :class:`PartialDataWarning` and the function returns
    ``(None, [warning])``. The scanner leaves
    ``EnvironmentInventory.cost_summary = None`` in that case — which is
    indistinguishable from the ``include_cost_data=False`` path. That is
    intentional: a downstream consumer must check ``cost_summary is not
    None`` either way.

    Scanner-side contract (Requirement 3.4)
    ---------------------------------------
    When ``DiscoveryRequest.include_cost_data`` is ``False``, the scanner
    SHALL NOT instantiate or invoke this collector. The scanner — not this
    class — is responsible for that check; this class assumes it was only
    constructed because cost data was requested.
    """

    service_name: str = "ce"

    def __init__(
        self,
        session: SessionManager,
        lookback_months: int = 3,
    ) -> None:
        self._session = session
        self._lookback_months = lookback_months

    def collect(
        self,
    ) -> tuple[CostSummary | None, list[PartialDataWarning]]:
        """Fetch the monthly-by-service cost roll-up for the lookback window.

        Returns
        -------
        tuple[CostSummary | None, list[PartialDataWarning]]
            On success: a populated :class:`CostSummary` and an empty
            warning list (or one warning per malformed result row).
            On any failure (client construction, AWS error, parse error):
            ``(None, [warning])`` — exactly one warning describing the
            failure. The function is total: it never raises.
        """
        warnings: list[PartialDataWarning] = []

        try:
            return self._collect_inner(warnings)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            warnings.append(
                PartialDataWarning(
                    service="ce",
                    region="global",
                    error_code="UnexpectedError",
                    message=(
                        f"ce.get_cost_and_usage unexpected failure "
                        f"({exc.__class__.__name__}): {exc}"
                    ),
                )
            )
            return (None, warnings)

    def _collect_inner(
        self, warnings: list[PartialDataWarning]
    ) -> tuple[CostSummary | None, list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        # ------------------------------------------------------------------
        # 1. Build the time window. Cost Explorer's ``End`` is exclusive,
        #    so to cover the last N *complete* calendar months plus the
        #    current month-to-date we set:
        #        Start = first day of (today - lookback_months) months ago
        #        End   = first day of the *next* month (so the current
        #                month is fully included)
        #    For the MVP we follow the design's "TimePeriod covering the
        #    last cost_lookback_months calendar months" wording, which we
        #    interpret as: include the current month plus the prior
        #    (lookback_months - 1) full months. End = first of next month
        #    so today's data is included.
        # ------------------------------------------------------------------
        today = date.today()
        # Start = first of (lookback_months - 1) full months before this month.
        # Example: lookback_months=3 on 2025-03-15 → Start=2025-01-01,
        # End=2025-04-01, covering Jan/Feb/Mar 2025.
        start_date = _months_back(today, self._lookback_months - 1)
        # End is the first day of the month *after* today's month so the
        # current month-to-date is included (Cost Explorer treats ``End``
        # as exclusive).
        end_date = _first_of_next_month(today)
        start_str = start_date.isoformat()
        end_str = end_date.isoformat()

        # ------------------------------------------------------------------
        # 2. Build a Cost Explorer client. Cost Explorer is global but the
        #    SDK requires a region; us-east-1 is the canonical anchor in
        #    the AWS partition.
        # ------------------------------------------------------------------
        try:
            ce_client = self._session.client("ce", region="us-east-1")
        except Exception as exc:  # noqa: BLE001 — defensive contract
            warnings.append(
                PartialDataWarning(
                    service="ce",
                    region="global",
                    error_code="ClientConstructionError",
                    message=f"failed to build ce client: {exc}",
                )
            )
            return (None, warnings)

        # ------------------------------------------------------------------
        # 3. Single get_cost_and_usage call — enforced by Requirement 12.3.
        # ------------------------------------------------------------------
        try:
            response = ce_client.get_cost_and_usage(
                TimePeriod={"Start": start_str, "End": end_str},
                Granularity="MONTHLY",
                Metrics=["UnblendedCost"],
                GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
            )
        except ClientError as exc:
            code = _extract_client_error_code(exc)
            warnings.append(
                PartialDataWarning(
                    service="ce",
                    region="global",
                    error_code=code or "ClientError",
                    message=f"ce.get_cost_and_usage failed: {exc}",
                )
            )
            return (None, warnings)
        except EndpointConnectionError as exc:
            warnings.append(
                PartialDataWarning(
                    service="ce",
                    region="global",
                    error_code="EndpointConnectionError",
                    message=f"ce.get_cost_and_usage unreachable: {exc}",
                )
            )
            return (None, warnings)

        # ------------------------------------------------------------------
        # 4. Normalize ResultsByTime → list[MonthlyCostEntry]. A single
        #    malformed row produces one warning and is skipped — the
        #    overall summary is still returned.
        # ------------------------------------------------------------------
        if not isinstance(response, dict):
            warnings.append(
                PartialDataWarning(
                    service="ce",
                    region="global",
                    error_code="NormalizationError",
                    message=(
                        "ce.get_cost_and_usage returned non-dict response: "
                        f"{type(response).__name__}"
                    ),
                )
            )
            return (None, warnings)

        results = response.get("ResultsByTime")
        if not isinstance(results, list):
            # Empty or absent ResultsByTime is a valid "zero spend"
            # response from Cost Explorer (e.g., a brand-new account).
            # Build an empty summary rather than treating it as a failure.
            return (
                CostSummary(
                    lookback_months=self._lookback_months,
                    granularity="MONTHLY",
                    entries=[],
                    total_usd=0.0,
                ),
                warnings,
            )

        entries: list[MonthlyCostEntry] = []
        total = 0.0
        for result in results:
            if not isinstance(result, dict):
                warnings.append(
                    PartialDataWarning(
                        service="ce",
                        region="global",
                        error_code="NormalizationError",
                        message=(
                            "ce.get_cost_and_usage ResultsByTime row is "
                            f"non-dict: {type(result).__name__}"
                        ),
                    )
                )
                continue
            time_period = result.get("TimePeriod")
            if not isinstance(time_period, dict):
                warnings.append(
                    PartialDataWarning(
                        service="ce",
                        region="global",
                        error_code="NormalizationError",
                        message="ce.get_cost_and_usage row missing TimePeriod",
                    )
                )
                continue
            row_start = time_period.get("Start")
            if not isinstance(row_start, str) or len(row_start) < 7:
                warnings.append(
                    PartialDataWarning(
                        service="ce",
                        region="global",
                        error_code="NormalizationError",
                        message=(
                            "ce.get_cost_and_usage row TimePeriod.Start is "
                            f"malformed: {row_start!r}"
                        ),
                    )
                )
                continue
            # Cost Explorer returns Start as ``YYYY-MM-DD``; the schema
            # expects ``YYYY-MM``.
            month = row_start[:7]

            groups = result.get("Groups")
            if not isinstance(groups, list):
                # No groups for this month is valid (zero spend); skip.
                continue

            for group in groups:
                if not isinstance(group, dict):
                    warnings.append(
                        PartialDataWarning(
                            service="ce",
                            region="global",
                            error_code="NormalizationError",
                            message=(
                                "ce.get_cost_and_usage group is non-dict: "
                                f"{type(group).__name__}"
                            ),
                        )
                    )
                    continue
                keys = group.get("Keys")
                service_name = (
                    keys[0]
                    if isinstance(keys, list) and keys and isinstance(keys[0], str)
                    else None
                )
                if not service_name:
                    warnings.append(
                        PartialDataWarning(
                            service="ce",
                            region="global",
                            error_code="NormalizationError",
                            message=(
                                "ce.get_cost_and_usage group missing service "
                                "key"
                            ),
                        )
                    )
                    continue

                metrics = group.get("Metrics")
                if not isinstance(metrics, dict):
                    warnings.append(
                        PartialDataWarning(
                            service="ce",
                            region="global",
                            error_code="NormalizationError",
                            message=(
                                "ce.get_cost_and_usage group missing "
                                "Metrics"
                            ),
                        )
                    )
                    continue
                unblended = metrics.get("UnblendedCost")
                if not isinstance(unblended, dict):
                    warnings.append(
                        PartialDataWarning(
                            service="ce",
                            region="global",
                            resource_id=service_name,
                            error_code="NormalizationError",
                            message=(
                                "ce.get_cost_and_usage group missing "
                                "UnblendedCost"
                            ),
                        )
                    )
                    continue
                amount_raw = unblended.get("Amount")
                unit = unblended.get("Unit")
                try:
                    amount = float(amount_raw)  # type: ignore[arg-type]
                except (TypeError, ValueError):
                    warnings.append(
                        PartialDataWarning(
                            service="ce",
                            region="global",
                            resource_id=service_name,
                            error_code="NormalizationError",
                            message=(
                                "ce.get_cost_and_usage UnblendedCost.Amount "
                                f"is not numeric: {amount_raw!r}"
                            ),
                        )
                    )
                    continue

                try:
                    entry = MonthlyCostEntry(
                        month=month,
                        service=service_name,
                        amount_usd=amount,
                        unit=unit if isinstance(unit, str) and unit else "USD",
                    )
                except Exception as exc:  # noqa: BLE001 — defensive
                    warnings.append(
                        PartialDataWarning(
                            service="ce",
                            region="global",
                            resource_id=service_name,
                            error_code="NormalizationError",
                            message=(
                                "ce.get_cost_and_usage failed to build "
                                f"MonthlyCostEntry: {exc}"
                            ),
                        )
                    )
                    continue
                entries.append(entry)
                total += amount

        try:
            summary = CostSummary(
                lookback_months=self._lookback_months,
                granularity="MONTHLY",
                entries=entries,
                total_usd=total,
            )
        except Exception as exc:  # noqa: BLE001 — defensive
            warnings.append(
                PartialDataWarning(
                    service="ce",
                    region="global",
                    error_code="NormalizationError",
                    message=f"failed to build CostSummary: {exc}",
                )
            )
            return (None, warnings)

        return (summary, warnings)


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
                        foreign = _extract_account_id_from_principal(
                            raw_principal
                        )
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
                        foreign = _extract_account_id_from_principal(
                            raw_principal
                        )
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


# ---------------------------------------------------------------------------
# DynamoDbCollector — extended regional collector (task 6.1)
# (design.md §"Function 1: DynamoDbCollector.collect";
#  Requirements 3.1, 3.2, 3.3, 3.4)
# ---------------------------------------------------------------------------


class DynamoDbCollector:
    """Regional collector for ``AWS::DynamoDB::Table`` resources.

    Walks DynamoDB in two steps per region:

    1. ``dynamodb.list_tables`` (paginated) → flat list of table name strings.
    2. For each table name, ``dynamodb.describe_table(TableName=...)`` → full
       payload, normalized into an ``AWS::DynamoDB::Table`` entry.

    Per-table ``describe_table`` failures (AccessDenied, throttle,
    ResourceNotFoundException for race conditions) emit a single
    ``PartialDataWarning`` and leave the rest of the region's tables intact
    (Property 4: defensive scan completion, Property 15: extended collector
    defensive completion).

    Properties captured: ``table_name``, ``table_status``, ``billing_mode``,
    ``key_schema``, ``gsi_names``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 3.4, Property 11: source tagging invariant).
    """

    service_name: str = "dynamodb"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every DynamoDB table in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region``. The function never raises — any unexpected top-level
        error is converted into a single ``PartialDataWarning``.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="dynamodb",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("dynamodb", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: paginate list_tables → list of table names (bare strings
        # under the ``TableNames`` key).
        table_names: list[str] = []
        _, list_warnings = _paginate_string_items(
            client=client,
            operation="list_tables",
            page_key="TableNames",
            service="dynamodb",
            region=region,
            collected=table_names,
        )
        warnings.extend(list_warnings)

        if not table_names:
            return (resources, warnings)

        # Step 2: per-table describe_table.
        for table_name in table_names:
            try:
                response = client.describe_table(TableName=table_name)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="dynamodb",
                        region=region,
                        resource_id=table_name,
                        error_code=code or "ClientError",
                        message=f"dynamodb.describe_table failed for {table_name}: {exc}",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="dynamodb",
                        region=region,
                        resource_id=table_name,
                        error_code="UnexpectedError",
                        message=(
                            f"dynamodb.describe_table unexpected failure for "
                            f"{table_name} ({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                continue

            if not isinstance(response, dict):
                continue
            raw_table = response.get("Table")
            if not isinstance(raw_table, dict):
                warnings.append(
                    PartialDataWarning(
                        service="dynamodb",
                        region=region,
                        resource_id=table_name,
                        error_code="NormalizationError",
                        message=(
                            "dynamodb.describe_table returned no 'Table' "
                            "payload"
                        ),
                    )
                )
                continue

            # Extract the specific properties required by Requirement 3.2.
            table_status = raw_table.get("TableStatus", "UNKNOWN")
            billing_summary = raw_table.get("BillingModeSummary", {})
            billing_mode = billing_summary.get(
                "BillingMode",
                "PROVISIONED",  # DynamoDB defaults to provisioned if summary absent
            )
            key_schema = raw_table.get("KeySchema", [])
            gsi_list = raw_table.get("GlobalSecondaryIndexes", [])
            gsi_names = [
                gsi.get("IndexName", "")
                for gsi in gsi_list
                if isinstance(gsi, dict)
            ]

            # Build ResourceEntry directly (the raw dict shape doesn't map
            # cleanly to _normalize_to_resource_entry's id_field pattern).
            table_arn = raw_table.get("TableArn")
            entry = ResourceEntry(
                resource_type="AWS::DynamoDB::Table",
                resource_id=table_name,
                arn=table_arn if isinstance(table_arn, str) else None,
                region=region,
                tags={},  # Tags not returned by describe_table (requires list_tags_of_resource)
                properties={
                    "table_name": table_name,
                    "table_status": table_status,
                    "billing_mode": billing_mode,
                    "key_schema": key_schema,
                    "gsi_names": gsi_names,
                    "_source": "extended",
                },
            )
            resources.append(entry)

        return (resources, warnings)


# ---------------------------------------------------------------------------
# ElastiCacheCollector — extended regional collector (task 6.2)
# (design.md §"Per-Collector API Call Table";
#  Requirements 4.1, 4.2, 4.3, 4.4, 4.5)
# ---------------------------------------------------------------------------


class ElastiCacheCollector:
    """Regional collector for ElastiCache clusters and replication groups.

    Issues two paginated calls per region:

    1. ``elasticache.describe_cache_clusters`` → ``AWS::ElastiCache::CacheCluster``
       entries with properties: cluster_id, engine, engine_version, node_type,
       num_nodes.
    2. ``elasticache.describe_replication_groups`` →
       ``AWS::ElastiCache::ReplicationGroup`` entries with properties:
       replication_group_id, description, member_clusters.

    Both calls use :func:`_collect_paginated` so that AccessDenied /
    throttle / endpoint errors are handled defensively (Property 4,
    Property 15). The collector never raises out of ``collect``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 4.5, Property 11: source tagging invariant).
    """

    service_name: str = "elasticache"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect all ElastiCache clusters and replication groups in *region*.

        Postconditions:
            - Every ``ResourceEntry.region`` equals *region*.
            - Cache cluster entries have ``resource_type="AWS::ElastiCache::CacheCluster"``
              with properties: cluster_id, engine, engine_version, node_type, num_nodes.
            - Replication group entries have ``resource_type="AWS::ElastiCache::ReplicationGroup"``
              with properties: replication_group_id, description, member_clusters.
            - All entries have ``properties["_source"] = "extended"``.
            - Never raises (Property 4 / Requirement 4.4).
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="elasticache",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("elasticache", region=region)

        # --- Cache clusters ------------------------------------------------
        def _cluster_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
            cluster_id = raw.get("CacheClusterId", "")
            if not cluster_id:
                return None
            return ResourceEntry(
                resource_type="AWS::ElastiCache::CacheCluster",
                resource_id=cluster_id,
                arn=raw.get("ARN"),
                region=region,
                tags={},
                properties={
                    "cluster_id": cluster_id,
                    "engine": raw.get("Engine", ""),
                    "engine_version": raw.get("EngineVersion", ""),
                    "node_type": raw.get("CacheNodeType", ""),
                    "num_nodes": raw.get("NumCacheNodes", 0),
                    "_source": "extended",
                },
            )

        cluster_resources, cluster_warnings = _collect_paginated(
            client=client,
            operation="describe_cache_clusters",
            items_path=("CacheClusters",),
            service="elasticache",
            region=region,
            normalize=_cluster_normalize,
        )

        # --- Replication groups --------------------------------------------
        def _replication_group_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
            rg_id = raw.get("ReplicationGroupId", "")
            if not rg_id:
                return None
            return ResourceEntry(
                resource_type="AWS::ElastiCache::ReplicationGroup",
                resource_id=rg_id,
                arn=raw.get("ARN"),
                region=region,
                tags={},
                properties={
                    "replication_group_id": rg_id,
                    "description": raw.get("Description", ""),
                    "member_clusters": raw.get("MemberClusters", []),
                    "_source": "extended",
                },
            )

        rg_resources, rg_warnings = _collect_paginated(
            client=client,
            operation="describe_replication_groups",
            items_path=("ReplicationGroups",),
            service="elasticache",
            region=region,
            normalize=_replication_group_normalize,
        )

        return (
            cluster_resources + rg_resources,
            cluster_warnings + rg_warnings,
        )


# ---------------------------------------------------------------------------
# EfsCollector — extended regional collector (task 7.3)
# (design.md §"Per-Collector API Call Table";
#  Requirements 9.1, 9.2, 9.3, 9.4)
# ---------------------------------------------------------------------------


class EfsCollector:
    """Regional collector for ``AWS::EFS::FileSystem`` resources.

    Issues a single paginated ``efs.describe_file_systems`` call per region
    and normalizes each file system into a ``ResourceEntry``.

    Properties captured: ``file_system_id``, ``name`` (from the EFS-native
    Name field, not the Tags list), ``lifecycle_state``, ``performance_mode``,
    ``throughput_mode``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 9.4, Property 11: source tagging invariant).

    Per Property 4 / Property 15 (defensive scan completion), this class
    never raises out of ``collect``.
    """

    service_name: str = "efs"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every EFS file system in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per the defensive collector contract,
        any unexpected top-level error is converted into a single
        ``PartialDataWarning`` so the surrounding scan never aborts.
        """
        try:
            client = self._session.client("efs", region=region)

            def _efs_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                fs_id = raw.get("FileSystemId", "")
                if not isinstance(fs_id, str) or fs_id == "":
                    return None

                fs_arn = raw.get("FileSystemArn")
                name = raw.get("Name", "")
                lifecycle_state = raw.get("LifeCycleState", "")
                performance_mode = raw.get("PerformanceMode", "")
                throughput_mode = raw.get("ThroughputMode", "")

                return ResourceEntry(
                    resource_type="AWS::EFS::FileSystem",
                    resource_id=fs_id,
                    arn=fs_arn if isinstance(fs_arn, str) else None,
                    region=region,
                    tags={},
                    properties={
                        "file_system_id": fs_id,
                        "name": name if isinstance(name, str) else "",
                        "lifecycle_state": lifecycle_state,
                        "performance_mode": performance_mode,
                        "throughput_mode": throughput_mode,
                        "_source": "extended",
                    },
                )

            return _collect_paginated(
                client=client,
                operation="describe_file_systems",
                items_path=("FileSystems",),
                service="efs",
                region=region,
                normalize=_efs_normalize,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="efs",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


# ---------------------------------------------------------------------------
# Extended regional collectors — ELBv2 (task 7.1)
# (design.md §"Component 5: Source Tagging"; Requirements 7.1-7.4)
# ---------------------------------------------------------------------------


class ElbCollector:
    """Regional collector for ``AWS::ElasticLoadBalancingV2::LoadBalancer``.

    Issues a paginated ``elbv2.describe_load_balancers`` call per region.
    Collects Application Load Balancers and Network Load Balancers with
    their key properties for disposition planning.

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 4 (defensive scan completion), every per-call / per-item
    failure is converted into a single ``PartialDataWarning``; this class
    never raises out of ``collect``.
    """

    service_name: str = "elbv2"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every ELBv2 load balancer in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Every emitted entry has
        ``properties["_source"] == "extended"``. Per ``design.md``
        §"Defensive Collector Algorithm" any unexpected top-level error is
        converted into a single ``PartialDataWarning`` so the surrounding
        scan never aborts.
        """
        try:
            client = self._session.client("elbv2", region=region)

            def _elb_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                entry = _normalize_to_resource_entry(
                    "AWS::ElasticLoadBalancingV2::LoadBalancer",
                    raw,
                    region,
                    "LoadBalancerArn",
                    arn_field="LoadBalancerArn",
                )
                # Populate the expected properties from the raw response.
                entry.properties["name"] = raw.get("LoadBalancerName", "")
                entry.properties["arn"] = raw.get("LoadBalancerArn", "")
                entry.properties["type"] = raw.get("Type", "unknown")
                entry.properties["scheme"] = raw.get("Scheme", "unknown")
                entry.properties["vpc_id"] = raw.get("VpcId", "")
                entry.properties["state"] = raw.get("State", {}).get(
                    "Code", "unknown"
                )
                entry.properties["dns_name"] = raw.get("DNSName", "")
                entry.properties["_source"] = "extended"
                return entry

            resources, warnings = _collect_paginated(
                client=client,
                operation="describe_load_balancers",
                items_path=("LoadBalancers",),
                service="elbv2",
                region=region,
                normalize=_elb_normalize,
            )

            return (resources, warnings)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="elbv2",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


# ---------------------------------------------------------------------------
# EbsCollector — extended regional collector (task 7.2)
# (design.md §"Per-Collector API Call Table";
#  Requirements 8.1, 8.2, 8.3, 8.4)
# ---------------------------------------------------------------------------


class EbsCollector:
    """Regional collector for standalone ``AWS::EC2::Volume`` resources.

    Discovers EBS volumes that are in the ``available`` state — i.e., not
    attached to any EC2 instance. These standalone volumes are worth
    flagging during M&A integration because they represent cost without
    utility and may contain data that needs disposition planning.

    Uses the EC2 client's ``describe_volumes`` API with a filter of
    ``status=available`` and the ``_collect_paginated`` helper for
    defensive pagination (Property 4, Property 15).

    Properties captured: ``volume_id``, ``size_gib``, ``volume_type``,
    ``availability_zone``, ``state``, ``encrypted``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 8.4, Property 11: source tagging invariant).
    """

    service_name: str = "ebs"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every standalone (available) EBS volume in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region``. The function never raises — any unexpected top-level
        error is converted into a single ``PartialDataWarning``.
        """
        try:
            client = self._session.client("ec2", region=region)
            return _collect_paginated(
                client=client,
                operation="describe_volumes",
                items_path=("Volumes",),
                service="ebs",
                region=region,
                normalize=lambda raw: _ebs_volume_normalize(raw, region),
                paginate_kwargs={
                    "Filters": [
                        {"Name": "status", "Values": ["available"]},
                    ],
                },
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="ebs",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


def _ebs_volume_normalize(
    raw: dict[str, Any], region: str
) -> ResourceEntry | None:
    """Normalize one EBS volume dict into a ``ResourceEntry``.

    Extracts the specific properties required by Requirement 8.2:
    ``volume_id``, ``size_gib``, ``volume_type``, ``availability_zone``,
    ``state``, ``encrypted``.

    Returns ``None`` only if the volume dict is missing a ``VolumeId``
    (should not happen with real API responses, but defensive coding
    requires it).
    """
    volume_id = raw.get("VolumeId")
    if not isinstance(volume_id, str) or volume_id == "":
        return None

    # Flatten tags if present (EBS volumes can have Tags in describe_volumes).
    tags: dict[str, str] = {}
    raw_tags = raw.get("Tags")
    if isinstance(raw_tags, list):
        for tag_entry in raw_tags:
            if not isinstance(tag_entry, dict):
                continue
            key = tag_entry.get("Key")
            value = tag_entry.get("Value")
            if not isinstance(key, str) or key == "":
                continue
            tags[key] = value if isinstance(value, str) else str(value) if value is not None else ""

    entry = ResourceEntry(
        resource_type="AWS::EC2::Volume",
        resource_id=volume_id,
        arn=None,  # EBS volumes don't have an ARN in describe_volumes response
        region=region,
        tags=tags,
        properties={
            "volume_id": volume_id,
            "size_gib": raw.get("Size", 0),
            "volume_type": raw.get("VolumeType", "unknown"),
            "availability_zone": raw.get("AvailabilityZone", ""),
            "state": raw.get("State", "unknown"),
            "encrypted": raw.get("Encrypted", False),
            "_source": "extended",
        },
    )

    return entry


# ---------------------------------------------------------------------------
# OpenSearchCollector — extended regional collector (task 6.4)
# (design.md §"Per-Collector API Call Table";
#  Requirements 16.1, 16.2, 16.3, 16.4)
# ---------------------------------------------------------------------------


class OpenSearchCollector:
    """Regional collector for ``AWS::OpenSearchService::Domain`` resources.

    Walks OpenSearch in two steps per region:

    1. ``opensearch.list_domain_names`` — simple (non-paginated) call that
       returns all domain names in the region.
    2. ``opensearch.describe_domains(DomainNames=[...])`` — batch call that
       accepts up to 5 domain names per invocation, returning full domain
       status payloads.

    Batching respects the API limit of 5 domains per ``describe_domains``
    call. Each batch failure emits a single ``PartialDataWarning`` and the
    collector continues with the next batch (Property 4: defensive scan
    completion, Property 15: extended collector defensive completion).

    Properties captured: ``domain_name``, ``arn``, ``engine_version``,
    ``instance_type``, ``instance_count``, ``vpc_id``, ``domain_status``.

    VPC ID may be ``None`` for public (non-VPC) domains — handled
    defensively.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 16.4, Property 11: source tagging invariant).
    """

    service_name: str = "opensearch"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every OpenSearch domain in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region``. The function never raises — any unexpected top-level
        error is converted into a single ``PartialDataWarning``.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="opensearch",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("opensearch", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: list_domain_names — simple list (no pagination needed).
        try:
            list_response = client.list_domain_names()
        except (ClientError, EndpointConnectionError) as exc:
            code = (
                _extract_client_error_code(exc)
                if isinstance(exc, ClientError)
                else "EndpointConnectionError"
            )
            warnings.append(
                PartialDataWarning(
                    service="opensearch",
                    region=region,
                    error_code=code or "ClientError",
                    message=f"opensearch.list_domain_names failed: {exc}",
                )
            )
            return (resources, warnings)
        except Exception as exc:  # noqa: BLE001 — defensive contract
            warnings.append(
                PartialDataWarning(
                    service="opensearch",
                    region=region,
                    error_code="UnexpectedError",
                    message=(
                        f"opensearch.list_domain_names unexpected failure "
                        f"({exc.__class__.__name__}): {exc}"
                    ),
                )
            )
            return (resources, warnings)

        if not isinstance(list_response, dict):
            return (resources, warnings)

        domain_name_entries = list_response.get("DomainNames", [])
        if not isinstance(domain_name_entries, list):
            return (resources, warnings)

        # Extract bare domain name strings from the list of dicts.
        domain_names: list[str] = []
        for entry in domain_name_entries:
            if isinstance(entry, dict):
                name = entry.get("DomainName")
                if isinstance(name, str) and name:
                    domain_names.append(name)

        if not domain_names:
            return (resources, warnings)

        # Step 2: describe_domains — batched (up to 5 names per call).
        batch_size = 5
        for i in range(0, len(domain_names), batch_size):
            batch = domain_names[i : i + batch_size]
            try:
                desc_response = client.describe_domains(DomainNames=batch)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="opensearch",
                        region=region,
                        error_code=code or "ClientError",
                        message=(
                            f"opensearch.describe_domains failed for batch "
                            f"{batch}: {exc}"
                        ),
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="opensearch",
                        region=region,
                        error_code="UnexpectedError",
                        message=(
                            f"opensearch.describe_domains unexpected failure "
                            f"for batch {batch} ({exc.__class__.__name__}): "
                            f"{exc}"
                        ),
                    )
                )
                continue

            if not isinstance(desc_response, dict):
                continue

            domain_status_list = desc_response.get("DomainStatusList", [])
            if not isinstance(domain_status_list, list):
                continue

            for raw_domain in domain_status_list:
                if not isinstance(raw_domain, dict):
                    continue

                domain_name = raw_domain.get("DomainName", "")
                if not domain_name:
                    continue

                # Extract properties per Requirement 16.2.
                domain_arn = raw_domain.get("ARN")
                engine_version = raw_domain.get("EngineVersion", "")

                # Instance type and count live under ClusterConfig.
                cluster_config = raw_domain.get("ClusterConfig", {})
                if not isinstance(cluster_config, dict):
                    cluster_config = {}
                instance_type = cluster_config.get("InstanceType", "")
                instance_count = cluster_config.get("InstanceCount", 0)

                # VPC ID may be None for public domains.
                vpc_options = raw_domain.get("VPCOptions", {})
                if not isinstance(vpc_options, dict):
                    vpc_options = {}
                vpc_id = vpc_options.get("VPCId")  # None for public domains

                # Domain processing status.
                domain_status = "Processing" if raw_domain.get("Processing") else "Active"
                if raw_domain.get("Deleted"):
                    domain_status = "Deleted"

                entry = ResourceEntry(
                    resource_type="AWS::OpenSearchService::Domain",
                    resource_id=domain_name,
                    arn=domain_arn if isinstance(domain_arn, str) else None,
                    region=region,
                    tags={},
                    properties={
                        "domain_name": domain_name,
                        "arn": domain_arn if isinstance(domain_arn, str) else None,
                        "engine_version": engine_version,
                        "instance_type": instance_type,
                        "instance_count": instance_count,
                        "vpc_id": vpc_id,
                        "domain_status": domain_status,
                        "_source": "extended",
                    },
                )
                resources.append(entry)

        return (resources, warnings)


# ---------------------------------------------------------------------------
# RedshiftCollector — extended regional collector (task 6.3)
# (design.md §"Per-Collector API Call Table";
#  Requirements 15.1, 15.2, 15.3, 15.4)
# ---------------------------------------------------------------------------


class RedshiftCollector:
    """Regional collector for ``AWS::Redshift::Cluster`` resources.

    Issues a single paginated ``redshift.describe_clusters`` call per region
    and normalizes each cluster into a ``ResourceEntry`` with key Redshift
    properties (cluster identifier, node type, number of nodes, database
    name, status, VPC, encryption).

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 15 (extended collector defensive completion), every per-call /
    per-item failure is converted into a single ``PartialDataWarning``; this
    class never raises out of ``collect``.
    """

    service_name: str = "redshift"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every Redshift cluster in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` and ``properties["_source"] == "extended"``
        (Requirements 15.1–15.4).
        """
        try:
            client = self._session.client("redshift", region=region)

            def _redshift_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                cluster_id = raw.get("ClusterIdentifier", "")
                if not cluster_id:
                    return None

                # Extract VPC ID from VpcId or from the nested
                # ClusterSubnetGroupName context (Redshift returns VpcId
                # directly on the cluster dict).
                vpc_id = raw.get("VpcId", "")

                entry = ResourceEntry(
                    resource_type="AWS::Redshift::Cluster",
                    resource_id=cluster_id,
                    arn=None,
                    region=region,
                    tags={
                        t["Key"]: t.get("Value", "")
                        for t in raw.get("Tags", [])
                        if isinstance(t, dict) and isinstance(t.get("Key"), str)
                    },
                    properties={
                        "cluster_identifier": cluster_id,
                        "node_type": raw.get("NodeType", ""),
                        "number_of_nodes": raw.get("NumberOfNodes", 0),
                        "db_name": raw.get("DBName", ""),
                        "cluster_status": raw.get("ClusterStatus", ""),
                        "vpc_id": vpc_id,
                        "encrypted": raw.get("Encrypted", False),
                        "_source": "extended",
                    },
                )
                return entry

            return _collect_paginated(
                client=client,
                operation="describe_clusters",
                items_path=("Clusters",),
                service="redshift",
                region=region,
                normalize=_redshift_normalize,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="redshift",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


# ---------------------------------------------------------------------------
# Extended regional collectors — ECR (task 10.1)
# (design.md §"Component 5: Source Tagging"; Requirements 14.1-14.4)
# ---------------------------------------------------------------------------


class EcrCollector:
    """Regional collector for ``AWS::ECR::Repository`` resources.

    Issues a single paginated ``ecr.describe_repositories`` call per region
    and normalizes each repository into a ``ResourceEntry`` with key ECR
    properties (repository name, URI, image tag mutability, creation date).

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 15 (extended collector defensive completion), every per-call /
    per-item failure is converted into a single ``PartialDataWarning``; this
    class never raises out of ``collect``.
    """

    service_name: str = "ecr"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every ECR repository in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` and ``properties["_source"] == "extended"``
        (Requirements 14.1–14.4).
        """
        try:
            client = self._session.client("ecr", region=region)

            def _ecr_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                repo_name = raw.get("repositoryName", "")
                if not isinstance(repo_name, str) or repo_name == "":
                    return None

                repo_uri = raw.get("repositoryUri", "")
                image_tag_mutability = raw.get("imageTagMutability", "")
                created_at = raw.get("createdAt")

                # Serialize created_at as ISO string (it's a datetime object)
                created_at_str = ""
                if isinstance(created_at, datetime):
                    created_at_str = created_at.isoformat()
                elif isinstance(created_at, str):
                    created_at_str = created_at

                repo_arn = raw.get("repositoryArn")

                return ResourceEntry(
                    resource_type="AWS::ECR::Repository",
                    resource_id=repo_name,
                    arn=repo_arn if isinstance(repo_arn, str) else None,
                    region=region,
                    tags={},
                    properties={
                        "repository_name": repo_name,
                        "repository_uri": repo_uri,
                        "image_tag_mutability": image_tag_mutability,
                        "created_at": created_at_str,
                        "_source": "extended",
                    },
                )

            return _collect_paginated(
                client=client,
                operation="describe_repositories",
                items_path=("repositories",),
                service="ecr",
                region=region,
                normalize=_ecr_normalize,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="ecr",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


# ---------------------------------------------------------------------------
# SecretsManagerCollector — extended regional collector (task 9.1)
# (design.md §"Function 4: SecretsManagerCollector.collect";
#  Requirements 12.1, 12.2, 12.3, 12.4, 12.5, 12.6)
# ---------------------------------------------------------------------------


class SecretsManagerCollector:
    """Regional collector for ``AWS::SecretsManager::Secret`` metadata.

    Issues a single paginated ``secretsmanager.list_secrets`` call per region
    and normalizes each secret's *metadata* into a ``ResourceEntry``.

    **SECURITY CRITICAL**: This collector NEVER calls ``GetSecretValue`` or
    any API that returns secret content. Only metadata (name, ARN, rotation
    info, description) is collected. The serialized ``ResourceEntry`` must
    never contain credential-like keys or values (Property 17, Req 12.3,
    12.4).

    Per ``design.md`` §"Function 4: SecretsManagerCollector.collect" and
    Property 15 (extended collector defensive completion), every per-call /
    per-item failure is converted into a single ``PartialDataWarning``; this
    class never raises out of ``collect``.
    """

    service_name: str = "secretsmanager"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect metadata for every Secrets Manager secret in ``region``.

        Postconditions:
        - Every emitted ``ResourceEntry.region`` equals ``region``.
        - ``resource_type == "AWS::SecretsManager::Secret"`` on every entry.
        - ``properties["_source"] == "extended"`` on every entry.
        - NEVER invokes ``GetSecretValue`` (Req 12.3).
        - Serialized output contains no credential-like keys (Req 12.4).
        """
        try:
            client = self._session.client("secretsmanager", region=region)

            def _secrets_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                secret_name = raw.get("Name", "")
                arn = raw.get("ARN", "")
                if not secret_name and not arn:
                    return None

                # Serialize LastRotatedDate as ISO string if present
                last_rotated = raw.get("LastRotatedDate")
                last_rotated_str: str | None = None
                if last_rotated is not None:
                    try:
                        last_rotated_str = last_rotated.isoformat()
                    except (AttributeError, TypeError):
                        # Already a string or not a datetime — use str()
                        last_rotated_str = str(last_rotated) if last_rotated else None

                entry = ResourceEntry(
                    resource_type="AWS::SecretsManager::Secret",
                    resource_id=arn or secret_name,
                    arn=arn or None,
                    region=region,
                    tags={
                        t["Key"]: t.get("Value", "")
                        for t in raw.get("Tags", [])
                        if isinstance(t, dict) and isinstance(t.get("Key"), str)
                    },
                    properties={
                        "secret_name": secret_name,
                        "arn": arn,
                        "last_rotated_date": last_rotated_str,
                        "rotation_enabled": raw.get("RotationEnabled", False),
                        "description": raw.get("Description", ""),
                        "_source": "extended",
                    },
                )
                return entry

            return _collect_paginated(
                client=client,
                operation="list_secrets",
                items_path=("SecretList",),
                service="secretsmanager",
                region=region,
                normalize=_secrets_normalize,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="secretsmanager",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


# ---------------------------------------------------------------------------
# Extended regional collectors — SNS (task 8.2)
# (design.md §"Component 5: Source Tagging"; Requirements 11.1-11.4)
# ---------------------------------------------------------------------------


class SnsCollector:
    """Regional collector for ``AWS::SNS::Topic`` resources.

    Walks SNS in two steps per region:

    1. ``sns.list_topics`` (paginated) → list of dicts with ``TopicArn``.
    2. For each topic ARN, ``sns.get_topic_attributes(TopicArn=...)`` →
       attributes dict, normalized into an ``AWS::SNS::Topic`` entry.

    Per-topic ``get_topic_attributes`` failures (AccessDenied, throttle,
    NotFoundException for race conditions) emit a single
    ``PartialDataWarning`` and leave the rest of the region's topics intact
    (Property 4: defensive scan completion, Property 15: extended collector
    defensive completion).

    Properties captured: ``topic_arn``, ``display_name``,
    ``subscription_count``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 11.4, Property 11: source tagging invariant).
    """

    service_name: str = "sns"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every SNS topic in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region``. The function never raises — any unexpected top-level
        error is converted into a single ``PartialDataWarning``.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="sns",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("sns", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: paginate list_topics → list of dicts with TopicArn.
        # list_topics returns {"Topics": [{"TopicArn": "arn:..."}, ...]}
        topic_arns: list[str] = []

        def _extract_topic_arn(raw: dict[str, Any]) -> ResourceEntry | None:
            """Extract TopicArn from list_topics item into the arns list.

            Returns None (silent skip) — we only use _collect_paginated
            to handle pagination defensively; actual ResourceEntry creation
            happens in step 2 after get_topic_attributes.
            """
            arn = raw.get("TopicArn", "")
            if isinstance(arn, str) and arn:
                topic_arns.append(arn)
            return None

        _, list_warnings = _collect_paginated(
            client=client,
            operation="list_topics",
            items_path=("Topics",),
            service="sns",
            region=region,
            normalize=_extract_topic_arn,
        )
        warnings.extend(list_warnings)

        if not topic_arns:
            return (resources, warnings)

        # Step 2: per-topic get_topic_attributes.
        for topic_arn in topic_arns:
            try:
                response = client.get_topic_attributes(TopicArn=topic_arn)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="sns",
                        region=region,
                        resource_id=topic_arn,
                        error_code=code or "ClientError",
                        message=f"sns.get_topic_attributes failed for {topic_arn}: {exc}",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="sns",
                        region=region,
                        resource_id=topic_arn,
                        error_code="UnexpectedError",
                        message=(
                            f"sns.get_topic_attributes unexpected failure for "
                            f"{topic_arn} ({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                continue

            if not isinstance(response, dict):
                continue
            attributes = response.get("Attributes")
            if not isinstance(attributes, dict):
                warnings.append(
                    PartialDataWarning(
                        service="sns",
                        region=region,
                        resource_id=topic_arn,
                        error_code="NormalizationError",
                        message=(
                            "sns.get_topic_attributes returned no 'Attributes' "
                            "payload"
                        ),
                    )
                )
                continue

            # Extract properties per Requirement 11.2.
            display_name = attributes.get("DisplayName", "")
            subscription_count = attributes.get("SubscriptionsConfirmed", "0")
            # SubscriptionsConfirmed is returned as a string by the API.
            try:
                subscription_count_int = int(subscription_count)
            except (ValueError, TypeError):
                subscription_count_int = 0

            # Use topic ARN as resource_id (SNS topics are identified by ARN).
            entry = ResourceEntry(
                resource_type="AWS::SNS::Topic",
                resource_id=topic_arn,
                arn=topic_arn,
                region=region,
                tags={},  # Tags not returned by get_topic_attributes
                properties={
                    "topic_arn": topic_arn,
                    "display_name": display_name,
                    "subscription_count": subscription_count_int,
                    "_source": "extended",
                },
            )
            resources.append(entry)

        return (resources, warnings)


# ---------------------------------------------------------------------------
# SqsCollector — extended regional collector (task 8.1)
# (design.md §"Function 2: SqsCollector.collect";
#  Requirements 10.1, 10.2, 10.3, 10.4)
# ---------------------------------------------------------------------------


class SqsCollector:
    """Regional collector for ``AWS::SQS::Queue`` resources.

    Walks SQS in two steps per region:

    1. ``sqs.list_queues`` (paginated) → flat list of queue URL strings.
    2. For each queue URL, ``sqs.get_queue_attributes(QueueUrl=url,
       AttributeNames=["All"])`` → full attribute map.

    Per-queue ``get_queue_attributes`` failures (AccessDenied, throttle,
    QueueDoesNotExist for race conditions) emit a single
    ``PartialDataWarning`` and leave the rest of the region's queues intact
    (Property 4: defensive scan completion, Property 15: extended collector
    defensive completion).

    Properties captured: ``queue_url``, ``queue_arn``,
    ``approximate_message_count``, ``is_fifo``.

    The queue URL is used as ``resource_id`` because SQS queues do not have
    a short ID.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 10.4, Property 11: source tagging invariant).
    """

    service_name: str = "sqs"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every SQS queue in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region``. The function never raises — any unexpected top-level
        error is converted into a single ``PartialDataWarning``.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="sqs",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("sqs", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: paginate list_queues → list of queue URL strings (bare
        # strings under the ``QueueUrls`` key).
        queue_urls: list[str] = []
        _, list_warnings = _paginate_string_items(
            client=client,
            operation="list_queues",
            page_key="QueueUrls",
            service="sqs",
            region=region,
            collected=queue_urls,
        )
        warnings.extend(list_warnings)

        if not queue_urls:
            return (resources, warnings)

        # Step 2: per-queue get_queue_attributes.
        for queue_url in queue_urls:
            try:
                response = client.get_queue_attributes(
                    QueueUrl=queue_url,
                    AttributeNames=["All"],
                )
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="sqs",
                        region=region,
                        resource_id=queue_url,
                        error_code=code or "ClientError",
                        message=f"sqs.get_queue_attributes failed for {queue_url}: {exc}",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="sqs",
                        region=region,
                        resource_id=queue_url,
                        error_code="UnexpectedError",
                        message=(
                            f"sqs.get_queue_attributes unexpected failure for "
                            f"{queue_url} ({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                continue

            if not isinstance(response, dict):
                continue
            attributes = response.get("Attributes")
            if not isinstance(attributes, dict):
                warnings.append(
                    PartialDataWarning(
                        service="sqs",
                        region=region,
                        resource_id=queue_url,
                        error_code="NormalizationError",
                        message=(
                            "sqs.get_queue_attributes returned no 'Attributes' "
                            "payload"
                        ),
                    )
                )
                continue

            # Extract properties per Requirement 10.2.
            queue_arn = attributes.get("QueueArn", "")
            approximate_message_count = int(
                attributes.get("ApproximateNumberOfMessages", "0")
            )

            # Determine FIFO: queue URL ends with .fifo OR FifoQueue attribute
            # is "true".
            is_fifo = queue_url.endswith(".fifo") or attributes.get(
                "FifoQueue", "false"
            ) == "true"

            entry = ResourceEntry(
                resource_type="AWS::SQS::Queue",
                resource_id=queue_url,
                arn=queue_arn if isinstance(queue_arn, str) and queue_arn else None,
                region=region,
                tags={},
                properties={
                    "queue_url": queue_url,
                    "queue_arn": queue_arn,
                    "approximate_message_count": approximate_message_count,
                    "is_fifo": is_fifo,
                    "_source": "extended",
                },
            )
            resources.append(entry)

        return (resources, warnings)


# ---------------------------------------------------------------------------
# Extended global collectors — Route53 (task 11.1)
# (design.md §"Function 5: Route53Collector.collect (GlobalCollector)";
#  Requirements 5.1, 5.2, 5.3, 5.4, 5.5, 5.6)
# ---------------------------------------------------------------------------


class Route53Collector:
    """Global collector for Route 53 hosted zones and record sets.

    Walks Route 53 in two steps:

    1. ``route53.list_hosted_zones`` (paginated via ``Marker``/``IsTruncated``)
       → list of hosted zone dicts. Each zone becomes an
       ``AWS::Route53::HostedZone`` entry with properties: ``zone_name``,
       ``zone_id``, ``record_count``, ``is_private``.
    2. For each zone, ``route53.list_resource_record_sets`` (paginated via
       ``NextRecordName``/``NextRecordType``) → list of record set dicts.
       Each becomes an ``AWS::Route53::RecordSet`` entry with properties:
       ``record_name``, ``record_type``, ``ttl``.

    Per-zone failures emit a single :class:`PartialDataWarning` and the
    collector continues with the next zone (Property 4, Property 15:
    extended collector defensive completion). The collector never raises
    out of ``collect``.

    All emitted entries have ``region="global"`` and
    ``properties["_source"] = "extended"`` (Requirements 5.4, 5.6).
    """

    service_name: str = "route53"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every Route 53 hosted zone and its record sets.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``"global"``. The function never raises — any unexpected top-level
        error is converted into a single ``PartialDataWarning``.
        """
        try:
            return self._collect_inner()
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="route53",
                        region="global",
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("route53", region=None)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # ------------------------------------------------------------------
        # Step 1: list_hosted_zones (paginated via Marker/IsTruncated).
        # ------------------------------------------------------------------
        zones: list[dict[str, Any]] = []

        def _capture_zone(raw: dict[str, Any]) -> ResourceEntry | None:
            zones.append(raw)
            return None

        _, list_warnings = _collect_paginated(
            client=client,
            operation="list_hosted_zones",
            items_path=("HostedZones",),
            service="route53",
            region="global",
            normalize=_capture_zone,
        )
        warnings.extend(list_warnings)

        # ------------------------------------------------------------------
        # Step 2: For each zone, emit a HostedZone entry and enumerate
        # record sets.
        # ------------------------------------------------------------------
        for zone in zones:
            raw_zone_id = zone.get("Id", "")
            # Zone ID comes as "/hostedzone/Z123..." — strip the prefix for
            # cleaner output.
            zone_id = raw_zone_id
            if isinstance(zone_id, str) and zone_id.startswith("/hostedzone/"):
                zone_id = zone_id[len("/hostedzone/"):]

            zone_name = zone.get("Name", "")
            record_count = zone.get("ResourceRecordSetCount", 0)
            config = zone.get("Config", {})
            is_private = config.get("PrivateZone", False) if isinstance(config, dict) else False

            if not isinstance(zone_id, str) or zone_id == "":
                warnings.append(
                    PartialDataWarning(
                        service="route53",
                        region="global",
                        error_code="NormalizationError",
                        message="route53.list_hosted_zones item missing Id",
                    )
                )
                continue

            # Emit the HostedZone resource entry.
            zone_entry = ResourceEntry(
                resource_type="AWS::Route53::HostedZone",
                resource_id=zone_id,
                arn=None,
                region="global",
                tags={},
                properties={
                    "zone_name": zone_name,
                    "zone_id": zone_id,
                    "record_count": record_count,
                    "is_private": is_private,
                    "_source": "extended",
                },
            )
            resources.append(zone_entry)

            # Step 2b: list_resource_record_sets for this zone.
            # Per-zone failures emit PartialDataWarning and continue to the
            # next zone (Property 4, Property 15).
            try:
                record_resources, record_warnings = self._collect_record_sets(
                    client, zone_id
                )
                resources.extend(record_resources)
                warnings.extend(record_warnings)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="route53",
                        region="global",
                        resource_id=zone_id,
                        error_code=code or "ClientError",
                        message=(
                            f"route53.list_resource_record_sets failed for "
                            f"zone {zone_id}: {exc}"
                        ),
                    )
                )
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="route53",
                        region="global",
                        resource_id=zone_id,
                        error_code="UnexpectedError",
                        message=(
                            f"route53.list_resource_record_sets unexpected "
                            f"failure for zone {zone_id} "
                            f"({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )

        return (resources, warnings)

    def _collect_record_sets(
        self, client: Any, zone_id: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect all record sets for a single hosted zone.

        Uses ``_collect_paginated`` with ``HostedZoneId`` kwarg. Each record
        set becomes an ``AWS::Route53::RecordSet`` entry.
        """

        def _normalize_record(raw: dict[str, Any]) -> ResourceEntry | None:
            record_name = raw.get("Name", "")
            record_type = raw.get("Type", "")
            ttl = raw.get("TTL")

            if not isinstance(record_name, str) or record_name == "":
                return None

            return ResourceEntry(
                resource_type="AWS::Route53::RecordSet",
                resource_id=f"{zone_id}:{record_name}:{record_type}",
                arn=None,
                region="global",
                tags={},
                properties={
                    "record_name": record_name,
                    "record_type": record_type,
                    "ttl": ttl,
                    "_source": "extended",
                },
            )

        return _collect_paginated(
            client=client,
            operation="list_resource_record_sets",
            items_path=("ResourceRecordSets",),
            service="route53",
            region="global",
            normalize=_normalize_record,
            paginate_kwargs={"HostedZoneId": zone_id},
        )

# ---------------------------------------------------------------------------
# KmsCollector — extended regional collector (task 9.2)
# (design.md §"Function 3: KmsCollector.collect";
#  Requirements 13.1, 13.2, 13.3, 13.4, 13.5, 13.6)
# ---------------------------------------------------------------------------


class KmsCollector:
    """Regional collector for ``AWS::KMS::Key`` resources (customer-managed only).

    Walks KMS in two steps per region:

    1. ``kms.list_keys`` (paginated) → list of key metadata dicts containing
       ``KeyId`` and ``KeyArn``.
    2. For each key, ``kms.describe_key(KeyId=...)`` → full ``KeyMetadata``.
       Only keys where ``KeyManager == "CUSTOMER"`` are retained (AWS-managed
       keys are skipped).

    CRITICAL SAFETY CONSTRAINTS (Requirements 13.4, 13.6; Property 16):
    - This collector NEVER invokes ``Decrypt``, ``Encrypt``,
      ``GenerateDataKey``, or any other data-plane KMS API.
    - Only read-only management-plane APIs are used: ``list_keys`` and
      ``describe_key``.

    Per-key ``describe_key`` failures (AccessDenied from customer key policies,
    throttle, race conditions) emit a single ``PartialDataWarning`` and leave
    the rest of the region's keys intact (Property 4, Property 15).

    Properties captured: ``key_id``, ``arn``, ``key_state``, ``key_usage``,
    ``description``, ``creation_date``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 13.3, Property 11: source tagging invariant).
    """

    service_name: str = "kms"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every customer-managed KMS key in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` and ``properties["_source"] == "extended"``. Only keys
        with ``KeyManager == "CUSTOMER"`` are included. The function never
        raises — any unexpected top-level error is converted into a single
        ``PartialDataWarning``.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="kms",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self, region: str
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("kms", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: paginate list_keys → list of key metadata dicts.
        # Each item is {"KeyId": "...", "KeyArn": "..."}.
        key_items: list[dict[str, Any]] = []

        def _list_keys_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
            """Accumulate key items for later describe_key calls.

            Returns None — we don't produce ResourceEntry from list_keys
            directly. The actual entries are built from describe_key results.
            """
            key_items.append(raw)
            return None

        _, list_warnings = _collect_paginated(
            client=client,
            operation="list_keys",
            items_path=("Keys",),
            service="kms",
            region=region,
            normalize=_list_keys_normalize,
        )
        warnings.extend(list_warnings)

        if not key_items:
            return (resources, warnings)

        # Step 2: per-key describe_key, filtering to CUSTOMER-managed only.
        for key_item in key_items:
            key_id = key_item.get("KeyId", "")
            if not isinstance(key_id, str) or key_id == "":
                continue

            try:
                response = client.describe_key(KeyId=key_id)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="kms",
                        region=region,
                        resource_id=key_id,
                        error_code=code or "ClientError",
                        message=f"kms.describe_key failed for {key_id}: {exc}",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="kms",
                        region=region,
                        resource_id=key_id,
                        error_code="UnexpectedError",
                        message=(
                            f"kms.describe_key unexpected failure for "
                            f"{key_id} ({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                continue

            if not isinstance(response, dict):
                continue
            key_metadata = response.get("KeyMetadata")
            if not isinstance(key_metadata, dict):
                warnings.append(
                    PartialDataWarning(
                        service="kms",
                        region=region,
                        resource_id=key_id,
                        error_code="NormalizationError",
                        message=(
                            "kms.describe_key returned no 'KeyMetadata' payload"
                        ),
                    )
                )
                continue

            # Filter: only include customer-managed keys (Requirement 13.2).
            key_manager = key_metadata.get("KeyManager", "")
            if key_manager != "CUSTOMER":
                continue

            # Extract properties required by Requirement 13.3.
            key_arn = key_metadata.get("Arn", "")
            key_state = key_metadata.get("KeyState", "")
            key_usage = key_metadata.get("KeyUsage", "")
            description = key_metadata.get("Description", "")
            creation_date = key_metadata.get("CreationDate")

            # Serialize creation_date as ISO string.
            creation_date_str = ""
            if isinstance(creation_date, datetime):
                creation_date_str = creation_date.isoformat()
            elif isinstance(creation_date, str):
                creation_date_str = creation_date

            entry = ResourceEntry(
                resource_type="AWS::KMS::Key",
                resource_id=key_id,
                arn=key_arn if isinstance(key_arn, str) and key_arn else None,
                region=region,
                tags={},
                properties={
                    "key_id": key_id,
                    "arn": key_arn,
                    "key_state": key_state,
                    "key_usage": key_usage,
                    "description": description,
                    "creation_date": creation_date_str,
                    "_source": "extended",
                },
            )
            resources.append(entry)

        return (resources, warnings)


# ---------------------------------------------------------------------------
# CloudFrontCollector — extended global collector (task 11.2)
# (design.md §"Per-Collector API Call Table";
#  Requirements 6.1, 6.2, 6.3, 6.4, 6.5)
# ---------------------------------------------------------------------------


class CloudFrontCollector:
    """Global collector for ``AWS::CloudFront::Distribution`` resources.

    CloudFront is a global service — distributions have no region affinity.
    All emitted ``ResourceEntry`` instances use ``region="global"``.

    Pagination uses the Marker/NextMarker/IsTruncated pattern specific to
    CloudFront's ``list_distributions`` API (not the standard boto3
    paginator pattern). The response nests items under
    ``DistributionList.Items``.

    Properties captured: ``distribution_id``, ``domain_name``, ``status``,
    ``origin_domain_names`` (list of origin domain names), ``enabled``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 6.5, Property 11: source tagging invariant).
    """

    service_name: str = "cloudfront"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every CloudFront distribution.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``"global"``. The function never raises — any unexpected top-level
        error is converted into a single ``PartialDataWarning``.
        """
        try:
            return self._collect_inner()
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="cloudfront",
                        region="global",
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(
        self,
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        # CloudFront is a global service — the client can be region-agnostic.
        client = self._session.client("cloudfront", region=None)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # CloudFront list_distributions uses Marker/NextMarker/IsTruncated
        # pagination. We paginate manually because the response structure is
        # nested under DistributionList.Items.
        marker: str | None = None
        while True:
            try:
                kwargs: dict[str, Any] = {}
                if marker is not None:
                    kwargs["Marker"] = marker

                response = client.list_distributions(**kwargs)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="cloudfront",
                        region="global",
                        error_code=code or "ClientError",
                        message=f"cloudfront.list_distributions failed: {exc}",
                    )
                )
                break
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="cloudfront",
                        region="global",
                        error_code="UnexpectedError",
                        message=(
                            f"cloudfront.list_distributions unexpected failure "
                            f"({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                break

            if not isinstance(response, dict):
                break

            dist_list = response.get("DistributionList")
            if not isinstance(dist_list, dict):
                break

            items = dist_list.get("Items")
            if isinstance(items, list):
                for dist in items:
                    if not isinstance(dist, dict):
                        continue
                    try:
                        dist_id = dist.get("Id", "")
                        if not dist_id:
                            continue

                        domain_name = dist.get("DomainName", "")
                        status = dist.get("Status", "UNKNOWN")
                        enabled = dist.get("Enabled", False)

                        # Extract origin domain names from nested Origins.Items
                        origins = dist.get("Origins", {})
                        origin_items = origins.get("Items", []) if isinstance(origins, dict) else []
                        origin_domain_names: list[str] = []
                        if isinstance(origin_items, list):
                            for origin in origin_items:
                                if isinstance(origin, dict):
                                    origin_dn = origin.get("DomainName", "")
                                    if origin_dn:
                                        origin_domain_names.append(origin_dn)

                        arn = dist.get("ARN")
                        entry = ResourceEntry(
                            resource_type="AWS::CloudFront::Distribution",
                            resource_id=dist_id,
                            arn=arn if isinstance(arn, str) else None,
                            region="global",
                            tags={},
                            properties={
                                "distribution_id": dist_id,
                                "domain_name": domain_name,
                                "status": status,
                                "origin_domain_names": origin_domain_names,
                                "enabled": enabled,
                                "_source": "extended",
                            },
                        )
                        resources.append(entry)
                    except Exception as exc:  # noqa: BLE001 — per-item defensive
                        dist_id_str = dist.get("Id", "unknown")
                        warnings.append(
                            PartialDataWarning(
                                service="cloudfront",
                                region="global",
                                resource_id=str(dist_id_str),
                                error_code="NormalizationError",
                                message=(
                                    f"cloudfront distribution normalization "
                                    f"failed for {dist_id_str}: {exc}"
                                ),
                            )
                        )

            # Check pagination: IsTruncated + NextMarker
            is_truncated = dist_list.get("IsTruncated", False)
            if is_truncated:
                next_marker = dist_list.get("NextMarker")
                if next_marker:
                    marker = next_marker
                else:
                    # IsTruncated=True but no NextMarker — safety exit
                    break
            else:
                break

        return (resources, warnings)


# ---------------------------------------------------------------------------
# Collector registry tuples (task 2.1 — extended-discovery-collectors spec)
# (design.md §"Component 1: Extended Collector Registry";
#  Requirements 20.1, 20.3, 20.4)
# ---------------------------------------------------------------------------

# Core regional collectors (the 10 existing classes iterated per-region).
# Listed here for reference; the scanner currently instantiates them inline.
CORE_REGIONAL_COLLECTORS: tuple[type, ...] = (
    Ec2InstanceCollector,
    VpcCollector,
    SecurityGroupCollector,
    RdsCollector,
    LambdaCollector,
    EcsCollector,
    EksCollector,
    CloudFormationCollector,
    ConfigCollector,
    ResourceExplorerCollector,
)

# Core global collectors (IAM, S3, CostExplorer, CrossAccountReference).
CORE_GLOBAL_COLLECTORS: tuple[type, ...] = (
    IamCollector,
    S3BucketCollector,
    CostExplorerCollector,
    CrossAccountReferenceCollector,
)

# Extended regional collectors — all 12 extended regional collector classes
# wired for scan_profile="full" (Requirements 20.1, 20.3).
EXTENDED_REGIONAL_COLLECTORS: tuple[type, ...] = (
    DynamoDbCollector,
    ElastiCacheCollector,
    ElbCollector,
    EbsCollector,
    EfsCollector,
    SqsCollector,
    SnsCollector,
    SecretsManagerCollector,
    KmsCollector,
    EcrCollector,
    RedshiftCollector,
    OpenSearchCollector,
)

# Extended global collectors — Route53 and CloudFront for scan_profile="full"
# (Requirements 20.1, 20.3).
EXTENDED_GLOBAL_COLLECTORS: tuple[type, ...] = (
    Route53Collector,
    CloudFrontCollector,
)


# ---------------------------------------------------------------------------
# DiscoveryScanner — top-level orchestrator (tasks 8.1+)
# (design.md §"Component 2"; Requirements 2.1, 2.2, 2.3, 2.4)
# ---------------------------------------------------------------------------


class DiscoveryScanner:
    """Top-level orchestrator for a Module 1 discovery scan.

    Owns the scan lifecycle: validate the request, drive the
    :class:`SessionManager` through ``sts:AssumeRole``, enumerate regions,
    fan out per-region and global collectors, aggregate everything into a
    single :class:`EnvironmentInventory`, and hand the inventory off to the
    renderer.

    Task 8.1 (this slice) implements ONLY the constructor and
    :meth:`list_enabled_regions`. The full :meth:`run` orchestration is
    layered on by subsequent tasks (8.2 – 8.5).
    """

    def __init__(self, session: SessionManager) -> None:
        """Bind the scanner to a :class:`SessionManager`.

        The session is *not* assumed at construction time — assumption is
        performed lazily inside :meth:`run` (task 8.2). This keeps the
        constructor side-effect-free, which matters for unit tests that
        only exercise :meth:`list_enabled_regions` (task 8.1) against a
        moto-backed session.
        """
        self._session = session

    # ------------------------------------------------------------------
    # list_enabled_regions — region enumeration with fallback (task 8.1)
    # (design.md §"Main Discovery Algorithm" step 2;
    #  Requirements 2.1, 2.2, 2.3, 2.4; Property 9 — multi-region completeness)
    # ------------------------------------------------------------------
    def list_enabled_regions(
        self, override: list[str] | None = None
    ) -> list[str]:
        """Return the list of regions to scan.

        Resolution order, per Requirement 2.1 / 2.2 / 2.4:

        1. **Explicit override.** When ``override`` (a.k.a.
           ``DiscoveryRequest.regions``) is a *non-empty* list, it is
           returned verbatim and **no** region-enumeration API is called
           (Requirement 2.4). An empty list (``[]``) falls through to the
           Account API path because it carries no information about which
           regions to scan and Requirement 2.4 requires "non-empty".
        2. **Account API.** ``account.list_regions(RegionOptStatusContains=
           ['ENABLED','ENABLED_BY_DEFAULT'])``. The Account API is global
           and is anchored at ``us-east-1`` per AWS convention.
           ``RegionName`` strings are aggregated across paginator pages.
        3. **EC2 fallback.** On any ``ClientError`` from the Account path,
           ``ec2.describe_regions(AllRegions=False)`` is attempted next
           (Requirement 2.2). EC2's region endpoint lives in every region;
           we anchor at ``us-east-1`` for parity with the Account call.
        4. **Fatal failure.** If both paths raise ``ClientError``, a
           :class:`RegionEnumerationError` is raised (Requirement 2.3).

        ``EndpointConnectionError`` is treated as a ``ClientError``-style
        failure for fallback purposes — without network reachability we
        cannot enumerate regions, but we should still try the EC2 path
        before declaring a fatal error.

        Args
        ----
        override
            Caller-supplied region list (typically ``request.regions``).
            ``None`` or ``[]`` triggers the Account → EC2 fallback chain.

        Returns
        -------
        list[str]
            The resolved region list in the order produced by AWS (or in
            the caller's order when ``override`` is honored).

        Raises
        ------
        RegionEnumerationError
            When neither ``account.list_regions`` nor
            ``ec2.describe_regions`` succeeds (Requirement 2.3).
        """
        # 1. Explicit override short-circuit (Requirement 2.4).
        # Skip enumeration entirely when the caller passed a non-empty list.
        if override is not None and len(override) > 0:
            return list(override)

        # 2. Primary path: Account API.
        # Anchor at us-east-1 — the Account API is a global service with a
        # us-east-1 home endpoint per the AWS docs.
        account_error: Exception | None = None
        try:
            regions = self._list_regions_via_account_api()
            return regions
        except (ClientError, EndpointConnectionError) as exc:
            # Capture and proceed to fallback (Requirement 2.2).
            account_error = exc

        # 3. Fallback path: EC2 describe_regions(AllRegions=False).
        try:
            regions = self._list_regions_via_ec2()
            return regions
        except (ClientError, EndpointConnectionError) as exc:
            # 4. Both failed → fatal RegionEnumerationError (Requirement 2.3).
            raise RegionEnumerationError(
                "Unable to enumerate enabled regions: "
                f"account.list_regions failed ({account_error.__class__.__name__}: "
                f"{account_error}); ec2.describe_regions failed "
                f"({exc.__class__.__name__}: {exc})"
            ) from exc

    # ------------------------------------------------------------------
    # Private helpers — region enumeration paths
    # ------------------------------------------------------------------
    def _list_regions_via_account_api(self) -> list[str]:
        """Enumerate enabled regions via ``account.list_regions``.

        Requirement 2.1: filter on ``RegionOptStatusContains=['ENABLED',
        'ENABLED_BY_DEFAULT']``. Pages are aggregated into a flat list of
        ``RegionName`` strings, preserving AWS's ordering.

        Raises
        ------
        ClientError
            Any AWS-side failure. Caller converts this into the EC2
            fallback path.
        EndpointConnectionError
            Network unreachable. Caller treats this like a ClientError
            for fallback purposes.
        """
        client = self._session.client("account", region="us-east-1")
        regions: list[str] = []

        # Prefer the paginator pattern (Requirement 3.5) — even if the
        # operation paginates lazily, this gives us identical handling for
        # single-page and multi-page responses.
        try:
            paginator = client.get_paginator("list_regions")
            pages: Any = paginator.paginate(
                RegionOptStatusContains=["ENABLED", "ENABLED_BY_DEFAULT"]
            )
        except (OperationNotPageableError, NotImplementedError):
            # Some boto3 stubs / older botocore minor versions don't expose a
            # paginator for list_regions; fall back to a single-page call.
            single = client.list_regions(
                RegionOptStatusContains=["ENABLED", "ENABLED_BY_DEFAULT"]
            )
            pages = iter([single])

        for page in pages:
            entries = page.get("Regions") if isinstance(page, dict) else None
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                name = entry.get("RegionName")
                if isinstance(name, str) and name != "":
                    regions.append(name)
        return regions

    def _list_regions_via_ec2(self) -> list[str]:
        """Enumerate enabled regions via ``ec2.describe_regions``.

        Requirement 2.2 fallback: ``AllRegions=False`` returns only regions
        the account has opted in to (the same set the Account API returns
        when filtered to ENABLED + ENABLED_BY_DEFAULT). Anchored at
        ``us-east-1`` — EC2's regional endpoints all expose
        ``DescribeRegions``, but us-east-1 keeps parity with the primary
        path and matches the agent's home region.

        Raises
        ------
        ClientError
            Any AWS-side failure. Caller wraps both this and the prior
            account-API error in :class:`RegionEnumerationError`.
        EndpointConnectionError
            Network unreachable. Same handling.
        """
        client = self._session.client("ec2", region="us-east-1")
        response = client.describe_regions(AllRegions=False)

        regions: list[str] = []
        entries = response.get("Regions") if isinstance(response, dict) else None
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                name = entry.get("RegionName")
                if isinstance(name, str) and name != "":
                    regions.append(name)
        return regions

    # ------------------------------------------------------------------
    # run — top-level scan orchestration (task 8.2)
    # (design.md §"Main Discovery Algorithm";
    #  Requirements 1.5, 2.5, 2.6, 3.1, 3.2, 3.3, 3.4, 5.6, 5.7, 5.8,
    #              7.4, 7.5, 10.4, 12.2;
    #  Properties 1, 2, 3, 4, 9)
    # ------------------------------------------------------------------
    def run(self, request: DiscoveryRequest) -> DiscoveryResult:
        """Execute a full Module 1 discovery scan.

        Implements the algorithm in ``design.md`` §"Main Discovery
        Algorithm":

        1. Trust the Pydantic-validated ``request`` (the cross-field checks
           on ``DiscoveryRequest`` already enforce the ExternalId / ARN /
           account-id consistency invariants — Requirement 1.7, 10.1,
           10.2 / Property 5, 7).
        2. Drive the :class:`SessionManager` through ``sts:AssumeRole``.
           Failures here are fatal — we propagate
           :class:`STSAssumeRoleError` (Requirement 1.8 / 5.7).
        3. Enumerate regions via :meth:`list_enabled_regions`. Failure here
           is fatal too — :class:`RegionEnumerationError` propagates per
           Requirement 2.3 / 5.7.
        4. Per region, run the regional collector pack sequentially
           (Requirement 3.1). Each collector's ``collect(region)`` is
           defensive (Property 4) and returns ``(resources, warnings)`` —
           we extend the running aggregates with both. The
           :class:`VpcCollector`'s ``extra_summaries`` are appended to
           ``inventory.vpcs`` (Requirement 3.9). Any unexpected exception
           that escapes a collector is converted into one
           :class:`PartialDataWarning` with ``service="*"``, the region is
           added to ``regions_skipped``, and the loop continues
           (Requirement 5.6 / Property 4).
        5. Run the global collectors once: IAM, S3, optional Cost Explorer
           (only when ``request.include_cost_data`` is True — Requirement
           3.4), and the pure-derivation
           :class:`CrossAccountReferenceCollector` (Requirement 4).
        6. Compute aggregate fields (``total_resources``,
           ``resources_by_type``, ``scan_duration_seconds``) and construct
           the :class:`EnvironmentInventory` atomically at the end so the
           model_validator's invariants (Requirement 7.4 / 7.5 / 2.6 /
           Properties 2, 3) hold by construction. ``account_id`` is read
           from :attr:`SessionManager.account_id` — the authoritative value
           returned by ``sts:GetCallerIdentity`` (Requirement 10.4 /
           Property 7).
        7. Return a :class:`DiscoveryResult`. The ``json_path`` and
           ``markdown_path`` fields point at the *intended* artefacts under
           ``request.output_dir`` even though task 8.2 does not write them
           — task 11 wires the renderer in. Holding the schema's
           ``min_length=1`` invariant with real intended paths keeps the
           DiscoveryResult valid today and lets the renderer write to the
           same paths later without a contract change.

        Reactive ``ExpiredToken`` recovery (Requirement 1.5 / Property 5)
        ----------------------------------------------------------------
        Every collector call is wrapped in :meth:`_call_with_refresh_retry`,
        which catches a :class:`botocore.exceptions.ClientError` whose
        ``Error.Code`` is ``ExpiredToken`` or ``InvalidClientTokenId``,
        invokes :meth:`SessionManager.refresh`, and retries the call
        **exactly once**. A second expiry surfaces as the original error
        — collectors then convert it into a :class:`PartialDataWarning`
        per Property 4.

        Args:
            request: A Pydantic-validated :class:`DiscoveryRequest`. The
                model's ``model_validator`` has already enforced the
                ExternalId / ARN / account-id invariants by the time this
                method is called.

        Returns:
            A populated :class:`DiscoveryResult`.

        Raises:
            STSAssumeRoleError: If the cross-account ``sts:AssumeRole``
                call fails (Requirement 1.8 / 5.7). This is one of the
                three fatal paths permitted by Requirement 5.7; every
                other error becomes a :class:`PartialDataWarning`.
            RegionEnumerationError: If both the Account API and the EC2
                fallback fail to produce a region list (Requirement 2.3 /
                5.7). The other fatal path.
        """
        start_time = datetime.now(UTC)

        # -- Step 2: assume the cross-account role ------------------------
        # Failures here are fatal (Requirement 1.8 / 5.7). We let
        # STSAssumeRoleError propagate — it is one of the three permitted
        # exceptions out of run().
        self._session.assume(
            role_arn=request.role_arn,
            external_id=request.external_id,
        )

        # ``account_id`` is read AFTER assume() so we use the authoritative
        # ``sts:GetCallerIdentity`` value (Requirement 10.4 / Property 7).
        account_id = self._session.account_id

        # -- Step 3: enumerate regions ------------------------------------
        # RegionEnumerationError propagates per Requirement 2.3 / 5.7.
        regions = self.list_enabled_regions(override=request.regions)

        # -- Aggregates accumulated outside the EnvironmentInventory ------
        # We deliberately accumulate into local lists / dict here and
        # construct the EnvironmentInventory exactly once at the end. The
        # model_validator on EnvironmentInventory enforces
        # ``total_resources == len(resources)``,
        # ``resources_by_type[t] == count(t)``, and
        # ``regions_scanned ∩ regions_skipped == ∅`` (Requirement 7.4 /
        # 7.5 / 2.6 / Properties 2, 3). Pydantic v2 only runs that
        # validator on construction, so building the model atomically at
        # the end is the cleanest way to honour the invariants without
        # re-validating on every mutation.
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []
        vpcs: list[VpcSummary] = []
        iam_roles: list[IamRoleSummary] = []
        cost_summary: CostSummary | None = None
        cross_account_references: list[CrossAccountReference] = []
        regions_scanned: list[str] = []
        regions_skipped: list[str] = []

        # -- Step 4: per-region scan --------------------------------------
        # Each collector's ``collect`` is total (Property 4). We still
        # wrap the per-region body in try/except as a Property 4 belt-and-
        # braces: an unexpected scanner-level error (e.g., session/client
        # construction failure outside any collector's defensive surface)
        # must add one PartialDataWarning(service="*") and skip the region
        # rather than abort the scan (Requirement 5.6).
        for region in regions:
            try:
                ec2_inst = Ec2InstanceCollector(self._session)
                vpc_coll = VpcCollector(self._session)
                sg_coll = SecurityGroupCollector(self._session)
                rds_coll = RdsCollector(self._session)
                lambda_coll = LambdaCollector(self._session)
                ecs_coll = EcsCollector(self._session)
                eks_coll = EksCollector(self._session)
                cfn_coll = CloudFormationCollector(self._session)
                config_coll = ConfigCollector(self._session)
                re_coll = ResourceExplorerCollector(self._session)

                # Requirement 3.1 — exactly one call per regional collector
                # per region. Order is the design.md catalog order so test
                # determinism is preserved.
                regional_collectors = (
                    ec2_inst,
                    vpc_coll,
                    sg_coll,
                    rds_coll,
                    lambda_coll,
                    ecs_coll,
                    eks_coll,
                    cfn_coll,
                    config_coll,
                    re_coll,
                )

                for collector in regional_collectors:
                    region_resources, region_warnings = (
                        self._call_with_refresh_retry(
                            lambda c=collector, r=region: c.collect(r)  # type: ignore[misc]
                        )
                    )
                    resources.extend(region_resources)
                    warnings.extend(region_warnings)

                # VpcCollector exposes per-region VpcSummary objects via
                # the ``extra_summaries`` attribute (Requirement 3.9).
                vpcs.extend(vpc_coll.extra_summaries)

                # Extended regional collectors (task 2.2) — only when
                # scan_profile == "full". Each collector follows the same
                # defensive pattern as core collectors: wrapped in
                # _call_with_refresh_retry for STS credential refresh, with
                # a Property 4 catch-all producing PartialDataWarning on
                # failure. The EXTENDED_REGIONAL_COLLECTORS tuple is
                # initially empty and populated as collectors are added
                # (Requirement 20.1, 20.2).
                if request.scan_profile == "full":
                    for ExtCollectorClass in EXTENDED_REGIONAL_COLLECTORS:
                        collector = ExtCollectorClass(self._session)
                        try:
                            ext_resources, ext_warnings = (
                                self._call_with_refresh_retry(
                                    lambda c=collector, r=region: c.collect(r)  # type: ignore[misc]
                                )
                            )
                            resources.extend(ext_resources)
                            warnings.extend(ext_warnings)
                        except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
                            warnings.append(
                                PartialDataWarning(
                                    service=collector.service_name,
                                    region=region,
                                    error_code=exc.__class__.__name__,
                                    message=f"Extended collector {collector.service_name} failed: {exc}",
                                )
                            )

                regions_scanned.append(region)
            except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
                # Region-level failure (Requirement 5.6 / 2.5). Append one
                # PartialDataWarning with service="*", record the region
                # in regions_skipped, and proceed. The "*" service marker
                # tells consumers "everything in this region was lost".
                warnings.append(
                    PartialDataWarning(
                        service="*",
                        region=region,
                        error_code=exc.__class__.__name__,
                        message=(
                            f"Region {region!r} scan aborted: "
                            f"{exc.__class__.__name__}: {exc}"
                        ),
                    )
                )
                regions_skipped.append(region)

        # -- Step 5: global collectors ------------------------------------
        # IAM. We still wrap top-level in try/except so an unexpected
        # error never aborts the scan; the IamCollector itself is already
        # defensive but a session/client construction failure outside its
        # paginator helper still needs a Property 4 net here.
        iam_coll = IamCollector(self._session)
        try:
            iam_resources, iam_warnings = self._call_with_refresh_retry(
                iam_coll.collect
            )
            resources.extend(iam_resources)
            warnings.extend(iam_warnings)
            iam_roles.extend(iam_coll.last_role_summaries)
        except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
            warnings.append(
                PartialDataWarning(
                    service=iam_coll.service_name,
                    region="global",
                    error_code=exc.__class__.__name__,
                    message=(
                        f"IAM global scan aborted: "
                        f"{exc.__class__.__name__}: {exc}"
                    ),
                )
            )

        # S3.
        s3_coll = S3BucketCollector(self._session)
        try:
            s3_resources, s3_warnings = self._call_with_refresh_retry(
                s3_coll.collect
            )
            resources.extend(s3_resources)
            warnings.extend(s3_warnings)
        except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
            warnings.append(
                PartialDataWarning(
                    service=s3_coll.service_name,
                    region="global",
                    error_code=exc.__class__.__name__,
                    message=(
                        f"S3 global scan aborted: "
                        f"{exc.__class__.__name__}: {exc}"
                    ),
                )
            )

        # Cost Explorer (optional — Requirement 3.4).
        if request.include_cost_data:
            ce_coll = CostExplorerCollector(
                self._session,
                lookback_months=request.cost_lookback_months,
            )
            try:
                cost_summary, ce_warnings = self._call_with_refresh_retry(
                    ce_coll.collect
                )
                warnings.extend(ce_warnings)
            except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
                warnings.append(
                    PartialDataWarning(
                        service=ce_coll.service_name,
                        region="global",
                        error_code=exc.__class__.__name__,
                        message=(
                            f"Cost Explorer scan aborted: "
                            f"{exc.__class__.__name__}: {exc}"
                        ),
                    )
                )
                cost_summary = None
        # else: leave ``cost_summary = None`` — the schema's
        # ``cost_summary: CostSummary | None`` field permits absence and
        # downstream consumers must check for None either way
        # (Requirement 3.4).

        # CrossAccountReferenceCollector — pure derivation, no AWS calls.
        # It operates on data already collected by IamCollector (via
        # ``last_role_summaries``) and S3BucketCollector (via
        # ``last_bucket_policies``) per Requirement 4.
        xacc_coll = CrossAccountReferenceCollector(
            account_id=account_id,
            iam_roles=iam_coll.last_role_summaries,
            bucket_policies=s3_coll.last_bucket_policies,
        )
        try:
            xacc_refs, xacc_warnings = xacc_coll.collect()
            cross_account_references.extend(xacc_refs)
            warnings.extend(xacc_warnings)
        except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
            # Pure derivation should never fail, but keep the Property 4
            # net here too so an unexpected programming error doesn't
            # abort an otherwise-successful scan.
            warnings.append(
                PartialDataWarning(
                    service=xacc_coll.service_name,
                    region="global",
                    error_code=exc.__class__.__name__,
                    message=(
                        f"CrossAccountReference derivation aborted: "
                        f"{exc.__class__.__name__}: {exc}"
                    ),
                )
            )

        # Extended global collectors (task 2.2) — only when
        # scan_profile == "full". Same defensive pattern: wrapped in
        # _call_with_refresh_retry, Property 4 catch-all on failure.
        # The EXTENDED_GLOBAL_COLLECTORS tuple is initially empty and
        # populated once Route53Collector and CloudFrontCollector are
        # added (Requirement 20.1, 20.2).
        if request.scan_profile == "full":
            for ExtGlobalClass in EXTENDED_GLOBAL_COLLECTORS:
                collector = ExtGlobalClass(self._session)
                try:
                    ext_resources, ext_warnings = (
                        self._call_with_refresh_retry(
                            collector.collect
                        )
                    )
                    resources.extend(ext_resources)
                    warnings.extend(ext_warnings)
                except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
                    warnings.append(
                        PartialDataWarning(
                            service=collector.service_name,
                            region="global",
                            error_code=exc.__class__.__name__,
                            message=f"Extended global collector {collector.service_name} failed: {exc}",
                        )
                    )

        # -- Step 6: finalize aggregates ----------------------------------
        # Compute total_resources and resources_by_type from the
        # accumulated resources list so the EnvironmentInventory's
        # invariant (Requirement 7.4 / Property 2) holds by construction.
        total_resources = len(resources)
        resources_by_type: dict[str, int] = {}
        for entry in resources:
            resources_by_type[entry.resource_type] = (
                resources_by_type.get(entry.resource_type, 0) + 1
            )

        end_time = datetime.now(UTC)
        scan_duration_seconds = (end_time - start_time).total_seconds()

        # Construct EnvironmentInventory atomically — the model_validator
        # runs once here against fully-populated fields and either passes
        # cleanly or surfaces a programming error in this method (which we
        # want to know about loudly via ValidationError, not silently).
        inventory = EnvironmentInventory(
            account_id=account_id,
            scan_timestamp=start_time,
            regions_scanned=regions_scanned,
            regions_skipped=regions_skipped,
            total_resources=total_resources,
            resources_by_type=resources_by_type,
            resources=resources,
            vpcs=vpcs,
            iam_roles=iam_roles,
            cost_summary=cost_summary,
            cross_account_references=cross_account_references,
            warnings=warnings,
            scan_duration_seconds=scan_duration_seconds,
            scan_profile=request.scan_profile,
        )

        # -- Step 7: return DiscoveryResult -------------------------------
        # The renderer (task 10) will write to these paths; task 11 wires
        # the call. Until then, populate the intended paths so the
        # DiscoveryResult ``min_length=1`` invariant holds and the entry
        # points have a stable contract once rendering is wired in.
        output_dir = Path(request.output_dir)
        json_path = str(output_dir / "inventory.json")
        markdown_path = str(output_dir / "inventory.md")

        return DiscoveryResult(
            inventory=inventory,
            json_path=json_path,
            markdown_path=markdown_path,
            duration_seconds=scan_duration_seconds,
            warnings=[w.message for w in warnings],
        )

    # ------------------------------------------------------------------
    # _call_with_refresh_retry — reactive ExpiredToken recovery (task 8.2)
    # (Requirement 1.5; design.md §"Main Discovery Algorithm" — reactive
    #  refresh; Property 5 — ExternalId enforcement / session lifecycle)
    # ------------------------------------------------------------------
    def _call_with_refresh_retry(
        self, fn: Callable[[], _T]
    ) -> _T:
        """Invoke ``fn``; on ``ExpiredToken``/``InvalidClientTokenId``,
        refresh the session and retry exactly once.

        Per Requirement 1.5 and the design's §"Main Discovery Algorithm"
        reactive-refresh contract:

        * If ``fn()`` raises a :class:`botocore.exceptions.ClientError`
          whose ``Error.Code`` is ``ExpiredToken`` or
          ``InvalidClientTokenId``, the helper calls
          :meth:`SessionManager.refresh` and re-invokes ``fn()`` exactly
          once.
        * Any second expiry, or any other ``ClientError`` code, propagates
          to the caller. Collectors then convert it into a
          :class:`PartialDataWarning` per Property 4.
        * Non-``ClientError`` exceptions (``EndpointConnectionError``,
          ``ValueError`` from a programming bug, etc.) propagate
          unchanged — refresh-retry is for credential-expiry only.

        This helper is intentionally tiny and stateless: every collector
        call goes through it so the recovery surface is uniform across
        regional and global collectors.

        Args:
            fn: Zero-argument callable wrapping the collector call. The
                scanner uses ``lambda`` closures over the collector and
                region so the helper's signature stays generic.

        Returns:
            Whatever ``fn`` returns. The helper does not inspect the
            value.
        """
        try:
            return fn()
        except ClientError as exc:
            code = _extract_client_error_code(exc)
            if code not in {"ExpiredToken", "InvalidClientTokenId"}:
                # Some other ClientError — let it bubble. Collectors are
                # already defensive against AccessDenied / OptInRequired /
                # throttling / etc. via _collect_paginated, so the only
                # things that reach here are unexpected codes which
                # collectors will wrap in their own catch-all.
                raise
            # Refresh once and retry exactly once. A second ExpiredToken
            # after a successful refresh indicates a real misconfig
            # (Requirement 1.5 says retry exactly once) — let it propagate.
            self._session.refresh()
            return fn()


# Helper TypeVar for ``_call_with_refresh_retry``'s generic return type.
# Defined here (after the DiscoveryScanner class) so the class body can
# forward-reference it via ``_T`` in its annotations; Python's deferred
# annotation evaluation (``from __future__ import annotations``) makes
# this safe.
_T = TypeVar("_T")


# ---------------------------------------------------------------------------
# lambda_handler — AgentCore action group entry point (task 11.1)
# (design.md §"As a Bedrock AgentCore action group";
#  Requirements 9.1, 9.2, 9.4, 9.5, 12.1, 12.4)
# ---------------------------------------------------------------------------


# AgentCore parameters arrive as ``[{"name": ..., "value": ...}]`` regardless
# of the underlying field type — every value is a string. The coercion
# helpers below normalise those strings back into the Python types
# ``DiscoveryRequest`` expects.
_TRUE_TOKENS: frozenset[str] = frozenset({"true", "1", "yes", "y", "on"})


def _coerce_bool(value: Any) -> bool:
    """Coerce an AgentCore string parameter to ``bool``.

    AgentCore wraps every parameter value as a string, so a checkbox-style
    boolean comes through as ``"true"`` / ``"false"``. We accept the common
    affirmative tokens (``true`` / ``1`` / ``yes`` / ``y`` / ``on``,
    case-insensitive) as ``True``; everything else is ``False``. Native
    Python bools are passed through unchanged for callers that bypass the
    string-only convention.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in _TRUE_TOKENS
    return bool(value)


def _coerce_regions(value: Any) -> list[str] | None:
    """Coerce an AgentCore region parameter into ``list[str] | None``.

    Accepts:

    * ``None`` → ``None`` (let the scanner enumerate every enabled region).
    * ``list[str]`` → returned as-is after stripping whitespace.
    * ``str`` → split on commas (the canonical AgentCore textual encoding
      for list parameters). Empty strings (after strip) are dropped; an
      input that is empty / whitespace-only collapses to ``None`` so a
      missing-list and an empty-list-in-string look identical to the
      scanner.
    """
    if value is None:
        return None
    if isinstance(value, list):
        cleaned = [str(item).strip() for item in value if str(item).strip()]
        return cleaned or None
    if isinstance(value, str):
        cleaned = [piece.strip() for piece in value.split(",") if piece.strip()]
        return cleaned or None
    # Any other shape is a malformed parameter; surface it as a ValueError so
    # Pydantic's regex validators can produce a clean error message.
    raise ValueError(f"regions parameter must be list[str] or str, got {type(value).__name__}")


def _build_request_from_event(event: dict[str, Any]) -> DiscoveryRequest:
    """Map an AgentCore ``event["parameters"]`` list to a ``DiscoveryRequest``.

    AgentCore action group invocations carry parameters as a
    ``list[{"name", "value"}]``. We collapse that into a name → value dict,
    coerce string-typed values back into the Python types
    ``DiscoveryRequest`` expects, and let the model's
    ``model_validator`` enforce the ExternalId / ARN / account-id
    invariants (Requirement 1.7 / 10.1 / 10.2; Properties 5, 7) before any
    AWS client is constructed.

    ``output_dir`` defaults to ``/tmp/outputs`` here — the only writable
    path inside an AWS Lambda execution environment (Requirement 9.4).
    """
    params: dict[str, Any] = {}
    for entry in event.get("parameters", []) or []:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if not isinstance(name, str) or name == "":
            continue
        params[name] = entry.get("value")

    kwargs: dict[str, Any] = {
        "target_account_id": params["target_account_id"],
        "role_arn": params["role_arn"],
        "external_id": params["external_id"],
    }

    if "regions" in params:
        kwargs["regions"] = _coerce_regions(params["regions"])

    # Lambda's writable filesystem is /tmp; default there when the caller
    # does not pass an explicit output_dir (Requirement 9.4).
    kwargs["output_dir"] = params.get("output_dir") or "/tmp/outputs"

    if "include_cost_data" in params:
        kwargs["include_cost_data"] = _coerce_bool(params["include_cost_data"])

    if "cost_lookback_months" in params:
        # int(...) raises ValueError on garbage strings; we let that
        # propagate to the AgentCore caller as a 500 — a malformed integer
        # is a programming error, not a transient failure.
        kwargs["cost_lookback_months"] = int(params["cost_lookback_months"])

    if "scan_profile" in params:
        kwargs["scan_profile"] = params["scan_profile"]

    return DiscoveryRequest(**kwargs)


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AgentCore action group entry point for ``DiscoveryTools.run_discovery``.

    Implements the response shape from ``design.md`` §"As a Bedrock
    AgentCore action group". The handler:

    1. Parses ``event["parameters"]`` (a ``list[{"name", "value"}]``) into
       a :class:`DiscoveryRequest`. ``output_dir`` defaults to
       ``/tmp/outputs`` — the only writable path inside the Lambda
       execution environment (Requirement 9.4).
    2. Drives :meth:`DiscoveryScanner.run` against a fresh
       :class:`SessionManager`. ``DiscoveryRequest`` validation runs
       *before* any AWS API call, so ExternalId / ARN / account-id
       mismatches surface as ``pydantic.ValidationError`` here
       (Requirement 1.7 / 10.1 / 10.2; Properties 5, 7).
    3. Persists the populated :class:`EnvironmentInventory` to disk via
       :class:`InventoryRenderer.write_json` and ``write_markdown`` at the
       paths reported on :class:`DiscoveryResult`. The scanner itself
       returns the *intended* paths; the handler is responsible for the
       actual file writes (per task 11.1).
    4. Returns the AgentCore action-group response shape with a
       ``responseBody.application/json.body`` payload containing
       ``account_id``, ``total_resources``, ``regions_scanned``,
       ``warning_count``, ``json_path``, and ``markdown_path``
       (Requirements 9.5, 12.1, 12.4).

    Fatal errors from the scanner —
    :class:`~src.agent.errors.STSAssumeRoleError` and
    :class:`~src.agent.errors.RegionEnumerationError` — are allowed to
    propagate. AWS Lambda surfaces them to the AgentCore agent as a 500
    with the exception message, which is the correct behaviour per
    Requirement 5.7: a discovery scan that cannot assume the role or
    enumerate regions has nothing useful to report.

    Args:
        event: AgentCore Lambda invocation event. Expected shape::

            {
              "actionGroup": "DiscoveryTools",
              "function": "run_discovery",
              "parameters": [
                {"name": "target_account_id", "value": "987654321098"},
                {"name": "role_arn",          "value": "arn:aws:iam::987654321098:role/AcquireKitReadOnlyRole"},
                {"name": "external_id",       "value": "<shared-secret>"},
                # optional:
                {"name": "regions",            "value": "us-east-1,us-west-2"},
                {"name": "output_dir",         "value": "/tmp/outputs"},
                {"name": "include_cost_data",  "value": "true"},
                {"name": "cost_lookback_months","value": "3"},
              ]
            }

        context: AWS Lambda context object. Unused — present for the
            standard ``handler(event, context)`` signature.

    Returns:
        A dict with the AgentCore action-group response shape. The
        ``body`` key under ``responseBody.application/json`` is a
        ``json.dumps`` string (not a nested dict) — AgentCore expects the
        response body to be string-typed so the LLM can read it directly.
    """
    request = _build_request_from_event(event)

    scanner = DiscoveryScanner(session=SessionManager())
    result = scanner.run(request)

    # The scanner reports the *intended* artefact paths on DiscoveryResult;
    # the handler is responsible for actually writing them (task 11.1). We
    # let any OutputWriteError propagate — Lambda surfaces it as a 500 and
    # the in-memory inventory is recoverable from the exception's
    # ``inventory`` attribute (per ``OutputWriteError`` contract).
    renderer = InventoryRenderer()
    renderer.write_json(result.inventory, Path(result.json_path))
    renderer.write_markdown(result.inventory, Path(result.markdown_path))

    body = json.dumps(
        {
            "account_id": result.inventory.account_id,
            "total_resources": result.inventory.total_resources,
            "regions_scanned": result.inventory.regions_scanned,
            "warning_count": len(result.inventory.warnings),
            "json_path": result.json_path,
            "markdown_path": result.markdown_path,
        }
    )

    return {
        "messageVersion": "1.0",
        "response": {
            "actionGroup": event.get("actionGroup", "DiscoveryTools"),
            "function": event.get("function", "run_discovery"),
            "functionResponse": {
                "responseBody": {
                    "application/json": {
                        "body": body,
                    }
                }
            },
        },
    }


# ---------------------------------------------------------------------------
# CLI entry point — ``python -m src.agent.tools.discovery``
# (Requirements 9.3, 9.4, 9.6; design.md §"As a standalone CLI")
# ---------------------------------------------------------------------------


def _build_cli_parser() -> argparse.ArgumentParser:
    """Construct the ``argparse`` parser for the standalone CLI.

    Factored out of :func:`cli_main` so unit tests can introspect the
    parser without invoking the scanner. The flag names match
    Requirement 9.3 verbatim — the agent and the CLI both produce the same
    ``DiscoveryRequest`` shape (Requirement 9.4).
    """
    parser = argparse.ArgumentParser(
        prog="python -m src.agent.tools.discovery",
        description=(
            "AcquireKit Module 1: read-only AWS account discovery scan. "
            "Produces an EnvironmentInventory JSON and Markdown report "
            "under --output-dir."
        ),
    )
    parser.add_argument(
        "--target-account",
        required=True,
        help="12-digit AWS account ID of the acquired account to scan.",
    )
    parser.add_argument(
        "--role-arn",
        required=True,
        help=(
            "ARN of AcquireKitReadOnlyRole in the acquired account "
            "(e.g. arn:aws:iam::<account-id>:role/AcquireKitReadOnlyRole)."
        ),
    )
    parser.add_argument(
        "--external-id",
        required=True,
        help="ExternalId enforced by the role's trust policy (never logged).",
    )
    parser.add_argument(
        "--regions",
        nargs="*",
        default=None,
        help=(
            "Optional explicit region list. When omitted, every enabled "
            "region of the acquired account is scanned."
        ),
    )
    parser.add_argument(
        "--output-dir",
        default="./outputs",
        help="Directory for inventory.json and inventory.md (default: ./outputs).",
    )
    parser.add_argument(
        "--no-cost",
        action="store_true",
        help="Skip Cost Explorer (faster scans; no cost data in the report).",
    )
    parser.add_argument(
        "--cost-lookback-months",
        type=int,
        default=3,
        help="Number of calendar months covered by Cost Explorer (1-12, default: 3).",
    )
    parser.add_argument(
        "--scan-profile",
        choices=["core", "full"],
        default="core",
        help="Scan scope: 'core' (13 services) or 'full' (core + 14 extended).",
    )
    return parser


def cli_main(argv: list[str] | None = None) -> int:
    """Standalone CLI entry point for ``python -m src.agent.tools.discovery``.

    Implements the contract from ``design.md`` §"As a standalone CLI" and
    Requirements 9.3 / 9.4 / 9.6. The function:

    1. Parses ``argv`` (or ``sys.argv[1:]`` when ``None``) into a
       :class:`DiscoveryRequest`. ``--regions`` with no values produces
       ``[]`` from argparse, which we coerce to ``None`` so the scanner's
       region-enumeration path runs (matching the Lambda handler's
       behaviour when the parameter is absent).
    2. Drives :meth:`DiscoveryScanner.run` against a fresh
       :class:`SessionManager`. ``DiscoveryRequest`` validation runs
       *before* any AWS API call, so an ExternalId / ARN / account-id
       violation surfaces here as ``pydantic.ValidationError`` before the
       scanner contacts STS.
    3. Persists the populated :class:`EnvironmentInventory` to disk via
       :class:`InventoryRenderer`. The scanner reports the *intended*
       artefact paths on :class:`DiscoveryResult`; the entry point is
       responsible for the actual file writes (per task 11.2, mirroring
       :func:`lambda_handler`).
    4. Prints ``json_path``, ``markdown_path``, the resource count, and
       the warning count to ``stdout`` (Requirement 9.6) and returns ``0``.

    Fatal errors from the scanner —
    :class:`~src.agent.errors.STSAssumeRoleError` and
    :class:`~src.agent.errors.RegionEnumerationError` — propagate as
    uncaught exceptions, producing a non-zero exit with a traceback. That
    is the intended operator-visibility behaviour for a CLI: a discovery
    that cannot assume the role or enumerate regions has nothing useful
    to report (Requirement 5.7).

    Args:
        argv: Optional CLI argument list (without the program name). When
            ``None``, :func:`argparse.ArgumentParser.parse_args` falls
            back to ``sys.argv[1:]``. Tests pass an explicit list to
            avoid touching ``sys.argv``.

    Returns:
        Process exit code. ``0`` on success. Non-zero exits surface via
        propagated exceptions or :class:`SystemExit` from argparse on
        bad arguments.
    """
    parser = _build_cli_parser()
    args = parser.parse_args(argv)

    # argparse with ``nargs="*"`` returns ``[]`` when the flag is given with
    # no values (e.g. ``--regions``) and ``None`` when the flag is omitted.
    # The scanner's region-enumeration path keys off ``None``; coerce ``[]``
    # to ``None`` so empty-flag-and-omitted-flag behave identically.
    regions = args.regions if args.regions else None

    request = DiscoveryRequest(
        target_account_id=args.target_account,
        role_arn=args.role_arn,
        external_id=args.external_id,
        regions=regions,
        output_dir=args.output_dir,
        include_cost_data=not args.no_cost,
        cost_lookback_months=args.cost_lookback_months,
        scan_profile=args.scan_profile,
    )

    scanner = DiscoveryScanner(session=SessionManager())
    result = scanner.run(request)

    # Mirror the lambda_handler contract: the scanner reports intended
    # artefact paths; the entry point is responsible for writing them.
    renderer = InventoryRenderer()
    renderer.write_json(result.inventory, Path(result.json_path))
    renderer.write_markdown(result.inventory, Path(result.markdown_path))

    # Print to stdout per Requirement 9.6. ``print`` writes to ``sys.stdout``
    # so test harnesses can capture this with ``capsys``.
    print(f"json_path: {result.json_path}")
    print(f"markdown_path: {result.markdown_path}")
    print(f"resources: {result.inventory.total_resources}")
    print(f"warnings: {len(result.inventory.warnings)}")

    return 0


__all__ = [
    "ACCOUNT_ID_PATTERN",
    "ROLE_ARN_PATTERN",
    "CloudFormationCollector",
    "ConfigCollector",
    "CostExplorerCollector",
    "CrossAccountReferenceCollector",
    "DiscoveryRequest",
    "DiscoveryResult",
    "DiscoveryScanner",
    "Ec2InstanceCollector",
    "EcsCollector",
    "EksCollector",
    "GlobalCollector",
    "IamCollector",
    "LambdaCollector",
    "RdsCollector",
    "RegionalCollector",
    "ResourceExplorerCollector",
    "S3BucketCollector",
    "SecurityGroupCollector",
    "VpcCollector",
    "cli_main",
    "lambda_handler",
]


# ---------------------------------------------------------------------------
# ``python -m src.agent.tools.discovery`` guard
# (Requirement 9.3, design.md §"As a standalone CLI")
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    raise SystemExit(cli_main())
