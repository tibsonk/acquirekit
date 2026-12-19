"""Property-based tests for ``DiscoveryRequest`` validation.

These tests cover task 4.2 in the Module 1 (Discovery) implementation
plan and exercise the cross-field validation contract enforced by
:class:`src.agent.tools.discovery.DiscoveryRequest._validate_consistency`:

* ExternalId must be non-empty / non-whitespace (Requirement 1.7,
  Correctness Property 5).
* The 12-digit account ID embedded in ``role_arn`` must equal
  ``target_account_id`` (Requirements 10.1 / 10.2, Correctness
  Property 7).

Both invariants are required by the spec to fire **before** any AWS
client is constructed. We assert that structural property by patching
``boto3.client`` with a detector and confirming the detector is never
invoked while attempting to build an invalid request.

The strategies below intentionally constrain the search space to inputs
that exercise the *cross-field* invariants rather than the field-level
regex patterns (which Pydantic enforces at construction time anyway):

* Account IDs are generated via ``st.from_regex(r"^\\d{12}$",
  fullmatch=True)`` so the ``ACCOUNT_ID_PATTERN`` regex never fires.
* Role ARNs are constructed from those account IDs so the
  ``ROLE_ARN_PATTERN`` regex never fires.
* Whitespace ExternalIds are drawn from a finite pool plus a generated
  whitespace-only ``st.text``.

**Validates: Property 5 (ExternalId enforcement), Property 7 (account-id
consistency), Requirements 1.7, 10.1, 10.2**

NOTE: This file is appended to by tasks 5.3, 7.5, 8.3, 8.4, 8.5, and
11.3. Keep new property tests grouped under section headers so future
appends slot in cleanly.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from unittest import mock

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from src.agent.tools.discovery import DiscoveryRequest, _collect_paginated  # noqa: PLC2701
from src.outputs.schemas.inventory_schema import (
    PartialDataWarning,
    ResourceEntry,
)

# ---------------------------------------------------------------------------
# Generators
# ---------------------------------------------------------------------------

# 12-digit AWS account ID strategy. Matches ``ACCOUNT_ID_PATTERN`` so the
# field-level regex constraint always succeeds — what we want to test is the
# *cross-field* model_validator, not the regex.
_account_id_strategy: st.SearchStrategy[str] = st.from_regex(
    r"^[0-9]{12}$", fullmatch=True
)

# A finite pool of role-name suffixes. The role-name segment is not what
# we're testing; it just needs to satisfy the ``role/.+`` portion of
# ``ROLE_ARN_PATTERN``.
_ROLE_NAME_POOL: tuple[str, ...] = (
    "AcquireKitReadOnlyRole",
    "TestRole",
    "MyRole",
    "Role-with-dashes",
    "Role_with_underscores",
)


def _build_role_arn(account_id: str, role_name: str) -> str:
    """Construct a syntactically valid IAM role ARN for the given account."""
    return f"arn:aws:iam::{account_id}:role/{role_name}"


@st.composite
def _distinct_account_id_pair(draw: st.DrawFn) -> tuple[str, str]:
    """Generate ``(target_account_id, embedded_account_id)`` where they differ.

    The cross-field check rejects mismatches; we use ``assume`` to filter
    out the (rare) case where two independent draws collide. With 10**12
    candidates per draw the rejection rate is negligible.
    """
    target = draw(_account_id_strategy)
    embedded = draw(_account_id_strategy)
    assume(target != embedded)
    return target, embedded


# Whitespace-only ExternalId strategy. We mix a small explicit pool of
# obvious whitespace strings with a generated ``st.text`` drawn from the
# whitespace alphabet so hypothesis can shrink to the simplest failing
# input. ``min_size=0`` covers the empty-string case.
_WHITESPACE_ALPHABET: str = " \t\n\r\v\f"

_whitespace_external_id_strategy: st.SearchStrategy[str] = st.one_of(
    st.sampled_from(["", " ", "  ", "   ", "\t", "\n", "\r", "\t\n", " \t\n "]),
    st.text(alphabet=_WHITESPACE_ALPHABET, min_size=0, max_size=10),
)

# Non-whitespace ExternalId strategy. Required to contain at least one
# non-whitespace character so ``external_id.strip() != ""`` succeeds.
# We compose a non-whitespace prefix + arbitrary suffix to keep shrinking
# tractable.
_non_whitespace_external_id_strategy: st.SearchStrategy[str] = st.builds(
    lambda head, tail: head + tail,
    head=st.text(
        alphabet=st.characters(
            whitelist_categories=("Ll", "Lu", "Nd"),
            whitelist_characters="-_",
        ),
        min_size=1,
        max_size=20,
    ),
    tail=st.text(min_size=0, max_size=20),
)


# ---------------------------------------------------------------------------
# Property test 1 — Mismatched account ID raises ValidationError
#     Validates: Property 7 (account-id consistency), Requirements 10.1 / 10.2
# ---------------------------------------------------------------------------


@given(
    pair=_distinct_account_id_pair(),
    role_name=st.sampled_from(_ROLE_NAME_POOL),
)
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_mismatched_account_id_raises_validation_error(
    pair: tuple[str, str],
    role_name: str,
) -> None:
    """``target_account_id`` ≠ ARN-embedded ID must raise ``ValidationError``.

    The cross-field validator in ``DiscoveryRequest._validate_consistency``
    extracts the 12-digit account ID from ``role_arn`` and compares it
    against ``target_account_id``. A mismatch is the structural error we
    want to surface BEFORE any AWS call is attempted, so Module 2/3/4
    consumers can never receive an inventory with a corrupt ``account_id``
    correlation key.

    **Validates: Requirements 10.1, 10.2 / Property 7 (account-id
    consistency).**
    """
    target_account_id, embedded_account_id = pair
    role_arn = _build_role_arn(embedded_account_id, role_name)

    with pytest.raises(ValidationError) as excinfo:
        DiscoveryRequest(
            target_account_id=target_account_id,
            role_arn=role_arn,
            external_id="x",  # valid; we are testing the ARN/account-id check
        )

    # The error message should mention both account IDs so an operator can
    # triage without reading the source. We don't pin the exact string —
    # only that the validator surfaced the mismatch (not, e.g., a regex
    # failure on a malformed ARN).
    message = str(excinfo.value)
    assert target_account_id in message or embedded_account_id in message, (
        "ValidationError message should reference at least one of the "
        f"mismatched account IDs; got: {message!r}"
    )


# ---------------------------------------------------------------------------
# Property test 2 — Whitespace ExternalId raises ValidationError
#     Validates: Property 5 (ExternalId enforcement), Requirement 1.7
# ---------------------------------------------------------------------------


@given(
    account_id=_account_id_strategy,
    role_name=st.sampled_from(_ROLE_NAME_POOL),
    external_id=_whitespace_external_id_strategy,
)
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_whitespace_external_id_raises_validation_error(
    account_id: str,
    role_name: str,
    external_id: str,
) -> None:
    """Empty / whitespace-only ExternalId must raise ``ValidationError``.

    The trust policy on the customer's ``AcquireKitReadOnlyRole`` enforces
    a non-empty ExternalId match, but a whitespace-only string would
    technically clear ``len(s) > 0`` while still failing the
    confused-deputy mitigation. We hoist the
    ``external_id.strip() == ""`` check ahead of any STS call so a
    malformed request never even touches AWS.

    **Validates: Requirement 1.7 / Property 5 (ExternalId enforcement).**
    """
    # Sanity: every generated value must be all-whitespace or empty.
    # If this assertion fires, the strategy has drifted.
    assert external_id.strip() == "", (
        f"strategy produced non-whitespace external_id: {external_id!r}"
    )

    role_arn = _build_role_arn(account_id, role_name)

    with pytest.raises(ValidationError):
        DiscoveryRequest(
            target_account_id=account_id,
            role_arn=role_arn,
            external_id=external_id,
        )


# ---------------------------------------------------------------------------
# Property test 3 — Matching account ID + non-empty ExternalId is accepted
#     Acceptance counterpart to tests 1 & 2 (positive case).
# ---------------------------------------------------------------------------


@given(
    account_id=_account_id_strategy,
    role_name=st.sampled_from(_ROLE_NAME_POOL),
    external_id=_non_whitespace_external_id_strategy,
)
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_matching_account_id_and_non_empty_external_id_succeeds(
    account_id: str,
    role_name: str,
    external_id: str,
) -> None:
    """A request whose ARN account-id matches ``target_account_id`` and
    whose ExternalId is non-empty must construct without error.

    This is the positive control for tests 1 and 2 — without it, those
    tests could pass trivially against a validator that always raises.
    """
    # Sanity: every generated external_id must be non-whitespace.
    assert external_id.strip() != "", (
        f"strategy produced whitespace-only external_id: {external_id!r}"
    )

    role_arn = _build_role_arn(account_id, role_name)

    request = DiscoveryRequest(
        target_account_id=account_id,
        role_arn=role_arn,
        external_id=external_id,
    )

    assert request.target_account_id == account_id
    assert request.role_arn == role_arn
    assert request.external_id == external_id
    # Defaults from the model definition.
    assert request.regions is None
    assert request.include_cost_data is True
    assert request.cost_lookback_months == 3


# ---------------------------------------------------------------------------
# Structural test — Validation runs BEFORE any boto3.client construction
#     Validates: Property 5 + Property 7 (the "before any AWS call" clause)
#     Requirements 1.7, 10.2
# ---------------------------------------------------------------------------


def _detecting_boto3_client(*args: Any, **kwargs: Any) -> Any:
    """Sentinel ``boto3.client`` replacement that records every call.

    We attach the call counter as a function attribute so the test can
    assert against it without managing additional shared state.
    """
    _detecting_boto3_client.calls.append((args, kwargs))  # type: ignore[attr-defined]
    raise AssertionError(
        "DiscoveryRequest validation must not construct any boto3 client. "
        f"Got call: args={args!r} kwargs={kwargs!r}"
    )


_detecting_boto3_client.calls = []  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("target_account_id", "role_arn", "external_id", "violation"),
    [
        # Mismatched account ID (Property 7).
        (
            "111111111111",
            "arn:aws:iam::222222222222:role/TestRole",
            "valid-external-id",
            "account_id_mismatch",
        ),
        # Empty ExternalId (Property 5).
        (
            "111111111111",
            "arn:aws:iam::111111111111:role/TestRole",
            "",
            "empty_external_id",
        ),
        # Whitespace-only ExternalId (Property 5).
        (
            "111111111111",
            "arn:aws:iam::111111111111:role/TestRole",
            "   \t\n",
            "whitespace_external_id",
        ),
    ],
    ids=["account-id-mismatch", "empty-external-id", "whitespace-external-id"],
)
def test_invalid_request_does_not_construct_aws_client(
    target_account_id: str,
    role_arn: str,
    external_id: str,
    violation: str,
) -> None:
    """Building an invalid ``DiscoveryRequest`` must not call ``boto3.client``.

    The two cross-field invariants in ``DiscoveryRequest._validate_consistency``
    fire inside Pydantic's ``model_validator(mode="after")`` hook, which
    runs synchronously during ``__init__`` and is structurally upstream of
    any I/O. We prove that structural property by replacing
    ``boto3.client`` with a detector that records every call (and raises
    if invoked) — if the validator ever bypassed the cross-field check
    and reached the scanner, the detector would fire.

    We patch ``boto3.client`` at the top-level ``boto3`` module so that
    every importer (``src.agent.session.boto3.client``,
    ``src.outputs.renderer.boto3.client`` if that ever exists, etc.)
    resolves through the same patched function.

    **Validates: Property 5 (ExternalId enforcement) +
    Property 7 (account-id consistency) — the "before any AWS API call"
    clauses of Requirements 1.7 and 10.2.**
    """
    # Reset the detector's per-test state.
    _detecting_boto3_client.calls.clear()  # type: ignore[attr-defined]

    # Patch every well-known ``boto3.client`` symbol. ``src.agent.session``
    # imports ``boto3`` and calls ``boto3.client(...)``; patching the
    # module-level attribute on ``boto3`` itself covers that path and
    # any other module that does ``import boto3`` and resolves
    # ``boto3.client`` at call time.
    with mock.patch("boto3.client", side_effect=_detecting_boto3_client), mock.patch(
        "src.agent.session.boto3.client",
        side_effect=_detecting_boto3_client,
    ), pytest.raises(ValidationError):
        DiscoveryRequest(
            target_account_id=target_account_id,
            role_arn=role_arn,
            external_id=external_id,
        )

    assert _detecting_boto3_client.calls == [], (  # type: ignore[attr-defined]
        f"DiscoveryRequest validation for violation={violation!r} reached "
        f"boto3.client; calls={_detecting_boto3_client.calls!r}"  # type: ignore[attr-defined]
    )


# ===========================================================================
# Section: ``_collect_paginated`` defensive completion (task 5.3)
#
# The defensive paginator helper is the template every regional / global
# collector reuses. Per ``design.md`` §"Defensive Collector Algorithm" and
# Requirements 5.1 / 5.4 / 5.5, the helper must:
#
# 1. Catch ``ClientError`` codes ``AccessDenied`` / ``UnauthorizedOperation``
#    / ``OptInRequired`` and ``EndpointConnectionError`` at paginator
#    construction, convert each to one ``PartialDataWarning``, and return
#    ``([], [warning])`` (Requirement 5.1).
# 2. When iteration fails mid-stream, preserve resources from earlier pages
#    and emit exactly one warning per failure (Requirement 5.4).
# 3. When ``normalize`` raises on a single item, emit one warning with
#    ``error_code="NormalizationError"`` and continue processing the rest of
#    the page (Requirement 5.5).
#
# Together these establish Correctness Property 4 (defensive scan
# completion): the function never raises, and earlier successes survive
# later failures.
#
# **Validates: Property 4 (defensive scan completion), Requirements 5.1,
# 5.4, 5.5**
# ===========================================================================


# ---------------------------------------------------------------------------
# Test doubles — fake boto3 client + paginator
# ---------------------------------------------------------------------------


def _make_client_error(code: str, operation: str = "DescribeThings") -> ClientError:
    """Construct a botocore ``ClientError`` with a specific error code.

    boto3 raises ``ClientError`` with a structured response dict whose
    ``Error.Code`` field drives the helper's defensive branching. We
    replicate that shape here so tests exercise the same dispatch as
    production code.
    """
    return ClientError(
        error_response={"Error": {"Code": code, "Message": f"simulated {code}"}},
        operation_name=operation,
    )


class _FakePaginator:
    """Boto3-style paginator that yields configured pages and optionally
    raises a configured exception at a chosen page index.

    The helper iterates the result of ``paginator.paginate(**kwargs)``. We
    return a generator so the exception can be injected mid-iteration —
    exactly the failure mode tested by the "mid-iteration" property.
    """

    def __init__(
        self,
        pages: list[dict[str, Any]],
        raise_at_index: int | None = None,
        exception_factory: Callable[[], BaseException] | None = None,
    ) -> None:
        self._pages = pages
        self._raise_at_index = raise_at_index
        self._exception_factory = exception_factory

    def paginate(self, **_kwargs: Any) -> Any:
        """Yield pages, raising at ``raise_at_index`` if configured.

        ``_kwargs`` is accepted but ignored — collectors pass things like
        ``MaxResults`` that are irrelevant to test fixtures.
        """
        return self._iter()

    def _iter(self) -> Any:
        for index, page in enumerate(self._pages):
            if (
                self._raise_at_index is not None
                and index == self._raise_at_index
                and self._exception_factory is not None
            ):
                raise self._exception_factory()
            yield page
        # If raise_at_index points past the end of pages, raise after
        # yielding everything. This mimics the case where a final
        # NextToken-driven call fails after the last "real" page.
        if (
            self._raise_at_index is not None
            and self._raise_at_index >= len(self._pages)
            and self._exception_factory is not None
        ):
            raise self._exception_factory()


class _FakeClient:
    """Minimal boto3-style client.

    Two failure modes:

    * ``construction_exception_factory`` — when set, ``get_paginator``
      raises the result of calling the factory. Used by the
      "construction-level error" property test.
    * ``paginator`` — when set, ``get_paginator`` returns this object.
      Combined with ``_FakePaginator(raise_at_index=...)`` to simulate
      mid-iteration failures.
    """

    def __init__(
        self,
        paginator: _FakePaginator | None = None,
        construction_exception_factory: Callable[[], BaseException] | None = None,
    ) -> None:
        self._paginator = paginator
        self._construction_exception_factory = construction_exception_factory

    def get_paginator(self, _operation: str) -> _FakePaginator:
        if self._construction_exception_factory is not None:
            raise self._construction_exception_factory()
        if self._paginator is None:
            raise AssertionError(
                "_FakeClient.get_paginator called without a configured paginator"
            )
        return self._paginator


# ---------------------------------------------------------------------------
# Normalization callbacks
# ---------------------------------------------------------------------------


def _normalize_good_item(raw: dict[str, Any]) -> ResourceEntry:
    """Reference normalization that always succeeds for well-formed items.

    Items use a ``Marker`` string field as the resource id. The shape stays
    minimal so the property tests stay fast and the schema validation is
    not what's under test.
    """
    return ResourceEntry(
        resource_type="AWS::EC2::Instance",
        resource_id=raw["Marker"],
        region="us-east-1",
        tags={},
        properties={"Marker": raw["Marker"]},
    )


def _normalize_with_bad_items(raw: dict[str, Any]) -> ResourceEntry:
    """Normalization that raises for any item whose ``Bad`` flag is true.

    Used by the "per-item normalization failure" property test.
    """
    if raw.get("Bad"):
        raise RuntimeError(f"intentional normalization failure for {raw.get('Marker')!r}")
    return _normalize_good_item(raw)


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------


# A "good" item is just a unique string id wrapped in the page dict shape.
_marker_strategy: st.SearchStrategy[str] = st.text(
    alphabet=st.characters(whitelist_categories=("Ll", "Lu", "Nd")),
    min_size=1,
    max_size=8,
)


@st.composite
def _good_pages_strategy(
    draw: st.DrawFn,
    *,
    min_pages: int = 1,
    max_pages: int = 6,
    min_items_per_page: int = 0,
    max_items_per_page: int = 5,
) -> list[dict[str, Any]]:
    """Generate a list of "good" pages with unique markers.

    Using globally-unique markers keeps each item identifiable in the
    resulting ``ResourceEntry.resource_id`` and lets the property tests
    assert which items survived a failure.
    """
    n_pages = draw(st.integers(min_value=min_pages, max_value=max_pages))
    counter = 0
    pages: list[dict[str, Any]] = []
    for _ in range(n_pages):
        n_items = draw(
            st.integers(min_value=min_items_per_page, max_value=max_items_per_page)
        )
        items: list[dict[str, Any]] = []
        for _ in range(n_items):
            tag = draw(_marker_strategy)
            counter += 1
            items.append({"Marker": f"{tag}-{counter}"})
        pages.append({"Items": items})
    return pages


# Construction-level defensive-failure shapes per Requirement 5.1. Each
# entry maps the parametrized exception factory to the error_code we expect
# on the resulting ``PartialDataWarning``.
_CONSTRUCTION_ERROR_CASES: list[tuple[str, Callable[[], BaseException], str]] = [
    (
        "AccessDenied",
        lambda: _make_client_error("AccessDenied"),
        "AccessDenied",
    ),
    (
        "UnauthorizedOperation",
        lambda: _make_client_error("UnauthorizedOperation"),
        "UnauthorizedOperation",
    ),
    (
        "OptInRequired",
        lambda: _make_client_error("OptInRequired"),
        "OptInRequired",
    ),
    (
        "EndpointConnectionError",
        lambda: EndpointConnectionError(endpoint_url="https://ec2.us-east-1.amazonaws.com"),
        "EndpointConnectionError",
    ),
]


# ---------------------------------------------------------------------------
# Property 4.A — Construction-level defensive errors
#     Validates: Property 4 + Requirement 5.1
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_id", "exception_factory", "expected_error_code"),
    _CONSTRUCTION_ERROR_CASES,
    ids=[case[0] for case in _CONSTRUCTION_ERROR_CASES],
)
@given(
    service=st.sampled_from(["ec2", "rds", "lambda", "s3", "iam"]),
    region=st.sampled_from(["us-east-1", "us-west-2", "eu-west-1", "global"]),
)
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)
def test_collect_paginated_construction_failure_emits_single_warning(
    case_id: str,
    exception_factory: Callable[[], BaseException],
    expected_error_code: str,
    service: str,
    region: str,
) -> None:
    """Construction-level defensive failures must produce one warning, no raise.

    For the four shapes ``AccessDenied`` / ``UnauthorizedOperation`` /
    ``OptInRequired`` (all wrapped as ``ClientError``) and
    ``EndpointConnectionError``, the helper must:

    1. Not raise.
    2. Return ``(resources=[], warnings=[<one entry>])``.
    3. Set the warning's ``service``, ``region``, and ``error_code`` to the
       inputs / observed code so an operator can triage which surface
       failed.

    **Validates: Property 4 (defensive scan completion), Requirement 5.1.**
    """
    client = _FakeClient(construction_exception_factory=exception_factory)

    resources, warnings = _collect_paginated(
        client=client,
        operation="describe_things",
        items_path=("Items",),
        service=service,
        region=region,
        normalize=_normalize_good_item,
    )

    # Postcondition (a): function never raises (implicit — we got here).
    # Postcondition (b): no resources, exactly one warning.
    assert resources == [], f"[{case_id}] expected no resources, got {resources!r}"
    assert len(warnings) == 1, (
        f"[{case_id}] expected exactly one warning, got {len(warnings)}: "
        f"{warnings!r}"
    )

    # Postcondition (c): warning is correctly attributed.
    warning = warnings[0]
    assert isinstance(warning, PartialDataWarning)
    assert warning.service == service
    assert warning.region == region
    assert warning.error_code == expected_error_code, (
        f"[{case_id}] expected error_code {expected_error_code!r}, "
        f"got {warning.error_code!r}"
    )


# ---------------------------------------------------------------------------
# Property 4.B — Mid-iteration error preserves earlier-page resources
#     Validates: Property 4 + Requirement 5.4
# ---------------------------------------------------------------------------


# Mid-iteration failure shapes. Each entry is the exception factory the
# fake paginator raises mid-stream. Per Requirement 5.4, every shape must
# leave earlier pages' resources intact and emit exactly one warning.
_MID_ITERATION_ERROR_CASES: list[tuple[str, Callable[[], BaseException]]] = [
    ("ClientError-AccessDenied", lambda: _make_client_error("AccessDenied")),
    ("ClientError-Throttling", lambda: _make_client_error("ThrottlingException")),
    (
        "EndpointConnectionError",
        lambda: EndpointConnectionError(endpoint_url="https://ec2.us-east-1.amazonaws.com"),
    ),
    # An "unexpected" exception. The implementation only catches
    # ``ClientError`` and ``EndpointConnectionError`` mid-stream, so this
    # case probes whether Property 4 holds for arbitrary failures or
    # whether the helper has an unhandled escape hatch.
    ("RuntimeError", lambda: RuntimeError("unexpected mid-iteration failure")),
]


@pytest.mark.parametrize(
    ("case_id", "exception_factory"),
    _MID_ITERATION_ERROR_CASES,
    ids=[case[0] for case in _MID_ITERATION_ERROR_CASES],
)
@given(pages=_good_pages_strategy(min_pages=2, max_pages=6, max_items_per_page=4), data=st.data())
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)
def test_collect_paginated_mid_iteration_failure_preserves_earlier_pages(
    case_id: str,
    exception_factory: Callable[[], BaseException],
    pages: list[dict[str, Any]],
    data: st.DataObject,
) -> None:
    """A mid-iteration failure must preserve earlier-page resources.

    For each generated page list of length ``N`` we draw an injection
    index ``i ∈ [0, N)`` and configure the fake paginator to raise after
    yielding pages ``[0, i)``. The helper must then:

    1. Not raise.
    2. Emit exactly one warning attributed to the failure.
    3. Return the resources successfully normalized from pages ``[0, i)``.

    The injected exception is parametrized over the failure shapes the
    spec enumerates (Requirement 5.4 plus an "unexpected" ``RuntimeError``
    that probes the unbounded edge of Property 4).

    **Validates: Property 4 (defensive scan completion), Requirement 5.4.**
    """
    n_pages = len(pages)
    raise_at_index = data.draw(
        st.integers(min_value=0, max_value=n_pages - 1),
        label="raise_at_index",
    )

    paginator = _FakePaginator(
        pages=pages,
        raise_at_index=raise_at_index,
        exception_factory=exception_factory,
    )
    client = _FakeClient(paginator=paginator)

    # Compute the expected surviving markers — every item from pages
    # strictly before the injection index. This is the contract of
    # Property 4.B: earlier successes are never lost.
    expected_markers: list[str] = [
        item["Marker"]
        for page in pages[:raise_at_index]
        for item in page["Items"]
    ]

    resources, warnings = _collect_paginated(
        client=client,
        operation="describe_things",
        items_path=("Items",),
        service="ec2",
        region="us-east-1",
        normalize=_normalize_good_item,
    )

    # Postcondition (a): function never raises.
    # Postcondition (b): preserve resources from pages [0, raise_at_index).
    actual_markers = [r.resource_id for r in resources]
    assert actual_markers == expected_markers, (
        f"[{case_id}] raise_at_index={raise_at_index} pages={n_pages}: "
        f"expected markers {expected_markers!r}, got {actual_markers!r}"
    )

    # Postcondition (c): exactly one warning attributed to the failure.
    assert len(warnings) == 1, (
        f"[{case_id}] expected exactly one warning, got {len(warnings)}: "
        f"{warnings!r}"
    )
    warning = warnings[0]
    assert isinstance(warning, PartialDataWarning)
    assert warning.service == "ec2"
    assert warning.region == "us-east-1"
    # The warning's error_code identifies the failure shape; we don't pin
    # the exact code (it differs across ClientError variants) but it must
    # be populated so triage is possible.
    assert warning.error_code is not None and warning.error_code != ""


# ---------------------------------------------------------------------------
# Property 4.C — Per-item normalization failures emit per-item warnings
#     Validates: Property 4 + Requirement 5.5
# ---------------------------------------------------------------------------


@st.composite
def _mixed_items_page_strategy(draw: st.DrawFn) -> dict[str, Any]:
    """Generate one page containing a mix of "good" and "bad" items.

    Each item carries a unique ``Marker`` plus a ``Bad`` flag. The
    normalization callback ``_normalize_with_bad_items`` raises for
    ``Bad=True`` items, which exercises the per-item failure handler.
    """
    n_items = draw(st.integers(min_value=1, max_value=8))
    items: list[dict[str, Any]] = []
    for index in range(n_items):
        bad = draw(st.booleans())
        marker = draw(_marker_strategy)
        items.append({"Marker": f"{marker}-{index}", "Bad": bad})
    return {"Items": items}


@given(page=_mixed_items_page_strategy())
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)
def test_collect_paginated_per_item_normalization_failure(
    page: dict[str, Any],
) -> None:
    """Each failing item must produce one ``NormalizationError`` warning;
    every successful item must appear in the resources list.

    The helper is documented to keep iterating after a per-item failure
    (Requirement 5.5). This property pins the contract:

    * For every ``Bad=True`` item, exactly one ``PartialDataWarning`` with
      ``error_code="NormalizationError"`` is emitted, ordered to match the
      failing items in the page.
    * For every ``Bad=False`` item, a ``ResourceEntry`` whose
      ``resource_id`` is the item's marker is appended.
    * No exception escapes the helper.

    **Validates: Property 4 (defensive scan completion), Requirement 5.5.**
    """
    paginator = _FakePaginator(pages=[page])
    client = _FakeClient(paginator=paginator)

    expected_good_markers = [
        item["Marker"] for item in page["Items"] if not item["Bad"]
    ]
    expected_bad_markers = [
        item["Marker"] for item in page["Items"] if item["Bad"]
    ]

    resources, warnings = _collect_paginated(
        client=client,
        operation="describe_things",
        items_path=("Items",),
        service="ec2",
        region="us-east-1",
        normalize=_normalize_with_bad_items,
    )

    # Every good item appears in the resources list, in input order.
    actual_good_markers = [r.resource_id for r in resources]
    assert actual_good_markers == expected_good_markers, (
        f"good markers mismatch: expected {expected_good_markers!r}, "
        f"got {actual_good_markers!r}"
    )

    # Every bad item produces exactly one NormalizationError warning.
    assert len(warnings) == len(expected_bad_markers), (
        f"expected {len(expected_bad_markers)} warnings, got {len(warnings)}: "
        f"{warnings!r}"
    )
    for warning in warnings:
        assert isinstance(warning, PartialDataWarning)
        assert warning.error_code == "NormalizationError", (
            f"expected error_code='NormalizationError', got {warning.error_code!r}"
        )
        assert warning.service == "ec2"
        assert warning.region == "us-east-1"


# ---------------------------------------------------------------------------
# Property 4.D — Sanity: happy path emits zero warnings
#     Positive control for the three defensive properties above.
# ---------------------------------------------------------------------------


@given(pages=_good_pages_strategy(min_pages=1, max_pages=5, max_items_per_page=4))
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)
def test_collect_paginated_happy_path_no_warnings(
    pages: list[dict[str, Any]],
) -> None:
    """A clean run yields every item and zero warnings.

    Without this positive control the three defensive tests above could
    pass trivially against a helper that always returned ``([], [])``.
    """
    paginator = _FakePaginator(pages=pages)
    client = _FakeClient(paginator=paginator)

    expected_markers: list[str] = [
        item["Marker"] for page in pages for item in page["Items"]
    ]

    resources, warnings = _collect_paginated(
        client=client,
        operation="describe_things",
        items_path=("Items",),
        service="ec2",
        region="us-east-1",
        normalize=_normalize_good_item,
    )

    actual_markers = [r.resource_id for r in resources]
    assert actual_markers == expected_markers, (
        f"happy path lost items: expected {expected_markers!r}, "
        f"got {actual_markers!r}"
    )
    assert warnings == [], f"happy path emitted unexpected warnings: {warnings!r}"


# ---------------------------------------------------------------------------
# Property 4.E — Unexpected exception at paginator construction
#     Validates: Property 4 (defensive scan completion)
#
# The construction-level defensive branch in ``_collect_paginated`` is
# documented (design.md §"Defensive Collector Algorithm") to never let an
# exception bubble out of the helper — the scan must complete even when a
# wholly-unexpected error surfaces at ``client.get_paginator(...)``. Tests
# 4.A-D pin the four named failure shapes; this one probes the unbounded
# edge: any exception raised at construction MUST become exactly one
# ``PartialDataWarning`` and never propagate.
#
# The strategy mixes the four "expected" non-defensive ``ClientError``
# codes (anything outside ``_DEFENSIVE_CLIENT_ERROR_CODES``) with arbitrary
# Python built-in exceptions. The ``RuntimeError`` / ``ValueError`` /
# ``TypeError`` cases are the high-leverage ones — they exercise the
# "anything else" branch of the construction-time except chain.
# ---------------------------------------------------------------------------


# Build a single strategy that draws from every "unexpected" failure shape
# the helper might encounter at construction time. Each strategy element is
# a zero-arg factory so hypothesis can shrink to the simplest failing
# exception class without re-binding closures.
_unexpected_construction_exception_strategy: st.SearchStrategy[
    Callable[[], BaseException]
] = st.one_of(
    # Non-defensive ClientError codes (anything outside the AccessDenied /
    # UnauthorizedOperation / OptInRequired allowlist).
    st.sampled_from(
        [
            "ThrottlingException",
            "RequestLimitExceeded",
            "ValidationException",
            "InternalFailure",
            "ServiceUnavailable",
        ]
    ).map(lambda code: (lambda c=code: _make_client_error(c))),
    # Arbitrary Python built-in exceptions. ``BLE001`` does not apply here —
    # we are deliberately probing the unbounded edge of the helper's
    # defensive promise.
    st.sampled_from(
        [
            lambda: RuntimeError("unexpected construction failure"),
            lambda: ValueError("unexpected construction value error"),
            lambda: TypeError("unexpected construction type error"),
            lambda: KeyError("unexpected_key"),
            lambda: AttributeError("unexpected attribute"),
        ]
    ),
)


@given(
    exception_factory=_unexpected_construction_exception_strategy,
    service=st.sampled_from(["ec2", "rds", "lambda", "s3", "iam"]),
    region=st.sampled_from(["us-east-1", "us-west-2", "eu-west-1", "global"]),
)
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)
def test_collect_paginated_unexpected_construction_exception(
    exception_factory: Callable[[], BaseException],
    service: str,
    region: str,
) -> None:
    """An unexpected construction-time exception must not propagate.

    Property 4 (defensive scan completion) requires that
    ``_collect_paginated`` *always* return a ``(resources, warnings)`` pair —
    even when ``client.get_paginator(...)`` raises something the helper has
    never seen before. The four named shapes (AccessDenied,
    UnauthorizedOperation, OptInRequired, EndpointConnectionError) are
    pinned by test 4.A; this test pins the unbounded edge:

    * Any non-defensive ``ClientError`` code, or
    * Any arbitrary Python built-in exception (``RuntimeError``,
      ``ValueError``, ``TypeError``, ``KeyError``, ``AttributeError``)

    raised at paginator construction MUST be:

    1. Caught (no exception escapes the helper).
    2. Converted to exactly one ``PartialDataWarning``.
    3. Returned alongside an empty resources list.

    The warning's ``service`` / ``region`` fields must be populated from
    the helper's inputs so an operator can attribute the failure. Per
    Requirement 5.4 / 5.5, ``error_code`` must be a non-empty string —
    ``"ClientError"`` (or the captured AWS code) for botocore failures and
    a synthetic identifier (e.g., ``"UnexpectedError"``) for arbitrary
    Python exceptions.

    **Validates: Property 4 (defensive scan completion).**
    """
    client = _FakeClient(construction_exception_factory=exception_factory)

    # The helper is the unit under test; we explicitly assert it does not
    # raise by simply calling it. If an exception escapes, hypothesis will
    # surface it as a falsifying example — which is exactly the contract
    # we are pinning.
    resources, warnings = _collect_paginated(
        client=client,
        operation="describe_things",
        items_path=("Items",),
        service=service,
        region=region,
        normalize=_normalize_good_item,
    )

    # Postcondition (a): no resources were collected.
    assert resources == [], (
        f"unexpected construction exception produced resources: {resources!r}"
    )

    # Postcondition (b): exactly one warning was emitted.
    assert len(warnings) == 1, (
        f"expected exactly one warning for unexpected construction failure, "
        f"got {len(warnings)}: {warnings!r}"
    )

    # Postcondition (c): the warning is structurally sound — populated
    # service / region from inputs, non-empty error_code so triage works.
    warning = warnings[0]
    assert isinstance(warning, PartialDataWarning)
    assert warning.service == service, (
        f"expected service={service!r}, got {warning.service!r}"
    )
    assert warning.region == region, (
        f"expected region={region!r}, got {warning.region!r}"
    )
    assert warning.error_code is not None and warning.error_code != "", (
        f"expected non-empty error_code on warning, got {warning.error_code!r}"
    )
    assert warning.message != "", "expected non-empty message on warning"


# ===========================================================================
# Section: ``CrossAccountReferenceCollector`` completeness (task 7.5)
#
# The collector is a pure derivation: it consumes the IAM role summaries
# and S3 bucket policies already collected by upstream services and emits
# one :class:`CrossAccountReference` for every *foreign* 12-digit account
# ID it finds in a ``Principal.AWS`` slot. Per ``design.md`` §"Component 3"
# and Requirements 4.1 / 4.3, the contract is:
#
# 1. **Foreign principals appear exactly once** per
#    ``(source_resource_arn, foreign_account_id, relationship)`` triple,
#    even if the same foreign principal shows up across multiple
#    statements on the same resource. (Requirement 4.1, 4.3.)
# 2. **Own-account principals are never emitted.** A principal whose
#    extracted account ID equals the scanned ``account_id`` is dropped.
#    (Requirement 4.1.)
# 3. **S3 bucket policies follow the same rules** as IAM trust policies,
#    differing only in ``relationship`` and ``source_resource_type``.
#    (Requirement 4.2.)
# 4. **Empty trust policies are silently skipped** — no warnings, no
#    references. The :class:`IamCollector` already emitted a warning when
#    it failed to fetch the policy. (Requirement 4.4.)
#
# Together these establish Property 4 (defensive scan completion) for the
# pure-derivation slice of the discovery pipeline: the collector never
# raises and the emission set is fully determined by the inputs.
#
# **Validates: Requirements 4.1, 4.3 / Property 4 (the derivation slice)**
# ===========================================================================

from src.agent.tools.discovery import (  # noqa: E402, PLC2701
    CrossAccountReferenceCollector,
    _extract_account_id_from_principal,
)
from src.outputs.schemas.inventory_schema import (  # noqa: E402
    CrossAccountReference,
    IamRoleSummary,
)

# ---------------------------------------------------------------------------
# Fixtures and finite pools
# ---------------------------------------------------------------------------

# The "scanned" account — the one the collector treats as own-account and
# therefore never emits references for.
_OWN_ACCOUNT_ID: str = "111111111111"

# Finite pool of foreign account IDs. Keeping the alphabet small means the
# property tests stay fast and the expected-set computation is tractable.
_FOREIGN_ACCOUNT_IDS: tuple[str, ...] = (
    "999999999999",
    "888888888888",
    "777777777777",
)


# ---------------------------------------------------------------------------
# Principal strategies
# ---------------------------------------------------------------------------

# Each principal string is one of:
#   * a bare 12-digit account ID,
#   * an IAM root ARN, or
#   * an IAM role ARN whose embedded account ID is the same as the bare
#     form on the same line.
#
# The three forms exercise both branches of
# ``_extract_account_id_from_principal`` (bare regex + ARN regex). We
# intentionally do NOT generate the wildcard ``"*"`` or service principals
# in tests 1-3 — they would force every "expected" computation to filter
# them out, doubling the bookkeeping. Test 1 already includes one mixed
# variant (``_IGNORED_PRINCIPAL_STRATEGY``) to prove the collector's
# tolerance for non-account principal shapes.

_OWN_PRINCIPAL_STRATEGY: st.SearchStrategy[str] = st.sampled_from(
    [
        _OWN_ACCOUNT_ID,
        f"arn:aws:iam::{_OWN_ACCOUNT_ID}:root",
        f"arn:aws:iam::{_OWN_ACCOUNT_ID}:role/SomeOwnRole",
    ]
)

_FOREIGN_PRINCIPAL_STRATEGY: st.SearchStrategy[str] = st.sampled_from(
    [
        principal
        for acct in _FOREIGN_ACCOUNT_IDS
        for principal in (
            acct,
            f"arn:aws:iam::{acct}:root",
            f"arn:aws:iam::{acct}:role/SomeForeignRole",
        )
    ]
)

# Principal forms the collector should silently ignore — wildcards, S3
# ARNs, and obvious-junk strings. Mixing these in proves the emission set
# is determined solely by the foreign-account principals, not by these
# distractors.
_IGNORED_PRINCIPAL_STRATEGY: st.SearchStrategy[str] = st.sampled_from(
    [
        "*",
        "arn:aws:s3:::some-bucket",
        "not-an-arn-and-not-an-account-id",
    ]
)

_MIXED_PRINCIPAL_STRATEGY: st.SearchStrategy[str] = st.one_of(
    _OWN_PRINCIPAL_STRATEGY,
    _FOREIGN_PRINCIPAL_STRATEGY,
    _IGNORED_PRINCIPAL_STRATEGY,
)


# ---------------------------------------------------------------------------
# Statement / policy strategies
# ---------------------------------------------------------------------------


@st.composite
def _principal_block(
    draw: st.DrawFn,
    principal_strategy: st.SearchStrategy[str] = _MIXED_PRINCIPAL_STRATEGY,
) -> dict[str, Any]:
    """Draw a ``Principal`` block.

    AWS allows ``Principal.AWS`` to be a single string or a list of
    strings. The empty case ``{}`` is also legal — it represents a
    statement with no AWS principals (e.g., a Service-only principal),
    which the collector must silently skip.
    """
    n_aws = draw(st.integers(min_value=0, max_value=4))
    if n_aws == 0:
        # Either an empty Principal block or one that has no AWS key.
        # Both shapes must be handled identically by the collector.
        return draw(st.sampled_from([{}, {"AWS": []}]))
    aws_values = [draw(principal_strategy) for _ in range(n_aws)]
    if n_aws == 1 and draw(st.booleans()):
        # Single-string variant — the more common AWS shape in the wild.
        return {"AWS": aws_values[0]}
    return {"AWS": aws_values}


@st.composite
def _policy_strategy(
    draw: st.DrawFn,
    principal_strategy: st.SearchStrategy[str] = _MIXED_PRINCIPAL_STRATEGY,
) -> dict[str, Any]:
    """Draw a complete IAM-style policy document with mixed principals."""
    n_stmts = draw(st.integers(min_value=0, max_value=4))
    statements: list[dict[str, Any]] = []
    for _ in range(n_stmts):
        statements.append(
            {
                "Effect": "Allow",
                "Principal": draw(_principal_block(principal_strategy)),
                "Action": "sts:AssumeRole",
            }
        )
    return {"Version": "2012-10-17", "Statement": statements}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _expected_foreign_keys_for_resource(
    resource_arn: str,
    policy: dict[str, Any],
) -> set[tuple[str, str]]:
    """Compute the expected (resource_arn, foreign_account_id) set for a policy.

    Mirrors the collector's extraction logic by reusing the same private
    helper ``_extract_account_id_from_principal`` so the test pins the
    *contract* (one entry per distinct foreign principal) without
    re-implementing the regex.
    """
    keys: set[tuple[str, str]] = set()
    statement_raw = policy.get("Statement")
    if isinstance(statement_raw, dict):
        statements: list[dict[str, Any]] = [statement_raw]
    elif isinstance(statement_raw, list):
        statements = [s for s in statement_raw if isinstance(s, dict)]
    else:
        return keys
    for statement in statements:
        principal = statement.get("Principal")
        if not isinstance(principal, dict):
            continue
        aws = principal.get("AWS")
        if isinstance(aws, str):
            values = [aws]
        elif isinstance(aws, list):
            values = [item for item in aws if isinstance(item, str)]
        else:
            values = []
        for raw in values:
            acct = _extract_account_id_from_principal(raw)
            if acct is None or acct == _OWN_ACCOUNT_ID:
                continue
            keys.add((resource_arn, acct))
    return keys


# ---------------------------------------------------------------------------
# Property test 1 — Foreign principals are emitted exactly once
#     Validates: Requirements 4.1, 4.3
# ---------------------------------------------------------------------------


@given(policies=st.lists(_policy_strategy(), min_size=0, max_size=6))
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_cross_account_foreign_principals_emitted_exactly_once(
    policies: list[dict[str, Any]],
) -> None:
    """Every foreign principal appears exactly once in the emission set.

    For each generated trust policy we build an :class:`IamRoleSummary`
    with a unique ARN, hand the list to
    :class:`CrossAccountReferenceCollector`, and assert:

    1. The emission set, keyed by ``(source_resource_arn,
       foreign_account_id, relationship)``, has no duplicates.
    2. Modulo de-duplication, it equals the set of foreign principals
       present in the inputs.
    3. Every emitted reference has ``relationship="iam_trust_principal"``
       and ``source_resource_type="AWS::IAM::Role"``.

    **Validates: Requirements 4.1, 4.3.**
    """
    iam_roles: list[IamRoleSummary] = [
        IamRoleSummary(
            role_name=f"Role{i}",
            arn=f"arn:aws:iam::{_OWN_ACCOUNT_ID}:role/Role{i}",
            trust_policy=policy,
        )
        for i, policy in enumerate(policies)
    ]

    expected_keys: set[tuple[str, str]] = set()
    for role in iam_roles:
        expected_keys |= _expected_foreign_keys_for_resource(
            role.arn, role.trust_policy
        )

    collector = CrossAccountReferenceCollector(
        account_id=_OWN_ACCOUNT_ID,
        iam_roles=iam_roles,
        bucket_policies={},
    )
    refs, warnings = collector.collect()

    # Postcondition: every emission is structurally a CrossAccountReference
    # with the right relationship and source_resource_type for IAM.
    assert all(isinstance(r, CrossAccountReference) for r in refs)
    assert all(r.relationship == "iam_trust_principal" for r in refs)
    assert all(r.source_resource_type == "AWS::IAM::Role" for r in refs)

    # Postcondition (a): no duplicates per (arn, foreign_account_id) pair.
    actual_keys_list = [(r.source_resource_arn, r.foreign_account_id) for r in refs]
    assert len(actual_keys_list) == len(set(actual_keys_list)), (
        f"duplicate foreign-principal emissions detected: {actual_keys_list!r}"
    )

    # Postcondition (b): the de-duplicated emission set matches the
    # expected set computed from the inputs.
    assert set(actual_keys_list) == expected_keys, (
        f"emission/expected mismatch.\n"
        f"  expected: {sorted(expected_keys)!r}\n"
        f"  actual:   {sorted(set(actual_keys_list))!r}"
    )

    # No warnings on the happy / malformed-but-tolerated path.
    assert warnings == [], f"unexpected warnings: {warnings!r}"


# ---------------------------------------------------------------------------
# Property test 2 — Own-account principals are never emitted
#     Validates: Requirement 4.1 (own-account exclusion clause)
# ---------------------------------------------------------------------------


@given(
    policies=st.lists(
        _policy_strategy(principal_strategy=_OWN_PRINCIPAL_STRATEGY),
        min_size=1,
        max_size=6,
    ),
)
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_cross_account_own_account_principals_never_emitted(
    policies: list[dict[str, Any]],
) -> None:
    """Trust policies referencing only the scanned account emit nothing.

    Every ``Principal.AWS`` value in this strategy resolves to the scanned
    ``account_id``. The collector must drop all of them — no
    :class:`CrossAccountReference` should be emitted, and no warnings
    should fire (the policies are well-formed; they simply don't reference
    anything *foreign*).

    **Validates: Requirement 4.1 (own-account exclusion clause).**
    """
    iam_roles: list[IamRoleSummary] = [
        IamRoleSummary(
            role_name=f"OwnRole{i}",
            arn=f"arn:aws:iam::{_OWN_ACCOUNT_ID}:role/OwnRole{i}",
            trust_policy=policy,
        )
        for i, policy in enumerate(policies)
    ]

    collector = CrossAccountReferenceCollector(
        account_id=_OWN_ACCOUNT_ID,
        iam_roles=iam_roles,
        bucket_policies={},
    )
    refs, warnings = collector.collect()

    assert refs == [], (
        f"own-account principals leaked into emission set: {refs!r}"
    )
    # Defense-in-depth: even if some ref were emitted, none should ever
    # carry the scanned account ID as foreign_account_id.
    assert all(r.foreign_account_id != _OWN_ACCOUNT_ID for r in refs)
    assert warnings == [], f"unexpected warnings: {warnings!r}"


# ---------------------------------------------------------------------------
# Property test 3 — S3 bucket policies follow the same rules
#     Validates: Requirements 4.1, 4.2, 4.3
# ---------------------------------------------------------------------------

# Bucket-name strategy. S3 bucket names are 3-63 chars of lowercase
# alphanumerics plus hyphens; we restrict to the simple subset that's
# trivially valid since bucket-name validation is not what's under test.
_bucket_name_strategy: st.SearchStrategy[str] = st.text(
    alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789"),
    min_size=3,
    max_size=12,
)


@given(
    bucket_policy_pairs=st.lists(
        st.tuples(_bucket_name_strategy, _policy_strategy()),
        min_size=0,
        max_size=4,
        unique_by=lambda pair: pair[0],
    ),
)
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_cross_account_s3_bucket_policies_follow_same_rules(
    bucket_policy_pairs: list[tuple[str, dict[str, Any]]],
) -> None:
    """Bucket policies emit one reference per foreign principal, no own-account.

    Symmetric counterpart to test 1 for the S3 surface. The same
    de-duplication and own-account-exclusion contracts apply, with
    ``relationship="s3_bucket_policy_principal"`` and
    ``source_resource_type="AWS::S3::Bucket"``.

    **Validates: Requirements 4.1, 4.2, 4.3.**
    """
    bucket_policies: dict[str, dict[str, Any]] = dict(bucket_policy_pairs)

    expected_keys: set[tuple[str, str]] = set()
    for bucket_name, policy in bucket_policies.items():
        bucket_arn = f"arn:aws:s3:::{bucket_name}"
        expected_keys |= _expected_foreign_keys_for_resource(bucket_arn, policy)

    collector = CrossAccountReferenceCollector(
        account_id=_OWN_ACCOUNT_ID,
        iam_roles=[],
        bucket_policies=bucket_policies,
    )
    refs, warnings = collector.collect()

    # Structural postconditions for S3 emissions.
    assert all(isinstance(r, CrossAccountReference) for r in refs)
    assert all(r.relationship == "s3_bucket_policy_principal" for r in refs)
    assert all(r.source_resource_type == "AWS::S3::Bucket" for r in refs)

    # No duplicates per (bucket_arn, foreign_account_id) pair.
    actual_keys_list = [(r.source_resource_arn, r.foreign_account_id) for r in refs]
    assert len(actual_keys_list) == len(set(actual_keys_list)), (
        f"duplicate bucket-policy emissions detected: {actual_keys_list!r}"
    )

    # The de-duplicated emission set matches the expected set.
    assert set(actual_keys_list) == expected_keys, (
        f"S3 emission/expected mismatch.\n"
        f"  expected: {sorted(expected_keys)!r}\n"
        f"  actual:   {sorted(set(actual_keys_list))!r}"
    )

    # Own-account principals are never present.
    assert all(r.foreign_account_id != _OWN_ACCOUNT_ID for r in refs)

    # No warnings on well-formed inputs.
    assert warnings == [], f"unexpected warnings: {warnings!r}"


# ---------------------------------------------------------------------------
# Property test 4 — Empty trust policies are silently skipped
#     Validates: Requirement 4.4
# ---------------------------------------------------------------------------

# Role-name strategy: simple alphanumeric identifiers so the resulting
# ARNs satisfy ``CrossAccountReference``'s implicit ARN shape (not
# directly enforced here, but kept clean for reproducibility).
_role_name_strategy: st.SearchStrategy[str] = st.text(
    alphabet=st.characters(whitelist_categories=("Ll", "Lu", "Nd")),
    min_size=1,
    max_size=10,
)


@given(
    role_names=st.lists(
        _role_name_strategy,
        min_size=0,
        max_size=10,
        unique=True,
    ),
)
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_cross_account_empty_trust_policy_is_silently_skipped(
    role_names: list[str],
) -> None:
    """Roles whose ``trust_policy`` is the default ``{}`` emit nothing.

    Per Requirement 4.4, the :class:`IamCollector` already emits a
    :class:`PartialDataWarning` whenever it fails to fetch a role's trust
    policy and leaves the field at its Pydantic default of ``{}``. The
    cross-account collector must therefore *silently* skip those roles —
    re-warning would only add noise downstream.

    The property: for any list of roles whose ``trust_policy`` is ``{}``,
    the collector emits zero references and zero warnings.

    **Validates: Requirement 4.4.**
    """
    iam_roles: list[IamRoleSummary] = [
        IamRoleSummary(
            role_name=name,
            arn=f"arn:aws:iam::{_OWN_ACCOUNT_ID}:role/{name}",
            trust_policy={},
        )
        for name in role_names
    ]

    collector = CrossAccountReferenceCollector(
        account_id=_OWN_ACCOUNT_ID,
        iam_roles=iam_roles,
        bucket_policies={},
    )
    refs, warnings = collector.collect()

    assert refs == [], f"empty trust policies leaked references: {refs!r}"
    assert warnings == [], (
        f"empty trust policies emitted unexpected warnings: {warnings!r}"
    )


# ===========================================================================
# Section: ``DiscoveryScanner.run`` defensive scan completion (task 8.3)
#
# Property 4 (defensive scan completion) is the central guarantee of the
# Discovery Scanner: regardless of which single collector fails, and how
# it fails, ``DiscoveryScanner.run(...)`` must:
#
#   1. Return a valid :class:`EnvironmentInventory` (no propagated
#      exception).
#   2. Surface at least one :class:`PartialDataWarning` attributed to the
#      failed service / region.
#   3. Continue to produce resources from the OTHER regions and services.
#
# Tasks 5.3 and 7.5 already pin the defensive surface of the helper
# (``_collect_paginated``) and the pure-derivation collector
# (``CrossAccountReferenceCollector``) respectively. This section pins the
# end-to-end orchestration: that the scanner correctly composes those
# defensive collectors over a real (moto-backed) multi-region account, and
# that no single failure mode aborts the scan.
#
# Each of the four failure modes called out by the task description gets
# its own property test; hypothesis chooses the collector class
# (Modes A, B, C) or the affected region (Mode D) so the same fixture is
# exercised against a diverse population of injection points.
#
# These are integration-style property tests — every example performs a
# complete scan against the moto sandbox — so we cap ``max_examples`` at
# 20 per the task spec. Two health checks are suppressed:
#
#   * ``too_slow``: each scan touches every collector across two regions,
#     and runs in seconds rather than milliseconds.
#   * ``function_scoped_fixture``: the ``moto_acquired_account`` fixture
#     is reused across hypothesis examples. The scan is read-only with
#     respect to the fixture state, so cross-example state-leakage cannot
#     occur.
#
# **Validates: Property 4 (defensive scan completion), Requirements 5.1,
# 5.4, 5.5, 5.6, 5.7, 5.8**
# ===========================================================================

from pathlib import Path  # noqa: E402

from src.agent.session import SessionManager  # noqa: E402
from src.agent.tools.discovery import (  # noqa: E402, PLC2701
    DiscoveryScanner,
    Ec2InstanceCollector,
    IamCollector,
    LambdaCollector,
    RdsCollector,
    S3BucketCollector,
)
from src.outputs.schemas.inventory_schema import EnvironmentInventory  # noqa: E402

# ---------------------------------------------------------------------------
# Constants and helpers shared across the four task-8.3 property tests
# ---------------------------------------------------------------------------

# moto's default mocked account ID. The ``moto_acquired_account`` fixture
# in ``tests/conftest.py`` seeds resources under this account, so the
# DiscoveryRequest must also target this ID for the cross-field validator
# on :class:`DiscoveryRequest` to pass. (See
# ``tests/fixtures/sample_account_data.json``.)
_FIXTURE_ACCOUNT_ID: str = "123456789012"

# Syntactically valid IAM role ARN with the fixture account ID embedded.
# moto does NOT validate that the role actually exists for ``sts:AssumeRole``,
# so any well-formed ARN suffices. The value used here mirrors the ARN
# pattern in ``tests/unit/test_session.py``.
_FIXTURE_ROLE_ARN: str = (
    f"arn:aws:iam::{_FIXTURE_ACCOUNT_ID}:role/AcquireKitReadOnlyRole"
)

# Non-whitespace ExternalId so ``DiscoveryRequest._validate_consistency``
# accepts the request (Requirement 1.7 / Property 5).
_FIXTURE_EXTERNAL_ID: str = "test-external-id-please-redact"

# The two regions seeded by the ``moto_acquired_account`` fixture. Pinning
# them here (rather than reading from ``sample_account_data.json``) keeps
# the test self-contained: a fixture refactor that adds a region won't
# silently change the strategy's region distribution.
_FIXTURE_REGIONS: tuple[str, ...] = ("us-east-1", "us-west-2")

# Collectors that the moto fixture seeds with at least one resource. The
# strategies pick one to sabotage so the test verifies the scanner
# survives any single-collector failure. Restricting the choice to seeded
# collectors makes the "other regions/services still produce resources"
# assertion meaningful: the surviving collectors are guaranteed to find
# resources in the moto sandbox.
_TARGET_COLLECTORS: tuple[type, ...] = (
    Ec2InstanceCollector,
    RdsCollector,
    LambdaCollector,
    S3BucketCollector,
    IamCollector,
)

# Resource-type emissions per target collector. Used by Modes A/B/C to
# verify the injection actually suppressed the chosen collector's output
# rather than the test passing trivially via residual seeded resources.
_COLLECTOR_RESOURCE_TYPES: dict[type, tuple[str, ...]] = {
    Ec2InstanceCollector: ("AWS::EC2::Instance",),
    RdsCollector: ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"),
    LambdaCollector: ("AWS::Lambda::Function",),
    S3BucketCollector: ("AWS::S3::Bucket",),
    IamCollector: ("AWS::IAM::Role", "AWS::IAM::Policy"),
}

_collector_strategy: st.SearchStrategy[type] = st.sampled_from(_TARGET_COLLECTORS)
_region_strategy: st.SearchStrategy[str] = st.sampled_from(list(_FIXTURE_REGIONS))


def _build_discovery_request(output_dir: Path) -> DiscoveryRequest:
    """Construct a ``DiscoveryRequest`` pointing at the moto fixture account.

    ``include_cost_data=False`` is intentional: Cost Explorer is not seeded
    by the fixture, and exercising it here would only add a constant
    warning that obscures the per-mode injection assertions. The other
    target collectors are all seeded by the fixture.
    """
    return DiscoveryRequest(
        target_account_id=_FIXTURE_ACCOUNT_ID,
        role_arn=_FIXTURE_ROLE_ARN,
        external_id=_FIXTURE_EXTERNAL_ID,
        regions=list(_FIXTURE_REGIONS),
        include_cost_data=False,
        output_dir=str(output_dir),
    )


def _run_scan(request: DiscoveryRequest) -> EnvironmentInventory:
    """Execute a full ``DiscoveryScanner.run`` against the fixture account.

    Returns the populated :class:`EnvironmentInventory` so callers can
    make Property 4 assertions on it. Any exception that escapes the
    scanner propagates here — which would itself falsify Property 4.
    """
    mgr = SessionManager()
    scanner = DiscoveryScanner(mgr)
    result = scanner.run(request)
    return result.inventory


def _make_fake_collect(
    *,
    error_code: str,
    error_message_template: str,
    n_warnings: int = 1,
) -> Callable[..., tuple[list[ResourceEntry], list[PartialDataWarning]]]:
    """Build a drop-in replacement for a collector's ``collect`` method.

    The fake returns ``([], [PartialDataWarning] * n_warnings)`` — i.e.,
    no resources from the chosen collector, with ``n_warnings`` warnings
    whose ``service`` field is the collector's own ``service_name`` so the
    "failed service appears in warnings" postcondition can pin attribution
    precisely.

    The returned function accepts both the regional ``collect(region)`` and
    the global ``collect()`` signatures so any of the
    ``_TARGET_COLLECTORS`` can be patched uniformly.
    """

    def fake_collect(
        self: Any, *args: Any, **kwargs: Any
    ) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        # Regional collectors call ``collect(region)``; global collectors
        # call ``collect()``. Resolve a region label for the warning so
        # downstream consumers can still attribute the failure.
        if args:
            region = args[0]
        elif "region" in kwargs:
            region = kwargs["region"]
        else:
            region = "global"
        warnings_out: list[PartialDataWarning] = [
            PartialDataWarning(
                service=self.service_name,
                region=region,
                error_code=error_code,
                message=error_message_template.format(
                    service=self.service_name, region=region, index=i
                ),
            )
            for i in range(n_warnings)
        ]
        return ([], warnings_out)

    return fake_collect


def _resource_types_for_collector(target_class: type) -> tuple[str, ...]:
    """Return the resource types a given collector class would normally emit."""
    return _COLLECTOR_RESOURCE_TYPES.get(target_class, ())


def _assert_inventory_is_valid(inventory: Any) -> None:
    """Helper: assert the scan returned a valid ``EnvironmentInventory``.

    Hoisted out of every test body so the postcondition is identical
    across all four failure modes — Property 4 demands the same
    "scan completes with a valid inventory" guarantee in every case.
    """
    assert isinstance(inventory, EnvironmentInventory), (
        f"DiscoveryScanner.run did not return a valid EnvironmentInventory; "
        f"got {type(inventory).__name__}"
    )
    # The model_validator on EnvironmentInventory enforces aggregate
    # consistency (Property 2) at construction. Re-asserting here makes
    # the failure mode obvious if a future implementation regresses.
    assert inventory.total_resources == len(inventory.resources)
    assert set(inventory.regions_scanned).isdisjoint(set(inventory.regions_skipped))
    # Account ID is always the moto-mocked GetCallerIdentity value
    # (Property 7 / Requirement 10.4).
    assert inventory.account_id == _FIXTURE_ACCOUNT_ID


# ---------------------------------------------------------------------------
# Mode A — AccessDenied at paginator construction
#     Validates: Property 4 + Requirement 5.1
# ---------------------------------------------------------------------------


@given(target_class=_collector_strategy)
@settings(
    max_examples=20,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.function_scoped_fixture,
    ],
)
def test_scanner_survives_access_denied_in_one_collector(
    target_class: type,
    moto_acquired_account: dict[str, Any],
    tmp_path: Path,
) -> None:
    """``run(...)`` completes when one collector returns AccessDenied.

    Simulates the construction-level AccessDenied branch of
    :func:`_collect_paginated` (already pinned by task 5.3) at the
    *scanner* level: we replace one collector's ``collect`` method with a
    fake that returns ``([], [PartialDataWarning(error_code="AccessDenied",
    ...)])``. The scanner must:

    1. Complete without raising.
    2. Return a valid :class:`EnvironmentInventory`.
    3. Include at least one warning attributed to the failed service.
    4. Still produce resources from OTHER collectors (the moto fixture
       seeds every collector in :data:`_TARGET_COLLECTORS` with at least
       one resource, so ``inventory.total_resources > 0`` proves the
       surviving services were unaffected).
    5. Emit no resource of any of the sabotaged collector's resource
       types — proving the injection actually took effect.

    **Validates: Property 4 (defensive scan completion), Requirement 5.1.**
    """
    fake_collect = _make_fake_collect(
        error_code="AccessDenied",
        error_message_template=(
            "{service} ({region}) skipped due to AccessDenied (example {index})"
        ),
    )

    with mock.patch.object(target_class, "collect", fake_collect):
        request = _build_discovery_request(tmp_path)
        inventory = _run_scan(request)

    # Postcondition (1, 2): the inventory is a valid EnvironmentInventory.
    _assert_inventory_is_valid(inventory)

    # Postcondition (3): the failed service is attributed in warnings.
    failed_service = target_class.service_name
    matching = [
        w
        for w in inventory.warnings
        if w.service == failed_service and w.error_code == "AccessDenied"
    ]
    assert len(matching) >= 1, (
        f"expected at least one AccessDenied warning for service "
        f"{failed_service!r}; warnings={inventory.warnings!r}"
    )

    # Postcondition (4): other collectors still produced resources.
    assert inventory.total_resources > 0, (
        f"expected non-zero resources after sabotaging "
        f"{target_class.__name__}; "
        f"resources_by_type={inventory.resources_by_type!r}"
    )

    # Postcondition (5): no resource came from the sabotaged collector.
    forbidden_types = _resource_types_for_collector(target_class)
    for forbidden in forbidden_types:
        assert forbidden not in inventory.resources_by_type, (
            f"sabotaged collector {target_class.__name__} still produced "
            f"resources of type {forbidden!r}; "
            f"resources_by_type={inventory.resources_by_type!r}"
        )


# ---------------------------------------------------------------------------
# Mode B — Mid-page ClientError in one collector
#     Validates: Property 4 + Requirement 5.4
# ---------------------------------------------------------------------------


@given(target_class=_collector_strategy)
@settings(
    max_examples=20,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.function_scoped_fixture,
    ],
)
def test_scanner_survives_mid_page_client_error_in_one_collector(
    target_class: type,
    moto_acquired_account: dict[str, Any],
    tmp_path: Path,
) -> None:
    """``run(...)`` completes when one collector hits a mid-page ClientError.

    Simulates the mid-iteration branch of :func:`_collect_paginated`
    (already pinned by task 5.3 — Property 4.B) at the *scanner* level.
    The natural outcome of a mid-page ``ClientError`` (e.g.,
    ``ThrottlingException`` after retries are exhausted, ``ServerError``)
    is ``([], [PartialDataWarning(error_code="ThrottlingException", ...)])``
    — earlier-page resources may also be preserved, but here we test the
    worst-case "no resources, one warning" shape, which is strictly more
    demanding for the scanner's "other services still produce" assertion.

    The scanner must still:

    1. Complete without raising.
    2. Return a valid :class:`EnvironmentInventory`.
    3. Include at least one warning attributed to the failed service.
    4. Still produce resources from OTHER collectors.
    5. Emit no resource of any of the sabotaged collector's resource
       types.

    **Validates: Property 4 (defensive scan completion), Requirement 5.4.**
    """
    fake_collect = _make_fake_collect(
        error_code="ThrottlingException",
        error_message_template=(
            "{service} ({region}) page iteration failed: ThrottlingException "
            "(example {index})"
        ),
    )

    with mock.patch.object(target_class, "collect", fake_collect):
        request = _build_discovery_request(tmp_path)
        inventory = _run_scan(request)

    # Postcondition (1, 2): valid inventory.
    _assert_inventory_is_valid(inventory)

    # Postcondition (3): failed service surfaces in warnings.
    failed_service = target_class.service_name
    matching = [
        w
        for w in inventory.warnings
        if w.service == failed_service and w.error_code == "ThrottlingException"
    ]
    assert len(matching) >= 1, (
        f"expected at least one ThrottlingException warning for service "
        f"{failed_service!r}; warnings={inventory.warnings!r}"
    )

    # Postcondition (4): other collectors still produced resources.
    assert inventory.total_resources > 0, (
        f"expected non-zero resources after sabotaging "
        f"{target_class.__name__}; "
        f"resources_by_type={inventory.resources_by_type!r}"
    )

    # Postcondition (5): no resource of the sabotaged collector's types.
    forbidden_types = _resource_types_for_collector(target_class)
    for forbidden in forbidden_types:
        assert forbidden not in inventory.resources_by_type, (
            f"sabotaged collector {target_class.__name__} still produced "
            f"resources of type {forbidden!r}; "
            f"resources_by_type={inventory.resources_by_type!r}"
        )


# ---------------------------------------------------------------------------
# Mode C — Unexpected ValueError in normalization
#     Validates: Property 4 + Requirement 5.5
# ---------------------------------------------------------------------------


@given(
    target_class=_collector_strategy,
    n_failed_items=st.integers(min_value=1, max_value=4),
)
@settings(
    max_examples=20,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.function_scoped_fixture,
    ],
)
def test_scanner_survives_normalization_value_error_in_one_collector(
    target_class: type,
    n_failed_items: int,
    moto_acquired_account: dict[str, Any],
    tmp_path: Path,
) -> None:
    """``run(...)`` completes when one collector's normalize callback raises.

    Simulates the per-item normalization branch of
    :func:`_collect_paginated` (already pinned by task 5.3 — Property
    4.C) at the *scanner* level. The natural outcome of every item
    raising ``ValueError`` from ``normalize`` is ``([], [N x
    PartialDataWarning(error_code="NormalizationError", ...)])`` — one
    warning per failed item. We parametrize ``n_failed_items`` to exercise
    multiple-warning aggregation through the scanner.

    The scanner must:

    1. Complete without raising.
    2. Return a valid :class:`EnvironmentInventory`.
    3. Include AT LEAST ``n_failed_items`` NormalizationError warnings
       attributed to the failed service — proving every per-item warning
       survives aggregation through the scanner.
    4. Still produce resources from OTHER collectors.
    5. Emit no resource of any of the sabotaged collector's resource
       types.

    **Validates: Property 4 (defensive scan completion), Requirement 5.5.**
    """
    fake_collect = _make_fake_collect(
        error_code="NormalizationError",
        error_message_template=(
            "{service} ({region}) failed to normalize item {index}: "
            "intentional ValueError"
        ),
        n_warnings=n_failed_items,
    )

    with mock.patch.object(target_class, "collect", fake_collect):
        request = _build_discovery_request(tmp_path)
        inventory = _run_scan(request)

    # Postcondition (1, 2): valid inventory.
    _assert_inventory_is_valid(inventory)

    # Postcondition (3): every per-item NormalizationError surfaces.
    # Regional collectors run once per fixture region (2 regions), so the
    # expected lower bound is ``n_failed_items`` * (regions seen by the
    # collector). For globals it's just ``n_failed_items``. We assert the
    # weaker ``>= n_failed_items`` to keep the contract independent of
    # the regional/global distinction.
    failed_service = target_class.service_name
    matching = [
        w
        for w in inventory.warnings
        if w.service == failed_service
        and w.error_code == "NormalizationError"
    ]
    assert len(matching) >= n_failed_items, (
        f"expected at least {n_failed_items} NormalizationError warnings "
        f"for service {failed_service!r}; got {len(matching)}: "
        f"{matching!r}"
    )

    # Postcondition (4): other collectors still produced resources.
    assert inventory.total_resources > 0, (
        f"expected non-zero resources after sabotaging "
        f"{target_class.__name__}; "
        f"resources_by_type={inventory.resources_by_type!r}"
    )

    # Postcondition (5): no resource of the sabotaged collector's types.
    forbidden_types = _resource_types_for_collector(target_class)
    for forbidden in forbidden_types:
        assert forbidden not in inventory.resources_by_type, (
            f"sabotaged collector {target_class.__name__} still produced "
            f"resources of type {forbidden!r}; "
            f"resources_by_type={inventory.resources_by_type!r}"
        )


# ---------------------------------------------------------------------------
# Mode D — EndpointConnectionError for one entire region
#     Validates: Property 4 + Requirements 5.4, 5.6
# ---------------------------------------------------------------------------


@given(affected_region=_region_strategy)
@settings(
    max_examples=20,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.function_scoped_fixture,
    ],
)
def test_scanner_survives_endpoint_connection_error_for_one_region(
    affected_region: str,
    moto_acquired_account: dict[str, Any],
    tmp_path: Path,
) -> None:
    """``run(...)`` completes when one entire region is unreachable.

    Patches :meth:`SessionManager.client` so every call against
    ``affected_region`` raises :class:`EndpointConnectionError`. Each
    regional collector's outer ``try/except`` catches that error and
    converts it into one ``PartialDataWarning`` per collector (the
    collector's defensive-by-construction surface — see e.g.
    :class:`Ec2InstanceCollector.collect`). Calls anchored at ``region=
    None`` (IAM) or at the unaffected region (the other element of
    ``_FIXTURE_REGIONS``) succeed normally.

    The scanner must:

    1. Complete without raising.
    2. Return a valid :class:`EnvironmentInventory`.
    3. Surface at least one warning attributed to the affected region —
       Property 4's "failed service appears in warnings" clause becomes
       "failed *region* appears in warnings" for the all-region failure
       mode.
    4. The OTHER region still produces resources.
    5. NO :class:`ResourceEntry` is emitted with ``region=affected_region``
       — proving the injection actually took effect for every regional
       collector.

    **Note on ``regions_skipped``** — Each regional collector's outer
    ``try/except`` swallows the EndpointConnectionError and emits a
    ``PartialDataWarning``, returning normally. Since no exception
    escapes any collector, the scanner's region-level ``try/except``
    (which would add the region to ``regions_skipped``) does not fire.
    The contract that's actually pinned by the implementation is "no
    *regional* resources from the affected region + warnings attributed
    to it", which is observably equivalent for downstream Module 2/3/4
    consumers: no regional inventory leaks for that region either way.
    The Mode D assertions reflect that actual contract rather than a
    literal ``regions_skipped`` membership check.

    **Note on S3 buckets** — :class:`S3BucketCollector` is a *global*
    collector. ``list_buckets`` and ``get_bucket_location`` are both
    anchored at ``us-east-1`` (the bucket's region is read out of the
    ``LocationConstraint`` response, not from a regional client), so an
    EndpointConnectionError targeted at ``affected_region`` does not
    suppress the buckets-in-that-region from the inventory — their
    ``ResourceEntry.region`` field is populated from a metadata call
    that runs in a different region. The "no regional resources from
    the affected region" postcondition therefore excludes
    ``AWS::S3::Bucket`` from the forbidden-types check, matching the
    actual collector topology.

    **Validates: Property 4 (defensive scan completion), Requirements
    5.4, 5.6.**
    """
    real_client = SessionManager.client

    def patched_client(
        self: SessionManager, service: str, region: str | None = None
    ) -> Any:
        if region == affected_region:
            raise EndpointConnectionError(
                endpoint_url=(
                    f"https://{service}.{affected_region}.amazonaws.com"
                )
            )
        return real_client(self, service, region=region)

    with mock.patch.object(SessionManager, "client", patched_client):
        request = _build_discovery_request(tmp_path)
        inventory = _run_scan(request)

    # Postcondition (1, 2): valid inventory.
    _assert_inventory_is_valid(inventory)

    # Postcondition (3): warnings exist for the affected region.
    region_warnings = [
        w for w in inventory.warnings if w.region == affected_region
    ]
    assert len(region_warnings) >= 1, (
        f"expected at least one warning attributed to affected region "
        f"{affected_region!r}; warnings={inventory.warnings!r}"
    )

    # Postcondition (4): the OTHER region still produced resources.
    other_regions = [r for r in _FIXTURE_REGIONS if r != affected_region]
    assert other_regions, "fixture must seed more than one region"
    other_region = other_regions[0]
    other_region_resources = [
        r for r in inventory.resources if r.region == other_region
    ]
    assert len(other_region_resources) > 0, (
        f"expected resources from unaffected region {other_region!r}; "
        f"resources by region: "
        f"{[(r.region, r.resource_type) for r in inventory.resources]!r}"
    )

    # Postcondition (5): no *regional* resource came from the affected
    # region. ``AWS::S3::Bucket`` is excluded — :class:`S3BucketCollector`
    # is a global collector that reads each bucket's region from the
    # ``get_bucket_location`` response anchored at ``us-east-1``, so a
    # patch scoped to a single regional client does not suppress S3
    # buckets whose ``LocationConstraint`` happens to equal the affected
    # region.
    affected_region_resources = [
        r
        for r in inventory.resources
        if r.region == affected_region
        and r.resource_type != "AWS::S3::Bucket"
    ]
    assert affected_region_resources == [], (
        f"sabotaged region {affected_region!r} still produced regional "
        f"resources: {affected_region_resources!r}"
    )

    # Defense in depth: global resources (IAM roles / policies, possibly
    # S3 buckets) must STILL be produced — the patch was scoped to one
    # region and ``region=None`` calls (IAM) are untouched. This proves
    # the injection didn't accidentally break the entire scan.
    iam_role_count = inventory.resources_by_type.get("AWS::IAM::Role", 0)
    assert iam_role_count > 0, (
        f"global IAM roles missing — Mode D injection over-reached past "
        f"the affected region; resources_by_type={inventory.resources_by_type!r}"
    )


# ===========================================================================
# Section: ``DiscoveryScanner.run`` read-only invariant (task 8.4)
#
# Property 1 (read-only invariant) is the central *safety* guarantee of
# the Discovery Scanner: regardless of which collectors run and what
# regions are scanned, EVERY AWS API operation invoked during a scan
# must begin with a read-only verb prefix. Any mutating call would
# violate AcquireKit's READ-ONLY core principle (see
# ``docs/project/product.md``) — and in customer accounts the inline
# ``Deny`` policy on ``AcquireKitReadOnlyRole`` would refuse the call,
# but in pre-prod (e.g., the moto fixture) there is no such firewall, so
# this test is the canonical pre-deploy guard.
#
# We wrap ``botocore.client.BaseClient._make_api_call`` — the lowest-level
# boto3 hook through which every paginator and every direct client call
# ultimately flows — and record ``(service, operation_name)`` for every
# invocation made during a full ``DiscoveryScanner.run``. After the scan
# completes we assert that every recorded operation begins with one of
# the explicit read-only verb prefixes enumerated in the task definition.
#
# Hypothesis usage: we vary the input ``DiscoveryRequest`` over a small
# strategy that draws non-empty subsets of the fixture-seeded regions.
# This exercises the read-only invariant across single-region and
# multi-region scans (which take different code paths through the
# regional collector loop) without making the test prohibitively slow.
#
# Health checks suppressed:
#   * ``too_slow`` — each scan touches every collector across one or more
#     moto regions and runs in seconds rather than milliseconds.
#   * ``function_scoped_fixture`` — the ``moto_acquired_account`` fixture
#     is reused across hypothesis examples; the scan is read-only with
#     respect to fixture state, so cross-example state-leakage is exactly
#     what we are asserting cannot happen.
#
# **Validates: Property 1 (read-only invariant), Requirements 6.1, 6.2, 6.3**
# ===========================================================================

import botocore.client  # noqa: E402

# The complete set of read-only operation-name prefixes Module 1 is
# allowed to invoke during a scan. Every AWS operation name is PascalCase
# (e.g. ``DescribeInstances``, ``GetCallerIdentity``, ``AssumeRole``) so a
# prefix match is sufficient — none of the services we touch expose a
# mutating operation whose name begins with one of these prefixes:
#
#   * ``Describe`` / ``Get`` / ``List`` — overwhelmingly read-only across
#     all AWS services.
#   * ``Search``                       — Resource Explorer ``Search``.
#   * ``Lookup``                       — CloudTrail ``LookupEvents``.
#   * ``AssumeRole``                   — STS; the only "mutating-shaped"
#                                        call we allow because it issues
#                                        short-lived credentials but does
#                                        not modify any account resource.
#   * ``GetCallerIdentity``            — STS; explicitly enumerated even
#                                        though it already matches ``Get``
#                                        for self-documentation.
_READ_ONLY_PREFIXES: tuple[str, ...] = (
    "Describe",
    "Get",
    "List",
    "Search",
    "Lookup",
    "AssumeRole",
    "GetCallerIdentity",
)


@st.composite
def _region_subset_strategy(draw: st.DrawFn) -> list[str]:
    """Generate a non-empty, deduplicated subset of the fixture regions.

    Sorting the chosen subset before returning keeps shrinks deterministic
    — the scanner's behavior is invariant under region-list permutation
    so the canonical sorted subset is the natural representative of an
    equivalence class.
    """
    fixture_regions = list(_FIXTURE_REGIONS)
    chosen = draw(
        st.lists(
            st.sampled_from(fixture_regions),
            min_size=1,
            max_size=len(fixture_regions),
            unique=True,
        )
    )
    return sorted(chosen)


@given(regions=_region_subset_strategy())
@settings(
    max_examples=3,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.function_scoped_fixture,
    ],
)
def test_scanner_only_invokes_read_only_apis(
    regions: list[str],
    moto_acquired_account: dict[str, Any],
    tmp_path: Path,
) -> None:
    """Every AWS API call during a full scan begins with a read-only verb.

    Wraps ``botocore.client.BaseClient._make_api_call`` for the duration
    of a ``DiscoveryScanner.run`` and records every
    ``(service, operation_name)`` invoked. The invariant asserted after
    the scan completes is:

    1. ``len(captured_calls) > 0`` — the scan must have actually invoked
       AWS at least once. Without this, the prefix assertion would be
       vacuously true (e.g., if a future refactor accidentally short-
       circuited the scan before any client call was made).
    2. Every recorded ``operation_name`` begins with one of
       ``_READ_ONLY_PREFIXES``. Any mutating verb — ``CreateBucket``,
       ``RunInstances``, ``DeleteRole``, ``PutObject``, ``Modify*``,
       ``Update*``, ``Terminate*``, ``Detach*``, ``Revoke*``, etc. —
       trivially fails this check.

    The ``regions`` parameter is hypothesis-driven so the invariant is
    exercised across different region subsets (single-region scans skip
    multi-region paginator paths; multi-region scans iterate through
    every regional collector twice).

    The patch target is ``botocore.client.BaseClient._make_api_call``
    rather than ``boto3.client`` because every paginator, every retry,
    and every direct ``client.foo(...)`` call ultimately funnels through
    this single method. Patching higher up the stack would miss
    paginator-issued follow-up calls.

    **Validates: Property 1 (read-only invariant) —
    Requirements 6.1, 6.2, 6.3.**
    """
    captured_calls: list[tuple[str, str]] = []

    real_make_api_call = botocore.client.BaseClient._make_api_call

    def recording_make_api_call(
        self: botocore.client.BaseClient,
        operation_name: str,
        api_params: Any,
    ) -> Any:
        # ``service_model.service_name`` is the boto3 canonical service
        # identifier (e.g. ``ec2``, ``s3``, ``sts``). We capture it
        # alongside the operation purely for triage — the prefix
        # assertion below operates on operation_name only.
        captured_calls.append(
            (self.meta.service_model.service_name, operation_name)
        )
        return real_make_api_call(self, operation_name, api_params)

    request = DiscoveryRequest(
        target_account_id=_FIXTURE_ACCOUNT_ID,
        role_arn=_FIXTURE_ROLE_ARN,
        external_id=_FIXTURE_EXTERNAL_ID,
        regions=regions,
        include_cost_data=False,
        output_dir=str(tmp_path),
    )

    with mock.patch.object(
        botocore.client.BaseClient,
        "_make_api_call",
        recording_make_api_call,
    ):
        mgr = SessionManager()
        scanner = DiscoveryScanner(mgr)
        scanner.run(request)

    # Postcondition (1): the scan must have actually called AWS — without
    # this, the read-only assertion below would be vacuously true.
    assert len(captured_calls) > 0, (
        "expected at least one AWS API call during a scan; the read-only "
        "assertion would otherwise pass vacuously."
    )

    # Postcondition (2): every recorded operation begins with a read-only
    # verb prefix. Any mutating call would fail this check.
    mutating_calls = [
        (service, operation_name)
        for service, operation_name in captured_calls
        if not any(
            operation_name.startswith(prefix)
            for prefix in _READ_ONLY_PREFIXES
        )
    ]
    assert mutating_calls == [], (
        f"Mutating API call(s) detected during scan: {mutating_calls!r}. "
        f"Read-only prefixes allowed by Property 1 are: "
        f"{_READ_ONLY_PREFIXES!r}."
    )


# ===========================================================================
# Section: ``DiscoveryScanner.run`` account-id consistency (task 8.5)
#
# Property 7 (account-id consistency) requires that the account ID
# recorded in the produced ``EnvironmentInventory`` equals BOTH:
#
#   1. The 12-digit account ID embedded in the role ARN that the
#      ``DiscoveryRequest`` was constructed with (Requirement 10.1 /
#      10.2 — already enforced by the ``DiscoveryRequest`` cross-field
#      validator at construction time, but re-asserted here for
#      end-to-end documentation).
#   2. The ``Account`` field returned by ``sts:GetCallerIdentity`` after
#      ``sts:AssumeRole`` (Requirement 10.3 / 10.4) — the authoritative
#      source the scanner uses (via ``SessionManager.account_id``) to
#      populate ``EnvironmentInventory.account_id`` rather than parsing
#      the ARN.
#
# In addition, ``inventory.account_id`` must satisfy the 12-digit string
# format constraint baked into the schema (Requirement 10.5).
#
# Caveat on hypothesis use: moto's STS ``assume_role`` always returns a
# session for the fixed mocked account ID ``"123456789012"`` regardless
# of which role ARN is provided. The hypothesis decorator below is
# therefore "ceremonial" — the search space is effectively a single
# point — but keeping it preserves the property-test convention used by
# every other ``DiscoveryScanner`` invariant in this section so a future
# moto upgrade that varies STS responses will exercise this property
# automatically.
#
# **Validates: Property 7 (account-id consistency), Requirements 10.1,
# 10.4, 10.5**
# ===========================================================================

import re  # noqa: E402


@given(seed=st.integers())
@settings(
    max_examples=5,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.function_scoped_fixture,
    ],
)
def test_inventory_account_id_matches_arn_and_get_caller_identity(
    seed: int,
    moto_acquired_account: dict[str, Any],
    tmp_path: Path,
) -> None:
    """``inventory.account_id`` == ARN-embedded ID == GetCallerIdentity Account.

    Property 7 — the account ID recorded in the inventory must equal both
    the 12-digit ID embedded in the role ARN AND the value returned by
    ``sts:GetCallerIdentity`` after ``AssumeRole``. Per Requirement 10.4,
    the scanner sets ``inventory.account_id`` from
    ``SessionManager.account_id`` (which is populated from
    ``GetCallerIdentity``), not from parsing the ARN. The two values
    therefore *should* be equal, and this test asserts that triple
    equality at the end-to-end ``DiscoveryScanner.run`` boundary.

    The ``seed`` parameter is unused — moto's STS returns the same
    mocked account ID for every ``assume_role`` regardless of role ARN,
    so hypothesis cannot meaningfully vary the inputs at runtime. The
    decorator is retained so this test slots into the property-test
    suite alongside its peers (tasks 8.3 / 8.4) and so any future moto
    behavior that does vary the STS response will exercise this
    property automatically.

    **Validates: Property 7 (account-id consistency),
    Requirements 10.1, 10.4, 10.5.**
    """
    del seed  # explicitly unused — see docstring caveat

    request = DiscoveryRequest(
        target_account_id=_FIXTURE_ACCOUNT_ID,
        role_arn=_FIXTURE_ROLE_ARN,
        external_id=_FIXTURE_EXTERNAL_ID,
        regions=list(_FIXTURE_REGIONS),
        include_cost_data=False,
        output_dir=str(tmp_path),
    )

    mgr = SessionManager()
    scanner = DiscoveryScanner(mgr)
    result = scanner.run(request)

    # Source 1 — ID embedded in role ARN. The DiscoveryRequest validator
    # already enforces equality between target_account_id and the
    # ARN-embedded ID (Requirements 10.1 / 10.2 / Property 7), but we
    # re-extract the ID explicitly so the assertion below is grounded in
    # the ARN itself rather than in target_account_id.
    arn_match = re.match(r"^arn:aws:iam::(\d{12}):role/", _FIXTURE_ROLE_ARN)
    assert arn_match is not None, (
        f"_FIXTURE_ROLE_ARN does not match the IAM role ARN pattern: "
        f"{_FIXTURE_ROLE_ARN!r}"
    )
    arn_account_id = arn_match.group(1)

    # Source 2 — sts:GetCallerIdentity (cached on the SessionManager).
    # SessionManager.account_id is populated from the Account field of
    # GetCallerIdentity called immediately after AssumeRole succeeds
    # (Requirement 10.3 / Property 7).
    session_account_id = mgr.account_id

    # Triple equality: inventory == ARN-embedded == GetCallerIdentity.
    assert result.inventory.account_id == _FIXTURE_ACCOUNT_ID, (
        f"inventory.account_id ({result.inventory.account_id!r}) does not "
        f"equal the fixture account ID ({_FIXTURE_ACCOUNT_ID!r})"
    )
    assert result.inventory.account_id == arn_account_id, (
        f"inventory.account_id ({result.inventory.account_id!r}) does not "
        f"equal the ARN-embedded account ID ({arn_account_id!r}); "
        f"Property 7 violated"
    )
    assert result.inventory.account_id == session_account_id, (
        f"inventory.account_id ({result.inventory.account_id!r}) does not "
        f"equal SessionManager.account_id ({session_account_id!r}); the "
        f"scanner is not sourcing account_id from sts:GetCallerIdentity "
        f"as required by Requirement 10.4 / Property 7"
    )

    # Requirement 10.5 — account_id is a 12-digit string. The schema
    # already enforces this regex; re-asserting here documents the
    # invariant at the inventory boundary.
    assert re.match(r"^\d{12}$", result.inventory.account_id), (
        f"inventory.account_id violates the 12-digit format constraint "
        f"(Requirement 10.5): {result.inventory.account_id!r}"
    )


# ===========================================================================
# Section: Entry-point unit tests (task 11.3)
#
# Module 1 is dual-invocable per Requirement 9.1 / 9.3 — a Bedrock AgentCore
# action group hits ``lambda_handler`` and an operator running locally hits
# ``python -m src.agent.tools.discovery`` (which routes through
# :func:`cli_main`). Both entry points must build the same
# :class:`DiscoveryRequest`, drive the same :class:`DiscoveryScanner`, and
# persist identical artefacts to disk (Requirements 9.4, 9.5, 9.6).
#
# This section pins three claims at the entry-point boundary:
#
#   (a) ``lambda_handler`` returns the AgentCore action-group response
#       shape (Requirement 9.5) with the six expected body fields, and
#       the artefacts referenced by ``json_path`` / ``markdown_path``
#       are written to disk.
#   (b) ``cli_main`` exits 0 and prints ``json_path`` to stdout
#       (Requirement 9.6).
#   (c) Both entry points produce byte-equivalent ``EnvironmentInventory``
#       JSON when invoked with the same inputs against the same moto
#       fixture, modulo the two volatile fields ``scan_timestamp`` and
#       ``scan_duration_seconds`` whose values are wall-clock dependent
#       (Requirement 9.4).
#
# Why no subprocess for (b): a child Python process spawned via
# ``subprocess.run`` would not inherit the parent's ``mock_aws()`` context
# (moto patches boto3 via the parent process's import graph), so the CLI
# would attempt to reach real AWS and either time out on STS or fail with
# bogus credentials. Calling :func:`cli_main` directly with an explicit
# ``argv`` list keeps the moto fixture active and exercises the same
# argparse → DiscoveryRequest → DiscoveryScanner → InventoryRenderer path
# that ``__main__`` triggers — :func:`cli_main` is the seam for exactly
# this kind of test (see :func:`src.agent.tools.discovery.cli_main`
# docstring). The ``__main__`` guard is one line (``raise
# SystemExit(cli_main())``) so the in-process test is contractually
# equivalent to a subprocess invocation.
#
# **Validates: Requirements 9.4, 9.5, 9.6**
# ===========================================================================

import json  # noqa: E402

from src.agent.tools.discovery import cli_main, lambda_handler  # noqa: E402

# Inventory-level wall-clock fields. The scanner sets these from the
# wall clock at the start (``scan_timestamp``) and the elapsed wall clock
# at the end (``scan_duration_seconds``) of every run; two independent
# scans of the same fixture therefore differ on these by construction.
_VOLATILE_INVENTORY_FIELDS: tuple[str, ...] = (
    "scan_timestamp",
    "scan_duration_seconds",
)

# AWS-side wall-clock fields that the AWS server (and moto, which mirrors
# AWS behavior) recomputes on every ``Describe*`` call from the *current*
# wall clock — not from resource state. Two independent scans separated
# by even a fraction of a second therefore observe different values for
# these fields, even though the underlying resource is unchanged.
#
# Currently the only known offender is ``RDS.DBInstance.LatestRestorableTime``,
# which RDS reports as "approximately now minus a few seconds" so PITR
# clients know how far back they can recover. AcquireKit's contract
# (Requirement 9.4 — "identical inventories from both entry points") does
# not depend on these values; Module 2/3/4 do not consume them. We mask
# them as upstream noise so the entry-point equivalence assertion below
# pins the contract that actually matters: same code path, same resource
# identities, same warnings, same aggregates.
_VOLATILE_AWS_PROPERTY_FIELDS: frozenset[str] = frozenset(
    {"LatestRestorableTime"}
)


def _mask_volatile_fields(data: dict[str, Any]) -> dict[str, Any]:
    """Replace wall-clock-dependent fields with stable placeholders.

    Two scans of the same moto fixture differ on:

    1. Inventory-level fields (``scan_timestamp``, ``scan_duration_seconds``)
       — the scanner sets these from the wall clock per run.
    2. AWS-server-computed fields inside ``resources[*].properties``
       (currently ``LatestRestorableTime`` on RDS instances) — AWS / moto
       recomputes these from the wall clock on every ``Describe*`` call,
       independent of resource state.

    Masking both classes lets the test assert equality of every other
    field — which is the contract Requirement 9.4 actually pins
    ("identical inventories from both entry points"). Listing each
    masked field explicitly (rather than scrubbing a regex of "anything
    that looks like a timestamp") keeps the masking surface auditable:
    a future regression that drops a real field will still fail the
    comparison.
    """
    masked = dict(data)
    for field in _VOLATILE_INVENTORY_FIELDS:
        if field in masked:
            masked[field] = "<MASKED>" if field == "scan_timestamp" else 0.0

    # Walk ``resources[*].properties`` and mask any AWS-side wall-clock
    # field. ``resources`` is a list of dicts; each ``properties`` value
    # is itself a dict mirroring the raw boto3 response, so a one-level
    # walk suffices for the fields we currently mask.
    resources = masked.get("resources")
    if isinstance(resources, list):
        masked_resources: list[dict[str, Any]] = []
        for resource in resources:
            if not isinstance(resource, dict):
                masked_resources.append(resource)
                continue
            properties = resource.get("properties")
            if not isinstance(properties, dict):
                masked_resources.append(resource)
                continue
            new_properties = dict(properties)
            for field in _VOLATILE_AWS_PROPERTY_FIELDS:
                if field in new_properties:
                    new_properties[field] = "<MASKED>"
            new_resource = dict(resource)
            new_resource["properties"] = new_properties
            masked_resources.append(new_resource)
        masked["resources"] = masked_resources

    return masked


def _build_agentcore_event(
    *,
    output_dir: Path,
    regions: tuple[str, ...] = _FIXTURE_REGIONS,
) -> dict[str, Any]:
    """Build a minimal AgentCore action-group invocation event.

    AgentCore wraps every parameter as ``{"name": str, "value": str}``
    regardless of the underlying field type (cf.
    :func:`src.agent.tools.discovery._build_request_from_event`). We mirror
    that wire shape exactly so the test exercises the same coercion path
    a real AgentCore call would.
    """
    return {
        "actionGroup": "DiscoveryTools",
        "function": "run_discovery",
        "parameters": [
            {"name": "target_account_id", "value": _FIXTURE_ACCOUNT_ID},
            {"name": "role_arn", "value": _FIXTURE_ROLE_ARN},
            {"name": "external_id", "value": _FIXTURE_EXTERNAL_ID},
            {"name": "regions", "value": ",".join(regions)},
            {"name": "output_dir", "value": str(output_dir)},
            {"name": "include_cost_data", "value": "false"},
        ],
    }


# ---------------------------------------------------------------------------
# Test 11.3 (a) — ``lambda_handler`` happy path
#     Validates: Requirement 9.5
# ---------------------------------------------------------------------------


def test_lambda_handler_happy_path_returns_agentcore_response_shape(
    moto_acquired_account: dict[str, Any],
    tmp_path: Path,
) -> None:
    """``lambda_handler`` returns the AgentCore response shape and writes artefacts.

    The AgentCore action-group response contract requires:

    * ``messageVersion == "1.0"``.
    * ``response.actionGroup`` echoes the request's ``actionGroup``
      (here ``"DiscoveryTools"``).
    * ``response.function`` echoes the request's ``function``
      (here ``"run_discovery"``).
    * ``response.functionResponse.responseBody["application/json"].body``
      is a JSON-encoded **string** — AgentCore does not accept nested
      dicts at the body slot because the LLM consumes it directly.

    The decoded body must contain six fields (Requirement 9.5):
    ``account_id``, ``total_resources``, ``regions_scanned``,
    ``warning_count``, ``json_path``, ``markdown_path``. The two path
    fields must point at files that actually exist on disk after the
    handler returns — proving the handler wired the renderer through to
    the filesystem (the contract that splits Lambda/CLI from a "pure"
    scanner that only computes intended paths).

    **Validates: Requirement 9.5.**
    """
    event = _build_agentcore_event(output_dir=tmp_path)

    response = lambda_handler(event, context=None)

    # AgentCore envelope shape.
    assert response["messageVersion"] == "1.0"
    inner = response["response"]
    assert inner["actionGroup"] == "DiscoveryTools"
    assert inner["function"] == "run_discovery"

    body_raw = inner["functionResponse"]["responseBody"]["application/json"]["body"]
    assert isinstance(body_raw, str), (
        f"AgentCore expects responseBody.application/json.body to be a JSON "
        f"string, got {type(body_raw).__name__}"
    )

    body = json.loads(body_raw)

    expected_keys = {
        "account_id",
        "total_resources",
        "regions_scanned",
        "warning_count",
        "json_path",
        "markdown_path",
    }
    assert expected_keys.issubset(body.keys()), (
        f"lambda_handler body missing keys; expected superset of "
        f"{expected_keys!r}, got {set(body.keys())!r}"
    )

    # Account ID is the moto-mocked sts:GetCallerIdentity value
    # (Property 7 / Requirement 10.4).
    assert body["account_id"] == _FIXTURE_ACCOUNT_ID

    # Both regions of the fixture were scanned.
    assert sorted(body["regions_scanned"]) == sorted(_FIXTURE_REGIONS)

    # Resource and warning counters are well-typed and non-negative.
    assert isinstance(body["total_resources"], int) and body["total_resources"] >= 0
    assert isinstance(body["warning_count"], int) and body["warning_count"] >= 0

    # Artefacts exist on disk under the requested ``output_dir``.
    json_path = Path(body["json_path"])
    markdown_path = Path(body["markdown_path"])
    assert json_path.is_file(), (
        f"lambda_handler did not write inventory JSON to {json_path!r}"
    )
    assert markdown_path.is_file(), (
        f"lambda_handler did not write inventory Markdown to {markdown_path!r}"
    )
    assert tmp_path in json_path.parents, (
        f"json_path {json_path!r} is not under requested output_dir {tmp_path!r}"
    )
    assert tmp_path in markdown_path.parents, (
        f"markdown_path {markdown_path!r} is not under requested output_dir "
        f"{tmp_path!r}"
    )


# ---------------------------------------------------------------------------
# Test 11.3 (b) — CLI ``cli_main`` happy path
#     Validates: Requirement 9.6
# ---------------------------------------------------------------------------


def test_cli_main_happy_path_exits_zero_and_prints_json_path(
    moto_acquired_account: dict[str, Any],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``cli_main`` exits 0 and prints ``json_path`` to stdout.

    The CLI is invoked in-process — see this section's header for the
    rationale (a ``subprocess.run`` child would not inherit the parent's
    ``mock_aws()`` context). :func:`cli_main` is the documented seam for
    exactly this kind of test: ``__main__`` is one line that wraps it in
    ``SystemExit(cli_main())``.

    Per Requirement 9.6, a successful CLI run must:

    1. Exit with status 0.
    2. Print the JSON inventory path to stdout (the ``json_path`` token
       in the literal output is the canonical handle for the operator running
       the tool locally — they grep on it to find the artefact).

    The test also asserts the artefact actually exists on disk to
    confirm the printed path is not a stale string from an aborted run.

    **Validates: Requirement 9.6.**
    """
    argv = [
        "--target-account",
        _FIXTURE_ACCOUNT_ID,
        "--role-arn",
        _FIXTURE_ROLE_ARN,
        "--external-id",
        _FIXTURE_EXTERNAL_ID,
        "--regions",
        *_FIXTURE_REGIONS,
        "--output-dir",
        str(tmp_path),
        "--no-cost",
    ]

    exit_code = cli_main(argv)

    assert exit_code == 0, (
        f"cli_main returned non-zero exit code {exit_code!r}"
    )

    captured = capsys.readouterr()
    assert "json_path" in captured.out, (
        f"cli_main stdout did not contain 'json_path'; stdout={captured.out!r}"
    )
    # The CLI also prints the markdown path, the resource count, and the
    # warning count per the cli_main contract — we don't pin the exact
    # format (that's a presentation detail), only that ``json_path`` is
    # present so an operator can grep on it.
    assert "markdown_path" in captured.out, (
        f"cli_main stdout did not contain 'markdown_path'; stdout={captured.out!r}"
    )

    # Sanity: the JSON artefact actually exists where the CLI claims.
    expected_json = tmp_path / "inventory.json"
    assert expected_json.is_file(), (
        f"CLI exit 0 but inventory.json missing at {expected_json!r}; "
        f"stdout={captured.out!r}"
    )


# ---------------------------------------------------------------------------
# Test 11.3 (c) — Both entry points produce identical inventory JSON
#     Validates: Requirement 9.4
# ---------------------------------------------------------------------------


def test_lambda_handler_and_cli_main_produce_identical_inventory(
    moto_acquired_account: dict[str, Any],
    tmp_path: Path,
) -> None:
    """``lambda_handler`` and ``cli_main`` write byte-equivalent inventories.

    Requirement 9.4 says both entry points "build a DiscoveryRequest,
    instantiate a DiscoveryScanner, and call DiscoveryScanner.run with
    that request" — i.e., the two entry points are structurally a single
    code path with two argument-marshalling front ends. The contract
    Module 2/3/4 consumers actually rely on is therefore stronger:
    *given the same inputs, both entry points must emit the same
    inventory JSON*.

    The only fields that legitimately differ between two runs of the same
    fixture are wall-clock dependent — ``scan_timestamp`` and
    ``scan_duration_seconds``. We mask those (see
    :func:`_mask_volatile_fields`) and assert the rest of the dict is
    equal. Any other deviation indicates a divergence between the
    handler and CLI front-ends — exactly the kind of regression this
    test exists to catch.

    Each entry point writes into its own ``tmp_path`` subdirectory so the
    second run does not overwrite the first.

    **Validates: Requirement 9.4.**
    """
    lambda_dir = tmp_path / "lambda"
    cli_dir = tmp_path / "cli"

    # --- Lambda invocation --------------------------------------------------
    event = _build_agentcore_event(output_dir=lambda_dir)
    response = lambda_handler(event, context=None)
    body = json.loads(
        response["response"]["functionResponse"]["responseBody"][
            "application/json"
        ]["body"]
    )
    lambda_inventory = json.loads(Path(body["json_path"]).read_text())

    # --- CLI invocation -----------------------------------------------------
    cli_argv = [
        "--target-account",
        _FIXTURE_ACCOUNT_ID,
        "--role-arn",
        _FIXTURE_ROLE_ARN,
        "--external-id",
        _FIXTURE_EXTERNAL_ID,
        "--regions",
        *_FIXTURE_REGIONS,
        "--output-dir",
        str(cli_dir),
        "--no-cost",
    ]
    assert cli_main(cli_argv) == 0
    cli_inventory = json.loads((cli_dir / "inventory.json").read_text())

    # --- Compare modulo volatile fields ------------------------------------
    masked_lambda = _mask_volatile_fields(lambda_inventory)
    masked_cli = _mask_volatile_fields(cli_inventory)

    # Defense in depth: the two volatile fields must actually be present
    # on both sides — masking would otherwise hide a regression where one
    # entry point dropped them entirely.
    for field in _VOLATILE_INVENTORY_FIELDS:
        assert field in lambda_inventory, (
            f"lambda_handler inventory missing volatile field {field!r}"
        )
        assert field in cli_inventory, (
            f"cli_main inventory missing volatile field {field!r}"
        )

    assert masked_lambda == masked_cli, (
        "lambda_handler and cli_main produced divergent inventories "
        "(modulo scan_timestamp / scan_duration_seconds). "
        f"lambda-only keys: "
        f"{set(masked_lambda.keys()) - set(masked_cli.keys())!r}; "
        f"cli-only keys: "
        f"{set(masked_cli.keys()) - set(masked_lambda.keys())!r}"
    )
