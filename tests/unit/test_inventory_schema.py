"""Property-based tests for the ``EnvironmentInventory`` schema.

These tests exercise the three correctness invariants enforced by
``EnvironmentInventory._check_aggregate_invariants`` plus the schema
round-trip property, all at the level guaranteed by ``design.md``:

* Property 2 (aggregate consistency)
    - ``total_resources == len(resources)`` (Requirement 7.4).
    - ``resources_by_type[t] == sum(1 for r in resources if r.resource_type == t)``
      for every key ``t`` (Requirement 7.4).

* Property 3 (region partition)
    - ``set(regions_scanned).isdisjoint(set(regions_skipped))``
      (Requirement 2.6).

* Property 6 (schema round-trip)
    - ``EnvironmentInventory.model_validate_json(model.model_dump_json())
      == model`` (Requirements 7.7, 7.8).

The generators below produce only **structurally valid** ``ResourceEntry``
inputs (regex-conforming ``resource_type`` and ``region``) so that the test
exercises the *aggregate* invariants rather than the field-level regex
constraints (which Pydantic enforces at construction time anyway).

A small handful of negative example tests round out the suite by asserting
that mis-configured ``EnvironmentInventory`` inputs raise
``pydantic.ValidationError``.

**Validates: Requirements 7.4, 7.7, 7.8, 2.6**
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from src.outputs.schemas.inventory_schema import (
    EnvironmentInventory,
    ResourceEntry,
)

# ---------------------------------------------------------------------------
# Generators
# ---------------------------------------------------------------------------

# Region tokens conform to the ``^([a-z]{2}-[a-z]+-\d|global)$`` pattern. We
# generate from a small finite pool so ``regions_scanned`` /
# ``regions_skipped`` partition tests have a realistic chance of overlap-free
# splits, and so the field-level regex never fires.
_REGION_POOL: tuple[str, ...] = (
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-west-1",
    "eu-west-2",
    "eu-central-1",
    "ap-south-1",
    "ap-southeast-1",
    "ap-northeast-1",
    "global",
)

# A small finite pool of resource types ensures ``resources_by_type`` actually
# accumulates real counts (rather than every entry being a unique type with
# count 1). This is what makes the invariant test meaningful.
_RESOURCE_TYPE_POOL: tuple[str, ...] = (
    "AWS::EC2::Instance",
    "AWS::EC2::VPC",
    "AWS::EC2::SecurityGroup",
    "AWS::S3::Bucket",
    "AWS::IAM::Role",
    "AWS::Lambda::Function",
    "AWS::RDS::DBInstance",
    "AWS::ECS::Cluster",
    "AWS::EKS::Cluster",
    "AWS::CloudFormation::Stack",
)

# 12-digit AWS account ID strategy.
_account_id_strategy = st.from_regex(r"^[0-9]{12}$", fullmatch=True)


def _resource_entry_strategy() -> st.SearchStrategy[ResourceEntry]:
    """Return a hypothesis strategy that builds valid ``ResourceEntry`` values.

    Uses ``st.builds`` per the task instructions. Inputs are constrained to
    the regex-conforming pools above so generation never wastes cycles on
    field-level rejects.
    """
    return st.builds(
        ResourceEntry,
        resource_type=st.sampled_from(_RESOURCE_TYPE_POOL),
        resource_id=st.text(
            alphabet=st.characters(
                whitelist_categories=("Ll", "Lu", "Nd"),
                whitelist_characters="-_:/",
            ),
            min_size=1,
            max_size=40,
        ),
        arn=st.none(),
        region=st.sampled_from(_REGION_POOL),
        tags=st.dictionaries(
            keys=st.text(min_size=1, max_size=10),
            values=st.text(max_size=20),
            max_size=3,
        ),
        properties=st.just({}),
    )


@st.composite
def _disjoint_region_split(
    draw: st.DrawFn,
) -> tuple[list[str], list[str]]:
    """Generate two disjoint region lists drawn from ``_REGION_POOL``.

    Picks a unique subset of regions, then splits it across ``scanned`` and
    ``skipped`` so the disjointness invariant is satisfied by construction.
    """
    chosen = draw(
        st.lists(
            st.sampled_from(_REGION_POOL),
            min_size=0,
            max_size=len(_REGION_POOL),
            unique=True,
        )
    )
    # For each chosen region, decide independently which bucket it lands in.
    bucket_choices = draw(
        st.lists(
            st.booleans(),
            min_size=len(chosen),
            max_size=len(chosen),
        )
    )
    scanned = [r for r, in_scanned in zip(chosen, bucket_choices) if in_scanned]
    skipped = [r for r, in_scanned in zip(chosen, bucket_choices) if not in_scanned]
    return scanned, skipped


@st.composite
def _environment_inventory_strategy(
    draw: st.DrawFn,
) -> EnvironmentInventory:
    """Build a fully-valid ``EnvironmentInventory`` from generated parts.

    The strategy computes ``total_resources`` and ``resources_by_type`` from
    the generated ``resources`` list so the model's aggregate validator
    accepts the value. The disjoint-region split keeps the partition
    invariant satisfied.
    """
    resources = draw(
        st.lists(_resource_entry_strategy(), min_size=0, max_size=20)
    )
    scanned, skipped = draw(_disjoint_region_split())

    by_type: dict[str, int] = {}
    for entry in resources:
        by_type[entry.resource_type] = by_type.get(entry.resource_type, 0) + 1

    return EnvironmentInventory(
        account_id=draw(_account_id_strategy),
        scan_timestamp=datetime.now(tz=UTC),
        regions_scanned=scanned,
        regions_skipped=skipped,
        total_resources=len(resources),
        resources_by_type=by_type,
        resources=resources,
        scan_duration_seconds=draw(st.floats(min_value=0.0, max_value=3600.0)),
    )


# ---------------------------------------------------------------------------
# Property tests
# ---------------------------------------------------------------------------


@given(inventory=_environment_inventory_strategy())
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_aggregate_consistency_total_resources(
    inventory: EnvironmentInventory,
) -> None:
    """Property 2.a — ``total_resources == len(resources)``.

    **Validates: Requirement 7.4**
    """
    assert inventory.total_resources == len(inventory.resources)


@given(inventory=_environment_inventory_strategy())
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_aggregate_consistency_resources_by_type(
    inventory: EnvironmentInventory,
) -> None:
    """Property 2.b — every ``resources_by_type[t]`` matches the real count.

    **Validates: Requirement 7.4**
    """
    for resource_type, count in inventory.resources_by_type.items():
        actual = sum(
            1 for r in inventory.resources if r.resource_type == resource_type
        )
        assert count == actual, (
            f"resources_by_type[{resource_type!r}]={count}, actual={actual}"
        )

    # And no resource_type in ``resources`` is missing from the map.
    seen_types = {r.resource_type for r in inventory.resources}
    assert seen_types == set(inventory.resources_by_type.keys())


@given(inventory=_environment_inventory_strategy())
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_region_partition_disjoint(
    inventory: EnvironmentInventory,
) -> None:
    """Property 3 — ``regions_scanned`` and ``regions_skipped`` are disjoint.

    **Validates: Requirement 2.6**
    """
    assert set(inventory.regions_scanned).isdisjoint(
        set(inventory.regions_skipped)
    )


@given(inventory=_environment_inventory_strategy())
@settings(
    max_examples=50,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_schema_round_trip_json(
    inventory: EnvironmentInventory,
) -> None:
    """Property 6 — JSON round-trip preserves equality.

    Asserts ``EnvironmentInventory.model_validate_json(model.model_dump_json())
    == model``.

    **Validates: Requirements 7.7, 7.8**
    """
    payload = inventory.model_dump_json()
    rebuilt = EnvironmentInventory.model_validate_json(payload)
    assert rebuilt == inventory


# ---------------------------------------------------------------------------
# Negative example tests
# ---------------------------------------------------------------------------


def test_total_resources_mismatch_raises() -> None:
    """``total_resources != len(resources)`` must raise ``ValidationError``.

    **Validates: Requirement 7.4**
    """
    resource = ResourceEntry(
        resource_type="AWS::EC2::Instance",
        resource_id="i-0123456789abcdef0",
        region="us-east-1",
    )

    with pytest.raises(ValidationError) as exc_info:
        EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(tz=UTC),
            regions_scanned=["us-east-1"],
            regions_skipped=[],
            total_resources=99,  # Lies about the count.
            resources_by_type={"AWS::EC2::Instance": 1},
            resources=[resource],
            scan_duration_seconds=0.1,
        )

    assert "total_resources" in str(exc_info.value)


def test_regions_scanned_skipped_overlap_raises() -> None:
    """Overlapping ``regions_scanned`` / ``regions_skipped`` raises.

    **Validates: Requirement 2.6**
    """
    with pytest.raises(ValidationError) as exc_info:
        EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(tz=UTC),
            regions_scanned=["us-east-1", "us-west-2"],
            regions_skipped=["us-west-2"],  # Overlap with regions_scanned.
            total_resources=0,
            resources_by_type={},
            resources=[],
            scan_duration_seconds=0.0,
        )

    assert "disjoint" in str(exc_info.value).lower()


def test_resources_by_type_mismatch_raises() -> None:
    """Mismatched ``resources_by_type`` count raises ``ValidationError``.

    **Validates: Requirement 7.4**
    """
    resource = ResourceEntry(
        resource_type="AWS::EC2::Instance",
        resource_id="i-0123456789abcdef0",
        region="us-east-1",
    )

    with pytest.raises(ValidationError) as exc_info:
        EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(tz=UTC),
            regions_scanned=["us-east-1"],
            regions_skipped=[],
            total_resources=1,
            # Wrong count: claims 5 but only 1 resource present.
            resources_by_type={"AWS::EC2::Instance": 5},
            resources=[resource],
            scan_duration_seconds=0.1,
        )

    assert "resources_by_type" in str(exc_info.value)


# ---------------------------------------------------------------------------
# Task 2.6 — Property test for the read-only verb classification utility.
#
# Validates: Requirements 6.1, 6.2
# Validates: Property 1 (read-only invariant) from design.md
#
# AWS operation names are PascalCase and start with a verb; the discovery
# scanner is allowed to call only operations whose verb prefix is in
# READ_ONLY_VERBS (Req. 6.1) and forbidden from calling any operation whose
# verb prefix is in MUTATING_VERBS (Req. 6.2). The two strategies below
# generate random PascalCase API names with each kind of prefix and assert
# the classifier behaves correctly across the full input space.
# ---------------------------------------------------------------------------

from src.agent import (  # noqa: E402  (intentional bottom-of-file import)
    MUTATING_VERBS,
    READ_ONLY_VERBS,
    is_read_only_verb,
)

# A "suffix" is whatever comes after the verb in a PascalCase API name —
# e.g., the "Instances" in "DescribeInstances", the "Bucket" in
# "CreateBucket". We constrain it to ASCII letters/digits so generated
# names look like real AWS operations and so the prefix property
# (``startswith``) is unambiguous.
_API_NAME_SUFFIX = st.text(
    alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd")),
    min_size=0,
    max_size=32,
)


def _build_api_name(verb: str, suffix: str) -> str:
    """Compose a candidate AWS operation name from a verb prefix and suffix."""
    return f"{verb}{suffix}"


@given(
    verb=st.sampled_from(sorted(MUTATING_VERBS)),
    suffix=_API_NAME_SUFFIX,
)
def test_is_read_only_verb_rejects_mutating_prefixes(
    verb: str, suffix: str
) -> None:
    """Any API name starting with a mutating verb is rejected.

    Validates: Requirements 6.2
    Validates: Property 1 (read-only invariant)
    """
    api_name = _build_api_name(verb, suffix)

    assert not is_read_only_verb(api_name), (
        f"Expected mutating verb {verb!r} to be rejected for "
        f"api_name={api_name!r}, but classifier returned True"
    )


@given(
    verb=st.sampled_from(sorted(READ_ONLY_VERBS)),
    suffix=_API_NAME_SUFFIX,
)
def test_is_read_only_verb_accepts_read_only_prefixes(
    verb: str, suffix: str
) -> None:
    """Any API name starting with a permitted read-only verb is accepted.

    Validates: Requirements 6.1
    Validates: Property 1 (read-only invariant)
    """
    api_name = _build_api_name(verb, suffix)

    assert is_read_only_verb(api_name), (
        f"Expected read-only verb {verb!r} to be accepted for "
        f"api_name={api_name!r}, but classifier returned False"
    )


def test_is_read_only_verb_rejects_empty_string() -> None:
    """Empty strings are not valid API names and must be rejected.

    Validates: Requirements 6.1, 6.2
    Validates: Property 1 (read-only invariant)
    """
    assert not is_read_only_verb("")


def test_read_only_and_mutating_verb_sets_are_disjoint() -> None:
    """The two verb sets must not overlap.

    Validates: Requirements 6.1, 6.2
    """
    overlap = READ_ONLY_VERBS & MUTATING_VERBS

    assert overlap == set(), (
        f"READ_ONLY_VERBS and MUTATING_VERBS must be disjoint; "
        f"overlap={sorted(overlap)!r}"
    )
