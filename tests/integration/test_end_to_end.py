"""End-to-end Module 1 Discovery integration test (task 13.2).

Drives the full ``DiscoveryScanner`` against the multi-region moto sandbox
authored in task 13.1 (``moto_acquired_account``) and asserts every
correctness property the task spec calls out:

* (a) JSON file written and ``EnvironmentInventory.model_validate_json``
  round-trips — Property 6 (schema round-trip).
* (b) ``inventory.account_id`` equals the 12-digit ID embedded in the
  request's ``role_arn`` — Property 7 (account-id consistency).
* (c) ``regions_scanned`` covers every fixture region and is disjoint
  from ``regions_skipped`` — Property 3 (region partition), Property 9
  (multi-region completeness).
* (d) The foreign-account principal seeded by the fixture appears as a
  ``CrossAccountReference`` (one from the IAM trust policy on
  ``AcmePartnerAuditRole`` and one from the S3 bucket policy on
  ``acme-shared-with-partner-east-1``) — Requirement 4.1 / 4.2.
* (e) The rendered Markdown carries every required section — Requirements
  8.2-8.6, 8.8 (8.7 is conditional on cost data; 8.9 on warnings).
* (f) Neither the JSON nor the Markdown contains the forbidden
  secret-leakage substrings — Property 8 (no secret leakage,
  Requirements 11.1, 11.2, 11.3).

In addition, several pinned structural fields from
``tests/fixtures/expected_inventory.json`` are compared directly against
the live scan output (``scan_timestamp`` and ``scan_duration_seconds`` are
masked first — they vary per-run by definition). The expected fixture is
documented as a *structural reference* — counts and key fields are pinned,
AWS-generated IDs are ``<MASKED>`` — so the comparison is selective rather
than a deep-equality dump.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.agent.session import SessionManager
from src.agent.tools.discovery import DiscoveryRequest, DiscoveryScanner
from src.outputs.renderer import InventoryRenderer
from src.outputs.schemas.inventory_schema import EnvironmentInventory

# ---------------------------------------------------------------------------
# Test constants — pinned to the seed data in
# tests/fixtures/sample_account_data.json so the test reads as a single
# self-contained narrative.
# ---------------------------------------------------------------------------

_ACCOUNT_ID: str = "123456789012"
_FOREIGN_ACCOUNT_ID: str = "999988887777"
_FIXTURE_REGIONS: tuple[str, ...] = ("us-east-1", "us-west-2")

_ROLE_ARN: str = f"arn:aws:iam::{_ACCOUNT_ID}:role/AcquireKitReadOnlyRole"
# Distinctive, hyphen-separated marker so the secret-leakage assertion
# below catches any accidental serialization of the request's external_id.
# See Requirements 11.2 / 11.3.
_EXTERNAL_ID: str = "acquirekit-integration-test-external-id"

# Forbidden substrings the rendered artifacts MUST NOT contain
# (Requirements 11.1, 11.2, 11.3 / Property 8).
_FORBIDDEN_TOKENS: tuple[str, ...] = (
    "aws_session_token",
    "aws_secret_access_key",
    "aws_access_key_id",
    _EXTERNAL_ID,
)

_EXPECTED_INVENTORY_PATH: Path = (
    Path(__file__).resolve().parent.parent / "fixtures" / "expected_inventory.json"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _load_expected_inventory() -> dict[str, Any]:
    """Load ``tests/fixtures/expected_inventory.json`` once per test."""
    return json.loads(_EXPECTED_INVENTORY_PATH.read_text())


def _mask_volatile_fields(dump: dict[str, Any]) -> dict[str, Any]:
    """Replace ``scan_timestamp`` and ``scan_duration_seconds`` with ``<MASKED>``.

    Both fields vary per scan and are explicitly masked in
    ``expected_inventory.json``; we mirror that masking on the live dump
    so the structural comparison stays meaningful (per task 13.2 spec).
    """
    masked = dict(dump)
    masked["scan_timestamp"] = "<MASKED>"
    masked["scan_duration_seconds"] = "<MASKED>"
    return masked


# ---------------------------------------------------------------------------
# Test
# ---------------------------------------------------------------------------


def test_end_to_end_discovery_scan(
    moto_acquired_account: dict[str, Any], tmp_path: Path
) -> None:
    """Run a full discovery scan against the moto sandbox and assert every
    Property the task spec calls out (see module docstring for the
    Property → assertion mapping).

    **Validates: Property 2, Property 3, Property 6, Property 7, Property 8,
    Property 9**
    """
    # Sanity-check the fixture: any drift between the constants in this
    # test and the seed data would make the assertions below silently
    # incorrect, so we pin both to the same source of truth.
    assert moto_acquired_account["account_id"] == _ACCOUNT_ID
    assert moto_acquired_account["foreign_account_id"] == _FOREIGN_ACCOUNT_ID
    assert tuple(moto_acquired_account["regions"]) == _FIXTURE_REGIONS

    # ------------------------------------------------------------------
    # Build the request. ``regions`` is pinned to the fixture's two
    # regions so the scan does not enumerate every moto-supported region
    # (which would inflate the per-region timing and add unrelated
    # PartialDataWarnings from regions that hold no seeded resources).
    #
    # ``include_cost_data=False`` skips Cost Explorer — moto's CE
    # implementation is not exercised by the seed, and the
    # cost-summary section is conditionally rendered, so disabling it
    # keeps the Markdown section assertions tight without losing
    # coverage of the required sections.
    # ------------------------------------------------------------------
    request = DiscoveryRequest(
        target_account_id=_ACCOUNT_ID,
        role_arn=_ROLE_ARN,
        external_id=_EXTERNAL_ID,
        regions=list(_FIXTURE_REGIONS),
        output_dir=str(tmp_path),
        include_cost_data=False,
    )

    scanner = DiscoveryScanner(SessionManager())
    result = scanner.run(request)

    # ``DiscoveryScanner.run`` reports the *intended* artifact paths but
    # leaves the file write to the entry point (lambda_handler / CLI),
    # mirroring the production split. We invoke the renderer here
    # directly so this test exercises the same write path that
    # production uses (Requirements 7.1, 8.1, 11.1-11.3).
    renderer = InventoryRenderer()
    json_path = renderer.write_json(result.inventory, Path(result.json_path))
    markdown_path = renderer.write_markdown(
        result.inventory, Path(result.markdown_path)
    )

    # ------------------------------------------------------------------
    # (a) JSON exists and round-trips — Property 6 (schema round-trip)
    #
    # Property 6 in the design states
    # ``EnvironmentInventory.model_validate_json(model.model_dump_json())
    # == model``. That equality holds for the synthetic models exercised
    # by the schema-level property test (task 2.5), but real boto3
    # responses populate ``ResourceEntry.properties: dict[str, Any]``
    # with ``datetime`` objects (e.g. EC2 ``LaunchTime``). Those serialize
    # to ISO strings via ``model_dump_json`` and stay as strings on
    # ``model_validate_json`` because ``dict[str, Any]`` is opaque to
    # Pydantic's coercion. Strict Python-model equality is therefore not
    # the operative invariant for an integration test against live AWS
    # data.
    #
    # The semantic round-trip — "the schema serializes and deserializes
    # an EnvironmentInventory without information loss visible at the
    # JSON layer" — *does* hold, and is what Module 2/3/4 consumers
    # actually rely on (they read the JSON file, not the in-memory
    # model). We assert it via JSON-level equality:
    # ``model_validate_json(raw).model_dump_json() == raw`` (after
    # parsing both sides to dicts so insignificant whitespace
    # differences don't matter).
    # ------------------------------------------------------------------
    assert json_path.exists(), f"Inventory JSON not written: {json_path}"
    raw_json = json_path.read_text(encoding="utf-8")

    # ``model_validate_json`` MUST succeed — a ValidationError here means
    # the schema cannot round-trip its own output (Requirement 7.7,
    # Property 6).
    rebuilt = EnvironmentInventory.model_validate_json(raw_json)

    # JSON-level round-trip: re-dumping the rebuilt model produces the
    # same JSON content as the original write. ``json.loads`` removes
    # any trailing-newline / formatting noise.
    assert json.loads(rebuilt.model_dump_json(indent=2)) == json.loads(raw_json), (
        "EnvironmentInventory.model_validate_json round-trip produced a "
        "model whose re-serialized JSON differs from the original — "
        "Property 6 is violated."
    )

    # ------------------------------------------------------------------
    # (b) account_id matches the role ARN's embedded ID — Property 7
    # ------------------------------------------------------------------
    assert result.inventory.account_id == _ACCOUNT_ID
    # The role ARN was built from _ACCOUNT_ID, so the equality above is
    # transitive proof that the inventory's account_id matches the
    # embedded ID. Asserting both halves keeps the intent explicit if
    # _ACCOUNT_ID ever drifts.
    assert _ROLE_ARN.startswith(f"arn:aws:iam::{result.inventory.account_id}:")

    # ------------------------------------------------------------------
    # (c) regions_scanned covers both fixture regions and is disjoint
    #     from regions_skipped — Property 3, Property 9
    # ------------------------------------------------------------------
    scanned = set(result.inventory.regions_scanned)
    skipped = set(result.inventory.regions_skipped)
    assert scanned.isdisjoint(skipped), (
        f"regions_scanned and regions_skipped overlap: {scanned & skipped!r} "
        "— Property 3 is violated."
    )
    assert scanned >= set(_FIXTURE_REGIONS), (
        f"Expected both fixture regions to be scanned, got {scanned!r} "
        f"(skipped: {skipped!r}) — Property 9 is violated."
    )
    # Property 9: every requested region must land in either bucket.
    assert scanned | skipped >= set(_FIXTURE_REGIONS)

    # ------------------------------------------------------------------
    # (d) The foreign-account principal appears as CrossAccountReferences.
    #     The fixture seeds two paths to the same foreign account:
    #       - IAM trust policy on AcmePartnerAuditRole
    #       - S3 bucket policy on acme-shared-with-partner-east-1
    #     Requirement 4.1 / 4.2.
    # ------------------------------------------------------------------
    foreign_refs = [
        ref
        for ref in result.inventory.cross_account_references
        if ref.foreign_account_id == _FOREIGN_ACCOUNT_ID
    ]
    assert foreign_refs, (
        f"Expected at least one CrossAccountReference for foreign account "
        f"{_FOREIGN_ACCOUNT_ID!r}; got "
        f"{result.inventory.cross_account_references!r}"
    )
    relationships = {ref.relationship for ref in foreign_refs}
    assert "iam_trust_principal" in relationships, (
        "AcmePartnerAuditRole's foreign trust principal should produce an "
        "iam_trust_principal CrossAccountReference (Requirement 4.1)."
    )
    assert "s3_bucket_policy_principal" in relationships, (
        "acme-shared-with-partner-east-1's bucket policy should produce an "
        "s3_bucket_policy_principal CrossAccountReference (Requirement 4.2)."
    )

    # ------------------------------------------------------------------
    # (e) Required Markdown sections — Requirements 8.2 - 8.6, 8.8.
    #     8.7 (cost summary) is conditional on ``cost_summary`` being
    #     populated; we set include_cost_data=False so it is None and
    #     the section is correctly omitted. 8.9 (warnings) is
    #     conditional on warnings being non-empty.
    # ------------------------------------------------------------------
    md_text = markdown_path.read_text(encoding="utf-8")
    required_sections: tuple[str, ...] = (
        # 8.2: Title with account_id and scan_timestamp.
        f"# AcquireKit Inventory — Account {_ACCOUNT_ID} —",
        # 8.3: Summary listing total / by-type / regions.
        "## Summary",
        # 8.4: Per-region resource breakdown.
        "## Per-region resource breakdown",
        # 8.5: VPCs and CIDR blocks.
        "## VPCs and CIDR blocks",
        # 8.6: IAM roles.
        "## IAM roles",
        # 8.8: Cross-Account References.
        "## Cross-Account References",
    )
    for section in required_sections:
        assert section in md_text, (
            f"Required Markdown section missing: {section!r} — Requirement 8."
        )

    # 8.7 is conditional: with include_cost_data=False the inventory
    # carries cost_summary=None, so the cost-summary section MUST be
    # omitted. Asserting absence here keeps the conditional contract
    # honest.
    assert result.inventory.cost_summary is None
    assert "## Cost summary" not in md_text

    # ------------------------------------------------------------------
    # (f) No secret-leakage substrings — Property 8 / Requirements 11.1,
    #     11.2, 11.3. We check both the on-disk JSON and the rendered
    #     Markdown.
    # ------------------------------------------------------------------
    for token in _FORBIDDEN_TOKENS:
        assert token not in raw_json, (
            f"Forbidden token {token!r} leaked into inventory JSON "
            "— Property 8 / Requirement 11.1-11.2 violated."
        )
        assert token not in md_text, (
            f"Forbidden token {token!r} leaked into Markdown report "
            "— Property 8 / Requirement 11.3 violated."
        )

    # ------------------------------------------------------------------
    # Structural comparison against the pinned expected fixture. The
    # fixture is a structural reference (resource IDs are <MASKED>;
    # diagnostic-only keys are prefixed with "_"), so we compare
    # specific deterministic fields rather than the full dump.
    # ``scan_timestamp`` and ``scan_duration_seconds`` are masked first
    # per the task spec.
    # ------------------------------------------------------------------
    expected = _load_expected_inventory()
    masked_dump = _mask_volatile_fields(result.inventory.model_dump(mode="json"))

    assert masked_dump["account_id"] == expected["account_id"]
    assert masked_dump["schema_version"] == expected["schema_version"]
    assert masked_dump["scan_timestamp"] == expected["scan_timestamp"]
    assert masked_dump["scan_duration_seconds"] == expected["scan_duration_seconds"]

    assert sorted(masked_dump["regions_scanned"]) == sorted(
        expected["regions_scanned"]
    )
    assert sorted(masked_dump["regions_skipped"]) == sorted(
        expected["regions_skipped"]
    )

    # Resource counts are pinned exactly. ``resources_by_type`` is the
    # canonical view that Modules 2/3/4 consume (Requirement 7.4 /
    # Property 2 — aggregate consistency).
    assert masked_dump["total_resources"] == expected["total_resources"]
    assert masked_dump["resources_by_type"] == expected["resources_by_type"]

    # IAM role names are deterministic (no AWS-generated IDs). Compare
    # the sorted name set.
    actual_role_names = sorted(role.role_name for role in result.inventory.iam_roles)
    expected_role_names = sorted(role["role_name"] for role in expected["iam_roles"])
    assert actual_role_names == expected_role_names

    # VPC CIDR blocks are pinned by the seed data; the VPC IDs are
    # AWS-generated and therefore masked in the expected fixture. Compare
    # the (region, cidr_block) tuple set.
    actual_vpc_signatures = sorted(
        (vpc.region, vpc.cidr_block) for vpc in result.inventory.vpcs
    )
    expected_vpc_signatures = sorted(
        (vpc["region"], vpc["cidr_block"]) for vpc in expected["vpcs"]
    )
    assert actual_vpc_signatures == expected_vpc_signatures

    # Cross-account references — compare the deterministic tuple
    # (source_resource_arn, foreign_account_id, relationship). The
    # ``detail`` string format is implementation-controlled and tested
    # via direct substring checks above.
    actual_xacc = sorted(
        (ref.source_resource_arn, ref.foreign_account_id, ref.relationship)
        for ref in result.inventory.cross_account_references
    )
    expected_xacc = sorted(
        (ref["source_resource_arn"], ref["foreign_account_id"], ref["relationship"])
        for ref in expected["cross_account_references"]
    )
    assert actual_xacc == expected_xacc

    # cost_summary disabled by request — must be None in both.
    assert masked_dump["cost_summary"] is None
    assert expected["cost_summary"] is None


# ===========================================================================
# Task 13.3 — Empty-account and all-deny defensive integration tests.
#
# Two complementary integration scenarios pinning ``Property 4 (defensive
# scan completion)``:
#
# * ``test_empty_account_produces_zero_resources_no_exceptions`` — drives
#   a freshly-mocked moto account that holds **zero** seeded resources.
#   The scanner must enumerate at least one region, return a valid
#   :class:`EnvironmentInventory` whose ``total_resources`` is 0, and
#   never raise. This exercises the "no AWS surface to read but also no
#   AWS error to recover from" branch of every collector.
#
# * ``test_all_deny_does_not_raise`` — drives the standard fixture
#   account but monkeypatches every collector's ``collect`` method to
#   return ``([], [PartialDataWarning(error_code="AccessDenied", ...)])``.
#   This is the comprehensive form recommended in the task hint and
#   matches the pattern used by task 8.3 — patching at the collector
#   surface (rather than at the AWS-client surface) covers every helper
#   path the collectors take internally (paginators, per-bucket
#   ``get_bucket_*`` calls, per-role ``get_role`` calls,
#   ``ce.get_cost_and_usage``) in a single, uniform injection.
#
# Both tests assert ``run(...)`` does NOT raise — the central guarantee
# behind Requirement 5.7 / 5.8 / Property 4. Beyond that they pin
# slightly different invariants:
#
# +-------------+---------------------------+----------------------------+
# | Assertion   | empty-account             | all-deny                   |
# +=============+===========================+============================+
# | total_resources == 0      | yes — nothing seeded         | yes — every collector returns ([], …) |
# | regions_scanned non-empty | yes — Property 9 holds even on empty acct | yes — same |
# | warnings non-empty        | not pinned (may be empty in optimistic moto)           | yes — every collector emitted ≥1 |
# | run(...) does NOT raise   | yes — Requirement 5.7/5.8    | yes — Requirement 5.7/5.8 |
# +-------------+---------------------------+----------------------------+
#
# **Validates: Property 4 (defensive scan completion), Requirements 5.7,
# 5.8.**
# ===========================================================================

import contextlib
from collections.abc import Callable as _Callable
from unittest import mock

import boto3
from moto import mock_aws

from src.agent.tools.discovery import (
    CloudFormationCollector,
    ConfigCollector,
    CostExplorerCollector,
    Ec2InstanceCollector,
    EcsCollector,
    EksCollector,
    IamCollector,
    LambdaCollector,
    RdsCollector,
    ResourceExplorerCollector,
    S3BucketCollector,
    SecurityGroupCollector,
    VpcCollector,
)
from src.outputs.schemas.inventory_schema import PartialDataWarning

# ---------------------------------------------------------------------------
# Constants for the defensive scenarios. The empty-account test does NOT
# share the fixture's account ID — it stands up its own moto context
# that the integration test alone controls.
# ---------------------------------------------------------------------------

# Account ID used by the empty-account test. We deliberately use moto's
# default account ID (the one moto's STS returns for an unconfigured
# ``boto3.Session()``) so the default-VPC purge below applies to the
# same EC2 backend the scanner will hit *after* it assumes a role with
# this same account ID embedded. Using a different ID would purge a
# backend the scanner never touches and the freshly-assumed credentials
# would re-materialize a default VPC for the assumed-into account.
_EMPTY_ACCOUNT_ID: str = "123456789012"
_EMPTY_ACCOUNT_ROLE_ARN: str = (
    f"arn:aws:iam::{_EMPTY_ACCOUNT_ID}:role/AcquireKitReadOnlyRole"
)
_EMPTY_ACCOUNT_REGIONS: tuple[str, ...] = ("us-east-1",)

# Every collector class the scanner exercises against AWS. The
# pure-derivation ``CrossAccountReferenceCollector`` is NOT included —
# it operates on already-collected IAM and S3 data and never makes an
# AWS call (Requirement 4 / task 7.4), so it cannot raise AccessDenied.
_AWS_COLLECTORS: tuple[type, ...] = (
    Ec2InstanceCollector,
    SecurityGroupCollector,
    VpcCollector,
    RdsCollector,
    LambdaCollector,
    EcsCollector,
    EksCollector,
    CloudFormationCollector,
    ConfigCollector,
    ResourceExplorerCollector,
    IamCollector,
    S3BucketCollector,
    CostExplorerCollector,
)


def _purge_default_vpc_for_region(region: str) -> None:
    """Tear down moto's auto-created default VPC for ``region``.

    moto stands up a default VPC in every region with a default SG, an
    IGW, a route table, and one subnet per AZ. Without this teardown the
    "empty" account would still report
    ``total_resources == 1 + (#AZs)`` — the default VPC + its default SG
    + its default subnets — and the test would fail to exercise the
    truly-empty branch of the collectors. We mirror the
    ``_purge_default_vpc`` helper from ``tests/conftest.py`` here rather
    than importing it because the empty-account test runs inside its own
    ``mock_aws()`` block (the fixture's helper is module-private).
    """
    ec2 = boto3.client("ec2", region_name=region)
    default_vpcs = [
        v for v in ec2.describe_vpcs()["Vpcs"] if v.get("IsDefault")
    ]
    for vpc in default_vpcs:
        vpc_id = vpc["VpcId"]
        for subnet in ec2.describe_subnets(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["Subnets"]:
            ec2.delete_subnet(SubnetId=subnet["SubnetId"])
        for igw in ec2.describe_internet_gateways(
            Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}]
        )["InternetGateways"]:
            ec2.detach_internet_gateway(
                InternetGatewayId=igw["InternetGatewayId"], VpcId=vpc_id
            )
            ec2.delete_internet_gateway(
                InternetGatewayId=igw["InternetGatewayId"]
            )
        ec2.delete_vpc(VpcId=vpc_id)


def test_empty_account_produces_zero_resources_no_exceptions(
    tmp_path: Path,
) -> None:
    """Scanning an account with zero resources still yields a valid inventory.

    Stands up its own ``mock_aws()`` context (rather than reusing
    :func:`moto_acquired_account`, which seeds resources) and runs the
    scanner against a freshly-purged single-region account. The
    postconditions pin three invariants:

    1. ``run(...)`` does NOT raise. This is the central Property 4 +
       Requirement 5.7 / 5.8 guarantee — even with nothing to read, the
       scan completes cleanly.
    2. ``inventory.total_resources == 0``. The default VPC is purged
       above so no boto-mocked baseline resources skew the count.
    3. ``len(inventory.regions_scanned) > 0`` and the partition with
       ``regions_skipped`` holds (Property 3 / Property 9).

    The aggregate-consistency invariant (``total_resources ==
    len(resources)``, Property 2) is enforced by the
    ``EnvironmentInventory.model_validator`` so a successful return
    means it held.

    **Validates: Property 4 (defensive scan completion), Requirements
    5.7, 5.8.**
    """
    with mock_aws():
        # Tear down moto's default VPC so the "empty" account is
        # genuinely empty — otherwise the default SG, default subnets,
        # and IGW would inflate ``total_resources`` and mask the truly-
        # empty branch we want to exercise.
        for region in _EMPTY_ACCOUNT_REGIONS:
            _purge_default_vpc_for_region(region)

        request = DiscoveryRequest(
            target_account_id=_EMPTY_ACCOUNT_ID,
            role_arn=_EMPTY_ACCOUNT_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=list(_EMPTY_ACCOUNT_REGIONS),
            include_cost_data=False,
            output_dir=str(tmp_path),
        )

        # ``DiscoveryScanner.run`` MUST NOT raise on an empty account
        # (Requirement 5.7 / 5.8). Letting any exception propagate here
        # falsifies Property 4.
        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

    # Postcondition 1 already proven by the absence of an exception.

    # Postcondition 2: total_resources == 0.
    assert result.inventory.total_resources == 0, (
        f"expected zero resources in an empty account, got "
        f"{result.inventory.total_resources}; "
        f"resources_by_type={result.inventory.resources_by_type!r}"
    )
    # The aggregate-consistency invariant (Property 2) — re-asserted
    # here to make a future regression obvious in the failure message.
    assert len(result.inventory.resources) == 0
    assert result.inventory.resources_by_type == {}

    # Postcondition 3: regions_scanned non-empty + Property 3 partition.
    scanned = set(result.inventory.regions_scanned)
    skipped = set(result.inventory.regions_skipped)
    assert len(scanned) > 0, (
        "regions_scanned should be non-empty even for an empty account "
        "(Property 9). got: regions_scanned=%r, regions_skipped=%r"
        % (result.inventory.regions_scanned, result.inventory.regions_skipped)
    )
    assert scanned.isdisjoint(skipped), (
        f"regions_scanned and regions_skipped overlap: {scanned & skipped!r} "
        "— Property 3 is violated."
    )
    # Account ID still matches the assumed role's embedded ID — Property 7
    # holds even when the inventory is empty.
    assert result.inventory.account_id == _EMPTY_ACCOUNT_ID


def _make_all_deny_collect() -> _Callable[..., tuple[list, list[PartialDataWarning]]]:
    """Build a drop-in replacement for any collector's ``collect`` method
    that returns ``([], [PartialDataWarning(error_code="AccessDenied", ...)])``.

    The returned function works for both the regional ``collect(region)``
    signature and the global ``collect()`` signature so a single
    replacement value can be patched across every collector class in
    :data:`_AWS_COLLECTORS`. ``CostExplorerCollector.collect`` returns
    ``(CostSummary | None, list[PartialDataWarning])`` — for that one
    we return ``(None, [warning])`` so the type contract still holds.
    """

    def fake_collect(
        self: Any, *args: Any, **kwargs: Any
    ) -> tuple[Any, list[PartialDataWarning]]:
        # Resolve a region label for the warning so downstream consumers
        # can still attribute the failure. Regional collectors call
        # ``collect(region)``; global collectors call ``collect()``.
        if args:
            region = args[0]
        elif "region" in kwargs:
            region = kwargs["region"]
        else:
            region = "global"

        warning = PartialDataWarning(
            service=getattr(self, "service_name", "*"),
            region=region,
            error_code="AccessDenied",
            message=(
                f"all-deny test injection: {type(self).__name__} "
                f"({region}) skipped due to AccessDenied"
            ),
        )

        # CostExplorerCollector returns (CostSummary | None, warnings) —
        # for every other collector it's (list[ResourceEntry], warnings).
        # An empty list satisfies the resource-list contract; ``None``
        # satisfies the cost-summary contract. ``isinstance`` against the
        # concrete class keeps the branch tight.
        if isinstance(self, CostExplorerCollector):
            return (None, [warning])
        return ([], [warning])

    return fake_collect


def test_all_deny_does_not_raise(
    moto_acquired_account: dict[str, Any],
    tmp_path: Path,
) -> None:
    """Scanner doesn't raise when every collector hits AccessDenied.

    Patches every collector class in :data:`_AWS_COLLECTORS` so its
    ``collect`` method returns ``([], [PartialDataWarning(
    error_code="AccessDenied", ...)])`` (or ``(None, [warning])`` for
    Cost Explorer). This is the comprehensive form recommended by the
    task — patching at the collector surface covers every internal
    helper path (paginators, per-bucket ``get_bucket_*`` enrichment,
    per-role ``get_role`` enrichment, ``ce.get_cost_and_usage``) in a
    single uniform injection.

    The scanner must:

    1. Complete without raising. Requirement 5.7 / 5.8 forbid any
       exception from ``run(...)`` other than the two fatal types
       (:class:`STSAssumeRoleError`, :class:`RegionEnumerationError`),
       neither of which fires here — STS is mocked by the fixture and
       the regions are explicitly supplied so :meth:`list_enabled_regions`
       short-circuits.
    2. Return a valid :class:`EnvironmentInventory` with
       ``total_resources == 0`` (every collector returned ``[]``).
    3. Have ``len(warnings) > 0`` — every patched collector contributed
       at least one ``PartialDataWarning(error_code="AccessDenied")``.

    **Validates: Property 4 (defensive scan completion), Requirements
    5.7, 5.8.**
    """
    fake_collect = _make_all_deny_collect()

    # Patch every AWS-touching collector simultaneously.
    # ``mock.patch.object`` installs the replacement as an unbound
    # method on the class, so the per-instance ``self`` is bound at call
    # time — exactly the same pattern used by task 8.3.
    with contextlib.ExitStack() as stack:
        for collector_cls in _AWS_COLLECTORS:
            stack.enter_context(
                mock.patch.object(collector_cls, "collect", fake_collect)
            )

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=list(_FIXTURE_REGIONS),
            include_cost_data=True,
            output_dir=str(tmp_path),
        )

        # Postcondition 1: run(...) MUST NOT raise.
        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

    # Postcondition 2: total_resources == 0 + aggregate consistency.
    assert result.inventory.total_resources == 0, (
        f"expected zero resources after all-deny injection, got "
        f"{result.inventory.total_resources}; "
        f"resources_by_type={result.inventory.resources_by_type!r}"
    )
    assert len(result.inventory.resources) == 0
    assert result.inventory.resources_by_type == {}
    # Cost summary collector returned (None, [warning]) — inventory's
    # cost_summary field must be None.
    assert result.inventory.cost_summary is None

    # Postcondition 3: warnings non-empty. Every patched collector
    # contributed exactly one AccessDenied warning per invocation;
    # global collectors run once (3 of them = IAM, S3, CE) and regional
    # collectors run once per region (10 of them × 2 regions = 20),
    # yielding 23 warnings total. We pin the lower bound at 1 (the
    # task's contract); an exact-count assertion would be brittle to
    # future scanner refactors that might consolidate or split
    # collectors.
    assert len(result.inventory.warnings) > 0, (
        f"expected at least one AccessDenied warning after all-deny "
        f"injection; got warnings={result.inventory.warnings!r}"
    )
    # Every observed warning carries error_code="AccessDenied" — the
    # injection produced no spurious other-error warnings.
    assert all(
        w.error_code == "AccessDenied" for w in result.inventory.warnings
    ), (
        f"expected every warning to carry error_code='AccessDenied'; got "
        f"{[w.error_code for w in result.inventory.warnings]!r}"
    )
