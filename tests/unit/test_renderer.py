"""Unit tests for :class:`src.outputs.renderer.InventoryRenderer`.

These tests cover task 10.4 in the Module 1 (Discovery) implementation
plan and exercise four distinct correctness contracts:

(a) **JSON round-trip (Property 6)** — ``write_json`` produces a
    document that ``EnvironmentInventory.model_validate_json`` parses
    back to a model that compares equal to the original. Validates
    Requirements 7.1 and 7.7.

(b) **Markdown section presence (Requirements 8.2–8.9)** — rendering a
    fully-populated fixture inventory yields a Markdown report
    containing every required section heading. Validates
    Requirement 8.1 alongside the per-section requirements.

(c) **``OSError`` handling (Requirement 7.6 / 8.10)** — when the
    underlying file write raises ``OSError``, both ``write_json`` and
    ``write_markdown`` raise :class:`OutputWriteError` with the
    inventory attached. The exception is the recovery path callers
    rely on when persistence fails after the in-memory scan completed.

(d) **Secret-leakage scan (Requirement 11.1–11.3, Property 8)** —
    rendering a fixture inventory produces no occurrence of the four
    forbidden tokens (``aws_session_token``, ``aws_secret_access_key``,
    ``aws_access_key_id``, plus a sentinel ``external_id`` value) in
    either output. The sentinel is a defensive belt-and-braces check:
    ``external_id`` is not part of the schema, so the only way for
    it to appear in either artifact would be through a future
    regression — this test will catch that immediately.

**Validates: Requirements 7.1, 7.6, 7.7, 8.1, 8.2, 8.3, 8.4, 8.5, 8.6,
8.7, 8.8, 8.9, 8.10, 11.1, 11.2, 11.3**

**Validates: Property 6 (schema round-trip), Property 8 (no secret
leakage)**
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

import pytest

from src.agent.errors import OutputWriteError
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
# Constants
# ---------------------------------------------------------------------------

# Sentinel ExternalId value used by the secret-leakage scan. ``external_id``
# is NOT a field on ``EnvironmentInventory``, so this string can never
# legitimately appear in either rendered artifact. The scan is a regression
# guard against a future change accidentally serializing the request's
# ExternalId into the inventory.
SENTINEL_EXTERNAL_ID: str = "my-test-external-id-do-not-leak"

# Forbidden tokens enforced by Requirement 11.1–11.3. The renderer must
# emit none of these in the JSON or Markdown artifacts. The list is kept
# in lockstep with the credential names listed in Requirement 11.
FORBIDDEN_TOKENS: tuple[str, ...] = (
    "aws_session_token",
    "aws_secret_access_key",
    "aws_access_key_id",
    SENTINEL_EXTERNAL_ID,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _build_fixture_inventory() -> EnvironmentInventory:
    """Construct a populated ``EnvironmentInventory`` exercising every section.

    The fixture is deliberately rich: it populates every optional sub-model
    (``cost_summary``, ``warnings``, ``cross_account_references``) and at
    least one entry per top-level list so every conditional Markdown section
    renders. This is what makes the section-presence assertions in
    :func:`test_markdown_contains_all_required_sections` meaningful.
    """
    resources: list[ResourceEntry] = [
        ResourceEntry(
            resource_type="AWS::EC2::Instance",
            resource_id="i-0123456789abcdef0",
            arn="arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0",
            region="us-east-1",
            tags={"Name": "web-1", "Env": "prod"},
            properties={"InstanceType": "t3.micro"},
        ),
        ResourceEntry(
            resource_type="AWS::EC2::VPC",
            resource_id="vpc-aaaa1111",
            arn=None,
            region="us-east-1",
            tags={"Name": "primary-vpc"},
            properties={},
        ),
        ResourceEntry(
            resource_type="AWS::S3::Bucket",
            resource_id="acquirekit-fixture-bucket",
            arn="arn:aws:s3:::acquirekit-fixture-bucket",
            region="us-west-2",
            tags={},
            properties={},
        ),
        ResourceEntry(
            resource_type="AWS::IAM::Role",
            resource_id="AcmeServiceRole",
            arn="arn:aws:iam::123456789012:role/AcmeServiceRole",
            region="global",
            tags={},
            properties={},
        ),
    ]

    vpcs: list[VpcSummary] = [
        VpcSummary(
            vpc_id="vpc-aaaa1111",
            region="us-east-1",
            cidr_block="10.0.0.0/16",
            additional_cidr_blocks=["10.1.0.0/16"],
            is_default=False,
            subnets=[
                SubnetSummary(
                    subnet_id="subnet-aaa1",
                    cidr_block="10.0.1.0/24",
                    availability_zone="us-east-1a",
                    is_public=True,
                ),
                SubnetSummary(
                    subnet_id="subnet-aaa2",
                    cidr_block="10.0.2.0/24",
                    availability_zone="us-east-1b",
                    is_public=False,
                ),
            ],
            nat_gateway_ids=["nat-1234"],
            peering_connection_ids=["pcx-5678"],
            tags={"Name": "primary-vpc"},
        ),
    ]

    iam_roles: list[IamRoleSummary] = [
        IamRoleSummary(
            role_name="AcmeServiceRole",
            arn="arn:aws:iam::123456789012:role/AcmeServiceRole",
            trust_policy={"Version": "2012-10-17", "Statement": []},
            attached_managed_policies=[
                "arn:aws:iam::aws:policy/ReadOnlyAccess",
            ],
            inline_policy_names=["custom-inline"],
            last_used_at=datetime(2026, 1, 15, 12, 0, tzinfo=UTC),
            last_used_region="us-east-1",
            tags={},
        ),
    ]

    cost_summary: CostSummary = CostSummary(
        lookback_months=3,
        granularity="MONTHLY",
        entries=[
            MonthlyCostEntry(
                month="2026-03",
                service="Amazon Elastic Compute Cloud",
                amount_usd=1234.56,
            ),
            MonthlyCostEntry(
                month="2026-03",
                service="Amazon Simple Storage Service",
                amount_usd=78.90,
            ),
        ],
        total_usd=1313.46,
    )

    cross_account_references: list[CrossAccountReference] = [
        CrossAccountReference(
            source_resource_arn="arn:aws:iam::123456789012:role/AcmeServiceRole",
            source_resource_type="AWS::IAM::Role",
            foreign_account_id="999988887777",
            relationship="iam_trust_principal",
            detail="Trust policy grants AssumeRole to foreign account root.",
        ),
    ]

    warnings: list[PartialDataWarning] = [
        PartialDataWarning(
            service="ecs",
            region="us-west-2",
            resource_id=None,
            error_code="AccessDenied",
            message="ListClusters denied by IAM policy.",
        ),
    ]

    resources_by_type: dict[str, int] = {}
    for entry in resources:
        resources_by_type[entry.resource_type] = (
            resources_by_type.get(entry.resource_type, 0) + 1
        )

    return EnvironmentInventory(
        account_id="123456789012",
        scan_timestamp=datetime(2026, 4, 1, 10, 30, 0, tzinfo=UTC),
        regions_scanned=["us-east-1", "us-west-2"],
        regions_skipped=["eu-central-1"],
        total_resources=len(resources),
        resources_by_type=resources_by_type,
        resources=resources,
        vpcs=vpcs,
        iam_roles=iam_roles,
        cost_summary=cost_summary,
        cross_account_references=cross_account_references,
        warnings=warnings,
        scan_duration_seconds=42.75,
    )


@pytest.fixture
def fixture_inventory() -> EnvironmentInventory:
    """Pytest fixture wrapping :func:`_build_fixture_inventory`."""
    return _build_fixture_inventory()


@pytest.fixture
def renderer() -> InventoryRenderer:
    """Default-configured :class:`InventoryRenderer` (uses bundled template)."""
    return InventoryRenderer()


# ---------------------------------------------------------------------------
# (a) Round-trip
# ---------------------------------------------------------------------------


def test_write_json_round_trip(
    renderer: InventoryRenderer,
    fixture_inventory: EnvironmentInventory,
    tmp_path: Path,
) -> None:
    """``write_json`` output round-trips through ``model_validate_json``.

    Validates Property 6 — the JSON artifact written by the renderer
    parses back to an :class:`EnvironmentInventory` that compares equal
    to the original.

    **Validates: Requirements 7.1, 7.7**
    **Validates: Property 6 (schema round-trip)**
    """
    json_path = tmp_path / "inventory.json"

    returned_path = renderer.write_json(fixture_inventory, json_path)

    assert returned_path == json_path
    assert json_path.exists()

    raw = json_path.read_text(encoding="utf-8")
    rebuilt = EnvironmentInventory.model_validate_json(raw)

    assert rebuilt == fixture_inventory


# ---------------------------------------------------------------------------
# (b) Markdown contains every required section
# ---------------------------------------------------------------------------


def test_markdown_contains_all_required_sections(
    renderer: InventoryRenderer,
    fixture_inventory: EnvironmentInventory,
    tmp_path: Path,
) -> None:
    """Rendered Markdown contains every section required by the spec.

    The fixture populates ``cost_summary`` and ``warnings`` so the
    conditional sections (8.7 and 8.9) MUST also appear. Title content
    (8.2) is verified by checking both the ``account_id`` and the ISO
    ``scan_timestamp`` substrings appear in the report.

    **Validates: Requirements 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.7, 8.8, 8.9**
    """
    md_path = tmp_path / "inventory.md"

    returned_path = renderer.write_markdown(fixture_inventory, md_path)

    assert returned_path == md_path
    assert md_path.exists()

    md = md_path.read_text(encoding="utf-8")

    # Title (Req. 8.2) — must contain account_id and scan_timestamp.
    assert "# AcquireKit Inventory" in md
    assert fixture_inventory.account_id in md
    assert "2026-04-01" in md  # ISO date fragment from scan_timestamp.

    # Summary (Req. 8.3) — total + per-type counts + regions covered.
    assert "## Summary" in md
    assert "Total resources" in md
    assert "Regions scanned" in md
    assert "us-east-1" in md
    assert "us-west-2" in md

    # Per-region breakdown (Req. 8.4).
    assert "## Per-region resource breakdown" in md

    # VPCs and CIDR blocks (Req. 8.5).
    assert "## VPCs and CIDR blocks" in md
    assert "vpc-aaaa1111" in md
    assert "10.0.0.0/16" in md

    # IAM roles (Req. 8.6).
    assert "## IAM roles" in md
    assert "AcmeServiceRole" in md

    # Cost summary (Req. 8.7) — only because the fixture populates it.
    assert "## Cost summary" in md
    assert "1313.46" in md

    # Cross-Account References (Req. 8.8).
    assert "## Cross-Account References" in md
    assert "999988887777" in md

    # Partial Data Warnings (Req. 8.9) — only because the fixture
    # populates ``warnings``.
    assert "## Partial Data Warnings" in md
    assert "AccessDenied" in md


def test_markdown_omits_optional_sections_when_empty(
    renderer: InventoryRenderer,
    tmp_path: Path,
) -> None:
    """Conditional sections do not render when their data is absent.

    Validates that Requirements 8.7 ("WHERE cost_summary is not None")
    and 8.9 ("WHERE warnings is non-empty") are honoured: with neither
    populated, the rendered Markdown contains neither "## Cost summary"
    nor "## Partial Data Warnings".

    **Validates: Requirements 8.7, 8.9**
    """
    minimal = EnvironmentInventory(
        account_id="123456789012",
        scan_timestamp=datetime(2026, 4, 1, 10, 30, 0, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        regions_skipped=[],
        total_resources=0,
        resources_by_type={},
        resources=[],
        vpcs=[],
        iam_roles=[],
        cost_summary=None,
        cross_account_references=[],
        warnings=[],
        scan_duration_seconds=0.5,
    )

    md_path = tmp_path / "inventory.md"
    renderer.write_markdown(minimal, md_path)

    md = md_path.read_text(encoding="utf-8")

    assert "## Cost summary" not in md
    assert "## Partial Data Warnings" not in md
    # Non-conditional sections still render.
    assert "## Summary" in md
    assert "## Cross-Account References" in md


# ---------------------------------------------------------------------------
# (c) OSError handling
# ---------------------------------------------------------------------------


def test_write_json_raises_output_write_error_on_oserror(
    renderer: InventoryRenderer,
    fixture_inventory: EnvironmentInventory,
    tmp_path: Path,
) -> None:
    """``write_json`` wraps ``OSError`` in ``OutputWriteError`` with inventory.

    Patches ``Path.write_text`` to raise ``OSError`` so the failure
    surface is independent of any host-specific filesystem behaviour
    (read-only mounts, permission models, container constraints).

    **Validates: Requirement 7.6**
    """
    json_path = tmp_path / "inventory.json"

    with mock.patch.object(
        Path, "write_text", side_effect=OSError("simulated read-only fs")
    ), pytest.raises(OutputWriteError) as exc_info:
        renderer.write_json(fixture_inventory, json_path)

    assert exc_info.value.inventory is fixture_inventory
    assert "simulated read-only fs" in str(exc_info.value)
    # The original OSError is chained for diagnostic purposes.
    assert isinstance(exc_info.value.__cause__, OSError)


def test_write_markdown_raises_output_write_error_on_oserror(
    renderer: InventoryRenderer,
    fixture_inventory: EnvironmentInventory,
    tmp_path: Path,
) -> None:
    """``write_markdown`` wraps ``OSError`` in ``OutputWriteError`` with inventory.

    Same approach as the JSON variant: patch ``Path.write_text`` so the
    failure is host-agnostic.

    **Validates: Requirements 7.6, 8.10**
    """
    md_path = tmp_path / "inventory.md"

    with mock.patch.object(
        Path, "write_text", side_effect=OSError("simulated disk full")
    ), pytest.raises(OutputWriteError) as exc_info:
        renderer.write_markdown(fixture_inventory, md_path)

    assert exc_info.value.inventory is fixture_inventory
    assert "simulated disk full" in str(exc_info.value)
    assert isinstance(exc_info.value.__cause__, OSError)


# ---------------------------------------------------------------------------
# (d) Secret-leakage scan
# ---------------------------------------------------------------------------


def test_no_secret_leakage_in_rendered_outputs(
    renderer: InventoryRenderer,
    fixture_inventory: EnvironmentInventory,
    tmp_path: Path,
) -> None:
    """Neither rendered artifact contains forbidden credential tokens.

    Renders a fixture inventory to JSON and Markdown, then asserts that
    none of the four forbidden tokens appears in either output. The
    sentinel ``external_id`` value is not part of the schema, so it
    cannot leak via ``model_dump_json`` today — its inclusion here is a
    regression guard against a future change adding ExternalId to the
    inventory model.

    **Validates: Requirements 11.1, 11.2, 11.3**
    **Validates: Property 8 (no secret leakage)**
    """
    json_path = tmp_path / "inventory.json"
    md_path = tmp_path / "inventory.md"

    renderer.write_json(fixture_inventory, json_path)
    renderer.write_markdown(fixture_inventory, md_path)

    json_text = json_path.read_text(encoding="utf-8")
    md_text = md_path.read_text(encoding="utf-8")

    for token in FORBIDDEN_TOKENS:
        assert token not in json_text, (
            f"Forbidden token {token!r} leaked into JSON output."
        )
        assert token not in md_text, (
            f"Forbidden token {token!r} leaked into Markdown output."
        )
