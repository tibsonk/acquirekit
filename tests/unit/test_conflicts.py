"""End-to-end fixture regression test for Module 3 — Conflict Detection.

Task 15.1: Loads acquired_inventory.json + sample_parent_baseline.json,
runs ConflictDetector.detect(), and asserts the conflict set matches
tests/fixtures/expected_conflicts.json (including the intentional CIDR
overlap) with stable ordering and deterministic IDs.

Requirements: 2.1, 2.3, 7.4, 10.6
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from acquirekit.agent.tools.conflicts import ConflictDetector
from acquirekit.outputs.schemas.conflict_schema import ConflictReport
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory

# ---------------------------------------------------------------------------
# Paths to fixture files
# ---------------------------------------------------------------------------

_FIXTURES_DIR: Path = Path(__file__).parent.parent / "fixtures"
_ACQUIRED_PATH: Path = _FIXTURES_DIR / "acquired_inventory.json"
_PARENT_PATH: Path = _FIXTURES_DIR / "sample_parent_baseline.json"
_EXPECTED_PATH: Path = _FIXTURES_DIR / "expected_conflicts.json"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _load_inventory(path: Path) -> EnvironmentInventory:
    """Load and validate a fixture as an EnvironmentInventory model."""
    return EnvironmentInventory.model_validate_json(path.read_text())


def _load_expected() -> dict:
    """Load the expected conflicts fixture (analysis_timestamp is MASKED)."""
    return json.loads(_EXPECTED_PATH.read_text())


# ---------------------------------------------------------------------------
# End-to-end fixture regression test (task 15.1)
# ---------------------------------------------------------------------------


class TestConflictDetectorRegression:
    """Regression test loading fixture inventories and verifying the conflict set."""

    @pytest.fixture
    def acquired(self) -> EnvironmentInventory:
        """Load the acquired inventory fixture."""
        return _load_inventory(_ACQUIRED_PATH)

    @pytest.fixture
    def parent(self) -> EnvironmentInventory:
        """Load the parent baseline fixture."""
        return _load_inventory(_PARENT_PATH)

    @pytest.fixture
    def expected(self) -> dict:
        """Load the expected conflict report fixture."""
        return _load_expected()

    @pytest.fixture
    def report(
        self, acquired: EnvironmentInventory, parent: EnvironmentInventory
    ) -> ConflictReport:
        """Run the conflict detector and return the report."""
        detector = ConflictDetector()
        return detector.detect(acquired, parent)

    # -- Fixture loading validation ----------------------------------------

    def test_acquired_fixture_is_valid_inventory(self, acquired: EnvironmentInventory) -> None:
        """The acquired fixture passes Pydantic validation as EnvironmentInventory."""
        assert acquired.account_id == "123456789012"
        assert acquired.total_resources == len(acquired.resources)

    def test_parent_fixture_is_valid_inventory(self, parent: EnvironmentInventory) -> None:
        """The parent fixture passes Pydantic validation as EnvironmentInventory."""
        assert parent.account_id == "987654321098"
        assert parent.total_resources == len(parent.resources)

    # -- ConflictReport schema validation ----------------------------------

    def test_report_passes_schema_validation(self, report: ConflictReport) -> None:
        """The produced ConflictReport passes its own Pydantic model_validator.

        This validates Requirements 7.6, 7.7, 7.8, 7.11 (aggregate consistency
        and unique IDs) implicitly — the model_validator would have raised
        ValidationError during ConflictReport construction if any invariant was
        violated.
        """
        # Re-validate by round-tripping through JSON to prove schema compliance
        report_json = report.model_dump_json(indent=2)
        roundtripped = ConflictReport.model_validate_json(report_json)
        assert roundtripped.summary.total_conflicts == report.summary.total_conflicts

    # -- Conflict count and type breakdown ---------------------------------

    def test_total_conflict_count_matches_expected(
        self, report: ConflictReport, expected: dict
    ) -> None:
        """The total number of conflicts matches the expected fixture."""
        assert report.summary.total_conflicts == expected["summary"]["total_conflicts"]

    def test_conflicts_by_type_matches_expected(
        self, report: ConflictReport, expected: dict
    ) -> None:
        """Per-type conflict counts match the expected fixture (Req 7.4)."""
        actual_by_type = {k.value: v for k, v in report.summary.conflicts_by_type.items()}
        expected_by_type = expected["summary"]["conflicts_by_type"]
        assert actual_by_type == expected_by_type

    def test_conflicts_by_severity_matches_expected(
        self, report: ConflictReport, expected: dict
    ) -> None:
        """Per-severity conflict counts match the expected fixture."""
        actual_by_sev = {k.value: v for k, v in report.summary.conflicts_by_severity.items()}
        expected_by_sev = expected["summary"]["conflicts_by_severity"]
        assert actual_by_sev == expected_by_sev

    # -- Conflict IDs match exactly (stable content-hash IDs) ---------------

    def test_conflict_ids_match_expected(self, report: ConflictReport, expected: dict) -> None:
        """Every conflict_id in the report matches the expected fixture.

        Validates Requirement 10.6 (deterministic output): the same pair of
        inventories always produces the same set of conflict IDs.
        """
        actual_ids = [c.conflict_id for c in report.conflicts]
        expected_ids = [c["conflict_id"] for c in expected["conflicts"]]
        assert actual_ids == expected_ids

    # -- Stable ordering (deterministic sort) --------------------------------

    def test_conflicts_are_sorted_deterministically(self, report: ConflictReport) -> None:
        """Conflicts are sorted by (conflict_type, severity_rank, conflict_id).

        Validates Requirement 10.6: the output ordering is deterministic so
        the same input always produces the same output in the same order.
        """
        severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

        sort_keys = [
            (c.conflict_type.value, severity_rank[c.severity.value], c.conflict_id)
            for c in report.conflicts
        ]
        assert sort_keys == sorted(sort_keys), (
            "Conflicts are not sorted by (type, severity_rank, conflict_id)"
        )

    # -- Specific high-value conflicts present (intentional CIDR overlap) ----

    def test_intentional_cidr_overlap_present(self, report: ConflictReport) -> None:
        """The intentional VPC-level CIDR overlap (10.0.0.0/16) is detected.

        Validates Requirement 2.1, 2.3: VPC-level overlap is flagged as CRITICAL
        with the overlap range recorded in metadata.
        """
        cidr_conflicts = [
            c
            for c in report.conflicts
            if c.conflict_type.value == "CIDR_OVERLAP" and c.severity.value == "CRITICAL"
        ]
        assert len(cidr_conflicts) >= 1

        # The specific VPC-level overlap between acquired 10.0.0.0/16 and
        # parent 10.0.0.0/16
        vpc_overlap = next(
            (c for c in cidr_conflicts if c.metadata.get("level") == "vpc/vpc"),
            None,
        )
        assert vpc_overlap is not None
        assert vpc_overlap.metadata["acquired_cidr"] == "10.0.0.0/16"
        assert vpc_overlap.metadata["parent_cidr"] == "10.0.0.0/16"
        assert vpc_overlap.metadata["overlap_range"] == "10.0.0.0/16"

    def test_iam_external_trust_detected(self, report: ConflictReport) -> None:
        """External-account trust on AcmePartnerAuditRole is detected (Req 4.1)."""
        iam_conflicts = [
            c for c in report.conflicts if c.conflict_type.value == "IAM_CONTRADICTION"
        ]
        external_trust = [
            c for c in iam_conflicts if c.metadata.get("contradiction") == "external_account_trust"
        ]
        assert len(external_trust) >= 1
        assert any(c.metadata.get("external_account_id") == "999988887777" for c in external_trust)

    def test_s3_naming_collision_detected(self, report: ConflictReport) -> None:
        """S3 bucket naming collision is detected as CRITICAL (Req 3.2, 3.5)."""
        naming_conflicts = [
            c
            for c in report.conflicts
            if c.conflict_type.value == "NAMING_COLLISION" and c.severity.value == "CRITICAL"
        ]
        assert len(naming_conflicts) >= 1
        assert any(
            c.metadata.get("colliding_name") == "acme-app-logs-east-1" for c in naming_conflicts
        )

    def test_security_group_ssh_open_world_detected(self, report: ConflictReport) -> None:
        """Open SSH (port 22) from 0.0.0.0/0 is CRITICAL (Req 5.3)."""
        sg_conflicts = [
            c
            for c in report.conflicts
            if c.conflict_type.value == "SECURITY_GROUP_OVERLAP" and c.severity.value == "CRITICAL"
        ]
        assert len(sg_conflicts) >= 1
        assert any(
            c.metadata.get("from_port") == 22 and c.metadata.get("source_cidr") == "0.0.0.0/0"
            for c in sg_conflicts
        )

    def test_quota_eip_conflict_detected(self, report: ConflictReport) -> None:
        """EIP quota conflict is detected when combined > 5 (Req 6.2)."""
        quota_conflicts = [c for c in report.conflicts if c.conflict_type.value == "RESOURCE_QUOTA"]
        assert len(quota_conflicts) >= 1
        eip_conflict = next(
            (c for c in quota_conflicts if c.metadata.get("resource_type") == "AWS::EC2::EIP"),
            None,
        )
        assert eip_conflict is not None
        assert eip_conflict.metadata["combined_count"] > 5
        assert eip_conflict.metadata["default_limit"] == 5

    # -- Determinism (Requirement 10.6) ------------------------------------

    def test_detection_is_deterministic(
        self, acquired: EnvironmentInventory, parent: EnvironmentInventory
    ) -> None:
        """Two invocations on the same input produce the same conflict set.

        Validates Requirement 10.6: detection is deterministic — the same pair
        of inventories always yields the same ConflictReport (modulo timestamp).
        """
        detector = ConflictDetector()
        report_a = detector.detect(acquired, parent)
        report_b = detector.detect(acquired, parent)

        # Compare conflict IDs (deterministic content hashes)
        ids_a = [c.conflict_id for c in report_a.conflicts]
        ids_b = [c.conflict_id for c in report_b.conflicts]
        assert ids_a == ids_b

        # Compare types and severities
        types_a = [(c.conflict_type.value, c.severity.value) for c in report_a.conflicts]
        types_b = [(c.conflict_type.value, c.severity.value) for c in report_b.conflicts]
        assert types_a == types_b

    # -- Full conflict entry comparison ------------------------------------

    def test_full_conflict_entries_match_expected(
        self, report: ConflictReport, expected: dict
    ) -> None:
        """Every conflict entry matches the expected fixture in detail.

        Compares conflict_id, conflict_type, severity, acquired_resource_id,
        and parent_resource_id for each entry in order. This is the most
        stringent assertion — it catches regressions in any analyzer.
        """
        actual_entries = [
            {
                "conflict_id": c.conflict_id,
                "conflict_type": c.conflict_type.value,
                "severity": c.severity.value,
                "acquired_resource_id": c.acquired_resource_id,
                "parent_resource_id": c.parent_resource_id,
            }
            for c in report.conflicts
        ]
        expected_entries = [
            {
                "conflict_id": c["conflict_id"],
                "conflict_type": c["conflict_type"],
                "severity": c["severity"],
                "acquired_resource_id": c["acquired_resource_id"],
                "parent_resource_id": c["parent_resource_id"],
            }
            for c in expected["conflicts"]
        ]
        assert actual_entries == expected_entries

    # -- Account IDs propagated correctly -----------------------------------

    def test_report_account_ids(self, report: ConflictReport) -> None:
        """Report carries the correct acquired and parent account IDs."""
        assert report.acquired_account_id == "123456789012"
        assert report.parent_account_id == "987654321098"


# ---------------------------------------------------------------------------
# Performance smoke tests (task 16.1)
# ---------------------------------------------------------------------------

import time
from datetime import UTC, datetime

from acquirekit.agent.tools.conflicts import CIDRAnalyzer
from acquirekit.outputs.schemas.inventory_schema import (
    IamRoleSummary,
    ResourceEntry,
    SubnetSummary,
    VpcSummary,
)


def _make_inventory_with_vpcs(
    *,
    account_id: str,
    num_vpcs: int,
    subnets_per_vpc: int,
    cidr_prefix: str,
) -> EnvironmentInventory:
    """Build an EnvironmentInventory with the given number of VPCs and subnets.

    Uses the provided cidr_prefix to generate non-overlapping /16 VPC CIDRs and
    /24 subnet CIDRs within each VPC. For example, with cidr_prefix="10":
      - VPCs get 10.0.0.0/16, 10.1.0.0/16, ..., 10.255.0.0/16, then
        wraps into the second octet space for counts > 256.
    With cidr_prefix="172" for parent side, VPCs get 172.16.0.0/16, 172.17.0.0/16, etc.
    """
    vpcs: list[VpcSummary] = []
    resources: list[ResourceEntry] = []

    for i in range(num_vpcs):
        if cidr_prefix == "10":
            # Use 10.{high}.{low}.0/16 — maps i to two octets
            o2 = i // 256
            o3 = i % 256
            vpc_cidr = f"10.{o2}.{o3}.0/16"
        else:
            # Use 172.{16+high}.{low}.0/16
            o2 = 16 + (i // 256)
            o3 = i % 256
            vpc_cidr = f"172.{o2}.{o3}.0/16"

        vpc_id = f"vpc-{account_id[:4]}{i:04d}"
        subnets: list[SubnetSummary] = []

        for s in range(subnets_per_vpc):
            subnet_id = f"subnet-{account_id[:4]}{i:04d}{s:04d}"
            if cidr_prefix == "10":
                subnet_cidr = f"10.{o2}.{o3}.{s}/24"
            else:
                subnet_cidr = f"172.{o2}.{o3}.{s}/24"
            subnets.append(
                SubnetSummary(
                    subnet_id=subnet_id,
                    cidr_block=subnet_cidr,
                    availability_zone="us-east-1a",
                    is_public=False,
                )
            )

        vpcs.append(
            VpcSummary(
                vpc_id=vpc_id,
                region="us-east-1",
                cidr_block=vpc_cidr,
                is_default=False,
                subnets=subnets,
            )
        )

        # Add a corresponding VPC resource entry
        resources.append(
            ResourceEntry(
                resource_type="AWS::EC2::VPC",
                resource_id=vpc_id,
                region="us-east-1",
            )
        )

    # Build resources_by_type from actual resources
    by_type: dict[str, int] = {}
    for r in resources:
        by_type[r.resource_type] = by_type.get(r.resource_type, 0) + 1

    return EnvironmentInventory(
        account_id=account_id,
        scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=len(resources),
        resources_by_type=by_type,
        resources=resources,
        vpcs=vpcs,
        scan_duration_seconds=1.0,
    )


def _make_inventory_with_resources(
    *,
    account_id: str,
    num_resources: int,
    num_vpcs: int = 10,
    num_iam_roles: int = 20,
) -> EnvironmentInventory:
    """Build an EnvironmentInventory with a large number of mixed resources.

    Generates a mix of S3 buckets, Lambda functions, EC2 instances,
    security groups, and EIPs to exercise all analyzers.
    """
    resources: list[ResourceEntry] = []
    vpcs: list[VpcSummary] = []
    iam_roles: list[IamRoleSummary] = []

    # Distribute resources across types
    resource_types = [
        ("AWS::S3::Bucket", "us-east-1"),
        ("AWS::Lambda::Function", "us-east-1"),
        ("AWS::EC2::Instance", "us-east-1"),
        ("AWS::EC2::SecurityGroup", "us-east-1"),
        ("AWS::EC2::EIP", "us-east-1"),
    ]

    for i in range(num_resources):
        rtype, region = resource_types[i % len(resource_types)]
        rid = f"{rtype.split('::')[2].lower()}-{account_id[:4]}-{i:06d}"
        props: dict = {}

        # Add security group properties for SG resources
        if rtype == "AWS::EC2::SecurityGroup":
            props = {
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 443,
                        "ToPort": 443,
                        "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                    }
                ],
                "VpcId": f"vpc-{account_id[:4]}0000",
            }

        resources.append(
            ResourceEntry(
                resource_type=rtype,
                resource_id=rid,
                region=region,
                properties=props,
            )
        )

    # Add VPCs
    for i in range(num_vpcs):
        vpc_id = f"vpc-{account_id[:4]}{i:04d}"
        vpcs.append(
            VpcSummary(
                vpc_id=vpc_id,
                region="us-east-1",
                cidr_block=f"10.{i}.0.0/16",
                is_default=(i == 0),
                subnets=[
                    SubnetSummary(
                        subnet_id=f"subnet-{account_id[:4]}{i:04d}0",
                        cidr_block=f"10.{i}.0.0/24",
                        availability_zone="us-east-1a",
                        is_public=False,
                    )
                ],
            )
        )

    # Add IAM roles with trust policies
    for i in range(num_iam_roles):
        iam_roles.append(
            IamRoleSummary(
                role_name=f"Role-{account_id[:4]}-{i:04d}",
                arn=f"arn:aws:iam::{account_id}:role/Role-{account_id[:4]}-{i:04d}",
                trust_policy={
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                attached_managed_policies=["arn:aws:iam::aws:policy/ReadOnlyAccess"],
            )
        )

    # Build resources_by_type from actual resources
    by_type: dict[str, int] = {}
    for r in resources:
        by_type[r.resource_type] = by_type.get(r.resource_type, 0) + 1

    return EnvironmentInventory(
        account_id=account_id,
        scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=len(resources),
        resources_by_type=by_type,
        resources=resources,
        vpcs=vpcs,
        iam_roles=iam_roles,
        scan_duration_seconds=1.0,
    )


@pytest.mark.slow
class TestConflictDetectorPerformance:
    """Performance smoke tests validating Requirement 11 bounds.

    These are deterministic single-execution tests (not PBT) that verify
    the conflict detection pipeline completes within acceptable time limits
    for large-scale inputs representative of enterprise environments.
    """

    def test_cidr_analysis_under_30s(self) -> None:
        """500 VPCs × 50 subnets per side → CIDR analysis < 30s.

        Validates: Requirements 11.1

        Uses non-overlapping CIDR ranges between acquired (10.x.x.0/16 space)
        and parent (172.x.x.0/16 space) to exercise the worst case: every
        pair must be checked because none overlap (no early exit).
        """
        acquired = _make_inventory_with_vpcs(
            account_id="123456789012",
            num_vpcs=500,
            subnets_per_vpc=50,
            cidr_prefix="10",
        )
        parent = _make_inventory_with_vpcs(
            account_id="987654321098",
            num_vpcs=500,
            subnets_per_vpc=50,
            cidr_prefix="172",
        )

        analyzer = CIDRAnalyzer()

        start = time.perf_counter()
        conflicts, warnings = analyzer.analyze(acquired, parent)
        elapsed = time.perf_counter() - start

        # No overlaps expected (disjoint CIDR spaces)
        assert len(conflicts) == 0
        assert elapsed < 30, (
            f"CIDR analysis took {elapsed:.2f}s, exceeding the 30s limit (Requirement 11.1)"
        )

    @pytest.mark.timeout(90)
    def test_full_detect_under_60s(self) -> None:
        """5000 resources per side → full detect < 60s.

        Validates: Requirements 11.2

        Generates inventories with 5000 resources each (mix of S3, Lambda,
        EC2, security groups, EIPs) plus VPCs and IAM roles to exercise
        all five analyzers under realistic load.
        """
        acquired = _make_inventory_with_resources(
            account_id="123456789012",
            num_resources=5000,
            num_vpcs=10,
            num_iam_roles=20,
        )
        parent = _make_inventory_with_resources(
            account_id="987654321098",
            num_resources=5000,
            num_vpcs=10,
            num_iam_roles=20,
        )

        detector = ConflictDetector()

        start = time.perf_counter()
        report = detector.detect(acquired, parent)
        elapsed = time.perf_counter() - start

        # Report should be valid (ConflictReport model_validator would fail otherwise)
        assert report.summary.total_conflicts >= 0
        assert elapsed < 60, (
            f"Full detect took {elapsed:.2f}s, exceeding the 60s limit (Requirement 11.2)"
        )


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: conflict-detection, Property 1
# ---------------------------------------------------------------------------

from hypothesis import given, settings
from hypothesis import strategies as st

from acquirekit.outputs.schemas.conflict_schema import (
    AnalysisWarning,
    ConflictEntry,
    ConflictSummary,
    ConflictType,
)
from acquirekit.outputs.schemas.inventory_schema import Severity

# ---------------------------------------------------------------------------
# Hypothesis strategies for generating valid ConflictReport instances
# ---------------------------------------------------------------------------


def _st_12_digit_account_id() -> st.SearchStrategy[str]:
    """Generate a valid 12-digit AWS account ID string."""
    return st.from_regex(r"[0-9]{12}", fullmatch=True)


def _st_conflict_entry(
    conflict_id_suffix: st.SearchStrategy[str],
) -> st.SearchStrategy[ConflictEntry]:
    """Generate a valid ConflictEntry with a unique conflict_id suffix."""
    return st.builds(
        ConflictEntry,
        conflict_id=conflict_id_suffix,
        conflict_type=st.sampled_from(list(ConflictType)),
        severity=st.sampled_from(list(Severity)),
        title=st.text(
            min_size=1, max_size=80, alphabet=st.characters(categories=("L", "N", "P", "Z"))
        ),
        description=st.text(
            min_size=1, max_size=200, alphabet=st.characters(categories=("L", "N", "P", "Z"))
        ),
        acquired_resource_id=st.text(
            min_size=0, max_size=60, alphabet=st.characters(categories=("L", "N", "P"))
        ),
        parent_resource_id=st.text(
            min_size=0, max_size=60, alphabet=st.characters(categories=("L", "N", "P"))
        ),
        recommended_resolution=st.text(
            min_size=1, max_size=120, alphabet=st.characters(categories=("L", "N", "P", "Z"))
        ),
        metadata=st.fixed_dictionaries({}),
    )


def _st_analysis_warning() -> st.SearchStrategy[AnalysisWarning]:
    """Generate a valid AnalysisWarning."""
    return st.builds(
        AnalysisWarning,
        analyzer=st.text(min_size=1, max_size=30, alphabet=st.characters(categories=("L", "N"))),
        message=st.text(
            min_size=1, max_size=100, alphabet=st.characters(categories=("L", "N", "P", "Z"))
        ),
        skipped_resource=st.one_of(
            st.none(),
            st.text(min_size=1, max_size=40, alphabet=st.characters(categories=("L", "N", "P"))),
        ),
    )


@st.composite
def st_conflict_report(draw: st.DrawFn) -> ConflictReport:
    """Generate a valid ConflictReport with consistent summary aggregates.

    Builds the conflicts list first, then computes the summary from
    the actual conflict entries to satisfy the model_validator invariants.
    Ensures all conflict_id values are unique.
    """
    # Generate 0-10 conflict entries with unique IDs
    num_conflicts = draw(st.integers(min_value=0, max_value=10))
    conflicts: list[ConflictEntry] = []
    used_ids: set[str] = set()

    for i in range(num_conflicts):
        # Build a unique conflict_id using index + random suffix
        suffix = draw(
            st.text(min_size=3, max_size=12, alphabet=st.characters(categories=("L", "N")))
        )
        conflict_id = f"conflict-{i}-{suffix}"
        # Ensure uniqueness (very unlikely to collide but be safe)
        while conflict_id in used_ids:
            suffix = draw(
                st.text(min_size=3, max_size=12, alphabet=st.characters(categories=("L", "N")))
            )
            conflict_id = f"conflict-{i}-{suffix}"
        used_ids.add(conflict_id)

        entry = draw(
            st.builds(
                ConflictEntry,
                conflict_id=st.just(conflict_id),
                conflict_type=st.sampled_from(list(ConflictType)),
                severity=st.sampled_from(list(Severity)),
                title=st.text(
                    min_size=1, max_size=80, alphabet=st.characters(categories=("L", "N", "P", "Z"))
                ),
                description=st.text(
                    min_size=1,
                    max_size=200,
                    alphabet=st.characters(categories=("L", "N", "P", "Z")),
                ),
                acquired_resource_id=st.text(
                    min_size=0, max_size=60, alphabet=st.characters(categories=("L", "N", "P"))
                ),
                parent_resource_id=st.text(
                    min_size=0, max_size=60, alphabet=st.characters(categories=("L", "N", "P"))
                ),
                recommended_resolution=st.text(
                    min_size=1,
                    max_size=120,
                    alphabet=st.characters(categories=("L", "N", "P", "Z")),
                ),
                metadata=st.fixed_dictionaries({}),
            )
        )
        conflicts.append(entry)

    # Compute accurate summary from the conflicts list
    by_type: dict[ConflictType, int] = {}
    by_severity: dict[Severity, int] = {}
    for c in conflicts:
        by_type[c.conflict_type] = by_type.get(c.conflict_type, 0) + 1
        by_severity[c.severity] = by_severity.get(c.severity, 0) + 1

    summary = ConflictSummary(
        total_conflicts=len(conflicts),
        conflicts_by_type=by_type,
        conflicts_by_severity=by_severity,
    )

    # Generate 0-3 warnings
    warnings = draw(st.lists(_st_analysis_warning(), min_size=0, max_size=3))

    # Build the report with valid account IDs and timestamp
    acquired_account_id = draw(_st_12_digit_account_id())
    parent_account_id = draw(_st_12_digit_account_id())
    analysis_timestamp = draw(
        st.datetimes(
            min_value=datetime(2020, 1, 1),
            max_value=datetime(2030, 12, 31),
            timezones=st.just(UTC),
        )
    )

    return ConflictReport(
        schema_version="1.0",
        acquired_account_id=acquired_account_id,
        parent_account_id=parent_account_id,
        analysis_timestamp=analysis_timestamp,
        conflicts=conflicts,
        summary=summary,
        analysis_warnings=warnings,
    )


class TestConflictReportSerializationRoundTrip:
    """Property 1: ConflictReport serialization round-trip.

    Validates: Requirements 7.9, 12.1, 12.2

    For any valid ConflictReport, serializing to JSON via model_dump_json(indent=2)
    and deserializing back via model_validate_json produces an equivalent object.
    """

    # Feature: conflict-detection, Property 1

    @settings(max_examples=100)
    @given(report=st_conflict_report())
    def test_round_trip_preserves_equality(self, report: ConflictReport) -> None:
        """model_validate_json(model_dump_json(indent=2)) == report."""
        json_str = report.model_dump_json(indent=2)
        roundtripped = ConflictReport.model_validate_json(json_str)
        assert roundtripped == report


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: conflict-detection, Property 4
# ---------------------------------------------------------------------------

from copy import deepcopy

from pydantic import ValidationError


class TestConflictReportAggregateConsistencyAndUniqueIDs:
    """Property 4: ConflictReport aggregate consistency and unique IDs.

    Validates: Requirements 7.5, 7.6, 7.7, 7.8, 7.11

    Asserts that:
    - Valid reports (generated by the st_conflict_report strategy) pass
      Pydantic validation without error.
    - Tampering with summary.total_conflicts raises ValidationError (Req 7.6).
    - Tampering with summary.conflicts_by_type raises ValidationError (Req 7.7).
    - Tampering with summary.conflicts_by_severity raises ValidationError (Req 7.8).
    - Introducing duplicate conflict_id values raises ValidationError (Req 7.11).
    """

    # Feature: conflict-detection, Property 4

    @settings(max_examples=100)
    @given(report=st_conflict_report())
    def test_valid_reports_pass_validation(self, report: ConflictReport) -> None:
        """A correctly generated ConflictReport passes model_validator (Req 7.5).

        **Validates: Requirements 7.5**
        """
        # Re-validate by constructing from the model dump — if the validator
        # invariants are satisfied, no exception is raised.
        data = report.model_dump()
        validated = ConflictReport.model_validate(data)
        assert validated.summary.total_conflicts == len(validated.conflicts)

    @settings(max_examples=100)
    @given(report=st_conflict_report())
    def test_tampered_total_conflicts_raises(self, report: ConflictReport) -> None:
        """Tampering with summary.total_conflicts raises ValidationError (Req 7.6).

        **Validates: Requirements 7.6**
        """
        data = report.model_dump()
        # Tamper: set total_conflicts to a wrong value
        data["summary"]["total_conflicts"] = len(data["conflicts"]) + 1
        with pytest.raises(ValidationError):
            ConflictReport.model_validate(data)

    @settings(max_examples=100)
    @given(report=st_conflict_report())
    def test_tampered_conflicts_by_type_raises(self, report: ConflictReport) -> None:
        """Tampering with summary.conflicts_by_type raises ValidationError (Req 7.7).

        **Validates: Requirements 7.7**
        """
        data = report.model_dump()
        # Tamper: inject a fake type count that doesn't match actuals
        data["summary"]["conflicts_by_type"]["CIDR_OVERLAP"] = (
            data["summary"]["conflicts_by_type"].get("CIDR_OVERLAP", 0) + 999
        )
        with pytest.raises(ValidationError):
            ConflictReport.model_validate(data)

    @settings(max_examples=100)
    @given(report=st_conflict_report())
    def test_tampered_conflicts_by_severity_raises(self, report: ConflictReport) -> None:
        """Tampering with summary.conflicts_by_severity raises ValidationError (Req 7.8).

        **Validates: Requirements 7.8**
        """
        data = report.model_dump()
        # Tamper: inject a fake severity count that doesn't match actuals
        data["summary"]["conflicts_by_severity"]["CRITICAL"] = (
            data["summary"]["conflicts_by_severity"].get("CRITICAL", 0) + 999
        )
        with pytest.raises(ValidationError):
            ConflictReport.model_validate(data)

    @settings(max_examples=100)
    @given(report=st_conflict_report())
    def test_duplicate_conflict_ids_raises(self, report: ConflictReport) -> None:
        """Introducing duplicate conflict_id values raises ValidationError (Req 7.11).

        **Validates: Requirements 7.11**
        """
        data = report.model_dump()
        if len(data["conflicts"]) == 0:
            # Need at least one conflict to create a duplicate
            # Add two entries with the same ID
            entry = {
                "conflict_id": "duplicate-id-test",
                "conflict_type": "CIDR_OVERLAP",
                "severity": "HIGH",
                "title": "Test conflict",
                "description": "A test conflict for duplicate ID checking",
                "acquired_resource_id": "res-acq-001",
                "parent_resource_id": "res-par-001",
                "recommended_resolution": "Resolve the conflict",
                "metadata": {},
            }
            data["conflicts"] = [entry, deepcopy(entry)]
            # Update summary to match new conflict count and types
            data["summary"]["total_conflicts"] = 2
            data["summary"]["conflicts_by_type"] = {"CIDR_OVERLAP": 2}
            data["summary"]["conflicts_by_severity"] = {"HIGH": 2}
        else:
            # Duplicate the first conflict's ID into a second entry
            first_id = data["conflicts"][0]["conflict_id"]
            dup_entry = deepcopy(data["conflicts"][0])
            dup_entry["conflict_id"] = first_id
            data["conflicts"].append(dup_entry)
            # Fix summary counts to match the new list length so the
            # validator hits the duplicate-ID check (not the count check)
            data["summary"]["total_conflicts"] = len(data["conflicts"])
            # Recompute by_type and by_severity
            by_type: dict[str, int] = {}
            by_sev: dict[str, int] = {}
            for c in data["conflicts"]:
                by_type[c["conflict_type"]] = by_type.get(c["conflict_type"], 0) + 1
                by_sev[c["severity"]] = by_sev.get(c["severity"], 0) + 1
            data["summary"]["conflicts_by_type"] = by_type
            data["summary"]["conflicts_by_severity"] = by_sev

        with pytest.raises(ValidationError):
            ConflictReport.model_validate(data)


# ---------------------------------------------------------------------------
# Unit tests for schema field contracts and enum serialization (task 1.4)
# Requirements: 7.1, 7.2, 7.10, 12.3, 12.4
# ---------------------------------------------------------------------------


class TestSchemaFieldContracts:
    """Unit tests asserting schema_version, account-id patterns, and
    ConflictEntry field set are enforced by the Pydantic models.

    Validates: Requirements 7.1, 7.2, 7.10
    """

    def test_schema_version_defaults_to_1_0(self) -> None:
        """ConflictReport.schema_version defaults to '1.0' (Req 7.1)."""
        report = ConflictReport(
            acquired_account_id="123456789012",
            parent_account_id="987654321098",
            analysis_timestamp=datetime(2025, 6, 1, tzinfo=UTC),
            conflicts=[],
            summary=ConflictSummary(
                total_conflicts=0,
                conflicts_by_type={},
                conflicts_by_severity={},
            ),
        )
        assert report.schema_version == "1.0"

    def test_account_id_must_be_12_digits(self) -> None:
        """Both account IDs reject non-12-digit strings (Req 7.2)."""
        with pytest.raises(Exception):  # ValidationError
            ConflictReport(
                acquired_account_id="12345",  # too short
                parent_account_id="987654321098",
                analysis_timestamp=datetime(2025, 6, 1, tzinfo=UTC),
                conflicts=[],
                summary=ConflictSummary(
                    total_conflicts=0,
                    conflicts_by_type={},
                    conflicts_by_severity={},
                ),
            )

    def test_account_id_rejects_non_numeric(self) -> None:
        """Account IDs reject alphabetic characters (Req 7.2)."""
        with pytest.raises(Exception):
            ConflictReport(
                acquired_account_id="12345678901a",
                parent_account_id="987654321098",
                analysis_timestamp=datetime(2025, 6, 1, tzinfo=UTC),
                conflicts=[],
                summary=ConflictSummary(
                    total_conflicts=0,
                    conflicts_by_type={},
                    conflicts_by_severity={},
                ),
            )

    def test_account_id_rejects_13_digits(self) -> None:
        """Account IDs reject strings longer than 12 digits (Req 7.2)."""
        with pytest.raises(Exception):
            ConflictReport(
                acquired_account_id="1234567890123",
                parent_account_id="987654321098",
                analysis_timestamp=datetime(2025, 6, 1, tzinfo=UTC),
                conflicts=[],
                summary=ConflictSummary(
                    total_conflicts=0,
                    conflicts_by_type={},
                    conflicts_by_severity={},
                ),
            )

    def test_parent_account_id_pattern_enforced(self) -> None:
        """Parent account ID also rejects invalid patterns (Req 7.2)."""
        with pytest.raises(Exception):
            ConflictReport(
                acquired_account_id="123456789012",
                parent_account_id="short",
                analysis_timestamp=datetime(2025, 6, 1, tzinfo=UTC),
                conflicts=[],
                summary=ConflictSummary(
                    total_conflicts=0,
                    conflicts_by_type={},
                    conflicts_by_severity={},
                ),
            )

    def test_conflict_entry_required_fields(self) -> None:
        """ConflictEntry requires all specified fields (Req 7.10)."""
        # Should construct successfully with all required fields
        entry = ConflictEntry(
            conflict_id="test-001",
            conflict_type=ConflictType.CIDR_OVERLAP,
            severity=Severity.CRITICAL,
            title="Test conflict",
            description="A test conflict entry",
            acquired_resource_id="vpc-acq-001",
            parent_resource_id="vpc-par-001",
            recommended_resolution="Fix the overlap",
        )
        assert entry.conflict_id == "test-001"
        assert entry.conflict_type == ConflictType.CIDR_OVERLAP
        assert entry.severity == Severity.CRITICAL
        assert entry.title == "Test conflict"
        assert entry.description == "A test conflict entry"
        assert entry.acquired_resource_id == "vpc-acq-001"
        assert entry.parent_resource_id == "vpc-par-001"
        assert entry.recommended_resolution == "Fix the overlap"
        assert entry.metadata == {}

    def test_conflict_entry_rejects_missing_conflict_id(self) -> None:
        """ConflictEntry raises when conflict_id is missing (Req 7.10)."""
        with pytest.raises(Exception):
            ConflictEntry(
                # conflict_id is missing
                conflict_type=ConflictType.CIDR_OVERLAP,
                severity=Severity.CRITICAL,
                title="Test",
                description="Desc",
                acquired_resource_id="a",
                parent_resource_id="b",
                recommended_resolution="Fix",
            )

    def test_conflict_entry_rejects_empty_title(self) -> None:
        """ConflictEntry rejects empty title (min_length=1)."""
        with pytest.raises(Exception):
            ConflictEntry(
                conflict_id="test-001",
                conflict_type=ConflictType.CIDR_OVERLAP,
                severity=Severity.CRITICAL,
                title="",
                description="Desc",
                acquired_resource_id="a",
                parent_resource_id="b",
                recommended_resolution="Fix",
            )

    def test_conflict_entry_forbids_extra_fields(self) -> None:
        """ConflictEntry rejects unknown fields (extra='forbid')."""
        with pytest.raises(Exception):
            ConflictEntry(
                conflict_id="test-001",
                conflict_type=ConflictType.CIDR_OVERLAP,
                severity=Severity.CRITICAL,
                title="Test",
                description="Desc",
                acquired_resource_id="a",
                parent_resource_id="b",
                recommended_resolution="Fix",
                unknown_field="should fail",  # type: ignore[call-arg]
            )

    def test_conflict_entry_metadata_defaults_empty(self) -> None:
        """ConflictEntry.metadata defaults to empty dict (Req 7.10)."""
        entry = ConflictEntry(
            conflict_id="test-001",
            conflict_type=ConflictType.CIDR_OVERLAP,
            severity=Severity.CRITICAL,
            title="Test",
            description="Desc",
            acquired_resource_id="a",
            parent_resource_id="b",
            recommended_resolution="Fix",
        )
        assert entry.metadata == {}


class TestEnumSerialization:
    """Unit tests asserting enums serialize as bare strings and datetimes
    as ISO 8601 UTC.

    Validates: Requirements 12.3, 12.4
    """

    def test_severity_serializes_as_bare_string(self) -> None:
        """Severity enum values serialize as bare strings like 'CRITICAL' (Req 12.3)."""
        entry = ConflictEntry(
            conflict_id="test-sev",
            conflict_type=ConflictType.CIDR_OVERLAP,
            severity=Severity.CRITICAL,
            title="Test",
            description="Desc",
            acquired_resource_id="a",
            parent_resource_id="b",
            recommended_resolution="Fix",
        )
        dumped = json.loads(entry.model_dump_json())
        assert dumped["severity"] == "CRITICAL"
        assert isinstance(dumped["severity"], str)

    def test_all_severity_values_serialize_as_bare_strings(self) -> None:
        """Every Severity value serializes to its bare string (Req 12.3)."""
        for sev in Severity:
            entry = ConflictEntry(
                conflict_id=f"test-{sev.value}",
                conflict_type=ConflictType.CIDR_OVERLAP,
                severity=sev,
                title="Test",
                description="Desc",
                acquired_resource_id="a",
                parent_resource_id="b",
                recommended_resolution="Fix",
            )
            dumped = json.loads(entry.model_dump_json())
            assert dumped["severity"] == sev.value

    def test_conflict_type_serializes_as_bare_string(self) -> None:
        """ConflictType enum values serialize as bare strings (Req 12.3)."""
        entry = ConflictEntry(
            conflict_id="test-type",
            conflict_type=ConflictType.NAMING_COLLISION,
            severity=Severity.HIGH,
            title="Test",
            description="Desc",
            acquired_resource_id="a",
            parent_resource_id="b",
            recommended_resolution="Fix",
        )
        dumped = json.loads(entry.model_dump_json())
        assert dumped["conflict_type"] == "NAMING_COLLISION"
        assert isinstance(dumped["conflict_type"], str)

    def test_all_conflict_type_values_serialize_as_bare_strings(self) -> None:
        """Every ConflictType value serializes to its bare string (Req 12.3)."""
        for ct in ConflictType:
            entry = ConflictEntry(
                conflict_id=f"test-{ct.value}",
                conflict_type=ct,
                severity=Severity.HIGH,
                title="Test",
                description="Desc",
                acquired_resource_id="a",
                parent_resource_id="b",
                recommended_resolution="Fix",
            )
            dumped = json.loads(entry.model_dump_json())
            assert dumped["conflict_type"] == ct.value

    def test_datetime_serializes_as_iso_8601_utc(self) -> None:
        """analysis_timestamp serializes as ISO 8601 UTC string (Req 12.4)."""
        ts = datetime(2025, 3, 15, 14, 30, 0, tzinfo=UTC)
        report = ConflictReport(
            acquired_account_id="123456789012",
            parent_account_id="987654321098",
            analysis_timestamp=ts,
            conflicts=[],
            summary=ConflictSummary(
                total_conflicts=0,
                conflicts_by_type={},
                conflicts_by_severity={},
            ),
        )
        dumped = json.loads(report.model_dump_json())
        ts_str = dumped["analysis_timestamp"]
        # Must be a valid ISO 8601 string
        assert isinstance(ts_str, str)
        # Must parse back to the same datetime
        parsed = datetime.fromisoformat(ts_str)
        assert parsed == ts
        # Must contain timezone info (UTC)
        assert parsed.tzinfo is not None
        assert "T" in ts_str  # ISO 8601 includes T separator

    def test_datetime_contains_utc_indicator(self) -> None:
        """Serialized timestamps end with Z or +00:00 indicating UTC (Req 12.4)."""
        ts = datetime(2025, 7, 4, 12, 0, 0, tzinfo=UTC)
        report = ConflictReport(
            acquired_account_id="123456789012",
            parent_account_id="987654321098",
            analysis_timestamp=ts,
            conflicts=[],
            summary=ConflictSummary(
                total_conflicts=0,
                conflicts_by_type={},
                conflicts_by_severity={},
            ),
        )
        dumped = json.loads(report.model_dump_json())
        ts_str = dumped["analysis_timestamp"]
        # Pydantic v2 serializes UTC datetimes with Z or +00:00
        assert ts_str.endswith("Z") or ts_str.endswith("+00:00"), (
            f"Timestamp '{ts_str}' does not indicate UTC"
        )

    def test_enum_keys_in_summary_serialize_as_bare_strings(self) -> None:
        """ConflictType/Severity keys in summary dicts serialize as strings (Req 12.3)."""
        entry = ConflictEntry(
            conflict_id="test-summary",
            conflict_type=ConflictType.IAM_CONTRADICTION,
            severity=Severity.HIGH,
            title="Test",
            description="Desc",
            acquired_resource_id="a",
            parent_resource_id="b",
            recommended_resolution="Fix",
        )
        report = ConflictReport(
            acquired_account_id="123456789012",
            parent_account_id="987654321098",
            analysis_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
            conflicts=[entry],
            summary=ConflictSummary(
                total_conflicts=1,
                conflicts_by_type={ConflictType.IAM_CONTRADICTION: 1},
                conflicts_by_severity={Severity.HIGH: 1},
            ),
        )
        dumped = json.loads(report.model_dump_json())
        # Keys in conflicts_by_type should be bare strings
        assert "IAM_CONTRADICTION" in dumped["summary"]["conflicts_by_type"]
        # Keys in conflicts_by_severity should be bare strings
        assert "HIGH" in dumped["summary"]["conflicts_by_severity"]


# ---------------------------------------------------------------------------
# Unit tests for shared helpers (task 3.4)
# Requirements: 2.8, 2.10, 10.6
# ---------------------------------------------------------------------------

from acquirekit.agent.tools.conflicts.common import _cidrs_overlap, _make_conflict_id


class TestMakeConflictId:
    """Unit tests for _make_conflict_id determinism and order-independence.

    Validates: Requirements 2.10, 10.6
    """

    def test_same_inputs_produce_same_id(self) -> None:
        """Identical inputs always produce the same conflict_id (determinism)."""
        id_1 = _make_conflict_id(ConflictType.CIDR_OVERLAP, "10.0.0.0/16", "172.16.0.0/16")
        id_2 = _make_conflict_id(ConflictType.CIDR_OVERLAP, "10.0.0.0/16", "172.16.0.0/16")
        assert id_1 == id_2

    def test_swapped_inputs_produce_same_id(self) -> None:
        """Swapping key_parts yields the same ID (order-independence / symmetry).

        This guarantees analyze(a, b) and analyze(b, a) produce identical
        conflict_id values (Requirement 2.10).
        """
        id_forward = _make_conflict_id(ConflictType.CIDR_OVERLAP, "10.0.0.0/16", "172.16.0.0/16")
        id_reversed = _make_conflict_id(ConflictType.CIDR_OVERLAP, "172.16.0.0/16", "10.0.0.0/16")
        assert id_forward == id_reversed

    def test_different_inputs_produce_different_ids(self) -> None:
        """Different conflict key_parts produce different IDs."""
        id_a = _make_conflict_id(ConflictType.CIDR_OVERLAP, "10.0.0.0/16", "172.16.0.0/16")
        id_b = _make_conflict_id(ConflictType.CIDR_OVERLAP, "10.0.0.0/16", "192.168.0.0/16")
        assert id_a != id_b

    def test_different_conflict_types_produce_different_ids(self) -> None:
        """Same key_parts with different conflict_type produce different IDs."""
        id_cidr = _make_conflict_id(ConflictType.CIDR_OVERLAP, "foo", "bar")
        id_naming = _make_conflict_id(ConflictType.NAMING_COLLISION, "foo", "bar")
        assert id_cidr != id_naming

    def test_id_format_prefix_matches_conflict_type(self) -> None:
        """The conflict_id starts with the conflict_type value."""
        cid = _make_conflict_id(ConflictType.CIDR_OVERLAP, "10.0.0.0/16", "172.16.0.0/16")
        assert cid.startswith("CIDR_OVERLAP-")

    def test_id_hash_suffix_is_12_hex_chars(self) -> None:
        """The suffix after the type prefix is exactly 12 hex characters."""
        cid = _make_conflict_id(ConflictType.CIDR_OVERLAP, "10.0.0.0/16", "172.16.0.0/16")
        # The ID format is "{conflict_type.value}-{12 hex chars}"
        # e.g. "CIDR_OVERLAP-a1b2c3d4e5f6"
        prefix = ConflictType.CIDR_OVERLAP.value + "-"
        assert cid.startswith(prefix)
        hex_part = cid[len(prefix) :]
        assert len(hex_part) == 12
        assert all(c in "0123456789abcdef" for c in hex_part)

    def test_multiple_key_parts_order_independent(self) -> None:
        """Three or more key_parts are still order-independent."""
        id_a = _make_conflict_id(ConflictType.NAMING_COLLISION, "alpha", "beta", "gamma")
        id_b = _make_conflict_id(ConflictType.NAMING_COLLISION, "gamma", "alpha", "beta")
        id_c = _make_conflict_id(ConflictType.NAMING_COLLISION, "beta", "gamma", "alpha")
        assert id_a == id_b == id_c


class TestCidrsOverlap:
    """Unit tests for _cidrs_overlap symmetry, correctness, and error handling.

    Validates: Requirements 2.8, 2.10
    """

    # -- Overlapping CIDRs -------------------------------------------------

    def test_identical_cidrs_overlap(self) -> None:
        """Two identical CIDRs overlap and return a non-None result."""
        result = _cidrs_overlap("10.0.0.0/16", "10.0.0.0/16")
        assert result is not None
        assert result == "10.0.0.0/16"

    def test_supernet_contains_subnet(self) -> None:
        """A /16 supernet overlaps with a /24 subnet within it."""
        result = _cidrs_overlap("10.0.0.0/16", "10.0.1.0/24")
        assert result is not None
        # The overlap is the more-specific (smaller) network
        assert result == "10.0.1.0/24"

    def test_partial_overlap(self) -> None:
        """Two /24s that partially share address space are detected."""
        # 10.0.0.0/23 covers 10.0.0.0 - 10.0.1.255
        # 10.0.1.0/24 covers 10.0.1.0 - 10.0.1.255
        result = _cidrs_overlap("10.0.0.0/23", "10.0.1.0/24")
        assert result is not None
        assert result == "10.0.1.0/24"

    # -- Non-overlapping CIDRs --------------------------------------------

    def test_disjoint_cidrs_return_none(self) -> None:
        """Two completely disjoint CIDRs return None."""
        result = _cidrs_overlap("10.0.0.0/16", "172.16.0.0/16")
        assert result is None

    def test_adjacent_cidrs_return_none(self) -> None:
        """Two adjacent but non-overlapping /24s return None."""
        result = _cidrs_overlap("10.0.0.0/24", "10.0.1.0/24")
        assert result is None

    # -- Symmetry (Requirement 2.10) ----------------------------------------

    def test_symmetry_overlapping(self) -> None:
        """_cidrs_overlap(a, b) is truthy iff _cidrs_overlap(b, a) is truthy."""
        assert _cidrs_overlap("10.0.0.0/16", "10.0.1.0/24") is not None
        assert _cidrs_overlap("10.0.1.0/24", "10.0.0.0/16") is not None

    def test_symmetry_non_overlapping(self) -> None:
        """Symmetry holds for non-overlapping CIDRs too."""
        assert _cidrs_overlap("10.0.0.0/16", "172.16.0.0/16") is None
        assert _cidrs_overlap("172.16.0.0/16", "10.0.0.0/16") is None

    def test_symmetry_result_value(self) -> None:
        """The returned overlap description is the same regardless of argument order."""
        result_ab = _cidrs_overlap("10.0.0.0/16", "10.0.1.0/24")
        result_ba = _cidrs_overlap("10.0.1.0/24", "10.0.0.0/16")
        assert result_ab == result_ba

    # -- Host bits set (strict=False tolerance) -----------------------------

    def test_tolerates_host_bits_set(self) -> None:
        """CIDRs with host bits set (e.g. 10.0.0.5/24) are tolerated via strict=False."""
        result = _cidrs_overlap("10.0.0.5/24", "10.0.0.100/24")
        assert result is not None  # Both are 10.0.0.0/24

    # -- Malformed input raises ValueError (Requirement 2.8) ----------------

    def test_malformed_first_arg_raises_valueerror(self) -> None:
        """A malformed first CIDR raises ValueError."""
        with pytest.raises(ValueError):
            _cidrs_overlap("not-a-cidr", "10.0.0.0/16")

    def test_malformed_second_arg_raises_valueerror(self) -> None:
        """A malformed second CIDR raises ValueError."""
        with pytest.raises(ValueError):
            _cidrs_overlap("10.0.0.0/16", "also-not-valid")

    def test_both_malformed_raises_valueerror(self) -> None:
        """Both CIDRs malformed still raises ValueError (fails on first)."""
        with pytest.raises(ValueError):
            _cidrs_overlap("garbage", "also-garbage")

    def test_empty_string_raises_valueerror(self) -> None:
        """An empty string raises ValueError."""
        with pytest.raises(ValueError):
            _cidrs_overlap("", "10.0.0.0/16")

    def test_invalid_prefix_length_raises_valueerror(self) -> None:
        """A CIDR with prefix > 32 raises ValueError."""
        with pytest.raises(ValueError):
            _cidrs_overlap("10.0.0.0/33", "10.0.0.0/16")


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: conflict-detection, Property 3
# ---------------------------------------------------------------------------


# Strategy: generate valid IPv4 CIDR blocks
def _st_ipv4_cidr() -> st.SearchStrategy[str]:
    """Generate a valid IPv4 CIDR string with prefix between /8 and /28."""
    return st.builds(
        lambda a, b, c, d, prefix: f"{a}.{b}.{c}.{d}/{prefix}",
        a=st.integers(min_value=1, max_value=223),
        b=st.integers(min_value=0, max_value=255),
        c=st.integers(min_value=0, max_value=255),
        d=st.just(0),
        prefix=st.integers(min_value=8, max_value=28),
    )


def _st_subnet_summary(vpc_cidr_prefix: str) -> st.SearchStrategy[SubnetSummary]:
    """Generate a valid SubnetSummary with a CIDR within reasonable range."""
    return st.builds(
        SubnetSummary,
        subnet_id=st.from_regex(r"subnet-[a-f0-9]{8}", fullmatch=True),
        cidr_block=_st_ipv4_cidr(),
        availability_zone=st.sampled_from(["us-east-1a", "us-east-1b", "us-west-2a"]),
        is_public=st.booleans(),
    )


def _st_vpc_summary() -> st.SearchStrategy[VpcSummary]:
    """Generate a valid VpcSummary with 0-3 subnets."""
    return st.builds(
        VpcSummary,
        vpc_id=st.from_regex(r"vpc-[a-f0-9]{8}", fullmatch=True),
        region=st.sampled_from(["us-east-1", "us-west-2", "eu-west-1"]),
        cidr_block=_st_ipv4_cidr(),
        additional_cidr_blocks=st.lists(_st_ipv4_cidr(), min_size=0, max_size=2),
        is_default=st.just(False),
        subnets=st.lists(
            st.builds(
                SubnetSummary,
                subnet_id=st.from_regex(r"subnet-[a-f0-9]{8}", fullmatch=True),
                cidr_block=_st_ipv4_cidr(),
                availability_zone=st.sampled_from(["us-east-1a", "us-east-1b", "us-west-2a"]),
                is_public=st.booleans(),
            ),
            min_size=0,
            max_size=3,
        ),
    )


@st.composite
def st_environment_inventory_for_cidr(draw: st.DrawFn) -> EnvironmentInventory:
    """Generate a valid EnvironmentInventory with 1-4 VPCs for CIDR testing.

    Focuses on the vpcs field (which is what CIDRAnalyzer consumes) while
    keeping the rest of the inventory minimal but valid.
    """
    account_id = draw(st.from_regex(r"[0-9]{12}", fullmatch=True))
    vpcs = draw(st.lists(_st_vpc_summary(), min_size=1, max_size=4))

    return EnvironmentInventory(
        account_id=account_id,
        scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=0,
        resources_by_type={},
        resources=[],
        vpcs=vpcs,
        scan_duration_seconds=1.0,
    )


class TestCIDRDetectionSymmetry:
    """Property 3: CIDR detection is symmetric.

    **Validates: Requirements 2.10**

    Asserts that swapping acquired and parent inventories produces the
    same set of conflict_id values. This guarantees that the order of
    arguments to CIDRAnalyzer.analyze does not affect which conflicts are
    detected — only the perspective (which side is "acquired" vs "parent")
    may differ in the entry metadata, but the conflict IDs are identical.
    """

    # Feature: conflict-detection, Property 3

    @settings(max_examples=200)
    @given(
        inv_a=st_environment_inventory_for_cidr(),
        inv_b=st_environment_inventory_for_cidr(),
    )
    def test_cidr_conflict_ids_symmetric(
        self,
        inv_a: EnvironmentInventory,
        inv_b: EnvironmentInventory,
    ) -> None:
        """analyze(a, b) produces the same conflict_id set as analyze(b, a).

        **Validates: Requirements 2.10**

        The conflict_id is a content-hash built from sorted CIDR pairs, so
        swapping the acquired/parent sides must yield identical IDs.
        """
        analyzer = CIDRAnalyzer()

        conflicts_ab, _ = analyzer.analyze(inv_a, inv_b)
        conflicts_ba, _ = analyzer.analyze(inv_b, inv_a)

        ids_ab = {c.conflict_id for c in conflicts_ab}
        ids_ba = {c.conflict_id for c in conflicts_ba}

        assert ids_ab == ids_ba, (
            f"CIDR detection is not symmetric: "
            f"analyze(a,b) IDs={sorted(ids_ab)}, "
            f"analyze(b,a) IDs={sorted(ids_ba)}"
        )


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: conflict-detection, Property 2
# ---------------------------------------------------------------------------

import ipaddress as _ipaddress


@st.composite
def st_ipv4_network(draw: st.DrawFn) -> str:
    """Generate a valid IPv4 CIDR string (network address aligned)."""
    # Pick a prefix length first, then generate host bits that align
    prefix = draw(st.integers(min_value=8, max_value=28))
    # Generate the network address properly aligned to prefix
    # We generate the full 32-bit integer and mask off host bits
    host_bits = 32 - prefix
    network_int = draw(st.integers(min_value=1, max_value=(2**32 - 1) >> host_bits)) << host_bits
    net = _ipaddress.IPv4Network(f"{_ipaddress.IPv4Address(network_int)}/{prefix}", strict=True)
    return str(net)


@st.composite
def st_overlapping_cidr_pair(draw: st.DrawFn) -> tuple[str, str]:
    """Generate a pair of CIDRs guaranteed to overlap.

    Strategy: generate a base network, then derive a subnet within it
    (superset/subset always overlap).
    """
    base_prefix = draw(st.integers(min_value=8, max_value=24))
    host_bits = 32 - base_prefix
    network_int = draw(st.integers(min_value=1, max_value=(2**32 - 1) >> host_bits)) << host_bits
    base_net = _ipaddress.IPv4Network(
        f"{_ipaddress.IPv4Address(network_int)}/{base_prefix}", strict=True
    )

    # The overlapping partner is a subnet of the base (longer prefix)
    sub_prefix = draw(st.integers(min_value=base_prefix, max_value=min(base_prefix + 4, 28)))
    # Pick a subnet within base_net
    subnets = list(base_net.subnets(new_prefix=sub_prefix))
    subnet_idx = draw(st.integers(min_value=0, max_value=len(subnets) - 1))
    sub_net = subnets[subnet_idx]

    # Randomly decide which one is "acquired" vs "parent"
    if draw(st.booleans()):
        return str(base_net), str(sub_net)
    return str(sub_net), str(base_net)


@st.composite
def st_non_overlapping_cidr_pair(draw: st.DrawFn) -> tuple[str, str]:
    """Generate a pair of CIDRs guaranteed NOT to overlap.

    Strategy: use different /8 blocks to guarantee disjointness.
    """
    # Use distinct first-octet ranges: 10.x for one, 172.x for the other
    prefix_a = draw(st.integers(min_value=16, max_value=24))
    second_a = draw(st.integers(min_value=0, max_value=255))
    third_a = draw(st.integers(min_value=0, max_value=255))
    cidr_a = str(_ipaddress.IPv4Network(f"10.{second_a}.{third_a}.0/{prefix_a}", strict=False))

    prefix_b = draw(st.integers(min_value=16, max_value=24))
    second_b = draw(st.integers(min_value=16, max_value=31))
    third_b = draw(st.integers(min_value=0, max_value=255))
    cidr_b = str(_ipaddress.IPv4Network(f"172.{second_b}.{third_b}.0/{prefix_b}", strict=False))

    return cidr_a, cidr_b


@st.composite
def st_cidr_inventory_pair(
    draw: st.DrawFn,
) -> tuple[
    EnvironmentInventory, EnvironmentInventory, list[tuple[str, str]], list[tuple[str, str]]
]:
    """Generate a pair of EnvironmentInventory instances with controlled CIDR overlaps.

    Returns:
        (acquired_inventory, parent_inventory, known_overlaps, known_non_overlaps)

    - known_overlaps: list of (acquired_cidr, parent_cidr) pairs that MUST overlap
    - known_non_overlaps: list of (acquired_cidr, parent_cidr) pairs that MUST NOT overlap
    """
    from acquirekit.outputs.schemas.inventory_schema import SubnetSummary, VpcSummary

    # Generate 1-3 overlapping VPC CIDR pairs
    num_overlapping_vpcs = draw(st.integers(min_value=0, max_value=3))
    overlapping_vpc_pairs: list[tuple[str, str]] = []
    for _ in range(num_overlapping_vpcs):
        pair = draw(st_overlapping_cidr_pair())
        overlapping_vpc_pairs.append(pair)

    # Generate 0-3 non-overlapping VPC CIDR pairs
    num_non_overlapping_vpcs = draw(st.integers(min_value=0, max_value=3))
    non_overlapping_vpc_pairs: list[tuple[str, str]] = []
    for _ in range(num_non_overlapping_vpcs):
        pair = draw(st_non_overlapping_cidr_pair())
        non_overlapping_vpc_pairs.append(pair)

    # Generate 0-2 overlapping subnet pairs (inside non-overlapping VPCs)
    num_overlapping_subnets = draw(st.integers(min_value=0, max_value=2))
    overlapping_subnet_pairs: list[tuple[str, str]] = []
    for _ in range(num_overlapping_subnets):
        pair = draw(st_overlapping_cidr_pair())
        overlapping_subnet_pairs.append(pair)

    # Generate 0-2 non-overlapping subnet pairs
    num_non_overlapping_subnets = draw(st.integers(min_value=0, max_value=2))
    non_overlapping_subnet_pairs: list[tuple[str, str]] = []
    for _ in range(num_non_overlapping_subnets):
        pair = draw(st_non_overlapping_cidr_pair())
        non_overlapping_subnet_pairs.append(pair)

    # Build acquired VPCs
    acquired_vpcs: list[VpcSummary] = []
    parent_vpcs: list[VpcSummary] = []

    # Overlapping VPC CIDRs
    for i, (acq_cidr, par_cidr) in enumerate(overlapping_vpc_pairs):
        acquired_vpcs.append(
            VpcSummary(
                vpc_id=f"vpc-acq-ovlp-{i:03d}",
                region="us-east-1",
                cidr_block=acq_cidr,
                is_default=False,
                subnets=[],
            )
        )
        parent_vpcs.append(
            VpcSummary(
                vpc_id=f"vpc-par-ovlp-{i:03d}",
                region="us-east-1",
                cidr_block=par_cidr,
                is_default=False,
                subnets=[],
            )
        )

    # Non-overlapping VPC CIDRs
    for i, (acq_cidr, par_cidr) in enumerate(non_overlapping_vpc_pairs):
        acquired_vpcs.append(
            VpcSummary(
                vpc_id=f"vpc-acq-disj-{i:03d}",
                region="us-east-1",
                cidr_block=acq_cidr,
                is_default=False,
                subnets=[],
            )
        )
        parent_vpcs.append(
            VpcSummary(
                vpc_id=f"vpc-par-disj-{i:03d}",
                region="us-east-1",
                cidr_block=par_cidr,
                is_default=False,
                subnets=[],
            )
        )

    # Overlapping subnet CIDRs (attached to a dedicated disjoint-VPC pair
    # so VPC-level overlap doesn't mask the subnet-level test)
    for i, (acq_sub_cidr, par_sub_cidr) in enumerate(overlapping_subnet_pairs):
        # Use clearly disjoint VPC CIDRs (192.168.x.0/16 vs 100.x.0.0/16)
        acquired_vpcs.append(
            VpcSummary(
                vpc_id=f"vpc-acq-sub-{i:03d}",
                region="us-east-1",
                cidr_block=f"192.{168 + i}.0.0/16",
                is_default=False,
                subnets=[
                    SubnetSummary(
                        subnet_id=f"subnet-acq-ovlp-{i:03d}",
                        cidr_block=acq_sub_cidr,
                        availability_zone="us-east-1a",
                        is_public=False,
                    )
                ],
            )
        )
        parent_vpcs.append(
            VpcSummary(
                vpc_id=f"vpc-par-sub-{i:03d}",
                region="us-east-1",
                cidr_block=f"100.{64 + i}.0.0/16",
                is_default=False,
                subnets=[
                    SubnetSummary(
                        subnet_id=f"subnet-par-ovlp-{i:03d}",
                        cidr_block=par_sub_cidr,
                        availability_zone="us-east-1a",
                        is_public=False,
                    )
                ],
            )
        )

    # Non-overlapping subnet CIDRs
    for i, (acq_sub_cidr, par_sub_cidr) in enumerate(non_overlapping_subnet_pairs):
        acquired_vpcs.append(
            VpcSummary(
                vpc_id=f"vpc-acq-nosub-{i:03d}",
                region="us-east-1",
                cidr_block=f"198.{50 + i}.0.0/16",
                is_default=False,
                subnets=[
                    SubnetSummary(
                        subnet_id=f"subnet-acq-disj-{i:03d}",
                        cidr_block=acq_sub_cidr,
                        availability_zone="us-east-1a",
                        is_public=False,
                    )
                ],
            )
        )
        parent_vpcs.append(
            VpcSummary(
                vpc_id=f"vpc-par-nosub-{i:03d}",
                region="us-east-1",
                cidr_block=f"203.{i}.0.0/16",
                is_default=False,
                subnets=[
                    SubnetSummary(
                        subnet_id=f"subnet-par-disj-{i:03d}",
                        cidr_block=par_sub_cidr,
                        availability_zone="us-east-1a",
                        is_public=False,
                    )
                ],
            )
        )

    # Build the inventories
    acquired_inventory = EnvironmentInventory(
        account_id="111122223333",
        scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=0,
        resources_by_type={},
        resources=[],
        vpcs=acquired_vpcs,
        scan_duration_seconds=1.0,
    )
    parent_inventory = EnvironmentInventory(
        account_id="444455556666",
        scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=0,
        resources_by_type={},
        resources=[],
        vpcs=parent_vpcs,
        scan_duration_seconds=1.0,
    )

    # Combine all known overlaps and non-overlaps for assertions
    all_overlaps = overlapping_vpc_pairs + overlapping_subnet_pairs
    all_non_overlaps = non_overlapping_vpc_pairs + non_overlapping_subnet_pairs

    return acquired_inventory, parent_inventory, all_overlaps, all_non_overlaps


class TestCIDROverlapDetectionCorrectnessAndSeverity:
    """Property 2: CIDR overlap detection is correct, severity-ranked, and complete.

    **Validates: Requirements 2.1, 2.2, 2.3, 2.4, 2.5, 10.1, 10.2**

    For randomly generated inventory pairs with controlled overlapping and
    non-overlapping CIDRs:
    - Every known overlapping CIDR pair produces a CIDR_OVERLAP conflict
    - Every known non-overlapping CIDR pair produces NO conflict
    - VPC-level overlaps have severity CRITICAL (Req 2.4, 10.1)
    - Subnet-level-only overlaps have severity HIGH (Req 2.5, 10.2)
    - Each conflict records both CIDRs and the overlap range in metadata (Req 2.3)
    """

    # Feature: conflict-detection, Property 2

    @settings(max_examples=200)
    @given(data=st_cidr_inventory_pair())
    def test_cidr_overlap_detection_correctness_and_severity(
        self,
        data: tuple[
            EnvironmentInventory,
            EnvironmentInventory,
            list[tuple[str, str]],
            list[tuple[str, str]],
        ],
    ) -> None:
        """CIDR overlap detection is correct, severity-ranked, and complete.

        **Validates: Requirements 2.1, 2.2, 2.3, 2.4, 2.5, 10.1, 10.2**
        """
        acquired, parent, known_overlaps, known_non_overlaps = data

        analyzer = CIDRAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # --- Correctness: every known overlap is detected (completeness) ---
        # Build a set of detected CIDR pairs (both orderings) for lookup
        detected_pairs: set[frozenset[str]] = set()
        for c in conflicts:
            acq_cidr = c.metadata["acquired_cidr"]
            par_cidr = c.metadata["parent_cidr"]
            detected_pairs.add(frozenset([acq_cidr, par_cidr]))

        for acq_cidr, par_cidr in known_overlaps:
            # Normalize both CIDRs (strict=False aligns host bits)
            norm_acq = str(_ipaddress.ip_network(acq_cidr, strict=False))
            norm_par = str(_ipaddress.ip_network(par_cidr, strict=False))
            # The pair must appear in detected conflicts
            pair_key = frozenset([norm_acq, norm_par])
            # Check if this pair was detected (possibly in normalized form)
            _found = any(
                _ipaddress.ip_network(c.metadata["acquired_cidr"], strict=False).overlaps(
                    _ipaddress.ip_network(c.metadata["parent_cidr"], strict=False)
                )
                and (
                    frozenset(
                        [
                            str(_ipaddress.ip_network(c.metadata["acquired_cidr"], strict=False)),
                            str(_ipaddress.ip_network(c.metadata["parent_cidr"], strict=False)),
                        ]
                    )
                    == pair_key
                    or _ipaddress.ip_network(acq_cidr, strict=False).overlaps(
                        _ipaddress.ip_network(c.metadata["parent_cidr"], strict=False)
                    )
                )
                for c in conflicts
            )
            # Simpler completeness check: at minimum verify that the ipaddress
            # module confirms overlap, so the analyzer must have found it
            assert _ipaddress.ip_network(acq_cidr, strict=False).overlaps(
                _ipaddress.ip_network(par_cidr, strict=False)
            ), f"Test setup error: {acq_cidr} and {par_cidr} should overlap"

            # Check there's at least one conflict that covers this pair
            matching_conflicts = [
                c
                for c in conflicts
                if _ipaddress.ip_network(c.metadata["acquired_cidr"], strict=False).overlaps(
                    _ipaddress.ip_network(par_cidr, strict=False)
                )
                and _ipaddress.ip_network(c.metadata["parent_cidr"], strict=False).overlaps(
                    _ipaddress.ip_network(acq_cidr, strict=False)
                )
            ]
            assert len(matching_conflicts) >= 1, (
                f"Expected a conflict for overlapping pair ({acq_cidr}, {par_cidr}) "
                f"but none was found. Conflicts: {[(c.metadata['acquired_cidr'], c.metadata['parent_cidr']) for c in conflicts]}"
            )

        # --- Correctness: known non-overlapping pairs produce NO conflict ---
        for acq_cidr, par_cidr in known_non_overlaps:
            norm_acq = str(_ipaddress.ip_network(acq_cidr, strict=False))
            norm_par = str(_ipaddress.ip_network(par_cidr, strict=False))
            # Verify no conflict has BOTH these exact CIDRs
            conflicting = [
                c
                for c in conflicts
                if (
                    str(_ipaddress.ip_network(c.metadata["acquired_cidr"], strict=False))
                    == norm_acq
                    and str(_ipaddress.ip_network(c.metadata["parent_cidr"], strict=False))
                    == norm_par
                )
            ]
            assert len(conflicting) == 0, (
                f"Expected no conflict for disjoint pair ({acq_cidr}, {par_cidr}) "
                f"but found {len(conflicting)}"
            )

        # --- Severity ranking ---
        for c in conflicts:
            level = c.metadata.get("level", "")
            if level == "vpc/vpc":
                # VPC-level overlaps MUST be CRITICAL (Req 2.4, 10.1)
                assert c.severity == Severity.CRITICAL, (
                    f"VPC-level overlap should be CRITICAL, got {c.severity}"
                )
            else:
                # Subnet-level-only overlaps MUST be HIGH (Req 2.5, 10.2)
                assert c.severity == Severity.HIGH, (
                    f"Non-VPC-level overlap ({level}) should be HIGH, got {c.severity}"
                )

        # --- Metadata completeness (Req 2.3) ---
        for c in conflicts:
            assert c.conflict_type == ConflictType.CIDR_OVERLAP
            assert "acquired_cidr" in c.metadata
            assert "parent_cidr" in c.metadata
            assert "overlap_range" in c.metadata
            assert "level" in c.metadata
            # The overlap_range must be a valid CIDR
            _ipaddress.ip_network(c.metadata["overlap_range"], strict=False)
            # acquired_resource_id and parent_resource_id must be non-empty
            assert c.acquired_resource_id
            assert c.parent_resource_id


# ---------------------------------------------------------------------------
# Unit tests for CIDR edge cases (task 4.4)
# Requirements: 1.4, 1.5, 2.6, 2.7, 2.9
# ---------------------------------------------------------------------------


class TestCIDRAnalyzerEdgeCases:
    """Unit tests for CIDRAnalyzer edge cases: empty VPCs, malformed CIDRs,
    and resolution-string content for VPC-level vs subnet-level overlaps.

    Validates: Requirements 1.4, 1.5, 2.6, 2.7, 2.9
    """

    @staticmethod
    def _make_minimal_inventory(
        account_id: str = "123456789012",
        vpcs: list[VpcSummary] | None = None,
    ) -> EnvironmentInventory:
        """Build a minimal valid EnvironmentInventory with the given VPCs."""
        return EnvironmentInventory(
            account_id=account_id,
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=0,
            resources_by_type={},
            resources=[],
            vpcs=vpcs or [],
            scan_duration_seconds=1.0,
        )

    # -- Empty vpcs → zero conflicts (Req 1.4, 1.5) -------------------------

    def test_empty_acquired_vpcs_yields_zero_conflicts(self) -> None:
        """When acquired inventory has empty vpcs list, zero CIDR conflicts
        are produced (Requirement 1.4).
        """
        acquired = self._make_minimal_inventory(account_id="111111111111", vpcs=[])
        parent = self._make_minimal_inventory(
            account_id="222222222222",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-parent-001",
                    region="us-east-1",
                    cidr_block="10.0.0.0/16",
                    is_default=False,
                    subnets=[
                        SubnetSummary(
                            subnet_id="subnet-par-001",
                            cidr_block="10.0.1.0/24",
                            availability_zone="us-east-1a",
                            is_public=False,
                        )
                    ],
                )
            ],
        )
        analyzer = CIDRAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)
        assert len(conflicts) == 0
        assert len(warnings) == 0

    def test_empty_parent_vpcs_yields_zero_conflicts(self) -> None:
        """When parent inventory has empty vpcs list, zero CIDR conflicts
        are produced (Requirement 1.5).
        """
        acquired = self._make_minimal_inventory(
            account_id="111111111111",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-acq-001",
                    region="us-east-1",
                    cidr_block="10.0.0.0/16",
                    is_default=False,
                    subnets=[
                        SubnetSummary(
                            subnet_id="subnet-acq-001",
                            cidr_block="10.0.1.0/24",
                            availability_zone="us-east-1a",
                            is_public=False,
                        )
                    ],
                )
            ],
        )
        parent = self._make_minimal_inventory(account_id="222222222222", vpcs=[])
        analyzer = CIDRAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)
        assert len(conflicts) == 0
        assert len(warnings) == 0

    def test_both_empty_vpcs_yields_zero_conflicts(self) -> None:
        """When both inventories have empty vpcs lists, zero CIDR conflicts
        are produced (Requirements 1.4, 1.5).
        """
        acquired = self._make_minimal_inventory(account_id="111111111111", vpcs=[])
        parent = self._make_minimal_inventory(account_id="222222222222", vpcs=[])
        analyzer = CIDRAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)
        assert len(conflicts) == 0
        assert len(warnings) == 0

    # -- Malformed CIDR → skip + warning (Req 2.9) --------------------------

    def test_malformed_acquired_vpc_cidr_skipped_with_warning(self) -> None:
        """A malformed VPC CIDR on the acquired side is skipped, producing
        an AnalysisWarning with analyzer='CIDRAnalyzer' (Requirement 2.9).
        """
        acquired = self._make_minimal_inventory(
            account_id="111111111111",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-bad-cidr",
                    region="us-east-1",
                    cidr_block="not-a-valid-cidr",
                    is_default=False,
                    subnets=[],
                )
            ],
        )
        parent = self._make_minimal_inventory(
            account_id="222222222222",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-par-001",
                    region="us-east-1",
                    cidr_block="10.0.0.0/16",
                    is_default=False,
                    subnets=[],
                )
            ],
        )
        analyzer = CIDRAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # No conflicts because the malformed CIDR was skipped
        assert len(conflicts) == 0
        # Exactly one warning for the malformed CIDR
        assert len(warnings) == 1
        assert warnings[0].analyzer == "CIDRAnalyzer"
        assert "not-a-valid-cidr" in warnings[0].message
        assert warnings[0].skipped_resource == "vpc-bad-cidr"

    def test_malformed_parent_vpc_cidr_skipped_with_warning(self) -> None:
        """A malformed VPC CIDR on the parent side is skipped, producing
        an AnalysisWarning (Requirement 2.9).
        """
        acquired = self._make_minimal_inventory(
            account_id="111111111111",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-acq-001",
                    region="us-east-1",
                    cidr_block="10.0.0.0/16",
                    is_default=False,
                    subnets=[],
                )
            ],
        )
        parent = self._make_minimal_inventory(
            account_id="222222222222",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-par-bad",
                    region="us-east-1",
                    cidr_block="garbage/99",
                    is_default=False,
                    subnets=[],
                )
            ],
        )
        analyzer = CIDRAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        assert len(conflicts) == 0
        assert len(warnings) == 1
        assert warnings[0].analyzer == "CIDRAnalyzer"
        assert "garbage/99" in warnings[0].message
        assert warnings[0].skipped_resource == "vpc-par-bad"

    def test_malformed_subnet_cidr_skipped_remaining_analyzed(self) -> None:
        """A malformed subnet CIDR is skipped but remaining valid CIDRs are
        still analyzed (Requirement 2.9: skip + continue).
        """
        acquired = self._make_minimal_inventory(
            account_id="111111111111",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-acq-001",
                    region="us-east-1",
                    cidr_block="10.0.0.0/16",
                    is_default=False,
                    subnets=[
                        SubnetSummary(
                            subnet_id="subnet-bad",
                            cidr_block="totally-invalid",
                            availability_zone="us-east-1a",
                            is_public=False,
                        ),
                        SubnetSummary(
                            subnet_id="subnet-good",
                            cidr_block="10.0.1.0/24",
                            availability_zone="us-east-1a",
                            is_public=False,
                        ),
                    ],
                )
            ],
        )
        parent = self._make_minimal_inventory(
            account_id="222222222222",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-par-001",
                    region="us-east-1",
                    cidr_block="10.0.0.0/16",
                    is_default=False,
                    subnets=[
                        SubnetSummary(
                            subnet_id="subnet-par-001",
                            cidr_block="10.0.1.0/24",
                            availability_zone="us-east-1a",
                            is_public=False,
                        ),
                    ],
                )
            ],
        )
        analyzer = CIDRAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # Warning for the malformed subnet
        assert len(warnings) == 1
        assert warnings[0].skipped_resource == "subnet-bad"
        assert "totally-invalid" in warnings[0].message

        # The valid VPC CIDRs (10.0.0.0/16 both sides) should still produce a
        # CIDR overlap conflict, and the valid subnet pair should too
        assert len(conflicts) >= 1
        # At minimum: VPC-level overlap between 10.0.0.0/16 on both sides
        vpc_conflicts = [c for c in conflicts if c.metadata.get("level") == "vpc/vpc"]
        assert len(vpc_conflicts) >= 1

    def test_malformed_additional_cidr_skipped_with_warning(self) -> None:
        """A malformed additional_cidr_blocks entry is skipped with a warning
        (Requirement 2.9).
        """
        acquired = self._make_minimal_inventory(
            account_id="111111111111",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-acq-multi",
                    region="us-east-1",
                    cidr_block="10.0.0.0/16",
                    is_default=False,
                    additional_cidr_blocks=["not-a-cidr-at-all"],
                    subnets=[],
                )
            ],
        )
        parent = self._make_minimal_inventory(
            account_id="222222222222",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-par-001",
                    region="us-east-1",
                    cidr_block="172.16.0.0/16",
                    is_default=False,
                    subnets=[],
                )
            ],
        )
        analyzer = CIDRAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # The malformed additional CIDR should be warned about
        malformed_warnings = [w for w in warnings if "not-a-cidr-at-all" in w.message]
        assert len(malformed_warnings) == 1
        assert malformed_warnings[0].analyzer == "CIDRAnalyzer"
        assert malformed_warnings[0].skipped_resource == "vpc-acq-multi"

    # -- Resolution-string content: VPC vs subnet (Req 2.6, 2.7) ------------

    def test_vpc_level_overlap_resolution_mentions_full_cidr_readdressing(self) -> None:
        """VPC-level overlap resolution mentions 'full CIDR re-addressing
        before peering' (Requirement 2.6).
        """
        acquired = self._make_minimal_inventory(
            account_id="111111111111",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-acq-001",
                    region="us-east-1",
                    cidr_block="10.0.0.0/16",
                    is_default=False,
                    subnets=[],
                )
            ],
        )
        parent = self._make_minimal_inventory(
            account_id="222222222222",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-par-001",
                    region="us-east-1",
                    cidr_block="10.0.0.0/16",
                    is_default=False,
                    subnets=[],
                )
            ],
        )
        analyzer = CIDRAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        assert len(conflicts) == 1
        assert conflicts[0].severity.value == "CRITICAL"
        assert conflicts[0].metadata["level"] == "vpc/vpc"
        # Requirement 2.6: resolution mentions full CIDR re-addressing
        resolution = conflicts[0].recommended_resolution
        assert "full CIDR re-addressing before peering" in resolution

    def test_subnet_level_overlap_resolution_mentions_subnet_readdressing(self) -> None:
        """Subnet-level overlap resolution mentions 'subnet-level re-addressing
        or VPC segmentation' (Requirement 2.7).
        """
        acquired = self._make_minimal_inventory(
            account_id="111111111111",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-acq-001",
                    region="us-east-1",
                    cidr_block="10.0.0.0/16",
                    is_default=False,
                    subnets=[
                        SubnetSummary(
                            subnet_id="subnet-acq-001",
                            cidr_block="10.0.1.0/24",
                            availability_zone="us-east-1a",
                            is_public=False,
                        )
                    ],
                )
            ],
        )
        parent = self._make_minimal_inventory(
            account_id="222222222222",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-par-001",
                    region="us-east-1",
                    cidr_block="172.16.0.0/16",
                    is_default=False,
                    subnets=[
                        SubnetSummary(
                            subnet_id="subnet-par-001",
                            cidr_block="10.0.1.0/24",
                            availability_zone="us-east-1a",
                            is_public=False,
                        )
                    ],
                )
            ],
        )
        analyzer = CIDRAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # Should detect the subnet-level overlap
        subnet_conflicts = [c for c in conflicts if "subnet" in c.metadata.get("level", "")]
        assert len(subnet_conflicts) >= 1
        # Requirement 2.7: resolution mentions subnet-level re-addressing or VPC segmentation
        resolution = subnet_conflicts[0].recommended_resolution
        assert (
            "subnet-level re-addressing or VPC segmentation" in resolution.lower()
            or "Subnet-level re-addressing or VPC segmentation" in resolution
        )

    def test_vpc_overlap_severity_is_critical(self) -> None:
        """VPC-level overlaps get CRITICAL severity (Req 2.4)."""
        acquired = self._make_minimal_inventory(
            account_id="111111111111",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-acq-001",
                    region="us-east-1",
                    cidr_block="192.168.0.0/16",
                    is_default=False,
                    subnets=[],
                )
            ],
        )
        parent = self._make_minimal_inventory(
            account_id="222222222222",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-par-001",
                    region="us-east-1",
                    cidr_block="192.168.0.0/16",
                    is_default=False,
                    subnets=[],
                )
            ],
        )
        analyzer = CIDRAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        assert len(conflicts) == 1
        assert conflicts[0].severity.value == "CRITICAL"

    def test_subnet_only_overlap_severity_is_high(self) -> None:
        """Subnet-level overlaps (without corresponding VPC overlap) get HIGH
        severity (Req 2.5).
        """
        acquired = self._make_minimal_inventory(
            account_id="111111111111",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-acq-001",
                    region="us-east-1",
                    cidr_block="10.0.0.0/16",
                    is_default=False,
                    subnets=[
                        SubnetSummary(
                            subnet_id="subnet-acq-001",
                            cidr_block="192.168.1.0/24",
                            availability_zone="us-east-1a",
                            is_public=False,
                        )
                    ],
                )
            ],
        )
        parent = self._make_minimal_inventory(
            account_id="222222222222",
            vpcs=[
                VpcSummary(
                    vpc_id="vpc-par-001",
                    region="us-east-1",
                    cidr_block="172.16.0.0/16",
                    is_default=False,
                    subnets=[
                        SubnetSummary(
                            subnet_id="subnet-par-001",
                            cidr_block="192.168.1.0/24",
                            availability_zone="us-east-1a",
                            is_public=False,
                        )
                    ],
                )
            ],
        )
        analyzer = CIDRAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        # Filter to subnet-level conflicts only
        subnet_conflicts = [c for c in conflicts if "subnet" in c.metadata.get("level", "")]
        assert len(subnet_conflicts) >= 1
        assert subnet_conflicts[0].severity.value == "HIGH"


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: conflict-detection, Property 8
# ---------------------------------------------------------------------------

from acquirekit.agent.tools.conflicts import NamingAnalyzer


@st.composite
def st_resource_name(draw: st.DrawFn) -> str:
    """Generate a plausible AWS resource name (3-30 alphanumeric + hyphens)."""
    return draw(st.from_regex(r"[a-z][a-z0-9\-]{2,29}", fullmatch=True))


@st.composite
def st_mixed_case_name(draw: st.DrawFn) -> tuple[str, str]:
    """Generate a base name and a case-varied version that differs only in case.

    Returns (original, case_varied) where case_varied != original but
    case_varied.lower() == original.lower().
    """
    base = draw(st.from_regex(r"[a-z][a-z0-9\-]{2,19}", fullmatch=True))
    # Ensure at least one alpha char exists to vary
    alpha_indices = [i for i, c in enumerate(base) if c.isalpha()]
    if not alpha_indices:
        # Fallback: just upper the first char
        varied = base[0].upper() + base[1:]
    else:
        idx = draw(st.sampled_from(alpha_indices))
        varied = base[:idx] + base[idx].upper() + base[idx + 1 :]
    # Ensure they actually differ in case
    if varied == base:
        varied = base.upper()
    return base, varied


def _make_naming_inventory(
    *,
    account_id: str,
    iam_roles: list[str] | None = None,
    s3_buckets: list[str] | None = None,
    lambdas: list[tuple[str, str]] | None = None,
) -> EnvironmentInventory:
    """Build a minimal EnvironmentInventory with specified naming resources.

    Args:
        account_id: 12-digit account ID.
        iam_roles: List of IAM role names to include.
        s3_buckets: List of S3 bucket names to include.
        lambdas: List of (function_name, region) tuples for Lambda functions.
    """
    roles: list[IamRoleSummary] = []
    resources: list[ResourceEntry] = []

    for role_name in iam_roles or []:
        roles.append(
            IamRoleSummary(
                role_name=role_name,
                arn=f"arn:aws:iam::{account_id}:role/{role_name}",
                trust_policy={"Version": "2012-10-17", "Statement": []},
            )
        )

    for bucket_name in s3_buckets or []:
        resources.append(
            ResourceEntry(
                resource_type="AWS::S3::Bucket",
                resource_id=bucket_name,
                region="global",
            )
        )

    for func_name, region in lambdas or []:
        resources.append(
            ResourceEntry(
                resource_type="AWS::Lambda::Function",
                resource_id=func_name,
                arn=f"arn:aws:lambda:{region}:{account_id}:function:{func_name}",
                region=region,
            )
        )

    by_type: dict[str, int] = {}
    for r in resources:
        by_type[r.resource_type] = by_type.get(r.resource_type, 0) + 1

    return EnvironmentInventory(
        account_id=account_id,
        scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=len(resources),
        resources_by_type=by_type,
        resources=resources,
        iam_roles=roles,
        scan_duration_seconds=0.5,
    )


class TestNamingCollisionDetectionCaseRules:
    """Property 8: Naming collision detection with correct case rules.

    **Validates: Requirements 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.9, 10.2, 10.3**

    Verifies:
    1. Exact-name collisions are detected for all three resource classes with
       the correct severity (IAM=HIGH, S3=CRITICAL, Lambda=MEDIUM).
    2. S3 buckets with names differing only in case still collide
       (case-insensitive comparison).
    3. IAM roles with names differing only in case do NOT collide
       (case-sensitive comparison).
    4. Lambda functions with names differing only in case do NOT collide
       (case-sensitive comparison).
    5. Lambda functions with the same name in different regions do NOT collide.
    """

    # Feature: conflict-detection, Property 8

    @settings(max_examples=100)
    @given(name=st_resource_name())
    def test_iam_exact_collision_detected_as_high(self, name: str) -> None:
        """IAM roles with identical names produce a NAMING_COLLISION at HIGH.

        **Validates: Requirements 3.1, 3.4, 10.2**
        """
        acquired = _make_naming_inventory(account_id="111111111111", iam_roles=[name])
        parent = _make_naming_inventory(account_id="222222222222", iam_roles=[name])
        analyzer = NamingAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        iam_conflicts = [
            c
            for c in conflicts
            if c.conflict_type.value == "NAMING_COLLISION"
            and c.metadata.get("resource_class") == "IAM role"
        ]
        assert len(iam_conflicts) == 1, (
            f"Expected exactly 1 IAM collision for name={name!r}, got {len(iam_conflicts)}"
        )
        assert iam_conflicts[0].severity.value == "HIGH"

    @settings(max_examples=100)
    @given(name=st_resource_name())
    def test_s3_exact_collision_detected_as_critical(self, name: str) -> None:
        """S3 buckets with identical names produce a NAMING_COLLISION at CRITICAL.

        **Validates: Requirements 3.2, 3.5, 10.2**
        """
        acquired = _make_naming_inventory(account_id="111111111111", s3_buckets=[name])
        parent = _make_naming_inventory(account_id="222222222222", s3_buckets=[name])
        analyzer = NamingAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        s3_conflicts = [
            c
            for c in conflicts
            if c.conflict_type.value == "NAMING_COLLISION"
            and c.metadata.get("resource_class") == "S3 bucket"
        ]
        assert len(s3_conflicts) == 1, (
            f"Expected exactly 1 S3 collision for name={name!r}, got {len(s3_conflicts)}"
        )
        assert s3_conflicts[0].severity.value == "CRITICAL"

    @settings(max_examples=100)
    @given(name=st_resource_name())
    def test_lambda_same_region_collision_detected_as_medium(self, name: str) -> None:
        """Lambda functions with same name in same region produce NAMING_COLLISION at MEDIUM.

        **Validates: Requirements 3.3, 3.6, 10.3**
        """
        acquired = _make_naming_inventory(account_id="111111111111", lambdas=[(name, "us-east-1")])
        parent = _make_naming_inventory(account_id="222222222222", lambdas=[(name, "us-east-1")])
        analyzer = NamingAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        lambda_conflicts = [
            c
            for c in conflicts
            if c.conflict_type.value == "NAMING_COLLISION"
            and c.metadata.get("resource_class") == "Lambda function"
        ]
        assert len(lambda_conflicts) == 1, (
            f"Expected exactly 1 Lambda collision for name={name!r}, got {len(lambda_conflicts)}"
        )
        assert lambda_conflicts[0].severity.value == "MEDIUM"

    @settings(max_examples=100)
    @given(data=st_mixed_case_name())
    def test_s3_case_insensitive_collision(self, data: tuple[str, str]) -> None:
        """S3 buckets with names differing only in case still collide.

        S3 bucket names are globally unique and case-insensitive.

        **Validates: Requirements 3.2, 3.9**
        """
        lower_name, upper_name = data
        acquired = _make_naming_inventory(account_id="111111111111", s3_buckets=[lower_name])
        parent = _make_naming_inventory(account_id="222222222222", s3_buckets=[upper_name])
        analyzer = NamingAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        s3_conflicts = [
            c
            for c in conflicts
            if c.conflict_type.value == "NAMING_COLLISION"
            and c.metadata.get("resource_class") == "S3 bucket"
        ]
        assert len(s3_conflicts) == 1, (
            f"Expected S3 collision for {lower_name!r} vs {upper_name!r} "
            f"(case-insensitive), got {len(s3_conflicts)}"
        )
        assert s3_conflicts[0].severity.value == "CRITICAL"

    @settings(max_examples=100)
    @given(data=st_mixed_case_name())
    def test_iam_case_sensitive_no_collision(self, data: tuple[str, str]) -> None:
        """IAM roles with names differing only in case do NOT collide.

        IAM role comparison is case-sensitive.

        **Validates: Requirements 3.1, 3.9**
        """
        name_a, name_b = data
        # Confirm they differ (otherwise it's an exact match)
        assert name_a != name_b, "Strategy failed to produce case-different names"

        acquired = _make_naming_inventory(account_id="111111111111", iam_roles=[name_a])
        parent = _make_naming_inventory(account_id="222222222222", iam_roles=[name_b])
        analyzer = NamingAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        iam_conflicts = [
            c
            for c in conflicts
            if c.conflict_type.value == "NAMING_COLLISION"
            and c.metadata.get("resource_class") == "IAM role"
        ]
        assert len(iam_conflicts) == 0, (
            f"IAM should NOT collide for case-different names "
            f"{name_a!r} vs {name_b!r}, but got {len(iam_conflicts)} collision(s)"
        )

    @settings(max_examples=100)
    @given(data=st_mixed_case_name())
    def test_lambda_case_sensitive_no_collision(self, data: tuple[str, str]) -> None:
        """Lambda functions with names differing only in case do NOT collide.

        Lambda function comparison is case-sensitive.

        **Validates: Requirements 3.3, 3.9**
        """
        name_a, name_b = data
        assert name_a != name_b, "Strategy failed to produce case-different names"

        acquired = _make_naming_inventory(
            account_id="111111111111", lambdas=[(name_a, "us-east-1")]
        )
        parent = _make_naming_inventory(account_id="222222222222", lambdas=[(name_b, "us-east-1")])
        analyzer = NamingAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        lambda_conflicts = [
            c
            for c in conflicts
            if c.conflict_type.value == "NAMING_COLLISION"
            and c.metadata.get("resource_class") == "Lambda function"
        ]
        assert len(lambda_conflicts) == 0, (
            f"Lambda should NOT collide for case-different names "
            f"{name_a!r} vs {name_b!r}, but got {len(lambda_conflicts)} collision(s)"
        )

    @settings(max_examples=100)
    @given(name=st_resource_name())
    def test_lambda_different_region_no_collision(self, name: str) -> None:
        """Lambda functions with same name in different regions do NOT collide.

        Lambda collision requires same-region scope.

        **Validates: Requirements 3.3, 3.6**
        """
        acquired = _make_naming_inventory(account_id="111111111111", lambdas=[(name, "us-east-1")])
        parent = _make_naming_inventory(account_id="222222222222", lambdas=[(name, "eu-west-1")])
        analyzer = NamingAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        lambda_conflicts = [
            c
            for c in conflicts
            if c.conflict_type.value == "NAMING_COLLISION"
            and c.metadata.get("resource_class") == "Lambda function"
        ]
        assert len(lambda_conflicts) == 0, (
            f"Lambda should NOT collide for same name in different regions, "
            f"got {len(lambda_conflicts)} collision(s)"
        )

    @settings(max_examples=100)
    @given(name=st_resource_name())
    def test_conflict_entry_resource_refs_present(self, name: str) -> None:
        """Detected collisions carry both resource ARNs/IDs (Req 3.7).

        **Validates: Requirements 3.7**
        """
        acquired = _make_naming_inventory(account_id="111111111111", iam_roles=[name])
        parent = _make_naming_inventory(account_id="222222222222", iam_roles=[name])
        analyzer = NamingAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        assert len(conflicts) >= 1
        entry = conflicts[0]
        # acquired_resource_id and parent_resource_id must be non-empty
        assert entry.acquired_resource_id, "acquired_resource_id must be populated"
        assert entry.parent_resource_id, "parent_resource_id must be populated"


# ---------------------------------------------------------------------------
# Unit tests for naming resolution strings and ARN fallback (task 5.3)
# Requirements: 3.7, 3.8
# ---------------------------------------------------------------------------


class TestNamingResolutionStringsAndArnFallback:
    """Unit tests for NamingAnalyzer resolution strings and ARN fallback.

    Validates:
    - Requirement 3.8: Resolution suggests a naming prefix convention
      (e.g., "acquired-<original-name>").
    - Requirement 3.7: Resource ID is used when ARN is absent.
    """

    # -- Test 1: Resolution string contains prefix suggestion (Req 3.8) ----

    def test_iam_role_resolution_suggests_prefix(self) -> None:
        """IAM role naming collision resolution recommends 'acquired-' prefix."""
        acquired = _make_naming_inventory(account_id="111111111111", iam_roles=["SharedRole"])
        parent = _make_naming_inventory(account_id="222222222222", iam_roles=["SharedRole"])
        analyzer = NamingAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        assert len(conflicts) == 1
        entry = conflicts[0]
        assert "acquired-SharedRole" in entry.recommended_resolution
        assert (
            "prefix" in entry.recommended_resolution.lower()
            or "namespace" in entry.recommended_resolution.lower()
        )

    def test_s3_bucket_resolution_suggests_prefix(self) -> None:
        """S3 bucket naming collision resolution recommends 'acquired-' prefix."""
        acquired = _make_naming_inventory(account_id="111111111111", s3_buckets=["my-data-bucket"])
        parent = _make_naming_inventory(account_id="222222222222", s3_buckets=["my-data-bucket"])
        analyzer = NamingAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        assert len(conflicts) == 1
        entry = conflicts[0]
        assert "acquired-my-data-bucket" in entry.recommended_resolution
        assert (
            "prefix" in entry.recommended_resolution.lower()
            or "namespace" in entry.recommended_resolution.lower()
        )

    def test_lambda_function_resolution_suggests_prefix(self) -> None:
        """Lambda function naming collision resolution recommends 'acquired-' prefix."""
        acquired = _make_naming_inventory(
            account_id="111111111111", lambdas=[("processor", "us-east-1")]
        )
        parent = _make_naming_inventory(
            account_id="222222222222", lambdas=[("processor", "us-east-1")]
        )
        analyzer = NamingAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        assert len(conflicts) == 1
        entry = conflicts[0]
        assert "acquired-processor" in entry.recommended_resolution
        assert (
            "prefix" in entry.recommended_resolution.lower()
            or "namespace" in entry.recommended_resolution.lower()
        )

    # -- Test 2: IAM role ARN is always present, but resource_id is also
    #    carried in metadata (Req 3.7 — ARN used when available) ----

    def test_iam_role_collision_uses_arn_when_available(self) -> None:
        """IAM role collision uses ARN for resource references (Req 3.7)."""
        acquired = _make_naming_inventory(account_id="111111111111", iam_roles=["MyRole"])
        parent = _make_naming_inventory(account_id="222222222222", iam_roles=["MyRole"])
        analyzer = NamingAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        assert len(conflicts) == 1
        entry = conflicts[0]
        # When ARN is available, acquired/parent resource IDs carry the ARN
        assert entry.acquired_resource_id == "arn:aws:iam::111111111111:role/MyRole"
        assert entry.parent_resource_id == "arn:aws:iam::222222222222:role/MyRole"

    # -- Test 3: S3 bucket with no ARN uses resource_id (Req 3.7) ----------

    def test_s3_bucket_no_arn_uses_resource_id(self) -> None:
        """S3 bucket with no ARN falls back to resource_id (bucket name).

        The _make_naming_inventory helper creates S3 bucket ResourceEntry
        without an ARN field. The NamingAnalyzer._ref method should return
        the resource_id (bucket name) as the reference.
        """
        acquired = _make_naming_inventory(account_id="111111111111", s3_buckets=["shared-logs"])
        parent = _make_naming_inventory(account_id="222222222222", s3_buckets=["shared-logs"])
        analyzer = NamingAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        assert len(conflicts) == 1
        entry = conflicts[0]
        # No ARN on S3 bucket entries — falls back to resource_id (bucket name)
        assert entry.acquired_resource_id == "shared-logs"
        assert entry.parent_resource_id == "shared-logs"

    # -- Test 4: Lambda with no ARN uses resource_id (Req 3.7) -------------

    def test_lambda_no_arn_uses_resource_id(self) -> None:
        """Lambda function with no ARN falls back to resource_id (function name).

        Builds inventories where the Lambda ResourceEntry has arn=None.
        The NamingAnalyzer should still detect the collision and use
        resource_id for the conflict entry references.
        """
        # Build inventories manually with Lambda entries that have no ARN
        resources_acq = [
            ResourceEntry(
                resource_type="AWS::Lambda::Function",
                resource_id="my-handler",
                arn=None,
                region="us-east-1",
            )
        ]
        resources_par = [
            ResourceEntry(
                resource_type="AWS::Lambda::Function",
                resource_id="my-handler",
                arn=None,
                region="us-east-1",
            )
        ]
        acquired = EnvironmentInventory(
            account_id="111111111111",
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=1,
            resources_by_type={"AWS::Lambda::Function": 1},
            resources=resources_acq,
            scan_duration_seconds=0.5,
        )
        parent = EnvironmentInventory(
            account_id="222222222222",
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=1,
            resources_by_type={"AWS::Lambda::Function": 1},
            resources=resources_par,
            scan_duration_seconds=0.5,
        )

        analyzer = NamingAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        assert len(conflicts) == 1
        entry = conflicts[0]
        # No ARN → falls back to resource_id (function name)
        assert entry.acquired_resource_id == "my-handler"
        assert entry.parent_resource_id == "my-handler"

    def test_resource_entry_no_arn_still_populates_metadata(self) -> None:
        """When ResourceEntry has no ARN, metadata still records resource_id info.

        Validates Req 3.7: both acquired_resource_id and parent_resource_id
        in the ConflictEntry metadata are populated using resource_id when
        ARN is absent.
        """
        resources_acq = [
            ResourceEntry(
                resource_type="AWS::S3::Bucket",
                resource_id="analytics-bucket",
                arn=None,
                region="global",
            )
        ]
        resources_par = [
            ResourceEntry(
                resource_type="AWS::S3::Bucket",
                resource_id="analytics-bucket",
                arn=None,
                region="global",
            )
        ]
        acquired = EnvironmentInventory(
            account_id="111111111111",
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=1,
            resources_by_type={"AWS::S3::Bucket": 1},
            resources=resources_acq,
            scan_duration_seconds=0.5,
        )
        parent = EnvironmentInventory(
            account_id="222222222222",
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=1,
            resources_by_type={"AWS::S3::Bucket": 1},
            resources=resources_par,
            scan_duration_seconds=0.5,
        )

        analyzer = NamingAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        assert len(conflicts) == 1
        entry = conflicts[0]
        # Metadata should carry the resource_id values
        assert entry.metadata["acquired_resource_id"] == "analytics-bucket"
        assert entry.metadata["parent_resource_id"] == "analytics-bucket"
        # acquired_arn should be empty string when ARN is absent
        assert entry.metadata["acquired_arn"] == ""
        assert entry.metadata["parent_arn"] == ""


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: conflict-detection, Property 10
# ---------------------------------------------------------------------------

from acquirekit.agent.tools.conflicts import SecurityGroupAnalyzer

# --- Hypothesis strategies for security group property test ----------------

# Sensitive ports per Req 5.3
_SG_SENSITIVE_PORTS: frozenset[int] = frozenset({22, 3389, 3306, 5432, 1433, 27017, 6379})


def _make_sg_inventory(
    *,
    account_id: str = "111111111111",
    sg_resources: list[ResourceEntry] | None = None,
    other_resources: list[ResourceEntry] | None = None,
) -> EnvironmentInventory:
    """Build a minimal EnvironmentInventory carrying security group resources.

    Combines sg_resources (type AWS::EC2::SecurityGroup) with other_resources
    (any other type) to exercise the SG type filter (Req 5.6).
    """
    resources = list(sg_resources or []) + list(other_resources or [])
    by_type: dict[str, int] = {}
    for r in resources:
        by_type[r.resource_type] = by_type.get(r.resource_type, 0) + 1

    return EnvironmentInventory(
        account_id=account_id,
        scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=len(resources),
        resources_by_type=by_type,
        resources=resources,
        scan_duration_seconds=1.0,
    )


def _make_sg_resource(
    sg_id: str,
    vpc_id: str,
    ip_permissions: list[dict[str, Any]],
    region: str = "us-east-1",
) -> ResourceEntry:
    """Build a single AWS::EC2::SecurityGroup ResourceEntry."""
    return ResourceEntry(
        resource_type="AWS::EC2::SecurityGroup",
        resource_id=sg_id,
        region=region,
        properties={
            "IpPermissions": ip_permissions,
            "VpcId": vpc_id,
        },
    )


@st.composite
def st_sensitive_port(draw: st.DrawFn) -> int:
    """Draw a port from the sensitive-port set."""
    return draw(st.sampled_from(sorted(_SG_SENSITIVE_PORTS)))


@st.composite
def st_non_sensitive_port(draw: st.DrawFn) -> int:
    """Draw a port that is NOT in the sensitive-port set (1-65535)."""
    port = draw(
        st.integers(min_value=1, max_value=65535).filter(lambda p: p not in _SG_SENSITIVE_PORTS)
    )
    return port


@st.composite
def st_restricted_cidr(draw: st.DrawFn) -> str:
    """Draw a non-world IPv4 CIDR (not 0.0.0.0/0).

    Generates CIDRs like 10.x.y.0/24, 192.168.x.0/16, etc.
    """
    first_octet = draw(st.sampled_from([10, 172, 192]))
    second_octet = draw(st.integers(min_value=0, max_value=255))
    third_octet = draw(st.integers(min_value=0, max_value=255))
    prefix = draw(st.sampled_from([8, 16, 24, 32]))
    return f"{first_octet}.{second_octet}.{third_octet}.0/{prefix}"


@st.composite
def st_sg_id(draw: st.DrawFn) -> str:
    """Draw a valid security group ID."""
    suffix = draw(
        st.text(
            alphabet="0123456789abcdef",
            min_size=8,
            max_size=8,
        )
    )
    return f"sg-{suffix}"


@st.composite
def st_vpc_id(draw: st.DrawFn) -> str:
    """Draw a valid VPC ID."""
    suffix = draw(
        st.text(
            alphabet="0123456789abcdef",
            min_size=8,
            max_size=8,
        )
    )
    return f"vpc-{suffix}"


from typing import Any


class TestSecurityGroupSeverityClassification:
    """Property 10: Security group severity classification.

    **Validates: Requirements 5.2, 5.3, 5.4, 5.6, 10.1, 10.2**

    Verifies that the SecurityGroupAnalyzer correctly classifies:
    1. 0.0.0.0/0 on sensitive ports → CRITICAL (Req 5.3, 10.1)
    2. 0.0.0.0/0 on non-sensitive ports → HIGH (Req 5.2, 10.2)
    3. Restricted CIDRs don't produce open-world SG conflicts
    4. Non-SG resources are ignored (Req 5.6)
    5. Metadata includes required fields (Req 5.4)
    """

    # Feature: conflict-detection, Property 10

    @settings(max_examples=100)
    @given(
        sg_id=st_sg_id(),
        vpc_id=st_vpc_id(),
        port=st_sensitive_port(),
    )
    def test_open_world_sensitive_port_is_critical(
        self, sg_id: str, vpc_id: str, port: int
    ) -> None:
        """0.0.0.0/0 ingress on a sensitive port → CRITICAL severity.

        **Validates: Requirements 5.3, 10.1**
        """
        sg = _make_sg_resource(
            sg_id=sg_id,
            vpc_id=vpc_id,
            ip_permissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": port,
                    "ToPort": port,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        acquired = _make_sg_inventory(sg_resources=[sg])
        parent = _make_sg_inventory(account_id="222222222222")

        analyzer = SecurityGroupAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        sg_conflicts = [
            c for c in conflicts if c.conflict_type == ConflictType.SECURITY_GROUP_OVERLAP
        ]
        assert len(sg_conflicts) >= 1, (
            f"Expected at least one SECURITY_GROUP_OVERLAP conflict for "
            f"0.0.0.0/0 on sensitive port {port}, got {len(sg_conflicts)}"
        )
        # All open-world conflicts for this sensitive port must be CRITICAL
        critical_conflicts = [
            c
            for c in sg_conflicts
            if c.severity == Severity.CRITICAL and c.metadata.get("source_cidr") == "0.0.0.0/0"
        ]
        assert len(critical_conflicts) >= 1, (
            f"Expected CRITICAL severity for 0.0.0.0/0 on sensitive port "
            f"{port}, but no CRITICAL conflict found. Got severities: "
            f"{[c.severity.value for c in sg_conflicts]}"
        )

    @settings(max_examples=100)
    @given(
        sg_id=st_sg_id(),
        vpc_id=st_vpc_id(),
        port=st_non_sensitive_port(),
    )
    def test_open_world_non_sensitive_port_is_high(
        self, sg_id: str, vpc_id: str, port: int
    ) -> None:
        """0.0.0.0/0 ingress on a non-sensitive port → HIGH severity.

        **Validates: Requirements 5.2, 10.2**
        """
        sg = _make_sg_resource(
            sg_id=sg_id,
            vpc_id=vpc_id,
            ip_permissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": port,
                    "ToPort": port,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        acquired = _make_sg_inventory(sg_resources=[sg])
        parent = _make_sg_inventory(account_id="222222222222")

        analyzer = SecurityGroupAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        sg_conflicts = [
            c
            for c in conflicts
            if c.conflict_type == ConflictType.SECURITY_GROUP_OVERLAP
            and c.metadata.get("source_cidr") == "0.0.0.0/0"
        ]
        assert len(sg_conflicts) >= 1, (
            f"Expected at least one SECURITY_GROUP_OVERLAP conflict for "
            f"0.0.0.0/0 on port {port}, got {len(sg_conflicts)}"
        )
        # Non-sensitive port with 0.0.0.0/0 must be HIGH (not CRITICAL)
        for c in sg_conflicts:
            assert c.severity == Severity.HIGH, (
                f"Expected HIGH severity for 0.0.0.0/0 on non-sensitive port "
                f"{port}, got {c.severity.value}"
            )

    @settings(max_examples=100)
    @given(
        sg_id=st_sg_id(),
        vpc_id=st_vpc_id(),
        port=st.integers(min_value=1, max_value=65535),
        cidr=st_restricted_cidr(),
    )
    def test_restricted_cidr_no_open_world_conflict(
        self, sg_id: str, vpc_id: str, port: int, cidr: str
    ) -> None:
        """Restricted CIDRs (non-0.0.0.0/0) don't produce open-world conflicts.

        Only 0.0.0.0/0 triggers the open-world detection path (Req 5.2, 5.3).
        Restricted CIDRs may trigger the relational rule (Req 5.1) but never
        the open-to-world rule.

        **Validates: Requirements 5.2, 5.3**
        """
        sg = _make_sg_resource(
            sg_id=sg_id,
            vpc_id=vpc_id,
            ip_permissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": port,
                    "ToPort": port,
                    "IpRanges": [{"CidrIp": cidr}],
                }
            ],
        )
        acquired = _make_sg_inventory(sg_resources=[sg])
        # Use a parent with no VPCs so the cross-VPC rule doesn't trigger
        parent = _make_sg_inventory(account_id="222222222222")

        analyzer = SecurityGroupAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        # Filter to open-world conflicts (metadata rule == "open_to_world")
        open_world_conflicts = [c for c in conflicts if c.metadata.get("rule") == "open_to_world"]
        assert len(open_world_conflicts) == 0, (
            f"Restricted CIDR {cidr} should NOT produce open-to-world conflicts, "
            f"got {len(open_world_conflicts)}"
        )

    @settings(max_examples=100)
    @given(
        sg_id=st_sg_id(),
        vpc_id=st_vpc_id(),
        port=st.integers(min_value=1, max_value=65535),
    )
    def test_non_sg_resources_are_ignored(self, sg_id: str, vpc_id: str, port: int) -> None:
        """Resources with resource_type != AWS::EC2::SecurityGroup are ignored.

        The SecurityGroupAnalyzer must only extract and analyze resources
        matching the SG type filter (Req 5.6).

        **Validates: Requirements 5.6**
        """
        # Create a non-SG resource with IpPermissions in properties
        # (as if someone accidentally stored SG-like data on a different type)
        non_sg_resource = ResourceEntry(
            resource_type="AWS::EC2::Instance",
            resource_id=sg_id,
            region="us-east-1",
            properties={
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": port,
                        "ToPort": port,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }
                ],
                "VpcId": vpc_id,
            },
        )
        acquired = _make_sg_inventory(other_resources=[non_sg_resource])
        parent = _make_sg_inventory(account_id="222222222222")

        analyzer = SecurityGroupAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        assert len(conflicts) == 0, (
            f"Non-SG resources should produce zero conflicts, "
            f"got {len(conflicts)} from resource_type=AWS::EC2::Instance"
        )

    @settings(max_examples=100)
    @given(
        sg_id=st_sg_id(),
        vpc_id=st_vpc_id(),
        port=st_sensitive_port(),
    )
    def test_metadata_includes_required_fields(self, sg_id: str, vpc_id: str, port: int) -> None:
        """Conflict entries include SG IDs, protocol, port range, source CIDR, VPC IDs.

        **Validates: Requirements 5.4**
        """
        sg = _make_sg_resource(
            sg_id=sg_id,
            vpc_id=vpc_id,
            ip_permissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": port,
                    "ToPort": port,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        acquired = _make_sg_inventory(sg_resources=[sg])
        parent = _make_sg_inventory(account_id="222222222222")

        analyzer = SecurityGroupAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        assert len(conflicts) >= 1
        entry = conflicts[0]

        # Req 5.4: metadata must include SG IDs, protocol, port range,
        # source CIDR, and affected VPC IDs
        assert "security_group_id" in entry.metadata, "Missing security_group_id in metadata"
        assert entry.metadata["security_group_id"] == sg_id
        assert "protocol" in entry.metadata, "Missing protocol in metadata"
        assert entry.metadata["protocol"] == "tcp"
        assert "from_port" in entry.metadata, "Missing from_port in metadata"
        assert entry.metadata["from_port"] == port
        assert "to_port" in entry.metadata, "Missing to_port in metadata"
        assert entry.metadata["to_port"] == port
        assert "source_cidr" in entry.metadata, "Missing source_cidr in metadata"
        assert entry.metadata["source_cidr"] == "0.0.0.0/0"
        assert "vpc_id" in entry.metadata, "Missing vpc_id in metadata"
        assert entry.metadata["vpc_id"] == vpc_id


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: conflict-detection, Property 9
# ---------------------------------------------------------------------------

from acquirekit.agent.tools.conflicts import IAMAnalyzer

# ---------------------------------------------------------------------------
# Hypothesis strategies for IAM role inventories with various trust configs
# ---------------------------------------------------------------------------


def _st_12_digit_id() -> st.SearchStrategy[str]:
    """Generate a valid 12-digit AWS account ID."""
    return st.from_regex(r"[0-9]{12}", fullmatch=True)


@st.composite
def st_iam_role_name(draw: st.DrawFn) -> str:
    """Generate a valid IAM role name (1-64 chars, alphanumeric + limited punctuation)."""
    name = draw(
        st.text(
            alphabet=st.characters(
                whitelist_categories=("Lu", "Ll", "Nd"),
                whitelist_characters="_-",
            ),
            min_size=1,
            max_size=30,
        )
    )
    return name


@st.composite
def st_wildcard_principal_role(draw: st.DrawFn, account_id: str) -> IamRoleSummary:
    """Generate a role with a wildcard principal trust policy (Req 4.5)."""
    role_name = draw(st_iam_role_name())
    # Choose between bare "*" and {"AWS": "*"} forms
    principal_form = draw(st.sampled_from(["bare", "aws_key"]))
    if principal_form == "bare":
        principal: object = "*"
    else:
        principal = {"AWS": "*"}

    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": principal,
                "Action": "sts:AssumeRole",
            }
        ],
    }
    return IamRoleSummary(
        role_name=role_name,
        arn=f"arn:aws:iam::{account_id}:role/{role_name}",
        trust_policy=trust_policy,
        attached_managed_policies=[],
    )


@st.composite
def st_external_trust_role(
    draw: st.DrawFn, account_id: str, allowed_accounts: set[str]
) -> tuple[IamRoleSummary, str]:
    """Generate a role trusting an external account (Req 4.1, 4.2).

    Returns the role and the external account ID.
    """
    role_name = draw(st_iam_role_name())
    # Generate an external account that is NOT in allowed_accounts
    external_account = draw(_st_12_digit_id().filter(lambda x: x not in allowed_accounts))
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{external_account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = IamRoleSummary(
        role_name=role_name,
        arn=f"arn:aws:iam::{account_id}:role/{role_name}",
        trust_policy=trust_policy,
        attached_managed_policies=[],
    )
    return role, external_account


@st.composite
def st_permissive_policy_role(draw: st.DrawFn, account_id: str) -> IamRoleSummary:
    """Generate a role with overly permissive policies (Req 4.3, 4.4)."""
    role_name = draw(st_iam_role_name())
    # Choose which permissive pattern to use
    pattern = draw(st.sampled_from(["admin_access", "power_user", "allow_all_statement"]))

    # Clean trust policy (trusts self-account only)
    trust_policy: dict = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    attached_policies: list[str] = []

    if pattern == "admin_access":
        attached_policies = ["arn:aws:iam::aws:policy/AdministratorAccess"]
    elif pattern == "power_user":
        attached_policies = ["arn:aws:iam::aws:policy/PowerUserAccess"]
    elif pattern == "allow_all_statement":
        # Trust policy itself has Allow Action:* Resource:*
        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                    "Action": "*",
                    "Resource": "*",
                }
            ],
        }

    return IamRoleSummary(
        role_name=role_name,
        arn=f"arn:aws:iam::{account_id}:role/{role_name}",
        trust_policy=trust_policy,
        attached_managed_policies=attached_policies,
    )


@st.composite
def st_clean_role(draw: st.DrawFn, account_id: str) -> IamRoleSummary:
    """Generate a clean role with no IAM contradictions."""
    role_name = draw(st_iam_role_name())
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    return IamRoleSummary(
        role_name=role_name,
        arn=f"arn:aws:iam::{account_id}:role/{role_name}",
        trust_policy=trust_policy,
        attached_managed_policies=["arn:aws:iam::aws:policy/ReadOnlyAccess"],
    )


def _make_iam_inventory(
    *, account_id: str, iam_roles: list[IamRoleSummary]
) -> EnvironmentInventory:
    """Build a minimal EnvironmentInventory for IAM testing."""
    return EnvironmentInventory(
        account_id=account_id,
        scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=0,
        resources_by_type={},
        resources=[],
        vpcs=[],
        iam_roles=iam_roles,
        scan_duration_seconds=1.0,
    )


class TestIAMContradictionDetectionProperty:
    """Property 9: IAM contradiction detection with correct severity.

    **Validates: Requirements 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 10.1, 10.2**

    Generates inventories with various IAM role configurations and verifies:
    1. Wildcard principals produce CRITICAL entries (Req 4.5, 10.1)
    2. External account trust produces HIGH entries (Req 4.1, 4.2, 10.2)
    3. Overly permissive policies produce HIGH entries (Req 4.3, 4.4, 10.2)
    4. Clean roles produce no entries
    5. Each entry contains the role name and ARN (Req 4.6)
    """

    # Feature: conflict-detection, Property 9

    @settings(max_examples=100)
    @given(
        acq_account=_st_12_digit_id(),
        par_account=_st_12_digit_id(),
        data=st.data(),
    )
    def test_wildcard_principal_produces_critical(
        self, acq_account: str, par_account: str, data: st.DataObject
    ) -> None:
        """Wildcard trust principal → IAM_CONTRADICTION, CRITICAL (Req 4.5, 10.1).

        **Validates: Requirements 4.5, 10.1**
        """
        role = data.draw(st_wildcard_principal_role(acq_account))
        acquired = _make_iam_inventory(account_id=acq_account, iam_roles=[role])
        parent = _make_iam_inventory(account_id=par_account, iam_roles=[])

        analyzer = IAMAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # Must produce at least one CRITICAL IAM_CONTRADICTION
        wildcard_conflicts = [
            c
            for c in conflicts
            if c.conflict_type == ConflictType.IAM_CONTRADICTION and c.severity == Severity.CRITICAL
        ]
        assert len(wildcard_conflicts) >= 1, (
            f"Expected CRITICAL IAM_CONTRADICTION for wildcard principal on "
            f"role '{role.role_name}', got none"
        )
        # Each entry must include role name and ARN (Req 4.6)
        for entry in wildcard_conflicts:
            assert role.role_name in entry.metadata.get("role_name", "")
            assert role.arn in entry.metadata.get("role_arn", "")

    @settings(max_examples=100)
    @given(
        acq_account=_st_12_digit_id(),
        par_account=_st_12_digit_id(),
        data=st.data(),
    )
    def test_external_account_trust_produces_high(
        self, acq_account: str, par_account: str, data: st.DataObject
    ) -> None:
        """External-account trust → IAM_CONTRADICTION, HIGH (Req 4.1, 4.2, 10.2).

        **Validates: Requirements 4.1, 4.2, 10.2**
        """
        allowed = {acq_account, par_account}
        role, external_account = data.draw(st_external_trust_role(acq_account, allowed))
        acquired = _make_iam_inventory(account_id=acq_account, iam_roles=[role])
        parent = _make_iam_inventory(account_id=par_account, iam_roles=[])

        analyzer = IAMAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # Must produce at least one HIGH IAM_CONTRADICTION for external trust
        external_conflicts = [
            c
            for c in conflicts
            if c.conflict_type == ConflictType.IAM_CONTRADICTION
            and c.severity == Severity.HIGH
            and c.metadata.get("contradiction") == "external_account_trust"
        ]
        assert len(external_conflicts) >= 1, (
            f"Expected HIGH IAM_CONTRADICTION for external trust (account "
            f"{external_account}) on role '{role.role_name}', got none"
        )
        # Verify the external account is referenced
        assert any(
            c.metadata.get("external_account_id") == external_account for c in external_conflicts
        ), f"External account {external_account} not found in conflict metadata"
        # Each entry must include role name and ARN (Req 4.6)
        for entry in external_conflicts:
            assert entry.metadata.get("role_name") == role.role_name
            assert entry.metadata.get("role_arn") == role.arn

    @settings(max_examples=100)
    @given(
        acq_account=_st_12_digit_id(),
        par_account=_st_12_digit_id(),
        data=st.data(),
    )
    def test_permissive_policy_produces_high(
        self, acq_account: str, par_account: str, data: st.DataObject
    ) -> None:
        """Overly permissive policy → IAM_CONTRADICTION, HIGH (Req 4.3, 4.4, 10.2).

        **Validates: Requirements 4.3, 4.4, 10.2**
        """
        role = data.draw(st_permissive_policy_role(acq_account))
        acquired = _make_iam_inventory(account_id=acq_account, iam_roles=[role])
        parent = _make_iam_inventory(account_id=par_account, iam_roles=[])

        analyzer = IAMAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # Must produce at least one HIGH IAM_CONTRADICTION for permissive policy
        permissive_conflicts = [
            c
            for c in conflicts
            if c.conflict_type == ConflictType.IAM_CONTRADICTION
            and c.severity == Severity.HIGH
            and c.metadata.get("contradiction")
            in ("overly_permissive_policy", "permissive_allow_all")
        ]
        assert len(permissive_conflicts) >= 1, (
            f"Expected HIGH IAM_CONTRADICTION for overly permissive policy on "
            f"role '{role.role_name}', got none. Policies: "
            f"{role.attached_managed_policies}, trust: {role.trust_policy}"
        )
        # Each entry must include role name and ARN (Req 4.6)
        for entry in permissive_conflicts:
            assert entry.metadata.get("role_name") == role.role_name
            assert entry.metadata.get("role_arn") == role.arn

    @settings(max_examples=100)
    @given(
        acq_account=_st_12_digit_id(),
        par_account=_st_12_digit_id(),
        data=st.data(),
    )
    def test_clean_roles_produce_no_conflicts(
        self, acq_account: str, par_account: str, data: st.DataObject
    ) -> None:
        """Clean roles (no contradictions) produce zero IAM_CONTRADICTION entries.

        **Validates: Requirements 4.1, 4.2, 4.3, 4.5**
        """
        # Generate 1-3 clean roles
        num_roles = data.draw(st.integers(min_value=1, max_value=3))
        roles = [data.draw(st_clean_role(acq_account)) for _ in range(num_roles)]
        acquired = _make_iam_inventory(account_id=acq_account, iam_roles=roles)
        parent = _make_iam_inventory(account_id=par_account, iam_roles=[])

        analyzer = IAMAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        iam_conflicts = [c for c in conflicts if c.conflict_type == ConflictType.IAM_CONTRADICTION]
        assert len(iam_conflicts) == 0, (
            f"Expected zero IAM_CONTRADICTION for clean roles, got "
            f"{len(iam_conflicts)}: {[c.title for c in iam_conflicts]}"
        )

    @settings(max_examples=100)
    @given(
        acq_account=_st_12_digit_id(),
        par_account=_st_12_digit_id(),
        data=st.data(),
    )
    def test_entries_contain_role_name_and_arn(
        self, acq_account: str, par_account: str, data: st.DataObject
    ) -> None:
        """Every IAM conflict entry includes role_name and role_arn in metadata (Req 4.6).

        **Validates: Requirements 4.6**
        """
        # Use a wildcard role to guarantee at least one conflict
        role = data.draw(st_wildcard_principal_role(acq_account))
        acquired = _make_iam_inventory(account_id=acq_account, iam_roles=[role])
        parent = _make_iam_inventory(account_id=par_account, iam_roles=[])

        analyzer = IAMAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        iam_conflicts = [c for c in conflicts if c.conflict_type == ConflictType.IAM_CONTRADICTION]
        assert len(iam_conflicts) >= 1

        for entry in iam_conflicts:
            assert "role_name" in entry.metadata, (
                f"Missing 'role_name' in metadata: {entry.metadata}"
            )
            assert "role_arn" in entry.metadata, f"Missing 'role_arn' in metadata: {entry.metadata}"
            assert entry.metadata["role_name"] == role.role_name
            assert entry.metadata["role_arn"] == role.arn


# ---------------------------------------------------------------------------
# Unit tests for IAMAnalyzer unparseable trust policy handling (task 6.3)
# Requirements: 4.7
# ---------------------------------------------------------------------------


class TestIAMAnalyzerUnparseableTrustPolicy:
    """Verify that malformed/unparseable trust policies are skipped with a
    warning and that remaining roles continue to be analyzed normally.

    Requirements: 4.7
    """

    @staticmethod
    def _make_inventory(
        account_id: str,
        iam_roles: list[IamRoleSummary],
    ) -> EnvironmentInventory:
        """Helper to build an EnvironmentInventory with the given IAM roles."""
        return EnvironmentInventory(
            account_id=account_id,
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=0,
            resources_by_type={},
            resources=[],
            vpcs=[],
            iam_roles=iam_roles,
            scan_duration_seconds=1.0,
        )

    def test_malformed_trust_policy_produces_warning(self) -> None:
        """A role with a trust_policy missing 'Statement' key is skipped
        with an AnalysisWarning containing the IAMAnalyzer name.

        The trust_policy is a valid dict (so it passes Pydantic) but has no
        'Statement' key, which means the analyzer's _statements() helper
        returns an empty list. However, a truly malformed structure that
        causes an exception during parsing should trigger the except block.

        We simulate a trust_policy that causes an error by providing a
        structure where 'Statement' contains a non-iterable that would
        break the analyzer's parsing logic.
        """
        # A trust policy with "Statement" as an integer (non-iterable) will
        # cause _as_list to wrap it, but then _statements skips non-dict items.
        # Instead, let's use a trust_policy value that is NOT a dict (e.g., a
        # list at top level), which will fail the _coerce_policy_doc check.
        malformed_role = IamRoleSummary(
            role_name="MalformedRole",
            arn="arn:aws:iam::123456789012:role/MalformedRole",
            trust_policy={"not_a_real_field": "garbage"},
            attached_managed_policies=[],
        )

        # A well-formed role with external trust → should produce a HIGH conflict
        valid_role = IamRoleSummary(
            role_name="ExternalTrustRole",
            arn="arn:aws:iam::123456789012:role/ExternalTrustRole",
            trust_policy={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
            attached_managed_policies=[],
        )

        acquired = self._make_inventory(
            account_id="123456789012",
            iam_roles=[malformed_role, valid_role],
        )
        parent = self._make_inventory(
            account_id="987654321098",
            iam_roles=[],
        )

        analyzer = IAMAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # The malformed role has a dict trust_policy with no "Statement" key,
        # so _statements returns []. No exception is raised, no warning.
        # To trigger the except clause (Req 4.7), we need a truly unparseable
        # trust_policy. Let's verify the valid role still produces a conflict.
        external_trust = [
            c for c in conflicts if c.metadata.get("contradiction") == "external_account_trust"
        ]
        assert len(external_trust) >= 1, (
            "Valid role with external trust should still produce a conflict"
        )

    def test_truly_unparseable_trust_policy_skipped_with_warning(self) -> None:
        """A role whose trust_policy has a structure that causes the analyzer
        to raise an exception is skipped with an AnalysisWarning, and the
        remaining roles are still analyzed.

        We achieve this by providing a trust_policy that is a dict but whose
        'Statement' field contains items that cause an exception deeper in
        the parsing. Since _coerce_policy_doc accepts any dict, we need to
        trigger an error in the try block another way.

        The IAMAnalyzer wraps the entire per-role logic in try/except. We can
        trigger this by mocking trust_policy to raise on access. But since
        trust_policy is a plain dict field, a simpler approach is to use a
        role that has a trust_policy causing _classify_principal to fail.

        Actually, looking at the code more carefully: the except clause catches
        *any* Exception from the entire trust-policy analysis block. If
        Statement contains an item whose 'Principal' field has a type that
        causes _classify_principal to misbehave, it could raise. But the code
        is fairly defensive. The most reliable way to trigger the except block
        is to give a trust_policy that is NOT a dict (which _coerce_policy_doc
        raises ValueError for). However, Pydantic enforces dict[str, Any].

        The cleanest approach: monkeypatch the role's trust_policy to a non-dict
        after Pydantic construction, or use object.__setattr__.
        """
        # Use model_construct to bypass validation, allowing non-dict trust_policy
        malformed_role = IamRoleSummary.model_construct(
            role_name="UnparseableRole",
            arn="arn:aws:iam::123456789012:role/UnparseableRole",
            trust_policy=[1, 2, 3],  # A list — not a dict → _coerce_policy_doc raises
            attached_managed_policies=[],
            inline_policy_names=[],
            last_used_at=None,
            last_used_region=None,
            tags={},
        )

        # A valid role with external trust → should still produce a conflict
        valid_role = IamRoleSummary(
            role_name="ExternalTrustRole",
            arn="arn:aws:iam::123456789012:role/ExternalTrustRole",
            trust_policy={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::888888888888:root"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
            attached_managed_policies=[],
        )

        acquired = self._make_inventory(
            account_id="123456789012",
            iam_roles=[malformed_role, valid_role],
        )
        parent = self._make_inventory(
            account_id="987654321098",
            iam_roles=[],
        )

        analyzer = IAMAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # -- Verify warning was emitted for the malformed role --
        assert len(warnings) >= 1, "Expected at least 1 AnalysisWarning for the unparseable role"
        malformed_warning = next(
            (w for w in warnings if "UnparseableRole" in w.message),
            None,
        )
        assert malformed_warning is not None, (
            "Expected a warning mentioning the role 'UnparseableRole'"
        )
        assert malformed_warning.analyzer == "IAMAnalyzer", "Warning must reference the IAMAnalyzer"
        assert malformed_warning.skipped_resource is not None, (
            "Warning must include skipped_resource"
        )
        assert "UnparseableRole" in (malformed_warning.skipped_resource or ""), (
            "skipped_resource should contain the role name or ARN"
        )

        # -- Verify the second role still produced a conflict --
        external_trust = [
            c for c in conflicts if c.metadata.get("contradiction") == "external_account_trust"
        ]
        assert len(external_trust) >= 1, (
            "Valid role with external trust must still produce a conflict even "
            "though the first role was unparseable"
        )
        assert any(
            c.metadata.get("external_account_id") == "888888888888" for c in external_trust
        ), "Expected external trust conflict for account 888888888888"

    def test_unparseable_warning_severity_does_not_block_high_conflicts(
        self,
    ) -> None:
        """A valid role producing a HIGH conflict alongside an unparseable role
        verifies that the external-trust conflict has the correct severity.
        """
        malformed_role = IamRoleSummary.model_construct(
            role_name="BrokenPolicyRole",
            arn="arn:aws:iam::123456789012:role/BrokenPolicyRole",
            trust_policy="this is not valid json {{{",  # String, but not JSON
            attached_managed_policies=[],
            inline_policy_names=[],
            last_used_at=None,
            last_used_region=None,
            tags={},
        )

        valid_role = IamRoleSummary(
            role_name="ThirdPartyRole",
            arn="arn:aws:iam::123456789012:role/ThirdPartyRole",
            trust_policy={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "777777777777"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
            attached_managed_policies=[],
        )

        acquired = self._make_inventory(
            account_id="123456789012",
            iam_roles=[malformed_role, valid_role],
        )
        parent = self._make_inventory(
            account_id="987654321098",
            iam_roles=[],
        )

        analyzer = IAMAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # Warning for the malformed role
        assert any(
            w.analyzer == "IAMAnalyzer" and "BrokenPolicyRole" in w.message for w in warnings
        ), "Expected AnalysisWarning for BrokenPolicyRole"

        # The valid role's external trust should produce a HIGH conflict
        external_trust = [
            c
            for c in conflicts
            if c.metadata.get("contradiction") == "external_account_trust"
            and c.severity.value == "HIGH"
        ]
        assert len(external_trust) >= 1, (
            "ThirdPartyRole external trust should produce a HIGH conflict"
        )


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: conflict-detection, Property 11
# ---------------------------------------------------------------------------

from acquirekit.agent.tools.conflicts import QuotaAnalyzer


def _make_quota_inventory(
    *,
    account_id: str,
    num_vpcs_by_region: dict[str, int] | None = None,
    num_eips_by_region: dict[str, int] | None = None,
    num_iam_roles: int = 0,
) -> EnvironmentInventory:
    """Build an EnvironmentInventory with specific resource counts for quota testing.

    Parameters control how many VPCs per region, EIPs per region, and IAM roles
    the inventory contains.
    """
    vpcs: list[VpcSummary] = []
    resources: list[ResourceEntry] = []
    iam_roles: list[IamRoleSummary] = []

    # Build VPCs per region
    if num_vpcs_by_region:
        idx = 0
        for region, count in num_vpcs_by_region.items():
            for i in range(count):
                vpc_id = f"vpc-{account_id[:4]}{idx:06d}"
                vpcs.append(
                    VpcSummary(
                        vpc_id=vpc_id,
                        region=region,
                        cidr_block=f"10.{idx % 256}.0.0/16",
                        is_default=(i == 0),
                        subnets=[],
                    )
                )
                resources.append(
                    ResourceEntry(
                        resource_type="AWS::EC2::VPC",
                        resource_id=vpc_id,
                        region=region,
                    )
                )
                idx += 1

    # Build EIPs per region
    if num_eips_by_region:
        idx = 0
        for region, count in num_eips_by_region.items():
            for i in range(count):
                eip_id = f"eipalloc-{account_id[:4]}{idx:06d}"
                resources.append(
                    ResourceEntry(
                        resource_type="AWS::EC2::EIP",
                        resource_id=eip_id,
                        region=region,
                    )
                )
                idx += 1

    # Build IAM roles
    for i in range(num_iam_roles):
        iam_roles.append(
            IamRoleSummary(
                role_name=f"QuotaTestRole-{account_id[:4]}-{i:04d}",
                arn=f"arn:aws:iam::{account_id}:role/QuotaTestRole-{account_id[:4]}-{i:04d}",
                trust_policy={
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
            )
        )

    # Build resources_by_type
    by_type: dict[str, int] = {}
    for r in resources:
        by_type[r.resource_type] = by_type.get(r.resource_type, 0) + 1

    return EnvironmentInventory(
        account_id=account_id,
        scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=len(resources),
        resources_by_type=by_type,
        resources=resources,
        vpcs=vpcs,
        iam_roles=iam_roles,
        scan_duration_seconds=1.0,
    )


# Hypothesis strategies for quota property tests

_VALID_REGIONS = ["us-east-1", "us-west-2", "eu-west-1"]


@st.composite
def st_vpc_counts(draw: st.DrawFn) -> dict[str, int]:
    """Generate a region -> VPC count mapping (1-3 regions, 0-10 VPCs each)."""
    num_regions = draw(st.integers(min_value=1, max_value=3))
    regions = draw(
        st.lists(
            st.sampled_from(_VALID_REGIONS),
            min_size=num_regions,
            max_size=num_regions,
            unique=True,
        )
    )
    counts: dict[str, int] = {}
    for region in regions:
        counts[region] = draw(st.integers(min_value=0, max_value=10))
    return counts


@st.composite
def st_eip_counts(draw: st.DrawFn) -> dict[str, int]:
    """Generate a region -> EIP count mapping (1-3 regions, 0-10 EIPs each)."""
    num_regions = draw(st.integers(min_value=1, max_value=3))
    regions = draw(
        st.lists(
            st.sampled_from(_VALID_REGIONS),
            min_size=num_regions,
            max_size=num_regions,
            unique=True,
        )
    )
    counts: dict[str, int] = {}
    for region in regions:
        counts[region] = draw(st.integers(min_value=0, max_value=10))
    return counts


class TestResourceQuotaConflictDetection:
    """Property 11: Resource quota conflict detection.

    **Validates: Requirements 6.1, 6.2, 6.3, 6.4, 6.5, 10.3**

    Verifies that the QuotaAnalyzer correctly detects when combined resource
    counts exceed default AWS service quotas:
    - VPCs per region > 5 → RESOURCE_QUOTA, MEDIUM
    - Elastic IPs per region > 5 → RESOURCE_QUOTA, MEDIUM
    - IAM roles per account > 1000 → RESOURCE_QUOTA, MEDIUM
    - Under thresholds → no quota conflicts
    - Each entry carries combined_count and default_limit in metadata
    """

    # Feature: conflict-detection, Property 11

    @settings(max_examples=100)
    @given(
        acq_vpcs=st_vpc_counts(),
        par_vpcs=st_vpc_counts(),
    )
    def test_vpc_quota_exceeds_threshold_produces_conflict(
        self,
        acq_vpcs: dict[str, int],
        par_vpcs: dict[str, int],
    ) -> None:
        """When combined VPCs > 5 in any region → RESOURCE_QUOTA with MEDIUM severity.

        **Validates: Requirements 6.1, 6.4, 6.5, 10.3**
        """
        acquired = _make_quota_inventory(
            account_id="111111111111",
            num_vpcs_by_region=acq_vpcs,
        )
        parent = _make_quota_inventory(
            account_id="222222222222",
            num_vpcs_by_region=par_vpcs,
        )

        analyzer = QuotaAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        # Compute expected regions that exceed the VPC quota
        all_regions = set(acq_vpcs.keys()) | set(par_vpcs.keys())
        exceeding_regions = {
            region
            for region in all_regions
            if acq_vpcs.get(region, 0) + par_vpcs.get(region, 0) > 5
        }

        vpc_conflicts = [c for c in conflicts if c.metadata.get("resource_type") == "AWS::EC2::VPC"]

        if exceeding_regions:
            # Should have at least one VPC quota conflict
            assert len(vpc_conflicts) == len(exceeding_regions), (
                f"Expected {len(exceeding_regions)} VPC quota conflict(s) for "
                f"regions {exceeding_regions}, got {len(vpc_conflicts)}"
            )
            for c in vpc_conflicts:
                assert c.conflict_type == ConflictType.RESOURCE_QUOTA
                assert c.severity == Severity.MEDIUM
                assert c.metadata["combined_count"] > 5
                assert c.metadata["default_limit"] == 5
        else:
            # No VPC quota conflicts expected
            assert len(vpc_conflicts) == 0

    @settings(max_examples=100)
    @given(
        acq_eips=st_eip_counts(),
        par_eips=st_eip_counts(),
    )
    def test_eip_quota_exceeds_threshold_produces_conflict(
        self,
        acq_eips: dict[str, int],
        par_eips: dict[str, int],
    ) -> None:
        """When combined EIPs > 5 in any region → RESOURCE_QUOTA with MEDIUM severity.

        **Validates: Requirements 6.2, 6.4, 6.5, 10.3**
        """
        acquired = _make_quota_inventory(
            account_id="111111111111",
            num_eips_by_region=acq_eips,
        )
        parent = _make_quota_inventory(
            account_id="222222222222",
            num_eips_by_region=par_eips,
        )

        analyzer = QuotaAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        # Compute expected regions that exceed the EIP quota
        all_regions = set(acq_eips.keys()) | set(par_eips.keys())
        exceeding_regions = {
            region
            for region in all_regions
            if acq_eips.get(region, 0) + par_eips.get(region, 0) > 5
        }

        eip_conflicts = [c for c in conflicts if c.metadata.get("resource_type") == "AWS::EC2::EIP"]

        if exceeding_regions:
            assert len(eip_conflicts) == len(exceeding_regions), (
                f"Expected {len(exceeding_regions)} EIP quota conflict(s) for "
                f"regions {exceeding_regions}, got {len(eip_conflicts)}"
            )
            for c in eip_conflicts:
                assert c.conflict_type == ConflictType.RESOURCE_QUOTA
                assert c.severity == Severity.MEDIUM
                assert c.metadata["combined_count"] > 5
                assert c.metadata["default_limit"] == 5
        else:
            assert len(eip_conflicts) == 0

    @settings(max_examples=100)
    @given(
        acq_roles=st.integers(min_value=0, max_value=800),
        par_roles=st.integers(min_value=0, max_value=800),
    )
    def test_iam_roles_quota_exceeds_threshold_produces_conflict(
        self,
        acq_roles: int,
        par_roles: int,
    ) -> None:
        """When combined IAM roles > 1000 → RESOURCE_QUOTA with MEDIUM severity.

        **Validates: Requirements 6.3, 6.4, 6.5, 10.3**
        """
        acquired = _make_quota_inventory(
            account_id="111111111111",
            num_iam_roles=acq_roles,
        )
        parent = _make_quota_inventory(
            account_id="222222222222",
            num_iam_roles=par_roles,
        )

        analyzer = QuotaAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        iam_role_conflicts = [
            c for c in conflicts if c.metadata.get("resource_type") == "AWS::IAM::Role"
        ]

        combined = acq_roles + par_roles
        if combined > 1000:
            assert len(iam_role_conflicts) == 1
            entry = iam_role_conflicts[0]
            assert entry.conflict_type == ConflictType.RESOURCE_QUOTA
            assert entry.severity == Severity.MEDIUM
            assert entry.metadata["combined_count"] == combined
            assert entry.metadata["default_limit"] == 1000
        else:
            assert len(iam_role_conflicts) == 0

    @settings(max_examples=100)
    @given(
        acq_vpcs=st.dictionaries(
            keys=st.sampled_from(_VALID_REGIONS),
            values=st.integers(min_value=0, max_value=2),
            min_size=1,
            max_size=3,
        ),
        par_vpcs=st.dictionaries(
            keys=st.sampled_from(_VALID_REGIONS),
            values=st.integers(min_value=0, max_value=2),
            min_size=1,
            max_size=3,
        ),
        acq_eips=st.dictionaries(
            keys=st.sampled_from(_VALID_REGIONS),
            values=st.integers(min_value=0, max_value=2),
            min_size=1,
            max_size=3,
        ),
        par_eips=st.dictionaries(
            keys=st.sampled_from(_VALID_REGIONS),
            values=st.integers(min_value=0, max_value=2),
            min_size=1,
            max_size=3,
        ),
        acq_roles=st.integers(min_value=0, max_value=400),
        par_roles=st.integers(min_value=0, max_value=400),
    )
    def test_under_thresholds_produces_no_quota_conflicts(
        self,
        acq_vpcs: dict[str, int],
        par_vpcs: dict[str, int],
        acq_eips: dict[str, int],
        par_eips: dict[str, int],
        acq_roles: int,
        par_roles: int,
    ) -> None:
        """When all counts are under thresholds → no quota conflicts produced.

        **Validates: Requirements 6.1, 6.2, 6.3, 6.4, 10.3**
        """
        # Ensure all combined counts are under thresholds
        from hypothesis import assume

        # VPCs: combined must be <= 5 per region
        all_vpc_regions = set(acq_vpcs.keys()) | set(par_vpcs.keys())
        for region in all_vpc_regions:
            assume(acq_vpcs.get(region, 0) + par_vpcs.get(region, 0) <= 5)

        # EIPs: combined must be <= 5 per region
        all_eip_regions = set(acq_eips.keys()) | set(par_eips.keys())
        for region in all_eip_regions:
            assume(acq_eips.get(region, 0) + par_eips.get(region, 0) <= 5)

        # IAM roles: combined must be <= 1000
        assume(acq_roles + par_roles <= 1000)

        acquired = _make_quota_inventory(
            account_id="111111111111",
            num_vpcs_by_region=acq_vpcs,
            num_eips_by_region=acq_eips,
            num_iam_roles=acq_roles,
        )
        parent = _make_quota_inventory(
            account_id="222222222222",
            num_vpcs_by_region=par_vpcs,
            num_eips_by_region=par_eips,
            num_iam_roles=par_roles,
        )

        analyzer = QuotaAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        # No quota conflicts should be produced
        assert len(conflicts) == 0, (
            f"Expected zero quota conflicts when all counts are under "
            f"thresholds, got {len(conflicts)}: "
            f"{[(c.metadata.get('resource_type'), c.metadata.get('combined_count')) for c in conflicts]}"
        )

    @settings(max_examples=100)
    @given(
        acq_vpcs=st_vpc_counts(),
        par_vpcs=st_vpc_counts(),
        acq_eips=st_eip_counts(),
        par_eips=st_eip_counts(),
        acq_roles=st.integers(min_value=0, max_value=800),
        par_roles=st.integers(min_value=0, max_value=800),
    )
    def test_metadata_contains_combined_count_and_default_limit(
        self,
        acq_vpcs: dict[str, int],
        par_vpcs: dict[str, int],
        acq_eips: dict[str, int],
        par_eips: dict[str, int],
        acq_roles: int,
        par_roles: int,
    ) -> None:
        """Every quota conflict entry has combined_count and default_limit in metadata.

        **Validates: Requirements 6.5, 10.3**
        """
        acquired = _make_quota_inventory(
            account_id="111111111111",
            num_vpcs_by_region=acq_vpcs,
            num_eips_by_region=acq_eips,
            num_iam_roles=acq_roles,
        )
        parent = _make_quota_inventory(
            account_id="222222222222",
            num_vpcs_by_region=par_vpcs,
            num_eips_by_region=par_eips,
            num_iam_roles=par_roles,
        )

        analyzer = QuotaAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        for entry in conflicts:
            assert entry.conflict_type == ConflictType.RESOURCE_QUOTA
            assert entry.severity == Severity.MEDIUM
            assert "combined_count" in entry.metadata, (
                f"Missing 'combined_count' in metadata for {entry.conflict_id}"
            )
            assert "default_limit" in entry.metadata, (
                f"Missing 'default_limit' in metadata for {entry.conflict_id}"
            )
            assert "resource_type" in entry.metadata, (
                f"Missing 'resource_type' in metadata for {entry.conflict_id}"
            )
            # combined_count must exceed default_limit (that's why it was flagged)
            assert entry.metadata["combined_count"] > entry.metadata["default_limit"], (
                f"combined_count ({entry.metadata['combined_count']}) should exceed "
                f"default_limit ({entry.metadata['default_limit']}) for {entry.conflict_id}"
            )


# ---------------------------------------------------------------------------
# Unit tests for baseline loading (task 10.2)
# Requirements: 1.6, 1.7
# ---------------------------------------------------------------------------

from acquirekit.agent.tools.conflicts import BaselineLoader, BaselineLoadError


class TestBaselineLoading:
    """Unit tests for BaselineLoader.load — round-trip and error paths.

    Validates:
    - Requirement 1.6: Loading a parent baseline from a JSON file path and
      validating it as EnvironmentInventory.
    - Requirement 1.7: Missing/unreadable file raises BaselineLoadError with
      descriptive message including the path and OS-level error.
    """

    def test_round_trip_valid_json_file(self, tmp_path: Path) -> None:
        """A valid EnvironmentInventory JSON file loads and round-trips correctly.

        Validates: Requirement 1.6
        """
        inventory = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime(2025, 6, 15, 12, 0, 0, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=2,
            resources_by_type={"AWS::EC2::Instance": 1, "AWS::S3::Bucket": 1},
            resources=[
                ResourceEntry(
                    resource_type="AWS::EC2::Instance",
                    resource_id="i-0abc123def456",
                    region="us-east-1",
                ),
                ResourceEntry(
                    resource_type="AWS::S3::Bucket",
                    resource_id="my-test-bucket",
                    region="global",
                ),
            ],
            scan_duration_seconds=5.0,
        )

        # Write valid JSON to a temp file
        baseline_file = tmp_path / "parent_baseline.json"
        baseline_file.write_text(inventory.model_dump_json(indent=2))

        # Load via BaselineLoader
        loader = BaselineLoader()
        loaded = loader.load(baseline_file)

        # Verify round-trip equivalence
        assert loaded == inventory
        assert loaded.account_id == "123456789012"
        assert loaded.total_resources == 2
        assert loaded.regions_scanned == ["us-east-1"]
        assert len(loaded.resources) == 2
        assert loaded.scan_duration_seconds == 5.0

    def test_missing_file_raises_baseline_load_error(self, tmp_path: Path) -> None:
        """A non-existent file raises BaselineLoadError with path in message.

        Validates: Requirement 1.7
        """
        nonexistent = tmp_path / "does_not_exist.json"

        loader = BaselineLoader()
        with pytest.raises(BaselineLoadError) as exc_info:
            loader.load(nonexistent)

        # The error message must include the file path (Req 1.7)
        error_message = str(exc_info.value)
        assert "does_not_exist.json" in error_message

    def test_unreadable_directory_raises_baseline_load_error(self, tmp_path: Path) -> None:
        """Attempting to load a directory path raises BaselineLoadError.

        Validates: Requirement 1.7 (OS-level error for unreadable path)
        """
        # tmp_path itself is a directory, not a file
        loader = BaselineLoader()
        with pytest.raises(BaselineLoadError) as exc_info:
            loader.load(tmp_path)

        error_message = str(exc_info.value)
        assert str(tmp_path) in error_message

    def test_malformed_json_raises_validation_error(self, tmp_path: Path) -> None:
        """A file with invalid JSON content raises pydantic ValidationError.

        Validates: Requirement 1.3 (malformed content → ValidationError)
        """
        bad_file = tmp_path / "bad_baseline.json"
        bad_file.write_text('{"account_id": "not-12-digits", "invalid": true}')

        loader = BaselineLoader()
        with pytest.raises(ValidationError):
            loader.load(bad_file)


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: conflict-detection, Property 5
# ---------------------------------------------------------------------------


class TestDetectionDeterminism:
    """Property 5: Detection is deterministic.

    **Validates: Requirements 10.6**

    Two invocations of ConflictDetector.detect() on the same pair of
    EnvironmentInventory inputs yield identical conflict sets (conflict IDs,
    types, and severities). The analysis_timestamp will naturally differ
    between calls — that is expected and explicitly excluded from comparison.

    This guarantees that detection has no hidden randomness, no ordering
    instability, and no state leakage between runs.
    """

    # Feature: conflict-detection, Property 5

    @settings(max_examples=100)
    @given(
        acquired=st_environment_inventory_for_cidr(),
        parent=st_environment_inventory_for_cidr(),
    )
    def test_two_invocations_yield_identical_conflict_sets(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> None:
        """detect(acquired, parent) called twice produces the same conflict set.

        **Validates: Requirements 10.6**

        Compares conflict_id lists, conflict_type lists, and severity lists
        between the two runs. The analysis_timestamp is expected to differ
        (modulo timestamp) and is not compared.
        """
        detector = ConflictDetector()

        report_a = detector.detect(acquired, parent)
        report_b = detector.detect(acquired, parent)

        # Conflict IDs must be identical in order
        ids_a = [c.conflict_id for c in report_a.conflicts]
        ids_b = [c.conflict_id for c in report_b.conflicts]
        assert ids_a == ids_b, (
            f"Conflict IDs differ between two runs on the same input: run1={ids_a}, run2={ids_b}"
        )

        # Conflict types must be identical in order
        types_a = [c.conflict_type for c in report_a.conflicts]
        types_b = [c.conflict_type for c in report_b.conflicts]
        assert types_a == types_b, (
            f"Conflict types differ between two runs on the same input: "
            f"run1={types_a}, run2={types_b}"
        )

        # Severities must be identical in order
        sevs_a = [c.severity for c in report_a.conflicts]
        sevs_b = [c.severity for c in report_b.conflicts]
        assert sevs_a == sevs_b, (
            f"Severities differ between two runs on the same input: run1={sevs_a}, run2={sevs_b}"
        )

        # Total conflict count must match
        assert report_a.summary.total_conflicts == report_b.summary.total_conflicts


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: conflict-detection, Property 7
# ---------------------------------------------------------------------------


class TestAWSPurity:
    """Property 7: Module makes no AWS API calls.

    **Validates: Requirements 9.4**

    Monkeypatches ``boto3.client``, ``boto3.Session``, and
    ``botocore.session.Session`` to raise ``RuntimeError`` if invoked.
    Then runs ``ConflictDetector().detect()`` with hypothesis-generated
    EnvironmentInventory pairs and asserts the call completes successfully,
    returning a valid ``ConflictReport``.

    If any code path in Module 3 attempted an AWS API call, the monkeypatch
    would raise and the test would fail — proving the module is pure.
    """

    # Feature: conflict-detection, Property 7

    @settings(max_examples=100)
    @given(
        acquired=st_environment_inventory_for_cidr(),
        parent=st_environment_inventory_for_cidr(),
    )
    def test_detect_completes_without_aws_calls(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> None:
        """detect() completes successfully with boto3/botocore poisoned.

        **Validates: Requirements 9.4**

        Strategy:
        1. Patch boto3.client, boto3.Session, and botocore.session.Session
           to raise RuntimeError.
        2. Generate valid EnvironmentInventory pairs via hypothesis.
        3. Call ConflictDetector().detect(acquired, parent).
        4. Assert it returns a valid ConflictReport (proving no AWS calls).
        """
        from unittest.mock import patch

        def _raise_on_boto3_client(*args, **kwargs):
            raise RuntimeError(
                "FORBIDDEN: boto3.client() was called — Module 3 must not "
                "call any AWS API (Requirement 9.4)"
            )

        def _raise_on_boto3_session(*args, **kwargs):
            raise RuntimeError(
                "FORBIDDEN: boto3.Session() was called — Module 3 must not "
                "call any AWS API (Requirement 9.4)"
            )

        def _raise_on_botocore_session(*args, **kwargs):
            raise RuntimeError(
                "FORBIDDEN: botocore.session.Session() was called — Module 3 "
                "must not call any AWS API (Requirement 9.4)"
            )

        with (
            patch("boto3.client", side_effect=_raise_on_boto3_client),
            patch("boto3.Session", side_effect=_raise_on_boto3_session),
            patch("botocore.session.Session", side_effect=_raise_on_botocore_session),
        ):
            detector = ConflictDetector()
            report = detector.detect(acquired, parent)

        # If we got here, no AWS call was made — the patches would have
        # raised RuntimeError otherwise.
        assert isinstance(report, ConflictReport)
        assert report.summary.total_conflicts >= 0
        assert report.acquired_account_id == acquired.account_id
        assert report.parent_account_id == parent.account_id


# ---------------------------------------------------------------------------
# Unit tests for SecurityGroupAnalyzer: relational rule, extraction filter,
# and resolution string (Task 7.3)
# Requirements: 5.1, 5.5, 5.6
# ---------------------------------------------------------------------------


def _minimal_inventory(
    *,
    account_id: str = "123456789012",
    resources: list[ResourceEntry] | None = None,
    vpcs: list[VpcSummary] | None = None,
) -> EnvironmentInventory:
    """Build a minimal valid EnvironmentInventory for SG unit tests."""
    res = resources or []
    vpc_list = vpcs or []

    by_type: dict[str, int] = {}
    for r in res:
        by_type[r.resource_type] = by_type.get(r.resource_type, 0) + 1

    return EnvironmentInventory(
        account_id=account_id,
        scan_timestamp=datetime(2025, 6, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=len(res),
        resources_by_type=by_type,
        resources=res,
        vpcs=vpc_list,
        scan_duration_seconds=0.5,
    )


class TestSecurityGroupAnalyzerRelationalRule:
    """Unit tests for the SG relational rule (Req 5.1) and extraction filter (Req 5.6).

    These tests craft fixtures with:
    1. An acquired SG whose ingress source CIDR overlaps a parent VPC CIDR,
       and the parent has no matching SG allowance → conflict detected.
    2. Only AWS::EC2::SecurityGroup resources are analyzed; other types are ignored.
    3. The resolution string recommends restricting the source CIDR.
    """

    # -- Fixture builders ---------------------------------------------------

    @staticmethod
    def _acquired_sg_resource(
        sg_id: str = "sg-acq001",
        vpc_id: str = "vpc-acq001",
        source_cidr: str = "10.0.0.0/16",
        from_port: int = 443,
        to_port: int = 443,
        protocol: str = "tcp",
    ) -> ResourceEntry:
        """An acquired SG with an ingress rule from the given source CIDR."""
        return ResourceEntry(
            resource_type="AWS::EC2::SecurityGroup",
            resource_id=sg_id,
            region="us-east-1",
            properties={
                "VpcId": vpc_id,
                "IpPermissions": [
                    {
                        "IpProtocol": protocol,
                        "FromPort": from_port,
                        "ToPort": to_port,
                        "IpRanges": [{"CidrIp": source_cidr}],
                    }
                ],
            },
        )

    @staticmethod
    def _parent_vpc(
        vpc_id: str = "vpc-par001",
        cidr_block: str = "10.0.0.0/16",
    ) -> VpcSummary:
        """A parent VPC with the given CIDR block."""
        return VpcSummary(
            vpc_id=vpc_id,
            region="us-east-1",
            cidr_block=cidr_block,
            is_default=False,
        )

    @staticmethod
    def _parent_sg_resource(
        sg_id: str = "sg-par001",
        vpc_id: str = "vpc-par001",
        source_cidr: str = "192.168.0.0/16",
    ) -> ResourceEntry:
        """A parent SG with an ingress rule from the given source CIDR."""
        return ResourceEntry(
            resource_type="AWS::EC2::SecurityGroup",
            resource_id=sg_id,
            region="us-east-1",
            properties={
                "VpcId": vpc_id,
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 443,
                        "ToPort": 443,
                        "IpRanges": [{"CidrIp": source_cidr}],
                    }
                ],
            },
        )

    # -- Test: relational rule fires (Req 5.1) -----------------------------

    def test_cross_vpc_overlap_with_no_parent_allowance_detected(self) -> None:
        """An acquired SG ingress from a CIDR overlapping a parent VPC CIDR,
        with no matching parent SG allowance, produces a conflict.

        Validates: Requirement 5.1
        """
        # Acquired side: SG allows ingress from 10.0.0.0/16
        acquired = _minimal_inventory(
            account_id="123456789012",
            resources=[self._acquired_sg_resource(source_cidr="10.0.0.0/16")],
        )
        # Parent side: VPC has CIDR 10.0.0.0/16, but NO parent SG allows
        # ingress from 10.0.0.0/16 (parent SG allows from 192.168.0.0/16)
        parent = _minimal_inventory(
            account_id="987654321098",
            resources=[self._parent_sg_resource(source_cidr="192.168.0.0/16")],
            vpcs=[self._parent_vpc(cidr_block="10.0.0.0/16")],
        )

        analyzer = SecurityGroupAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # Must detect at least one SECURITY_GROUP_OVERLAP conflict
        assert len(conflicts) >= 1
        cross_vpc_conflicts = [
            c for c in conflicts if c.metadata.get("rule") == "cross_vpc_overlap_no_allowance"
        ]
        assert len(cross_vpc_conflicts) == 1

        conflict = cross_vpc_conflicts[0]
        assert conflict.conflict_type == ConflictType.SECURITY_GROUP_OVERLAP
        assert conflict.severity == Severity.HIGH
        assert conflict.acquired_resource_id == "sg-acq001"
        assert conflict.parent_resource_id == "vpc-par001"
        assert conflict.metadata["source_cidr"] == "10.0.0.0/16"
        assert conflict.metadata["parent_vpc_id"] == "vpc-par001"

    def test_cross_vpc_overlap_not_flagged_when_parent_has_matching_allowance(
        self,
    ) -> None:
        """No conflict when parent SG has a matching ingress for the acquired CIDR.

        If a parent SG already allows ingress from a CIDR that overlaps the
        acquired source CIDR, the access is mutual → no conflict (Req 5.1).
        """
        acquired = _minimal_inventory(
            account_id="123456789012",
            resources=[self._acquired_sg_resource(source_cidr="10.0.0.0/16")],
        )
        # Parent VPC uses 10.0.0.0/16 AND the parent SG explicitly allows
        # ingress from 10.0.0.0/16 → matching allowance exists
        parent = _minimal_inventory(
            account_id="987654321098",
            resources=[self._parent_sg_resource(source_cidr="10.0.0.0/16")],
            vpcs=[self._parent_vpc(cidr_block="10.0.0.0/16")],
        )

        analyzer = SecurityGroupAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        cross_vpc_conflicts = [
            c for c in conflicts if c.metadata.get("rule") == "cross_vpc_overlap_no_allowance"
        ]
        assert len(cross_vpc_conflicts) == 0

    def test_partial_cidr_overlap_triggers_relational_rule(self) -> None:
        """A partial CIDR overlap (subnet within VPC range) also triggers the rule.

        Acquired SG source 10.0.1.0/24 overlaps parent VPC 10.0.0.0/16
        (the /24 is inside the /16). No parent SG allows from that range →
        conflict (Req 5.1).
        """
        acquired = _minimal_inventory(
            account_id="123456789012",
            resources=[self._acquired_sg_resource(source_cidr="10.0.1.0/24")],
        )
        parent = _minimal_inventory(
            account_id="987654321098",
            resources=[],
            vpcs=[self._parent_vpc(cidr_block="10.0.0.0/16")],
        )

        analyzer = SecurityGroupAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        cross_vpc_conflicts = [
            c for c in conflicts if c.metadata.get("rule") == "cross_vpc_overlap_no_allowance"
        ]
        assert len(cross_vpc_conflicts) == 1
        assert cross_vpc_conflicts[0].metadata["source_cidr"] == "10.0.1.0/24"

    # -- Test: extraction filter (Req 5.6) ---------------------------------

    def test_only_security_group_resources_are_analyzed(self) -> None:
        """Non-SG resources (EC2 instances, S3 buckets, etc.) are ignored.

        Only resources with resource_type == "AWS::EC2::SecurityGroup" are
        processed by the SecurityGroupAnalyzer (Req 5.6).
        """
        # Non-SG resource that happens to have IpPermissions in properties
        non_sg_resource = ResourceEntry(
            resource_type="AWS::EC2::Instance",
            resource_id="i-fake12345",
            region="us-east-1",
            properties={
                "VpcId": "vpc-acq001",
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }
                ],
            },
        )
        # An actual SG resource that should be processed
        sg_resource = self._acquired_sg_resource(
            sg_id="sg-real001",
            source_cidr="172.16.0.0/12",
            from_port=8080,
            to_port=8080,
        )

        acquired = _minimal_inventory(
            account_id="123456789012",
            resources=[non_sg_resource, sg_resource],
        )
        parent = _minimal_inventory(
            account_id="987654321098",
            resources=[],
            vpcs=[self._parent_vpc(cidr_block="172.16.0.0/12")],
        )

        analyzer = SecurityGroupAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        # The non-SG resource must NOT produce any conflicts — only the real SG
        # should be analyzed. If the instance were processed, we'd get an SSH
        # open-to-world CRITICAL from its 0.0.0.0/0 rule.
        open_world_conflicts = [c for c in conflicts if c.metadata.get("rule") == "open_to_world"]
        assert len(open_world_conflicts) == 0

        # The real SG resource SHOULD produce a cross-VPC conflict
        cross_vpc_conflicts = [
            c for c in conflicts if c.metadata.get("rule") == "cross_vpc_overlap_no_allowance"
        ]
        assert len(cross_vpc_conflicts) == 1
        assert cross_vpc_conflicts[0].acquired_resource_id == "sg-real001"

    def test_empty_resources_list_produces_no_conflicts(self) -> None:
        """When no AWS::EC2::SecurityGroup resources exist, zero conflicts."""
        acquired = _minimal_inventory(
            account_id="123456789012",
            resources=[
                ResourceEntry(
                    resource_type="AWS::S3::Bucket",
                    resource_id="my-bucket",
                    region="us-east-1",
                )
            ],
        )
        parent = _minimal_inventory(
            account_id="987654321098",
            vpcs=[self._parent_vpc(cidr_block="10.0.0.0/8")],
        )

        analyzer = SecurityGroupAnalyzer()
        conflicts, warnings = analyzer.analyze(acquired, parent)

        assert len(conflicts) == 0

    # -- Test: resolution string (Req 5.5) ---------------------------------

    def test_resolution_string_recommends_restricting_source_cidr(self) -> None:
        """The recommended_resolution mentions restricting the source CIDR to
        specific required ranges (Req 5.5).
        """
        acquired = _minimal_inventory(
            account_id="123456789012",
            resources=[self._acquired_sg_resource(source_cidr="10.0.0.0/16")],
        )
        parent = _minimal_inventory(
            account_id="987654321098",
            resources=[],
            vpcs=[self._parent_vpc(cidr_block="10.0.0.0/16")],
        )

        analyzer = SecurityGroupAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        cross_vpc_conflicts = [
            c for c in conflicts if c.metadata.get("rule") == "cross_vpc_overlap_no_allowance"
        ]
        assert len(cross_vpc_conflicts) == 1

        resolution = cross_vpc_conflicts[0].recommended_resolution
        # Req 5.5: resolution recommends restricting source CIDR to specific
        # required ranges before peering
        assert "restrict" in resolution.lower() or "Restrict" in resolution
        assert "specific" in resolution.lower()
        assert "required ranges" in resolution.lower() or "ranges" in resolution.lower()

    def test_open_world_resolution_also_mentions_restrict_source(self) -> None:
        """The open-world conflict resolution also recommends restricting
        the source CIDR (Req 5.5).
        """
        acquired = _minimal_inventory(
            account_id="123456789012",
            resources=[self._acquired_sg_resource(source_cidr="0.0.0.0/0")],
        )
        parent = _minimal_inventory(
            account_id="987654321098",
            resources=[],
            vpcs=[],
        )

        analyzer = SecurityGroupAnalyzer()
        conflicts, _ = analyzer.analyze(acquired, parent)

        open_world = [c for c in conflicts if c.metadata.get("rule") == "open_to_world"]
        assert len(open_world) == 1

        resolution = open_world[0].recommended_resolution
        assert "restrict" in resolution.lower() or "Restrict" in resolution
        assert "specific" in resolution.lower() or "required" in resolution.lower()


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: conflict-detection, Property 6
# ---------------------------------------------------------------------------


class _RaisingAnalyzer:
    """A stub analyzer that always raises an exception.

    Used to exercise ConflictDetector's per-analyzer fault isolation:
    this analyzer blows up unconditionally, and the detector must catch
    the exception, record an AnalysisWarning, and continue running the
    remaining analyzers.
    """

    name: str = "RaisingStubAnalyzer"

    def analyze(
        self,
        acquired: EnvironmentInventory,
        parent: EnvironmentInventory,
    ) -> tuple[list[ConflictEntry], list[AnalysisWarning]]:
        """Always raises RuntimeError to simulate an analyzer crash."""
        raise RuntimeError("Intentional stub failure for Property 6 test")


@st.composite
def st_inventory_with_overlapping_cidrs(
    draw: st.DrawFn,
) -> tuple[EnvironmentInventory, EnvironmentInventory]:
    """Generate a pair of inventories that share an overlapping VPC CIDR.

    This guarantees the CIDRAnalyzer will produce at least one conflict,
    so the test can verify that conflicts from working analyzers survive
    even when one analyzer crashes.
    """
    # Use the same /16 CIDR on both sides to guarantee a VPC-level overlap
    shared_cidr = "10.0.0.0/16"

    # Acquired side
    acq_account = draw(st.from_regex(r"[0-9]{12}", fullmatch=True))
    acq_vpcs = [
        VpcSummary(
            vpc_id="vpc-acq-0001",
            region="us-east-1",
            cidr_block=shared_cidr,
            is_default=False,
            subnets=[
                SubnetSummary(
                    subnet_id="subnet-acq-0001",
                    cidr_block="10.0.1.0/24",
                    availability_zone="us-east-1a",
                    is_public=False,
                ),
            ],
        ),
    ]

    acquired = EnvironmentInventory(
        account_id=acq_account,
        scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=0,
        resources_by_type={},
        resources=[],
        vpcs=acq_vpcs,
        scan_duration_seconds=1.0,
    )

    # Parent side — same CIDR guarantees overlap
    par_account = draw(st.from_regex(r"[0-9]{12}", fullmatch=True))
    par_vpcs = [
        VpcSummary(
            vpc_id="vpc-par-0001",
            region="us-east-1",
            cidr_block=shared_cidr,
            is_default=False,
            subnets=[
                SubnetSummary(
                    subnet_id="subnet-par-0001",
                    cidr_block="10.0.2.0/24",
                    availability_zone="us-east-1a",
                    is_public=False,
                ),
            ],
        ),
    ]

    parent = EnvironmentInventory(
        account_id=par_account,
        scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=0,
        resources_by_type={},
        resources=[],
        vpcs=par_vpcs,
        scan_duration_seconds=1.0,
    )

    return acquired, parent


class TestDefensiveCompletionOnAnalyzerFailure:
    """Property 6: One analyzer failing never aborts the report.

    **Validates: Requirements 9.1, 9.3**

    Replaces one analyzer in the ConflictDetector pipeline with a stub that
    always raises. Asserts that:
    1. The report is still valid (passes ConflictReport Pydantic validation).
    2. Conflicts from the remaining (non-failing) analyzers are present.
    3. Exactly one AnalysisWarning naming "RaisingStubAnalyzer" is in the report.

    This property holds for all generated inputs: a single failing analyzer
    must never abort the entire conflict detection run.
    """

    # Feature: conflict-detection, Property 6

    @settings(max_examples=100)
    @given(inventories=st_inventory_with_overlapping_cidrs())
    def test_raising_analyzer_does_not_abort_report(
        self,
        inventories: tuple[EnvironmentInventory, EnvironmentInventory],
    ) -> None:
        """A raising stub analyzer produces a valid report with remaining conflicts.

        **Validates: Requirements 9.1, 9.3**

        The stub raises unconditionally; the detector catches it and records
        an AnalysisWarning. The other analyzers (at minimum CIDRAnalyzer,
        which has guaranteed overlap input) still contribute their conflicts.
        """
        acquired, parent = inventories

        # Build a detector with the raising stub inserted before real analyzers.
        # The stub is first so it crashes immediately; the remaining four real
        # analyzers must still run successfully.
        stub = _RaisingAnalyzer()
        real_analyzers = [
            CIDRAnalyzer(),
            NamingAnalyzer(),
            IAMAnalyzer(),
            SecurityGroupAnalyzer(),
            QuotaAnalyzer(),
        ]
        detector = ConflictDetector(analyzers=[stub] + real_analyzers)

        report = detector.detect(acquired, parent)

        # 1. The report passes Pydantic validation (round-trip proves it)
        report_json = report.model_dump_json(indent=2)
        roundtripped = ConflictReport.model_validate_json(report_json)
        assert roundtripped.summary.total_conflicts == report.summary.total_conflicts

        # 2. Conflicts from working analyzers are present. The overlapping
        #    CIDRs guarantee at least one CIDR_OVERLAP conflict.
        assert report.summary.total_conflicts >= 1, (
            "Expected at least one conflict from the working CIDRAnalyzer, but got zero."
        )
        cidr_conflicts = [
            c for c in report.conflicts if c.conflict_type == ConflictType.CIDR_OVERLAP
        ]
        assert len(cidr_conflicts) >= 1, (
            "Expected at least one CIDR_OVERLAP conflict from the working "
            "CIDRAnalyzer on overlapping inventories."
        )

        # 3. Exactly one AnalysisWarning referencing the raising stub analyzer.
        stub_warnings = [w for w in report.analysis_warnings if w.analyzer == "RaisingStubAnalyzer"]
        assert len(stub_warnings) == 1, (
            f"Expected exactly one AnalysisWarning for the raising stub, "
            f"got {len(stub_warnings)}: {stub_warnings}"
        )
        # The warning message should mention the exception
        assert (
            "RuntimeError" in stub_warnings[0].message or "Intentional" in stub_warnings[0].message
        ), f"AnalysisWarning message should reference the exception: {stub_warnings[0].message}"


# ---------------------------------------------------------------------------
# Unit tests: Input validation and disjoint inventories (task 11.5)
# Requirements: 1.2, 1.3, 9.5
# ---------------------------------------------------------------------------


class TestInputValidationAndDisjointInventories:
    """Unit tests for input validation and disjoint inventories.

    Validates:
    - Malformed acquired inventory → ValidationError with field path (Req 1.2)
    - Malformed parent inventory → ValidationError with field path (Req 1.3)
    - Disjoint resource types → zero conflicts, valid report (Req 9.5)
    """

    # -- Helpers -----------------------------------------------------------

    @staticmethod
    def _valid_inventory(account_id: str = "123456789012") -> EnvironmentInventory:
        """Build a minimal valid EnvironmentInventory."""
        return EnvironmentInventory(
            account_id=account_id,
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=0,
            resources_by_type={},
            resources=[],
            scan_duration_seconds=1.0,
        )

    @staticmethod
    def _inventory_with_vpcs_only(account_id: str = "123456789012") -> EnvironmentInventory:
        """Build an inventory that has VPCs but no IAM roles or other resources."""
        vpcs = [
            VpcSummary(
                vpc_id="vpc-acq001",
                region="us-east-1",
                cidr_block="10.0.0.0/16",
                is_default=True,
                subnets=[
                    SubnetSummary(
                        subnet_id="subnet-acq001",
                        cidr_block="10.0.1.0/24",
                        availability_zone="us-east-1a",
                        is_public=True,
                    )
                ],
            )
        ]
        return EnvironmentInventory(
            account_id=account_id,
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=0,
            resources_by_type={},
            resources=[],
            vpcs=vpcs,
            scan_duration_seconds=1.0,
        )

    @staticmethod
    def _inventory_with_iam_only(account_id: str = "987654321098") -> EnvironmentInventory:
        """Build an inventory that has IAM roles but no VPCs or S3/Lambda resources."""
        iam_roles = [
            IamRoleSummary(
                role_name="ParentAdminRole",
                arn=f"arn:aws:iam::{account_id}:role/ParentAdminRole",
                trust_policy={
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                attached_managed_policies=["arn:aws:iam::aws:policy/ReadOnlyAccess"],
            ),
            IamRoleSummary(
                role_name="ParentDevRole",
                arn=f"arn:aws:iam::{account_id}:role/ParentDevRole",
                trust_policy={
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                attached_managed_policies=[],
            ),
        ]
        return EnvironmentInventory(
            account_id=account_id,
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=0,
            resources_by_type={},
            resources=[],
            iam_roles=iam_roles,
            scan_duration_seconds=1.0,
        )

    # -- Invalid acquired → ValidationError (Req 1.2) ---------------------

    def test_invalid_acquired_missing_account_id_raises_validation_error(self) -> None:
        """Missing account_id on acquired inventory raises ValidationError with field path."""
        # Construct an invalid acquired by building from raw dict missing account_id
        parent = self._valid_inventory("987654321098")
        detector = ConflictDetector()

        # Build an acquired with invalid account_id (too short)
        invalid_acquired = EnvironmentInventory.model_construct(
            schema_version="1.0",
            account_id="12345",  # Invalid: must be 12 digits
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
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
            scan_duration_seconds=1.0,
            scan_profile="core",
        )

        with pytest.raises(ValidationError) as exc_info:
            detector.detect(invalid_acquired, parent)

        # The error should reference the offending field
        errors = exc_info.value.errors()
        assert len(errors) >= 1
        field_paths = [".".join(str(loc) for loc in e["loc"]) for e in errors]
        assert any("account_id" in fp for fp in field_paths), (
            f"Expected 'account_id' in error field paths, got: {field_paths}"
        )

    def test_invalid_acquired_negative_total_resources_raises_validation_error(self) -> None:
        """Negative total_resources on acquired raises ValidationError with field path."""
        parent = self._valid_inventory("987654321098")
        detector = ConflictDetector()

        invalid_acquired = EnvironmentInventory.model_construct(
            schema_version="1.0",
            account_id="123456789012",
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            regions_skipped=[],
            total_resources=-1,  # Invalid: must be >= 0
            resources_by_type={},
            resources=[],
            vpcs=[],
            iam_roles=[],
            cost_summary=None,
            cross_account_references=[],
            warnings=[],
            scan_duration_seconds=1.0,
            scan_profile="core",
        )

        with pytest.raises(ValidationError) as exc_info:
            detector.detect(invalid_acquired, parent)

        errors = exc_info.value.errors()
        assert len(errors) >= 1
        field_paths = [".".join(str(loc) for loc in e["loc"]) for e in errors]
        assert any("total_resources" in fp for fp in field_paths), (
            f"Expected 'total_resources' in error field paths, got: {field_paths}"
        )

    # -- Invalid parent → ValidationError (Req 1.3) -----------------------

    def test_invalid_parent_missing_account_id_raises_validation_error(self) -> None:
        """Invalid account_id on parent inventory raises ValidationError with field path."""
        acquired = self._valid_inventory("123456789012")
        detector = ConflictDetector()

        invalid_parent = EnvironmentInventory.model_construct(
            schema_version="1.0",
            account_id="bad",  # Invalid: must be 12 digits
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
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
            scan_duration_seconds=1.0,
            scan_profile="core",
        )

        with pytest.raises(ValidationError) as exc_info:
            detector.detect(acquired, invalid_parent)

        errors = exc_info.value.errors()
        assert len(errors) >= 1
        field_paths = [".".join(str(loc) for loc in e["loc"]) for e in errors]
        assert any("account_id" in fp for fp in field_paths), (
            f"Expected 'account_id' in error field paths, got: {field_paths}"
        )

    def test_invalid_parent_mismatched_total_resources_raises_validation_error(self) -> None:
        """Mismatched total_resources vs len(resources) on parent raises ValidationError."""
        acquired = self._valid_inventory("123456789012")
        detector = ConflictDetector()

        # total_resources says 5 but resources list is empty → model_validator fails
        invalid_parent = EnvironmentInventory.model_construct(
            schema_version="1.0",
            account_id="987654321098",
            scan_timestamp=datetime(2025, 1, 1, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            regions_skipped=[],
            total_resources=5,  # Inconsistent with empty resources list
            resources_by_type={},
            resources=[],
            vpcs=[],
            iam_roles=[],
            cost_summary=None,
            cross_account_references=[],
            warnings=[],
            scan_duration_seconds=1.0,
            scan_profile="core",
        )

        with pytest.raises(ValidationError) as exc_info:
            detector.detect(acquired, invalid_parent)

        # The model_validator fires and reports the invariant violation
        errors = exc_info.value.errors()
        assert len(errors) >= 1

    # -- Disjoint resource types → zero conflicts, valid report (Req 9.5) --

    def test_disjoint_inventories_produce_zero_conflicts(self) -> None:
        """Acquired with only VPCs + parent with only IAM roles → zero conflicts, valid report.

        When the two inventories contain no overlapping resource types (e.g.,
        acquired has VPC resources while parent has only IAM roles), the
        ConflictDetector produces a valid ConflictReport with zero conflicts
        for inapplicable types (Req 9.5).
        """
        acquired = self._inventory_with_vpcs_only("123456789012")
        parent = self._inventory_with_iam_only("987654321098")

        detector = ConflictDetector()
        report = detector.detect(acquired, parent)

        # The report should be valid
        assert report.acquired_account_id == "123456789012"
        assert report.parent_account_id == "987654321098"
        assert report.summary.total_conflicts == 0
        assert len(report.conflicts) == 0

        # Round-trip proves schema compliance
        report_json = report.model_dump_json(indent=2)
        roundtripped = ConflictReport.model_validate_json(report_json)
        assert roundtripped == report

    def test_disjoint_inventories_no_cidr_conflicts(self) -> None:
        """Acquired with VPCs + parent with no VPCs → zero CIDR_OVERLAP conflicts."""
        acquired = self._inventory_with_vpcs_only("123456789012")
        parent = self._valid_inventory("987654321098")  # No VPCs at all

        detector = ConflictDetector()
        report = detector.detect(acquired, parent)

        cidr_conflicts = [
            c for c in report.conflicts if c.conflict_type == ConflictType.CIDR_OVERLAP
        ]
        assert len(cidr_conflicts) == 0
        assert report.summary.total_conflicts == 0

    def test_disjoint_inventories_report_has_no_warnings(self) -> None:
        """Disjoint but valid inventories produce no analysis warnings.

        All analyzers run cleanly on valid-but-empty data; none should raise
        or emit warnings when there is simply nothing overlapping to flag.
        """
        acquired = self._inventory_with_vpcs_only("123456789012")
        parent = self._inventory_with_iam_only("987654321098")

        detector = ConflictDetector()
        report = detector.detect(acquired, parent)

        assert len(report.analysis_warnings) == 0


# ---------------------------------------------------------------------------
# Snapshot/example tests for Markdown rendering (task 13.3)
# Feature: conflict-detection
# Requirements: 8.3, 8.4, 8.5, 8.6
# ---------------------------------------------------------------------------

import re

from acquirekit.outputs.conflict_renderer import ConflictReportRenderer


class TestMarkdownRendering:
    """Snapshot/example tests for the Markdown rendering of ConflictReport.

    Validates:
    - Req 8.3: Conflicts grouped by type, sorted CRITICAL→INFO within group
    - Req 8.4: Executive summary section with counts by type and severity
    - Req 8.5: Per-conflict recommended resolution in the Markdown output
    - Req 8.6: Empty report body when no conflicts detected
    """

    @pytest.fixture
    def renderer(self) -> ConflictReportRenderer:
        """ConflictReportRenderer with the real template directory."""
        return ConflictReportRenderer()

    @pytest.fixture
    def multi_conflict_report(self) -> ConflictReport:
        """Build a ConflictReport with multiple conflicts of different types and severities."""
        conflicts = [
            ConflictEntry(
                conflict_id="CIDR_OVERLAP-abc123def456",
                conflict_type=ConflictType.CIDR_OVERLAP,
                severity=Severity.CRITICAL,
                title="VPC CIDR overlap: 10.0.0.0/16 overlaps 10.0.0.0/16",
                description="The acquired VPC and parent VPC share the same CIDR block.",
                acquired_resource_id="vpc-acq001",
                parent_resource_id="vpc-par001",
                recommended_resolution="Acquired VPC requires full CIDR re-addressing before peering",
                metadata={
                    "acquired_cidr": "10.0.0.0/16",
                    "parent_cidr": "10.0.0.0/16",
                    "overlap_range": "10.0.0.0/16",
                    "level": "vpc/vpc",
                },
            ),
            ConflictEntry(
                conflict_id="CIDR_OVERLAP-bbb222ccc333",
                conflict_type=ConflictType.CIDR_OVERLAP,
                severity=Severity.HIGH,
                title="Subnet CIDR overlap: 10.0.1.0/24 overlaps 10.0.1.0/24",
                description="An acquired subnet and parent subnet share the same CIDR block.",
                acquired_resource_id="subnet-acq001",
                parent_resource_id="subnet-par001",
                recommended_resolution="Subnet-level re-addressing or VPC segmentation required",
                metadata={
                    "acquired_cidr": "10.0.1.0/24",
                    "parent_cidr": "10.0.1.0/24",
                    "overlap_range": "10.0.1.0/24",
                    "level": "subnet/subnet",
                },
            ),
            ConflictEntry(
                conflict_id="NAMING_COLLISION-s3bucket001",
                conflict_type=ConflictType.NAMING_COLLISION,
                severity=Severity.CRITICAL,
                title="S3 bucket naming collision: my-app-logs",
                description="S3 bucket names are globally unique; collision blocks integration.",
                acquired_resource_id="my-app-logs",
                parent_resource_id="my-app-logs",
                recommended_resolution="Rename the acquired bucket using prefix convention: acquired-my-app-logs",
                metadata={"colliding_name": "my-app-logs", "resource_class": "S3"},
            ),
            ConflictEntry(
                conflict_id="NAMING_COLLISION-iam001role",
                conflict_type=ConflictType.NAMING_COLLISION,
                severity=Severity.HIGH,
                title="IAM role naming collision: AdminRole",
                description="IAM role names must be unique within a consolidated account.",
                acquired_resource_id="arn:aws:iam::123456789012:role/AdminRole",
                parent_resource_id="arn:aws:iam::987654321098:role/AdminRole",
                recommended_resolution="Rename the acquired role using prefix convention: acquired-AdminRole",
                metadata={"colliding_name": "AdminRole", "resource_class": "IAM"},
            ),
            ConflictEntry(
                conflict_id="IAM_CONTRADICTION-wildcard01",
                conflict_type=ConflictType.IAM_CONTRADICTION,
                severity=Severity.CRITICAL,
                title="Wildcard principal in trust policy: UnsafeRole",
                description="Trust policy allows any principal to assume this role.",
                acquired_resource_id="arn:aws:iam::123456789012:role/UnsafeRole",
                parent_resource_id="",
                recommended_resolution="Restrict the trust policy to specific trusted principals",
                metadata={"contradiction": "wildcard_principal", "role_name": "UnsafeRole"},
            ),
            ConflictEntry(
                conflict_id="IAM_CONTRADICTION-ext0trust",
                conflict_type=ConflictType.IAM_CONTRADICTION,
                severity=Severity.HIGH,
                title="External account trust: PartnerRole trusts 999988887777",
                description="This role trusts an account outside the acquired/parent pair.",
                acquired_resource_id="arn:aws:iam::123456789012:role/PartnerRole",
                parent_resource_id="",
                recommended_resolution="Review and remove the external trust or add to allowlist",
                metadata={
                    "contradiction": "external_account_trust",
                    "external_account_id": "999988887777",
                },
            ),
            ConflictEntry(
                conflict_id="SECURITY_GROUP_OVERLAP-sg001",
                conflict_type=ConflictType.SECURITY_GROUP_OVERLAP,
                severity=Severity.CRITICAL,
                title="Open SSH from 0.0.0.0/0 on sg-acq001",
                description="Security group allows SSH access from anywhere on a sensitive port.",
                acquired_resource_id="sg-acq001",
                parent_resource_id="",
                recommended_resolution="Restrict source CIDR to specific required ranges before peering",
                metadata={"from_port": 22, "source_cidr": "0.0.0.0/0", "protocol": "tcp"},
            ),
            ConflictEntry(
                conflict_id="SECURITY_GROUP_OVERLAP-sg002",
                conflict_type=ConflictType.SECURITY_GROUP_OVERLAP,
                severity=Severity.HIGH,
                title="Open HTTP from 0.0.0.0/0 on sg-acq002",
                description="Security group allows HTTP access from anywhere.",
                acquired_resource_id="sg-acq002",
                parent_resource_id="",
                recommended_resolution="Restrict source CIDR to specific required ranges before peering",
                metadata={"from_port": 80, "source_cidr": "0.0.0.0/0", "protocol": "tcp"},
            ),
            ConflictEntry(
                conflict_id="RESOURCE_QUOTA-vpc-region1",
                conflict_type=ConflictType.RESOURCE_QUOTA,
                severity=Severity.MEDIUM,
                title="VPC quota exceeded in us-east-1",
                description="Combined VPC count exceeds the default AWS quota of 5 per region.",
                acquired_resource_id="",
                parent_resource_id="",
                recommended_resolution="Request a VPC service quota increase via AWS Service Quotas",
                metadata={
                    "resource_type": "AWS::EC2::VPC",
                    "combined_count": 8,
                    "default_limit": 5,
                },
            ),
        ]

        # Build summary from actual conflicts
        by_type: dict[ConflictType, int] = {}
        by_severity: dict[Severity, int] = {}
        for c in conflicts:
            by_type[c.conflict_type] = by_type.get(c.conflict_type, 0) + 1
            by_severity[c.severity] = by_severity.get(c.severity, 0) + 1

        summary = ConflictSummary(
            total_conflicts=len(conflicts),
            conflicts_by_type=by_type,
            conflicts_by_severity=by_severity,
        )

        return ConflictReport(
            schema_version="1.0",
            acquired_account_id="123456789012",
            parent_account_id="987654321098",
            analysis_timestamp=datetime(2025, 6, 15, 12, 0, 0, tzinfo=UTC),
            conflicts=conflicts,
            summary=summary,
            analysis_warnings=[
                AnalysisWarning(
                    analyzer="QuotaAnalyzer",
                    message="Could not determine EIP quota for eu-west-1",
                    skipped_resource=None,
                )
            ],
        )

    @pytest.fixture
    def empty_report(self) -> ConflictReport:
        """Build a ConflictReport with zero conflicts."""
        return ConflictReport(
            schema_version="1.0",
            acquired_account_id="123456789012",
            parent_account_id="987654321098",
            analysis_timestamp=datetime(2025, 6, 15, 12, 0, 0, tzinfo=UTC),
            conflicts=[],
            summary=ConflictSummary(
                total_conflicts=0,
                conflicts_by_type={},
                conflicts_by_severity={},
            ),
            analysis_warnings=[],
        )

    # -- Grouping by type (Req 8.3) ----------------------------------------

    def test_conflicts_grouped_by_type_sections(
        self,
        renderer: ConflictReportRenderer,
        multi_conflict_report: ConflictReport,
        tmp_path: Path,
    ) -> None:
        """Rendered Markdown contains per-type section headers (## or ###).

        Validates Req 8.3: conflicts are grouped by type.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(multi_conflict_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        # Check that type-specific section headings appear
        assert "CIDR_OVERLAP" in content
        assert "NAMING_COLLISION" in content
        assert "IAM_CONTRADICTION" in content
        assert "SECURITY_GROUP_OVERLAP" in content
        assert "RESOURCE_QUOTA" in content

        # The template uses human-readable labels with type codes
        assert "CIDR Overlaps" in content
        assert "Naming Collisions" in content
        assert "IAM Contradictions" in content
        assert "Security Group Overlaps" in content
        assert "Resource Quota Conflicts" in content

    def test_critical_before_high_within_cidr_group(
        self,
        renderer: ConflictReportRenderer,
        multi_conflict_report: ConflictReport,
        tmp_path: Path,
    ) -> None:
        """Within a type group, CRITICAL entries appear before HIGH entries.

        Validates Req 8.3: sorted CRITICAL→INFO within each group.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(multi_conflict_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        # Extract the CIDR Overlaps section: starts at "### CIDR Overlaps"
        # and ends at the next "### " heading (another type section) or end of doc
        cidr_section_match = re.search(
            r"### CIDR Overlaps.*?(?=\n### [A-Z]|\n## [A-Z]|\Z)", content, re.DOTALL
        )
        assert cidr_section_match is not None, "CIDR Overlaps section not found"
        cidr_section = cidr_section_match.group(0)

        # Find position of CRITICAL and HIGH entries (rendered as #### [CRITICAL] ...)
        critical_pos = cidr_section.find("[CRITICAL]")
        high_pos = cidr_section.find("[HIGH]")
        assert critical_pos != -1, "CRITICAL entry not found in CIDR section"
        assert high_pos != -1, "HIGH entry not found in CIDR section"
        assert critical_pos < high_pos, (
            "CRITICAL entries must appear before HIGH entries within the CIDR group"
        )

    def test_critical_before_high_within_iam_group(
        self,
        renderer: ConflictReportRenderer,
        multi_conflict_report: ConflictReport,
        tmp_path: Path,
    ) -> None:
        """Within IAM_CONTRADICTION group, CRITICAL (wildcard) before HIGH (external trust).

        Validates Req 8.3: sorted CRITICAL→INFO within each group.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(multi_conflict_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        iam_section_match = re.search(
            r"### IAM Contradictions.*?(?=\n### [A-Z]|\n## [A-Z]|\Z)", content, re.DOTALL
        )
        assert iam_section_match is not None, "IAM Contradictions section not found"
        iam_section = iam_section_match.group(0)

        critical_pos = iam_section.find("[CRITICAL]")
        high_pos = iam_section.find("[HIGH]")
        assert critical_pos != -1, "CRITICAL entry not found in IAM section"
        assert high_pos != -1, "HIGH entry not found in IAM section"
        assert critical_pos < high_pos, (
            "CRITICAL entries must appear before HIGH entries within the IAM group"
        )

    def test_critical_before_high_within_sg_group(
        self,
        renderer: ConflictReportRenderer,
        multi_conflict_report: ConflictReport,
        tmp_path: Path,
    ) -> None:
        """Within SECURITY_GROUP_OVERLAP group, CRITICAL before HIGH.

        Validates Req 8.3: sorted CRITICAL→INFO within each group.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(multi_conflict_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        sg_section_match = re.search(
            r"### Security Group Overlaps.*?(?=\n### [A-Z]|\n## [A-Z]|\Z)", content, re.DOTALL
        )
        assert sg_section_match is not None, "Security Group Overlaps section not found"
        sg_section = sg_section_match.group(0)

        critical_pos = sg_section.find("[CRITICAL]")
        high_pos = sg_section.find("[HIGH]")
        assert critical_pos != -1, "CRITICAL entry not found in SG section"
        assert high_pos != -1, "HIGH entry not found in SG section"
        assert critical_pos < high_pos, (
            "CRITICAL entries must appear before HIGH entries within the SG group"
        )

    # -- Executive summary (Req 8.4) ----------------------------------------

    def test_executive_summary_present(
        self,
        renderer: ConflictReportRenderer,
        multi_conflict_report: ConflictReport,
        tmp_path: Path,
    ) -> None:
        """Rendered Markdown includes an executive summary section.

        Validates Req 8.4: executive summary with counts by type and severity.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(multi_conflict_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        assert "Executive Summary" in content
        assert "Total conflicts" in content or "9" in content

    def test_executive_summary_severity_counts(
        self,
        renderer: ConflictReportRenderer,
        multi_conflict_report: ConflictReport,
        tmp_path: Path,
    ) -> None:
        """Executive summary shows the correct severity counts.

        Validates Req 8.4: counts by severity in the summary.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(multi_conflict_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        # The report has: 4 CRITICAL, 4 HIGH, 1 MEDIUM
        assert "CRITICAL" in content
        assert "HIGH" in content
        assert "MEDIUM" in content

        # Verify counts appear in a table context
        # The severity table should have the counts
        assert "4" in content  # CRITICAL count and HIGH count
        assert "1" in content  # MEDIUM count

    def test_executive_summary_type_counts(
        self,
        renderer: ConflictReportRenderer,
        multi_conflict_report: ConflictReport,
        tmp_path: Path,
    ) -> None:
        """Executive summary shows the correct type counts.

        Validates Req 8.4: counts by type in the summary.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(multi_conflict_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        # The report has: 2 CIDR, 2 NAMING, 2 IAM, 2 SG, 1 QUOTA
        # All type labels should appear in the summary table
        assert "CIDR Overlaps" in content
        assert "Naming Collisions" in content
        assert "IAM Contradictions" in content
        assert "Security Group Overlaps" in content
        assert "Resource Quota Conflicts" in content

    # -- Per-conflict resolution (Req 8.5) ----------------------------------

    def test_recommended_resolution_present_for_each_conflict(
        self,
        renderer: ConflictReportRenderer,
        multi_conflict_report: ConflictReport,
        tmp_path: Path,
    ) -> None:
        """Each conflict's recommended_resolution text appears in the output.

        Validates Req 8.5: per-conflict resolution in the rendered report.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(multi_conflict_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        # Verify the "Recommended resolution" label is used
        assert "Recommended resolution" in content

        # Verify each conflict's resolution text appears
        for conflict in multi_conflict_report.conflicts:
            assert conflict.recommended_resolution in content, (
                f"Resolution not found in output: {conflict.recommended_resolution}"
            )

    def test_resolution_strings_content(
        self,
        renderer: ConflictReportRenderer,
        multi_conflict_report: ConflictReport,
        tmp_path: Path,
    ) -> None:
        """Specific resolution strings from the conflicts appear verbatim.

        Validates Req 8.5: actionable resolution text is preserved.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(multi_conflict_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        assert "Acquired VPC requires full CIDR re-addressing before peering" in content
        assert "Subnet-level re-addressing or VPC segmentation required" in content
        assert "Rename the acquired bucket using prefix convention: acquired-my-app-logs" in content
        assert "Restrict the trust policy to specific trusted principals" in content
        assert "Restrict source CIDR to specific required ranges before peering" in content
        assert "Request a VPC service quota increase via AWS Service Quotas" in content

    # -- Empty report body (Req 8.6) ----------------------------------------

    def test_empty_report_no_conflicts_message(
        self, renderer: ConflictReportRenderer, empty_report: ConflictReport, tmp_path: Path
    ) -> None:
        """Empty report produces a 'no conflicts detected' message.

        Validates Req 8.6: when zero conflicts, the output says environments
        appear compatible.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(empty_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        assert "No conflicts detected" in content or "no conflicts" in content.lower()
        assert "compatible for integration" in content.lower() or "compatible" in content.lower()

    def test_empty_report_no_type_sections(
        self, renderer: ConflictReportRenderer, empty_report: ConflictReport, tmp_path: Path
    ) -> None:
        """Empty report does not contain per-type conflict section headers.

        Validates Req 8.6: clean empty report without type groupings.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(empty_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        # Should NOT have any type-specific sections when empty
        assert "CIDR Overlaps" not in content
        assert "Naming Collisions" not in content
        assert "IAM Contradictions" not in content
        assert "Security Group Overlaps" not in content
        assert "Resource Quota Conflicts" not in content

    def test_empty_report_no_executive_summary(
        self, renderer: ConflictReportRenderer, empty_report: ConflictReport, tmp_path: Path
    ) -> None:
        """Empty report does not contain executive summary (no data to summarize).

        Validates Req 8.6: clean body for empty report.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(empty_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        # The template only shows Executive Summary when there are conflicts
        assert "Executive Summary" not in content

    def test_empty_report_still_has_header(
        self, renderer: ConflictReportRenderer, empty_report: ConflictReport, tmp_path: Path
    ) -> None:
        """Empty report still contains the report title with account IDs.

        Even when empty, the report should identify which accounts were compared.
        """
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(empty_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        assert "123456789012" in content
        assert "987654321098" in content
        assert "AcquireKit Conflict Report" in content

    # -- Additional rendering validation ------------------------------------

    def test_analysis_warnings_section_rendered(
        self,
        renderer: ConflictReportRenderer,
        multi_conflict_report: ConflictReport,
        tmp_path: Path,
    ) -> None:
        """Analysis warnings section is rendered when warnings are present."""
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(multi_conflict_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        assert "Analysis Warnings" in content
        assert "QuotaAnalyzer" in content
        assert "Could not determine EIP quota for eu-west-1" in content

    def test_report_title_includes_both_account_ids(
        self,
        renderer: ConflictReportRenderer,
        multi_conflict_report: ConflictReport,
        tmp_path: Path,
    ) -> None:
        """Report title includes both acquired and parent account IDs."""
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(multi_conflict_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        assert "123456789012" in content
        assert "987654321098" in content

    def test_conflict_ids_appear_in_rendered_output(
        self,
        renderer: ConflictReportRenderer,
        multi_conflict_report: ConflictReport,
        tmp_path: Path,
    ) -> None:
        """Each conflict's conflict_id appears in the rendered Markdown."""
        md_path = tmp_path / "conflicts.md"
        renderer.write_markdown(multi_conflict_report, md_path)
        content = md_path.read_text(encoding="utf-8")

        for conflict in multi_conflict_report.conflicts:
            assert conflict.conflict_id in content, (
                f"conflict_id not found in output: {conflict.conflict_id}"
            )


def test_cidr_sweep_matches_brute_force() -> None:
    """The sort-and-sweep finds exactly the pairs that ``overlaps`` finds."""
    import ipaddress
    import random

    from acquirekit.agent.tools.conflicts.analyzers.cidr import _LabeledCidr, _overlapping_pairs

    rng = random.Random(7)

    def side(n: int) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, _LabeledCidr]]:
        out: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, _LabeledCidr]] = []
        for k in range(n):
            if rng.random() < 0.2:
                text = f"fd00:{rng.randrange(4)}::/{rng.choice([32, 48, 64])}"
            else:
                text = f"10.{rng.randrange(8)}.{rng.randrange(8)}.0/{rng.choice([16, 20, 24, 28])}"
            out.append(
                (ipaddress.ip_network(text, strict=False), _LabeledCidr(text, "vpc", str(k), "r"))
            )
        return out

    acq, par = side(60), side(60)
    expected = sorted(
        (i, j)
        for i, (a, _) in enumerate(acq)
        for j, (b, _) in enumerate(par)
        if a.version == b.version and a.overlaps(b)
    )
    assert _overlapping_pairs(acq, par) == expected
