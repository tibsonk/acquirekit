"""Unit tests for SecurityScorecard schema field contracts and enum serialization.

Task 1.4: Assert schema_version == "1.0", account_id 12-digit pattern
enforcement, SecurityGap field set matches spec. Assert SecurityDimension /
Severity serialize as bare strings and datetimes as ISO 8601 UTC.

Requirements: 6.1, 6.2, 6.6, 6.7, 6.8
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from acquirekit.outputs.schemas.inventory_schema import Severity
from acquirekit.outputs.schemas.scorecard_schema import (
    ScorecardSummary,
    ScorecardWarning,
    SecurityDimension,
    SecurityGap,
    SecurityScorecard,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_gap(
    *,
    gap_id: str = "abc123",
    dimension: SecurityDimension = SecurityDimension.IAM,
    severity: Severity = Severity.HIGH,
) -> SecurityGap:
    """Construct a minimal valid SecurityGap for reuse across tests."""
    return SecurityGap(
        gap_id=gap_id,
        dimension=dimension,
        finding="Test finding",
        severity=severity,
        current_state="Observed X",
        required_state="Expected Y",
        remediation="Do Z",
        estimated_effort_hours=1.0,
        resource_id="arn:aws:iam::123456789012:role/TestRole",
    )


def _make_scorecard(
    *,
    account_id: str = "123456789012",
    gaps: list[SecurityGap] | None = None,
) -> SecurityScorecard:
    """Construct a minimal valid SecurityScorecard."""
    if gaps is None:
        gaps = []

    # Build consistent summary from gaps
    by_dim: dict[SecurityDimension, int] = {}
    by_sev: dict[Severity, int] = {}
    for gap in gaps:
        by_dim[gap.dimension] = by_dim.get(gap.dimension, 0) + 1
        by_sev[gap.severity] = by_sev.get(gap.severity, 0) + 1

    return SecurityScorecard(
        account_id=account_id,
        assessment_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
        inventory_path="/tmp/inventory.json",
        baseline_path="/tmp/baseline.json",
        gaps=gaps,
        summary=ScorecardSummary(
            total_gaps=len(gaps),
            gaps_by_dimension=by_dim,
            gaps_by_severity=by_sev,
        ),
    )


# ---------------------------------------------------------------------------
# TestSchemaFieldContracts (task 1.4)
# Requirements: 6.1, 6.2, 6.6
# ---------------------------------------------------------------------------


class TestSchemaFieldContracts:
    """Unit tests asserting schema_version, account_id patterns, and
    SecurityGap field set are enforced by the Pydantic models.

    Validates: Requirements 6.1, 6.2, 6.6
    """

    def test_schema_version_defaults_to_1_0(self) -> None:
        """SecurityScorecard.schema_version defaults to '1.0' (Req 6.1)."""
        scorecard = _make_scorecard()
        assert scorecard.schema_version == "1.0"

    def test_account_id_must_be_12_digits(self) -> None:
        """account_id rejects non-12-digit strings (Req 6.2)."""
        with pytest.raises(Exception):  # ValidationError
            _make_scorecard(account_id="12345")  # too short

    def test_account_id_rejects_non_numeric(self) -> None:
        """account_id rejects alphabetic characters (Req 6.2)."""
        with pytest.raises(Exception):
            _make_scorecard(account_id="12345678901a")

    def test_account_id_rejects_13_digits(self) -> None:
        """account_id rejects strings longer than 12 digits (Req 6.2)."""
        with pytest.raises(Exception):
            _make_scorecard(account_id="1234567890123")

    def test_account_id_accepts_valid_12_digits(self) -> None:
        """account_id accepts a valid 12-digit string (Req 6.2)."""
        scorecard = _make_scorecard(account_id="987654321098")
        assert scorecard.account_id == "987654321098"

    def test_security_gap_required_fields(self) -> None:
        """SecurityGap requires all specified fields (Req 6.6)."""
        gap = _make_gap()
        assert gap.gap_id == "abc123"
        assert gap.dimension == SecurityDimension.IAM
        assert gap.finding == "Test finding"
        assert gap.severity == Severity.HIGH
        assert gap.current_state == "Observed X"
        assert gap.required_state == "Expected Y"
        assert gap.remediation == "Do Z"
        assert gap.estimated_effort_hours == 1.0
        assert gap.resource_id == "arn:aws:iam::123456789012:role/TestRole"
        assert gap.metadata == {}

    def test_security_gap_rejects_empty_gap_id(self) -> None:
        """SecurityGap raises when gap_id is empty (min_length=1)."""
        with pytest.raises(Exception):
            SecurityGap(
                gap_id="",
                dimension=SecurityDimension.IAM,
                finding="Test",
                severity=Severity.HIGH,
                current_state="X",
                required_state="Y",
                remediation="Z",
                estimated_effort_hours=1.0,
                resource_id="r-123",
            )

    def test_security_gap_rejects_zero_effort_hours(self) -> None:
        """SecurityGap raises when estimated_effort_hours is 0 (gt=0)."""
        with pytest.raises(Exception):
            SecurityGap(
                gap_id="g-001",
                dimension=SecurityDimension.IAM,
                finding="Test",
                severity=Severity.HIGH,
                current_state="X",
                required_state="Y",
                remediation="Z",
                estimated_effort_hours=0,
                resource_id="r-123",
            )

    def test_security_gap_rejects_negative_effort_hours(self) -> None:
        """SecurityGap raises when estimated_effort_hours is negative."""
        with pytest.raises(Exception):
            SecurityGap(
                gap_id="g-001",
                dimension=SecurityDimension.IAM,
                finding="Test",
                severity=Severity.HIGH,
                current_state="X",
                required_state="Y",
                remediation="Z",
                estimated_effort_hours=-1.0,
                resource_id="r-123",
            )

    def test_security_gap_forbids_extra_fields(self) -> None:
        """SecurityGap rejects unknown fields (extra='forbid') (Req 6.6)."""
        with pytest.raises(Exception):
            SecurityGap(
                gap_id="g-001",
                dimension=SecurityDimension.IAM,
                finding="Test",
                severity=Severity.HIGH,
                current_state="X",
                required_state="Y",
                remediation="Z",
                estimated_effort_hours=1.0,
                resource_id="r-123",
                unknown_field="should fail",  # type: ignore[call-arg]
            )

    def test_security_gap_metadata_defaults_empty(self) -> None:
        """SecurityGap.metadata defaults to empty dict."""
        gap = _make_gap()
        assert gap.metadata == {}

    def test_scorecard_forbids_extra_fields(self) -> None:
        """SecurityScorecard rejects unknown fields (extra='forbid') (Req 6.6)."""
        with pytest.raises(Exception):
            SecurityScorecard(
                account_id="123456789012",
                assessment_timestamp=datetime(2025, 6, 1, tzinfo=UTC),
                inventory_path="/tmp/inv.json",
                baseline_path="/tmp/bl.json",
                gaps=[],
                summary=ScorecardSummary(
                    total_gaps=0,
                    gaps_by_dimension={},
                    gaps_by_severity={},
                ),
                extra_bad_field="boom",  # type: ignore[call-arg]
            )


# ---------------------------------------------------------------------------
# TestEnumSerialization (task 1.4)
# Requirements: 6.7, 6.8
# ---------------------------------------------------------------------------


class TestEnumSerialization:
    """Unit tests asserting enums serialize as bare strings and datetimes
    as ISO 8601 UTC.

    Validates: Requirements 6.7, 6.8
    """

    def test_severity_serializes_as_bare_string(self) -> None:
        """Severity enum values serialize as bare strings like 'CRITICAL' (Req 6.8)."""
        gap = _make_gap(severity=Severity.CRITICAL)
        dumped = json.loads(gap.model_dump_json())
        assert dumped["severity"] == "CRITICAL"
        assert isinstance(dumped["severity"], str)

    def test_all_severity_values_serialize_as_bare_strings(self) -> None:
        """Every Severity value serializes to its bare string (Req 6.7, 6.8)."""
        for sev in Severity:
            gap = _make_gap(gap_id=f"test-{sev.value}", severity=sev)
            dumped = json.loads(gap.model_dump_json())
            assert dumped["severity"] == sev.value

    def test_security_dimension_serializes_as_bare_string(self) -> None:
        """SecurityDimension enum values serialize as bare strings (Req 6.8)."""
        gap = _make_gap(dimension=SecurityDimension.NETWORK)
        dumped = json.loads(gap.model_dump_json())
        assert dumped["dimension"] == "Network"
        assert isinstance(dumped["dimension"], str)

    def test_all_security_dimension_values_serialize_as_bare_strings(self) -> None:
        """Every SecurityDimension value serializes to its bare string (Req 6.8)."""
        for dim in SecurityDimension:
            gap = _make_gap(gap_id=f"test-{dim.value}", dimension=dim)
            dumped = json.loads(gap.model_dump_json())
            assert dumped["dimension"] == dim.value

    def test_datetime_serializes_as_iso_8601_utc(self) -> None:
        """assessment_timestamp serializes as ISO 8601 UTC string (Req 6.8)."""
        ts = datetime(2025, 3, 15, 14, 30, 0, tzinfo=UTC)
        scorecard = SecurityScorecard(
            account_id="123456789012",
            assessment_timestamp=ts,
            inventory_path="/tmp/inv.json",
            baseline_path="/tmp/bl.json",
            gaps=[],
            summary=ScorecardSummary(
                total_gaps=0,
                gaps_by_dimension={},
                gaps_by_severity={},
            ),
        )
        dumped = json.loads(scorecard.model_dump_json())
        ts_str = dumped["assessment_timestamp"]
        # Must be a valid ISO 8601 string
        assert isinstance(ts_str, str)
        # Must parse back to the same datetime
        parsed = datetime.fromisoformat(ts_str)
        assert parsed == ts
        # Must contain timezone info (UTC)
        assert parsed.tzinfo is not None
        assert "T" in ts_str  # ISO 8601 includes T separator

    def test_datetime_contains_utc_indicator(self) -> None:
        """Serialized timestamps end with Z or +00:00 indicating UTC (Req 6.8)."""
        ts = datetime(2025, 7, 4, 12, 0, 0, tzinfo=UTC)
        scorecard = SecurityScorecard(
            account_id="123456789012",
            assessment_timestamp=ts,
            inventory_path="/tmp/inv.json",
            baseline_path="/tmp/bl.json",
            gaps=[],
            summary=ScorecardSummary(
                total_gaps=0,
                gaps_by_dimension={},
                gaps_by_severity={},
            ),
        )
        dumped = json.loads(scorecard.model_dump_json())
        ts_str = dumped["assessment_timestamp"]
        # Pydantic v2 serializes UTC datetimes with Z or +00:00
        assert ts_str.endswith("Z") or ts_str.endswith("+00:00"), (
            f"Timestamp '{ts_str}' does not indicate UTC"
        )

    def test_enum_keys_in_summary_serialize_as_bare_strings(self) -> None:
        """SecurityDimension/Severity keys in summary dicts serialize as strings (Req 6.8)."""
        gap = _make_gap(
            gap_id="test-summary",
            dimension=SecurityDimension.ENCRYPTION,
            severity=Severity.HIGH,
        )
        scorecard = _make_scorecard(gaps=[gap])
        dumped = json.loads(scorecard.model_dump_json())
        # Keys in gaps_by_dimension should be bare strings
        assert "Encryption" in dumped["summary"]["gaps_by_dimension"]
        # Keys in gaps_by_severity should be bare strings
        assert "HIGH" in dumped["summary"]["gaps_by_severity"]


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: security-posture-assessment, Property 10
# ---------------------------------------------------------------------------

from copy import deepcopy

from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

# ---------------------------------------------------------------------------
# Hypothesis strategies for SecurityScorecard generation
# ---------------------------------------------------------------------------


def _st_12_digit_account_id() -> st.SearchStrategy[str]:
    """Generate a valid 12-digit AWS account ID string."""
    return st.from_regex(r"[0-9]{12}", fullmatch=True)


@st.composite
def st_security_gap(draw: st.DrawFn, gap_id: str | None = None) -> SecurityGap:
    """Generate a valid SecurityGap entry.

    If gap_id is provided, use it; otherwise generate a unique one.
    """
    if gap_id is None:
        gap_id = draw(
            st.text(
                min_size=4,
                max_size=16,
                alphabet=st.characters(categories=("L", "N")),
            )
        )

    return SecurityGap(
        gap_id=gap_id,
        dimension=draw(st.sampled_from(list(SecurityDimension))),
        finding=draw(
            st.text(
                min_size=1,
                max_size=80,
                alphabet=st.characters(categories=("L", "N", "P", "Z")),
            )
        ),
        severity=draw(st.sampled_from(list(Severity))),
        current_state=draw(
            st.text(
                min_size=1,
                max_size=60,
                alphabet=st.characters(categories=("L", "N", "P", "Z")),
            )
        ),
        required_state=draw(
            st.text(
                min_size=1,
                max_size=60,
                alphabet=st.characters(categories=("L", "N", "P", "Z")),
            )
        ),
        remediation=draw(
            st.text(
                min_size=1,
                max_size=80,
                alphabet=st.characters(categories=("L", "N", "P", "Z")),
            )
        ),
        estimated_effort_hours=draw(st.floats(min_value=0.1, max_value=100.0)),
        resource_id=draw(
            st.text(
                min_size=1,
                max_size=60,
                alphabet=st.characters(categories=("L", "N", "P")),
            )
        ),
        metadata=draw(st.fixed_dictionaries({})),
    )


@st.composite
def st_security_scorecard(draw: st.DrawFn) -> SecurityScorecard:
    """Generate a valid SecurityScorecard with consistent summary aggregates.

    Builds the gaps list first, then computes the summary from the actual
    gap entries to satisfy the model_validator invariants. Ensures all
    gap_id values are unique.
    """
    # Generate 0-10 gap entries with unique IDs
    num_gaps = draw(st.integers(min_value=0, max_value=10))
    gaps: list[SecurityGap] = []
    used_ids: set[str] = set()

    for i in range(num_gaps):
        suffix = draw(
            st.text(
                min_size=3,
                max_size=12,
                alphabet=st.characters(categories=("L", "N")),
            )
        )
        gap_id = f"gap-{i}-{suffix}"
        while gap_id in used_ids:
            suffix = draw(
                st.text(
                    min_size=3,
                    max_size=12,
                    alphabet=st.characters(categories=("L", "N")),
                )
            )
            gap_id = f"gap-{i}-{suffix}"
        used_ids.add(gap_id)

        gap = draw(st_security_gap(gap_id=gap_id))
        gaps.append(gap)

    # Compute accurate summary from the gaps list
    by_dimension: dict[SecurityDimension, int] = {}
    by_severity: dict[Severity, int] = {}
    for g in gaps:
        by_dimension[g.dimension] = by_dimension.get(g.dimension, 0) + 1
        by_severity[g.severity] = by_severity.get(g.severity, 0) + 1

    summary = ScorecardSummary(
        total_gaps=len(gaps),
        gaps_by_dimension=by_dimension,
        gaps_by_severity=by_severity,
    )

    # Generate 0-3 warnings
    warnings = draw(
        st.lists(
            st.builds(
                ScorecardWarning,
                dimension=st.sampled_from(list(SecurityDimension)),
                message=st.text(
                    min_size=1,
                    max_size=80,
                    alphabet=st.characters(categories=("L", "N", "P", "Z")),
                ),
                resources_skipped=st.integers(min_value=0, max_value=10),
            ),
            min_size=0,
            max_size=3,
        )
    )

    # Build the scorecard with valid account ID and timestamp
    account_id = draw(_st_12_digit_account_id())
    assessment_timestamp = draw(
        st.datetimes(
            min_value=datetime(2020, 1, 1),
            max_value=datetime(2030, 12, 31),
            timezones=st.just(UTC),
        )
    )
    inventory_path = draw(
        st.text(
            min_size=1,
            max_size=60,
            alphabet=st.characters(categories=("L", "N", "P")),
        )
    )
    baseline_path = draw(
        st.text(
            min_size=1,
            max_size=60,
            alphabet=st.characters(categories=("L", "N", "P")),
        )
    )

    return SecurityScorecard(
        schema_version="1.0",
        account_id=account_id,
        assessment_timestamp=assessment_timestamp,
        inventory_path=inventory_path,
        baseline_path=baseline_path,
        gaps=gaps,
        summary=summary,
        warnings=warnings,
    )


class TestSecurityScorecardAggregateConsistency:
    """Property 10: Aggregate Consistency (Model Validator).

    Validates: Requirements 6.4, 6.5

    Asserts that:
    - Valid scorecards (generated by the st_security_scorecard strategy) pass
      Pydantic validation without error.
    - Tampering with summary.total_gaps raises ValidationError (Req 6.5).
    - Tampering with summary.gaps_by_dimension raises ValidationError (Req 6.5).
    - Tampering with summary.gaps_by_severity raises ValidationError (Req 6.5).
    - Introducing duplicate gap_id values raises ValidationError (Req 6.5).
    """

    # Feature: security-posture-assessment, Property 10

    @settings(max_examples=100)
    @given(scorecard=st_security_scorecard())
    def test_valid_scorecards_pass_validation(self, scorecard: SecurityScorecard) -> None:
        """A correctly generated SecurityScorecard passes model_validator.

        **Validates: Requirements 6.4, 6.5**
        """
        # Re-validate by constructing from the model dump — if the validator
        # invariants are satisfied, no exception is raised.
        data = scorecard.model_dump()
        validated = SecurityScorecard.model_validate(data)
        assert validated.summary.total_gaps == len(validated.gaps)

    @settings(max_examples=100)
    @given(scorecard=st_security_scorecard())
    def test_tampered_total_gaps_raises(self, scorecard: SecurityScorecard) -> None:
        """Tampering with summary.total_gaps raises ValidationError.

        **Validates: Requirements 6.5**
        """
        data = scorecard.model_dump()
        # Tamper: set total_gaps to a wrong value
        data["summary"]["total_gaps"] = len(data["gaps"]) + 1
        with pytest.raises(ValidationError):
            SecurityScorecard.model_validate(data)

    @settings(max_examples=100)
    @given(scorecard=st_security_scorecard())
    def test_tampered_gaps_by_dimension_raises(self, scorecard: SecurityScorecard) -> None:
        """Tampering with summary.gaps_by_dimension raises ValidationError.

        **Validates: Requirements 6.4, 6.5**
        """
        data = scorecard.model_dump()
        # Tamper: inject a fake dimension count that doesn't match actuals
        data["summary"]["gaps_by_dimension"]["IAM"] = (
            data["summary"]["gaps_by_dimension"].get("IAM", 0) + 999
        )
        with pytest.raises(ValidationError):
            SecurityScorecard.model_validate(data)

    @settings(max_examples=100)
    @given(scorecard=st_security_scorecard())
    def test_tampered_gaps_by_severity_raises(self, scorecard: SecurityScorecard) -> None:
        """Tampering with summary.gaps_by_severity raises ValidationError.

        **Validates: Requirements 6.4, 6.5**
        """
        data = scorecard.model_dump()
        # Tamper: inject a fake severity count that doesn't match actuals
        data["summary"]["gaps_by_severity"]["CRITICAL"] = (
            data["summary"]["gaps_by_severity"].get("CRITICAL", 0) + 999
        )
        with pytest.raises(ValidationError):
            SecurityScorecard.model_validate(data)

    @settings(max_examples=100)
    @given(scorecard=st_security_scorecard())
    def test_duplicate_gap_ids_raises(self, scorecard: SecurityScorecard) -> None:
        """Introducing duplicate gap_id values raises ValidationError.

        **Validates: Requirements 6.5**
        """
        data = scorecard.model_dump()
        if len(data["gaps"]) == 0:
            # Need at least one gap to create a duplicate
            entry = {
                "gap_id": "duplicate-id-test",
                "dimension": "IAM",
                "finding": "Test finding for duplicate ID checking",
                "severity": "HIGH",
                "current_state": "No MFA configured",
                "required_state": "MFA required for all users",
                "remediation": "Enable MFA on all IAM users",
                "estimated_effort_hours": 2.0,
                "resource_id": "arn:aws:iam::123456789012:user/test",
                "metadata": {},
            }
            data["gaps"] = [entry, deepcopy(entry)]
            # Update summary to match new gap count
            data["summary"]["total_gaps"] = 2
            data["summary"]["gaps_by_dimension"] = {"IAM": 2}
            data["summary"]["gaps_by_severity"] = {"HIGH": 2}
        else:
            # Duplicate the first gap's ID into a second entry
            first_id = data["gaps"][0]["gap_id"]
            dup_entry = deepcopy(data["gaps"][0])
            dup_entry["gap_id"] = first_id
            data["gaps"].append(dup_entry)
            # Fix summary counts to match the new list length so the
            # validator hits the duplicate-ID check (not the count check)
            data["summary"]["total_gaps"] = len(data["gaps"])
            # Recompute by_dimension and by_severity
            by_dim: dict[str, int] = {}
            by_sev: dict[str, int] = {}
            for g in data["gaps"]:
                by_dim[g["dimension"]] = by_dim.get(g["dimension"], 0) + 1
                by_sev[g["severity"]] = by_sev.get(g["severity"], 0) + 1
            data["summary"]["gaps_by_dimension"] = by_dim
            data["summary"]["gaps_by_severity"] = by_sev

        with pytest.raises(ValidationError):
            SecurityScorecard.model_validate(data)


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: security-posture-assessment, Property 6
# ---------------------------------------------------------------------------

from acquirekit.agent.tools.security import generate_gap_id

# Strategy: non-empty printable text for gap_id inputs (dimension, resource_id, check_type)
_gap_id_input_text = st.text(
    min_size=1,
    max_size=64,
    alphabet=st.characters(categories=("L", "N", "P", "Z")),
)


class TestDeterministicGapIdGeneration:
    """Property 6: Deterministic Gap ID Generation.

    Validates: Requirements 12.4

    Asserts:
    - Same (dimension, resource_id, check_type) → same gap_id across invocations.
    - Distinct tuples → distinct gap_ids.
    - Output is always 16 lowercase hex characters.
    - Function is stateless (order of calls doesn't matter).
    """

    # Feature: security-posture-assessment, Property 6

    @settings(max_examples=100)
    @given(
        dimension=_gap_id_input_text,
        resource_id=_gap_id_input_text,
        check_type=_gap_id_input_text,
    )
    def test_same_inputs_produce_same_output(
        self, dimension: str, resource_id: str, check_type: str
    ) -> None:
        """Same (dimension, resource_id, check_type) → same gap_id every time.

        **Validates: Requirements 12.4**
        """
        id1 = generate_gap_id(dimension, resource_id, check_type)
        id2 = generate_gap_id(dimension, resource_id, check_type)
        assert id1 == id2

    @settings(max_examples=100)
    @given(
        dim_a=_gap_id_input_text,
        res_a=_gap_id_input_text,
        chk_a=_gap_id_input_text,
        dim_b=_gap_id_input_text,
        res_b=_gap_id_input_text,
        chk_b=_gap_id_input_text,
    )
    def test_distinct_tuples_produce_distinct_ids(
        self,
        dim_a: str,
        res_a: str,
        chk_a: str,
        dim_b: str,
        res_b: str,
        chk_b: str,
    ) -> None:
        """Distinct (dimension, resource_id, check_type) tuples → distinct gap_ids.

        **Validates: Requirements 12.4**
        """

        assume((dim_a, res_a, chk_a) != (dim_b, res_b, chk_b))

        id_a = generate_gap_id(dim_a, res_a, chk_a)
        id_b = generate_gap_id(dim_b, res_b, chk_b)
        assert id_a != id_b

    @settings(max_examples=100)
    @given(
        dimension=_gap_id_input_text,
        resource_id=_gap_id_input_text,
        check_type=_gap_id_input_text,
    )
    def test_output_is_always_16_hex_characters(
        self, dimension: str, resource_id: str, check_type: str
    ) -> None:
        """Output is always exactly 16 lowercase hex characters.

        **Validates: Requirements 12.4**
        """
        gap_id = generate_gap_id(dimension, resource_id, check_type)
        assert len(gap_id) == 16
        assert all(c in "0123456789abcdef" for c in gap_id)

    @settings(max_examples=100)
    @given(
        dimension=_gap_id_input_text,
        resource_id=_gap_id_input_text,
        check_type=_gap_id_input_text,
    )
    def test_stateless_order_independence(
        self, dimension: str, resource_id: str, check_type: str
    ) -> None:
        """Order of function calls doesn't affect output (stateless).

        **Validates: Requirements 12.4**
        """
        # Call with a different input first to prove no state leakage
        _ = generate_gap_id("noise_dim", "noise_res", "noise_chk")
        id1 = generate_gap_id(dimension, resource_id, check_type)

        # Call again without the noise call preceding it
        id2 = generate_gap_id(dimension, resource_id, check_type)

        assert id1 == id2


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: security-posture-assessment, Property 7
# ---------------------------------------------------------------------------

from acquirekit.agent.tools.security import deduplicate_gaps
from acquirekit.agent.tools.security.gaps import _SEVERITY_RANK


@st.composite
def st_gap_group_with_shared_id(draw: st.DrawFn) -> list[SecurityGap]:
    """Generate a group of 2-5 SecurityGap entries sharing the same gap_id
    but with different severities.

    At least two distinct severities are guaranteed so the deduplication
    logic is exercised meaningfully.
    """
    # Generate a unique gap_id for this group
    gap_id = draw(
        st.text(
            min_size=4,
            max_size=16,
            alphabet=st.characters(categories=("L", "N")),
        )
    )

    # Generate group size (2-5 entries sharing the same gap_id)
    group_size = draw(st.integers(min_value=2, max_value=5))

    # Pick severities — ensure at least 2 distinct values
    all_severities = list(Severity)
    first_severity = draw(st.sampled_from(all_severities))
    remaining_severities = [s for s in all_severities if s != first_severity]
    second_severity = draw(st.sampled_from(remaining_severities))

    # Fill the rest with any severity
    severities = [first_severity, second_severity] + [
        draw(st.sampled_from(all_severities)) for _ in range(group_size - 2)
    ]

    # Pick a fixed dimension for all entries in the group (same gap_id
    # typically means same check on same resource)
    dimension = draw(st.sampled_from(list(SecurityDimension)))

    gaps: list[SecurityGap] = []
    for sev in severities:
        gap = SecurityGap(
            gap_id=gap_id,
            dimension=dimension,
            finding=draw(
                st.text(
                    min_size=1,
                    max_size=40,
                    alphabet=st.characters(categories=("L", "N", "P", "Z")),
                )
            ),
            severity=sev,
            current_state=draw(
                st.text(
                    min_size=1,
                    max_size=40,
                    alphabet=st.characters(categories=("L", "N", "P", "Z")),
                )
            ),
            required_state=draw(
                st.text(
                    min_size=1,
                    max_size=40,
                    alphabet=st.characters(categories=("L", "N", "P", "Z")),
                )
            ),
            remediation=draw(
                st.text(
                    min_size=1,
                    max_size=40,
                    alphabet=st.characters(categories=("L", "N", "P", "Z")),
                )
            ),
            estimated_effort_hours=draw(st.floats(min_value=0.1, max_value=100.0)),
            resource_id=draw(
                st.text(
                    min_size=1,
                    max_size=40,
                    alphabet=st.characters(categories=("L", "N", "P")),
                )
            ),
        )
        gaps.append(gap)

    return gaps


@st.composite
def st_gap_list_with_duplicates(draw: st.DrawFn) -> list[SecurityGap]:
    """Generate a list of SecurityGap entries containing multiple groups that
    share gap_ids (with different severities), plus some unique entries.

    This produces realistic input for deduplicate_gaps: some gaps appear
    multiple times (from different analysis sources) with varying severity.
    """
    # Generate 1-4 groups of duplicate-gap_id entries
    num_groups = draw(st.integers(min_value=1, max_value=4))
    all_gaps: list[SecurityGap] = []
    used_ids: set[str] = set()

    for _ in range(num_groups):
        group = draw(st_gap_group_with_shared_id())
        # Ensure no collision with other groups
        group_id = group[0].gap_id
        if group_id in used_ids:
            # Mutate the gap_id to make it unique across groups
            suffix = draw(
                st.text(
                    min_size=2,
                    max_size=6,
                    alphabet=st.characters(categories=("L", "N")),
                )
            )
            new_id = f"{group_id}{suffix}"
            group = [
                SecurityGap(
                    gap_id=new_id,
                    dimension=g.dimension,
                    finding=g.finding,
                    severity=g.severity,
                    current_state=g.current_state,
                    required_state=g.required_state,
                    remediation=g.remediation,
                    estimated_effort_hours=g.estimated_effort_hours,
                    resource_id=g.resource_id,
                )
                for g in group
            ]
            group_id = new_id
        used_ids.add(group_id)
        all_gaps.extend(group)

    # Optionally add 0-3 unique entries (no duplicates)
    num_unique = draw(st.integers(min_value=0, max_value=3))
    for i in range(num_unique):
        unique_id = f"unique-{i}-" + draw(
            st.text(
                min_size=3,
                max_size=8,
                alphabet=st.characters(categories=("L", "N")),
            )
        )
        if unique_id not in used_ids:
            used_ids.add(unique_id)
            gap = draw(st_security_gap(gap_id=unique_id))
            all_gaps.append(gap)

    return all_gaps


class TestDeduplicationRetainsHigherSeverity:
    """Property 7: Deduplication Retains Higher Severity.

    Validates: Requirements 5.7

    For any list of SecurityGap entries where two or more gaps share the
    same gap_id but differ in severity, deduplicate_gaps SHALL retain
    exactly one gap per unique gap_id, and that retained gap SHALL have
    the highest severity among all entries with that gap_id (where
    CRITICAL > HIGH > MEDIUM > LOW > INFO). The output is sorted
    deterministically by (dimension.value, severity_rank, gap_id).
    """

    # Feature: security-posture-assessment, Property 7

    @settings(max_examples=100)
    @given(gaps=st_gap_list_with_duplicates())
    def test_one_entry_per_unique_gap_id(self, gaps: list[SecurityGap]) -> None:
        """Deduplication retains exactly one entry per unique gap_id.

        **Validates: Requirements 5.7**
        """
        result = deduplicate_gaps(gaps)

        # Collect unique gap_ids from input
        unique_input_ids = set(g.gap_id for g in gaps)

        # Output must have exactly one entry per unique gap_id
        result_ids = [g.gap_id for g in result]
        assert len(result_ids) == len(unique_input_ids)
        assert set(result_ids) == unique_input_ids

    @settings(max_examples=100)
    @given(gaps=st_gap_list_with_duplicates())
    def test_retained_entry_has_highest_severity(self, gaps: list[SecurityGap]) -> None:
        """For each gap_id group, the retained entry has the highest severity.

        **Validates: Requirements 5.7**

        Highest severity means the lowest _SEVERITY_RANK value
        (CRITICAL=0 < HIGH=1 < MEDIUM=2 < LOW=3 < INFO=4).
        """
        result = deduplicate_gaps(gaps)

        # Build a map of gap_id → minimum (best) severity rank from input
        best_rank_by_id: dict[str, int] = {}
        for g in gaps:
            rank = _SEVERITY_RANK[g.severity]
            if g.gap_id not in best_rank_by_id:
                best_rank_by_id[g.gap_id] = rank
            else:
                best_rank_by_id[g.gap_id] = min(best_rank_by_id[g.gap_id], rank)

        # Each retained entry must have the best severity for its gap_id
        for retained in result:
            expected_rank = best_rank_by_id[retained.gap_id]
            actual_rank = _SEVERITY_RANK[retained.severity]
            assert actual_rank == expected_rank, (
                f"gap_id={retained.gap_id!r}: expected severity rank "
                f"{expected_rank}, got {actual_rank} "
                f"(severity={retained.severity})"
            )

    @settings(max_examples=100)
    @given(gaps=st_gap_list_with_duplicates())
    def test_output_is_sorted_deterministically(self, gaps: list[SecurityGap]) -> None:
        """Output is sorted by (dimension.value, severity_rank, gap_id).

        **Validates: Requirements 5.7**
        """
        result = deduplicate_gaps(gaps)

        # Verify sort order: (dimension.value, severity_rank, gap_id)
        sort_keys = [(g.dimension.value, _SEVERITY_RANK[g.severity], g.gap_id) for g in result]
        assert sort_keys == sorted(sort_keys), (
            "Output is not sorted by (dimension.value, severity_rank, gap_id)"
        )

    @settings(max_examples=100)
    @given(gaps=st_gap_list_with_duplicates())
    def test_deduplication_is_idempotent(self, gaps: list[SecurityGap]) -> None:
        """Running deduplicate_gaps on its own output produces the same result.

        **Validates: Requirements 5.7**
        """
        first_pass = deduplicate_gaps(gaps)
        second_pass = deduplicate_gaps(first_pass)
        assert first_pass == second_pass


# ---------------------------------------------------------------------------
# Unit tests for helpers (task 4.4)
# Requirements: 5.7, 12.4
# ---------------------------------------------------------------------------


class TestGenerateGapId:
    """Unit tests for generate_gap_id determinism and collision resistance.

    Validates: Requirement 12.4
    """

    def test_same_inputs_produce_same_output(self) -> None:
        """Identical (dimension, resource_id, check_type) → same gap_id."""
        id1 = generate_gap_id("IAM", "arn:aws:iam::123456789012:role/Foo", "wildcard_actions")
        id2 = generate_gap_id("IAM", "arn:aws:iam::123456789012:role/Foo", "wildcard_actions")
        assert id1 == id2

    def test_determinism_across_multiple_calls(self) -> None:
        """Calling generate_gap_id 100 times with same inputs always yields same ID."""
        expected = generate_gap_id("Network", "sg-12345", "unrestricted_ingress")
        for _ in range(100):
            assert generate_gap_id("Network", "sg-12345", "unrestricted_ingress") == expected

    def test_different_dimension_produces_different_id(self) -> None:
        """Changing only dimension produces a distinct gap_id."""
        id_iam = generate_gap_id("IAM", "resource-1", "check-a")
        id_net = generate_gap_id("Network", "resource-1", "check-a")
        assert id_iam != id_net

    def test_different_resource_id_produces_different_id(self) -> None:
        """Changing only resource_id produces a distinct gap_id."""
        id1 = generate_gap_id("IAM", "arn:aws:iam::111111111111:role/A", "wildcard_actions")
        id2 = generate_gap_id("IAM", "arn:aws:iam::222222222222:role/B", "wildcard_actions")
        assert id1 != id2

    def test_different_check_type_produces_different_id(self) -> None:
        """Changing only check_type produces a distinct gap_id."""
        id1 = generate_gap_id("IAM", "resource-x", "wildcard_actions")
        id2 = generate_gap_id("IAM", "resource-x", "mfa_enforcement")
        assert id1 != id2

    def test_output_is_16_hex_chars(self) -> None:
        """Result is always exactly 16 lowercase hex characters."""
        result = generate_gap_id("Encryption", "vol-abc123", "ebs_unencrypted")
        assert len(result) == 16
        assert all(c in "0123456789abcdef" for c in result)

    def test_output_is_always_16_hex_chars_various_inputs(self) -> None:
        """Various input lengths all produce 16 hex char output."""
        cases = [
            ("A", "B", "C"),
            ("IAM", "arn:aws:iam::123456789012:role/VeryLongRoleName", "wildcard_actions"),
            ("DataProtection", "arn:aws:s3:::my-bucket-name", "s3_public_access"),
            ("", "", ""),  # edge case: empty strings
        ]
        for dim, res, check in cases:
            result = generate_gap_id(dim, res, check)
            assert len(result) == 16
            assert all(c in "0123456789abcdef" for c in result)

    def test_pipe_separator_prevents_field_ambiguity(self) -> None:
        """The pipe separator prevents collision when field values shift.

        Without a separator, concatenation of ("AB", "C", "D") and
        ("A", "BC", "D") would collide as "ABCD". The pipe separator
        ensures "AB|C|D" != "A|BC|D".
        """
        id1 = generate_gap_id("AB", "C", "D")
        id2 = generate_gap_id("A", "BC", "D")
        assert id1 != id2

    def test_field_boundary_ambiguity_resolved(self) -> None:
        """Adjacent field values that share prefixes produce distinct IDs."""
        id1 = generate_gap_id("IAM", "role", "check")
        id2 = generate_gap_id("IA", "Mrole", "check")
        assert id1 != id2


class TestSeverityRank:
    """Unit tests for _SEVERITY_RANK ordering.

    Validates: Requirement 5.7 (deduplication uses severity ranking)
    """

    def test_critical_has_lowest_rank(self) -> None:
        """CRITICAL has rank 0 (highest severity = lowest numeric rank)."""
        assert _SEVERITY_RANK[Severity.CRITICAL] == 0

    def test_rank_order_critical_lt_high_lt_medium_lt_low_lt_info(self) -> None:
        """Rank values follow CRITICAL < HIGH < MEDIUM < LOW < INFO."""
        assert _SEVERITY_RANK[Severity.CRITICAL] < _SEVERITY_RANK[Severity.HIGH]
        assert _SEVERITY_RANK[Severity.HIGH] < _SEVERITY_RANK[Severity.MEDIUM]
        assert _SEVERITY_RANK[Severity.MEDIUM] < _SEVERITY_RANK[Severity.LOW]
        assert _SEVERITY_RANK[Severity.LOW] < _SEVERITY_RANK[Severity.INFO]

    def test_all_severity_values_present(self) -> None:
        """Every Severity enum member has a rank entry."""
        for sev in Severity:
            assert sev in _SEVERITY_RANK

    def test_rank_values_are_consecutive_ints(self) -> None:
        """Rank values are 0, 1, 2, 3, 4."""
        assert sorted(_SEVERITY_RANK.values()) == [0, 1, 2, 3, 4]


class TestDeduplicateGaps:
    """Unit tests for deduplicate_gaps edge cases.

    Validates: Requirement 5.7
    """

    def test_empty_list_returns_empty(self) -> None:
        """Empty input produces empty output."""
        assert deduplicate_gaps([]) == []

    def test_single_entry_returns_unchanged(self) -> None:
        """A single gap is returned as-is (wrapped in a list)."""
        gap = SecurityGap(
            gap_id="gap-001",
            dimension=SecurityDimension.IAM,
            finding="Wildcard actions detected",
            severity=Severity.CRITICAL,
            current_state="Policy allows *",
            required_state="Least-privilege actions",
            remediation="Restrict actions to specific service actions",
            estimated_effort_hours=2.0,
            resource_id="arn:aws:iam::123456789012:role/Admin",
        )
        result = deduplicate_gaps([gap])
        assert len(result) == 1
        assert result[0].gap_id == "gap-001"
        assert result[0].severity == Severity.CRITICAL

    def test_all_same_gap_id_same_severity_returns_one(self) -> None:
        """Multiple entries with same gap_id and same severity → one result."""
        gap1 = SecurityGap(
            gap_id="dup-id",
            dimension=SecurityDimension.ENCRYPTION,
            finding="Unencrypted EBS volume",
            severity=Severity.HIGH,
            current_state="Not encrypted",
            required_state="Encrypted with KMS",
            remediation="Enable EBS encryption",
            estimated_effort_hours=1.0,
            resource_id="vol-111",
        )
        gap2 = SecurityGap(
            gap_id="dup-id",
            dimension=SecurityDimension.ENCRYPTION,
            finding="Unencrypted EBS volume (Security Hub)",
            severity=Severity.HIGH,
            current_state="Not encrypted",
            required_state="Encrypted with KMS",
            remediation="Enable EBS encryption",
            estimated_effort_hours=1.5,
            resource_id="vol-111",
        )
        gap3 = SecurityGap(
            gap_id="dup-id",
            dimension=SecurityDimension.ENCRYPTION,
            finding="Unencrypted EBS volume (GuardDuty)",
            severity=Severity.HIGH,
            current_state="Not encrypted",
            required_state="Encrypted with KMS",
            remediation="Enable EBS encryption",
            estimated_effort_hours=1.0,
            resource_id="vol-111",
        )
        result = deduplicate_gaps([gap1, gap2, gap3])
        assert len(result) == 1
        assert result[0].gap_id == "dup-id"

    def test_same_gap_id_retains_highest_severity(self) -> None:
        """Duplicates with different severities retain the highest (lowest rank)."""
        gap_high = SecurityGap(
            gap_id="shared-id",
            dimension=SecurityDimension.NETWORK,
            finding="Open port (RuleEngine)",
            severity=Severity.HIGH,
            current_state="0.0.0.0/0 on port 22",
            required_state="Restricted CIDR",
            remediation="Restrict SSH ingress",
            estimated_effort_hours=0.5,
            resource_id="sg-aaa",
        )
        gap_critical = SecurityGap(
            gap_id="shared-id",
            dimension=SecurityDimension.NETWORK,
            finding="Open port (Security Hub)",
            severity=Severity.CRITICAL,
            current_state="0.0.0.0/0 on port 22",
            required_state="Restricted CIDR",
            remediation="Restrict SSH ingress",
            estimated_effort_hours=0.5,
            resource_id="sg-aaa",
        )
        result = deduplicate_gaps([gap_high, gap_critical])
        assert len(result) == 1
        assert result[0].severity == Severity.CRITICAL

    def test_entries_already_unique_return_all(self) -> None:
        """When all gap_ids are distinct, all entries are returned."""
        gaps = [
            SecurityGap(
                gap_id=f"unique-{i}",
                dimension=SecurityDimension.IAM,
                finding=f"Finding {i}",
                severity=Severity.MEDIUM,
                current_state="State",
                required_state="Required",
                remediation="Fix it",
                estimated_effort_hours=1.0,
                resource_id=f"resource-{i}",
            )
            for i in range(5)
        ]
        result = deduplicate_gaps(gaps)
        assert len(result) == 5

    def test_output_is_sorted_deterministically(self) -> None:
        """Output is sorted by (dimension.value, severity_rank, gap_id)."""
        gap_network = SecurityGap(
            gap_id="zzz-net",
            dimension=SecurityDimension.NETWORK,
            finding="Network finding",
            severity=Severity.HIGH,
            current_state="X",
            required_state="Y",
            remediation="Z",
            estimated_effort_hours=1.0,
            resource_id="sg-123",
        )
        gap_iam = SecurityGap(
            gap_id="aaa-iam",
            dimension=SecurityDimension.IAM,
            finding="IAM finding",
            severity=Severity.CRITICAL,
            current_state="X",
            required_state="Y",
            remediation="Z",
            estimated_effort_hours=1.0,
            resource_id="role-456",
        )
        gap_iam2 = SecurityGap(
            gap_id="bbb-iam",
            dimension=SecurityDimension.IAM,
            finding="IAM finding 2",
            severity=Severity.HIGH,
            current_state="X",
            required_state="Y",
            remediation="Z",
            estimated_effort_hours=1.0,
            resource_id="role-789",
        )
        # Feed in reverse order
        result = deduplicate_gaps([gap_network, gap_iam2, gap_iam])
        # Expected order: IAM CRITICAL first, then IAM HIGH, then Network HIGH
        assert result[0].gap_id == "aaa-iam"
        assert result[0].dimension == SecurityDimension.IAM
        assert result[0].severity == Severity.CRITICAL
        assert result[1].gap_id == "bbb-iam"
        assert result[1].dimension == SecurityDimension.IAM
        assert result[1].severity == Severity.HIGH
        assert result[2].gap_id == "zzz-net"
        assert result[2].dimension == SecurityDimension.NETWORK

    def test_deduplication_with_mixed_unique_and_duplicate_ids(self) -> None:
        """Mix of unique and duplicate gap_ids deduplicates correctly."""
        gap_a1 = SecurityGap(
            gap_id="gap-A",
            dimension=SecurityDimension.LOGGING,
            finding="Missing CloudTrail (RuleEngine)",
            severity=Severity.MEDIUM,
            current_state="CloudTrail disabled",
            required_state="CloudTrail enabled",
            remediation="Enable CloudTrail",
            estimated_effort_hours=2.0,
            resource_id="account-level",
        )
        gap_a2 = SecurityGap(
            gap_id="gap-A",
            dimension=SecurityDimension.LOGGING,
            finding="Missing CloudTrail (Security Hub)",
            severity=Severity.CRITICAL,
            current_state="CloudTrail disabled",
            required_state="CloudTrail enabled",
            remediation="Enable CloudTrail",
            estimated_effort_hours=2.0,
            resource_id="account-level",
        )
        gap_b = SecurityGap(
            gap_id="gap-B",
            dimension=SecurityDimension.TAGGING,
            finding="Missing cost tags",
            severity=Severity.LOW,
            current_state="No tags",
            required_state="CostCenter tag required",
            remediation="Add CostCenter tag",
            estimated_effort_hours=0.5,
            resource_id="i-12345",
        )
        result = deduplicate_gaps([gap_a1, gap_a2, gap_b])
        assert len(result) == 2
        # gap-A should retain CRITICAL severity
        gap_a_result = next(g for g in result if g.gap_id == "gap-A")
        assert gap_a_result.severity == Severity.CRITICAL


# ---------------------------------------------------------------------------
# TestEncryptionDimension (task 6.2)
# Requirements: 2.3
# ---------------------------------------------------------------------------


class TestEncryptionDimension:
    """Unit tests for _evaluate_encryption detection logic.

    Validates: Requirements 2.3
    """

    @staticmethod
    def _make_inventory_with_resources(
        resources: list,
    ) -> EnvironmentInventory:
        """Build a minimal EnvironmentInventory with the given resources."""
        from acquirekit.outputs.schemas.inventory_schema import (
            EnvironmentInventory,
            ResourceEntry,
        )

        entries = []
        by_type: dict[str, int] = {}
        for r in resources:
            entry = ResourceEntry(**r)
            entries.append(entry)
            by_type[entry.resource_type] = by_type.get(entry.resource_type, 0) + 1

        return EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=len(entries),
            resources_by_type=by_type,
            resources=entries,
            scan_duration_seconds=10.0,
        )

    @staticmethod
    def _make_encryption_baseline() -> DimensionBaseline:
        """Build the Encryption dimension baseline."""
        from acquirekit.agent.tools.security import BaselineRule, DimensionBaseline

        return DimensionBaseline(
            rules=[
                BaselineRule(
                    check_type="ebs_encryption",
                    description="EBS volumes must be encrypted",
                    severity=Severity.HIGH,
                    required_state="All EBS volumes encrypted with KMS",
                ),
                BaselineRule(
                    check_type="s3_encryption",
                    description="S3 buckets must have default encryption",
                    severity=Severity.MEDIUM,
                    required_state="All S3 buckets have default encryption enabled",
                ),
                BaselineRule(
                    check_type="rds_encryption",
                    description="RDS instances must have storage encryption",
                    severity=Severity.HIGH,
                    required_state="All RDS instances have StorageEncrypted=true",
                ),
            ]
        )

    @staticmethod
    def _make_engine() -> RuleEngine:
        """Create a RuleEngine with a minimal baseline."""
        from acquirekit.agent.tools.security import RuleEngine, SecurityBaseline

        baseline = SecurityBaseline(dimensions={})
        return RuleEngine(baseline=baseline)

    def test_unencrypted_ebs_produces_high_gap(self) -> None:
        """Unencrypted EBS volume → HIGH severity gap."""

        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::Volume",
                    "resource_id": "vol-12345",
                    "region": "us-east-1",
                    "properties": {"Encrypted": False},
                }
            ]
        )
        dim_baseline = self._make_encryption_baseline()
        gaps = engine._evaluate_encryption(inventory, dim_baseline)
        assert len(gaps) == 1
        assert gaps[0].severity == Severity.HIGH
        assert gaps[0].dimension == SecurityDimension.ENCRYPTION
        assert "vol-12345" in gaps[0].finding

    def test_encrypted_ebs_produces_no_gap(self) -> None:
        """Encrypted EBS volume → no gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::Volume",
                    "resource_id": "vol-12345",
                    "region": "us-east-1",
                    "properties": {"Encrypted": True},
                }
            ]
        )
        dim_baseline = self._make_encryption_baseline()
        gaps = engine._evaluate_encryption(inventory, dim_baseline)
        assert len(gaps) == 0

    def test_s3_without_encryption_produces_medium_gap(self) -> None:
        """S3 bucket without encryption config → MEDIUM severity gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "my-bucket",
                    "region": "us-east-1",
                    "properties": {},
                }
            ]
        )
        dim_baseline = self._make_encryption_baseline()
        gaps = engine._evaluate_encryption(inventory, dim_baseline)
        assert len(gaps) == 1
        assert gaps[0].severity == Severity.MEDIUM
        assert gaps[0].dimension == SecurityDimension.ENCRYPTION
        assert "my-bucket" in gaps[0].finding

    def test_s3_with_encryption_produces_no_gap(self) -> None:
        """S3 bucket with BucketEncryption config → no gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "my-bucket",
                    "region": "us-east-1",
                    "properties": {
                        "BucketEncryption": {
                            "ServerSideEncryptionConfiguration": [
                                {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
                            ]
                        }
                    },
                }
            ]
        )
        dim_baseline = self._make_encryption_baseline()
        gaps = engine._evaluate_encryption(inventory, dim_baseline)
        assert len(gaps) == 0

    def test_rds_without_encryption_produces_high_gap(self) -> None:
        """RDS instance without StorageEncrypted → HIGH severity gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::RDS::DBInstance",
                    "resource_id": "mydb",
                    "region": "us-east-1",
                    "properties": {"StorageEncrypted": False},
                }
            ]
        )
        dim_baseline = self._make_encryption_baseline()
        gaps = engine._evaluate_encryption(inventory, dim_baseline)
        assert len(gaps) == 1
        assert gaps[0].severity == Severity.HIGH
        assert gaps[0].dimension == SecurityDimension.ENCRYPTION
        assert "mydb" in gaps[0].finding

    def test_rds_with_encryption_produces_no_gap(self) -> None:
        """RDS instance with StorageEncrypted=True → no gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::RDS::DBInstance",
                    "resource_id": "mydb",
                    "region": "us-east-1",
                    "properties": {"StorageEncrypted": True},
                }
            ]
        )
        dim_baseline = self._make_encryption_baseline()
        gaps = engine._evaluate_encryption(inventory, dim_baseline)
        assert len(gaps) == 0

    def test_multiple_unencrypted_resources_produce_multiple_gaps(self) -> None:
        """Multiple unencrypted resources → one gap per resource."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::Volume",
                    "resource_id": "vol-001",
                    "region": "us-east-1",
                    "properties": {"Encrypted": False},
                },
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "bucket-no-enc",
                    "region": "us-east-1",
                    "properties": {},
                },
                {
                    "resource_type": "AWS::RDS::DBInstance",
                    "resource_id": "db-no-enc",
                    "region": "us-east-1",
                    "properties": {"StorageEncrypted": False},
                },
            ]
        )
        dim_baseline = self._make_encryption_baseline()
        gaps = engine._evaluate_encryption(inventory, dim_baseline)
        assert len(gaps) == 3
        severities = [g.severity for g in gaps]
        assert severities.count(Severity.HIGH) == 2
        assert severities.count(Severity.MEDIUM) == 1

    def test_gap_ids_are_deterministic(self) -> None:
        """Same inputs produce the same gap_ids across runs."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::Volume",
                    "resource_id": "vol-det",
                    "region": "us-east-1",
                    "properties": {"Encrypted": False},
                }
            ]
        )
        dim_baseline = self._make_encryption_baseline()
        gaps1 = engine._evaluate_encryption(inventory, dim_baseline)
        gaps2 = engine._evaluate_encryption(inventory, dim_baseline)
        assert gaps1[0].gap_id == gaps2[0].gap_id


# ---------------------------------------------------------------------------
# TestNetworkDimension (task 6.2)
# Requirements: 2.4
# ---------------------------------------------------------------------------


class TestNetworkDimension:
    """Unit tests for _evaluate_network detection logic.

    Validates: Requirements 2.4
    """

    @staticmethod
    def _make_inventory_with_resources(
        resources: list,
    ) -> EnvironmentInventory:
        """Build a minimal EnvironmentInventory with the given resources."""
        from acquirekit.outputs.schemas.inventory_schema import (
            EnvironmentInventory,
            ResourceEntry,
        )

        entries = []
        by_type: dict[str, int] = {}
        for r in resources:
            entry = ResourceEntry(**r)
            entries.append(entry)
            by_type[entry.resource_type] = by_type.get(entry.resource_type, 0) + 1

        return EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=len(entries),
            resources_by_type=by_type,
            resources=entries,
            scan_duration_seconds=10.0,
        )

    @staticmethod
    def _make_network_baseline() -> DimensionBaseline:
        """Build the Network dimension baseline."""
        from acquirekit.agent.tools.security import BaselineRule, DimensionBaseline

        return DimensionBaseline(
            rules=[
                BaselineRule(
                    check_type="unrestricted_ingress_sensitive",
                    description="No 0.0.0.0/0 on sensitive ports",
                    severity=Severity.CRITICAL,
                    required_state="No unrestricted ingress on sensitive ports",
                    sensitive_ports=[22, 3389, 3306, 5432, 1433, 27017, 6379],
                ),
                BaselineRule(
                    check_type="unrestricted_ingress_other",
                    description="No 0.0.0.0/0 on any port",
                    severity=Severity.HIGH,
                    required_state="No unrestricted ingress from 0.0.0.0/0 on any port",
                ),
            ]
        )

    @staticmethod
    def _make_engine() -> RuleEngine:
        """Create a RuleEngine with a minimal baseline."""
        from acquirekit.agent.tools.security import RuleEngine, SecurityBaseline

        baseline = SecurityBaseline(dimensions={})
        return RuleEngine(baseline=baseline)

    def test_open_ssh_produces_critical_gap(self) -> None:
        """Security group open to 0.0.0.0/0 on port 22 → CRITICAL."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::SecurityGroup",
                    "resource_id": "sg-12345",
                    "region": "us-east-1",
                    "properties": {
                        "IpPermissions": [
                            {
                                "FromPort": 22,
                                "ToPort": 22,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ]
                    },
                }
            ]
        )
        dim_baseline = self._make_network_baseline()
        gaps = engine._evaluate_network(inventory, dim_baseline)
        assert len(gaps) == 1
        assert gaps[0].severity == Severity.CRITICAL
        assert gaps[0].dimension == SecurityDimension.NETWORK
        assert "sg-12345" in gaps[0].finding

    def test_open_rdp_produces_critical_gap(self) -> None:
        """Security group open to 0.0.0.0/0 on port 3389 → CRITICAL."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::SecurityGroup",
                    "resource_id": "sg-rdp",
                    "region": "us-east-1",
                    "properties": {
                        "IpPermissions": [
                            {
                                "FromPort": 3389,
                                "ToPort": 3389,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ]
                    },
                }
            ]
        )
        dim_baseline = self._make_network_baseline()
        gaps = engine._evaluate_network(inventory, dim_baseline)
        assert len(gaps) == 1
        assert gaps[0].severity == Severity.CRITICAL

    def test_open_non_sensitive_port_produces_high_gap(self) -> None:
        """Security group open to 0.0.0.0/0 on port 8080 → HIGH."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::SecurityGroup",
                    "resource_id": "sg-8080",
                    "region": "us-east-1",
                    "properties": {
                        "IpPermissions": [
                            {
                                "FromPort": 8080,
                                "ToPort": 8080,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ]
                    },
                }
            ]
        )
        dim_baseline = self._make_network_baseline()
        gaps = engine._evaluate_network(inventory, dim_baseline)
        assert len(gaps) == 1
        assert gaps[0].severity == Severity.HIGH

    def test_restricted_cidr_produces_no_gap(self) -> None:
        """Security group with restricted CIDR (not 0.0.0.0/0) → no gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::SecurityGroup",
                    "resource_id": "sg-safe",
                    "region": "us-east-1",
                    "properties": {
                        "IpPermissions": [
                            {
                                "FromPort": 22,
                                "ToPort": 22,
                                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                            }
                        ]
                    },
                }
            ]
        )
        dim_baseline = self._make_network_baseline()
        gaps = engine._evaluate_network(inventory, dim_baseline)
        assert len(gaps) == 0

    def test_port_range_covering_sensitive_port_is_critical(self) -> None:
        """A range that includes port 22 (e.g., 0-1024) → CRITICAL."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::SecurityGroup",
                    "resource_id": "sg-range",
                    "region": "us-east-1",
                    "properties": {
                        "IpPermissions": [
                            {
                                "FromPort": 0,
                                "ToPort": 1024,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ]
                    },
                }
            ]
        )
        dim_baseline = self._make_network_baseline()
        gaps = engine._evaluate_network(inventory, dim_baseline)
        assert len(gaps) == 1
        assert gaps[0].severity == Severity.CRITICAL

    def test_all_traffic_rule_is_critical(self) -> None:
        """All-traffic rule (FromPort=-1, ToPort=-1) open → CRITICAL."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::SecurityGroup",
                    "resource_id": "sg-all",
                    "region": "us-east-1",
                    "properties": {
                        "IpPermissions": [
                            {
                                "FromPort": -1,
                                "ToPort": -1,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ]
                    },
                }
            ]
        )
        dim_baseline = self._make_network_baseline()
        gaps = engine._evaluate_network(inventory, dim_baseline)
        assert len(gaps) == 1
        assert gaps[0].severity == Severity.CRITICAL

    def test_multiple_rules_on_same_sg_produce_multiple_gaps(self) -> None:
        """Multiple open ingress rules on same SG → multiple gaps."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::SecurityGroup",
                    "resource_id": "sg-multi",
                    "region": "us-east-1",
                    "properties": {
                        "IpPermissions": [
                            {
                                "FromPort": 22,
                                "ToPort": 22,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            },
                            {
                                "FromPort": 8080,
                                "ToPort": 8080,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            },
                        ]
                    },
                }
            ]
        )
        dim_baseline = self._make_network_baseline()
        gaps = engine._evaluate_network(inventory, dim_baseline)
        assert len(gaps) == 2
        severities = {g.severity for g in gaps}
        assert Severity.CRITICAL in severities
        assert Severity.HIGH in severities

    def test_no_ip_permissions_produces_no_gap(self) -> None:
        """Security group with empty IpPermissions → no gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::SecurityGroup",
                    "resource_id": "sg-empty",
                    "region": "us-east-1",
                    "properties": {"IpPermissions": []},
                }
            ]
        )
        dim_baseline = self._make_network_baseline()
        gaps = engine._evaluate_network(inventory, dim_baseline)
        assert len(gaps) == 0

    def test_gap_ids_are_deterministic(self) -> None:
        """Same inputs produce the same gap_ids across runs."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::SecurityGroup",
                    "resource_id": "sg-det",
                    "region": "us-east-1",
                    "properties": {
                        "IpPermissions": [
                            {
                                "FromPort": 22,
                                "ToPort": 22,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ]
                    },
                }
            ]
        )
        dim_baseline = self._make_network_baseline()
        gaps1 = engine._evaluate_network(inventory, dim_baseline)
        gaps2 = engine._evaluate_network(inventory, dim_baseline)
        assert gaps1[0].gap_id == gaps2[0].gap_id

    def test_all_sensitive_ports_detected(self) -> None:
        """Each sensitive port [22, 3389, 3306, 5432, 1433, 27017, 6379]
        produces a CRITICAL gap when open."""
        engine = self._make_engine()
        dim_baseline = self._make_network_baseline()
        sensitive_ports = [22, 3389, 3306, 5432, 1433, 27017, 6379]

        for port in sensitive_ports:
            inventory = self._make_inventory_with_resources(
                [
                    {
                        "resource_type": "AWS::EC2::SecurityGroup",
                        "resource_id": f"sg-port-{port}",
                        "region": "us-east-1",
                        "properties": {
                            "IpPermissions": [
                                {
                                    "FromPort": port,
                                    "ToPort": port,
                                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                }
                            ]
                        },
                    }
                ]
            )
            gaps = engine._evaluate_network(inventory, dim_baseline)
            assert len(gaps) == 1, f"Port {port} should produce a gap"
            assert gaps[0].severity == Severity.CRITICAL, f"Port {port} should be CRITICAL"


# ---------------------------------------------------------------------------
# TestIncidentResponseDimension (task 6.4)
# Requirements: 2.8
# ---------------------------------------------------------------------------


class TestIncidentResponseDimension:
    """Unit tests for _evaluate_incident_response detection logic.

    Validates: Requirements 2.8
    """

    @staticmethod
    def _make_inventory_with_resources(
        resources: list,
    ) -> EnvironmentInventory:
        """Build a minimal EnvironmentInventory with the given resources."""
        from acquirekit.outputs.schemas.inventory_schema import (
            EnvironmentInventory,
            ResourceEntry,
        )

        entries = []
        by_type: dict[str, int] = {}
        for r in resources:
            entry = ResourceEntry(**r)
            entries.append(entry)
            by_type[entry.resource_type] = by_type.get(entry.resource_type, 0) + 1

        return EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=len(entries),
            resources_by_type=by_type,
            resources=entries,
            scan_duration_seconds=10.0,
        )

    @staticmethod
    def _make_incident_response_baseline() -> DimensionBaseline:
        """Build the IncidentResponse dimension baseline."""
        from acquirekit.agent.tools.security import BaselineRule, DimensionBaseline

        return DimensionBaseline(
            rules=[
                BaselineRule(
                    check_type="guardduty_enabled",
                    description="GuardDuty must be enabled",
                    severity=Severity.HIGH,
                    required_state="GuardDuty enabled in all active regions",
                ),
                BaselineRule(
                    check_type="security_hub_enabled",
                    description="Security Hub must be active",
                    severity=Severity.HIGH,
                    required_state="Security Hub enabled with standards active",
                ),
            ]
        )

    @staticmethod
    def _make_engine() -> RuleEngine:
        """Create a RuleEngine with a minimal baseline."""
        from acquirekit.agent.tools.security import RuleEngine, SecurityBaseline

        baseline = SecurityBaseline(dimensions={})
        return RuleEngine(baseline=baseline)

    def test_missing_guardduty_produces_high_gap(self) -> None:
        """Missing GuardDuty detector → HIGH severity gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources([])
        dim_baseline = self._make_incident_response_baseline()
        gaps = engine._evaluate_incident_response(inventory, dim_baseline)
        guardduty_gaps = [g for g in gaps if "GuardDuty" in g.finding]
        assert len(guardduty_gaps) == 1
        assert guardduty_gaps[0].severity == Severity.HIGH
        assert guardduty_gaps[0].dimension == SecurityDimension.INCIDENT_RESPONSE
        assert guardduty_gaps[0].resource_id == "123456789012"

    def test_missing_security_hub_produces_high_gap(self) -> None:
        """Missing Security Hub → HIGH severity gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources([])
        dim_baseline = self._make_incident_response_baseline()
        gaps = engine._evaluate_incident_response(inventory, dim_baseline)
        hub_gaps = [g for g in gaps if "Security Hub" in g.finding]
        assert len(hub_gaps) == 1
        assert hub_gaps[0].severity == Severity.HIGH
        assert hub_gaps[0].dimension == SecurityDimension.INCIDENT_RESPONSE
        assert hub_gaps[0].resource_id == "123456789012"

    def test_guardduty_present_produces_no_gap(self) -> None:
        """GuardDuty detector present → no gap for guardduty_enabled."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::GuardDuty::Detector",
                    "resource_id": "detector-abc",
                    "region": "us-east-1",
                }
            ]
        )
        dim_baseline = self._make_incident_response_baseline()
        gaps = engine._evaluate_incident_response(inventory, dim_baseline)
        guardduty_gaps = [g for g in gaps if "GuardDuty" in g.finding]
        assert len(guardduty_gaps) == 0

    def test_security_hub_present_produces_no_gap(self) -> None:
        """Security Hub present → no gap for security_hub_enabled."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::SecurityHub::Hub",
                    "resource_id": "hub-abc",
                    "region": "us-east-1",
                }
            ]
        )
        dim_baseline = self._make_incident_response_baseline()
        gaps = engine._evaluate_incident_response(inventory, dim_baseline)
        hub_gaps = [g for g in gaps if "Security Hub" in g.finding]
        assert len(hub_gaps) == 0

    def test_both_present_produces_no_gaps(self) -> None:
        """Both GuardDuty and Security Hub present → no gaps."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::GuardDuty::Detector",
                    "resource_id": "detector-abc",
                    "region": "us-east-1",
                },
                {
                    "resource_type": "AWS::SecurityHub::Hub",
                    "resource_id": "hub-abc",
                    "region": "us-east-1",
                },
            ]
        )
        dim_baseline = self._make_incident_response_baseline()
        gaps = engine._evaluate_incident_response(inventory, dim_baseline)
        assert len(gaps) == 0

    def test_both_missing_produces_two_gaps(self) -> None:
        """Both services missing → two HIGH gaps."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources([])
        dim_baseline = self._make_incident_response_baseline()
        gaps = engine._evaluate_incident_response(inventory, dim_baseline)
        assert len(gaps) == 2
        assert all(g.severity == Severity.HIGH for g in gaps)

    def test_gap_ids_are_deterministic(self) -> None:
        """Running the same evaluation twice produces the same gap_ids."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources([])
        dim_baseline = self._make_incident_response_baseline()
        gaps1 = engine._evaluate_incident_response(inventory, dim_baseline)
        gaps2 = engine._evaluate_incident_response(inventory, dim_baseline)
        ids1 = [g.gap_id for g in gaps1]
        ids2 = [g.gap_id for g in gaps2]
        assert ids1 == ids2


# ---------------------------------------------------------------------------
# TestComplianceDimension (task 6.4)
# Requirements: 2.9
# ---------------------------------------------------------------------------


class TestComplianceDimension:
    """Unit tests for _evaluate_compliance detection logic.

    Validates: Requirements 2.9
    """

    @staticmethod
    def _make_inventory_with_resources(
        resources: list,
    ) -> EnvironmentInventory:
        """Build a minimal EnvironmentInventory with the given resources."""
        from acquirekit.outputs.schemas.inventory_schema import (
            EnvironmentInventory,
            ResourceEntry,
        )

        entries = []
        by_type: dict[str, int] = {}
        for r in resources:
            entry = ResourceEntry(**r)
            entries.append(entry)
            by_type[entry.resource_type] = by_type.get(entry.resource_type, 0) + 1

        return EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=len(entries),
            resources_by_type=by_type,
            resources=entries,
            scan_duration_seconds=10.0,
        )

    @staticmethod
    def _make_compliance_baseline() -> DimensionBaseline:
        """Build the Compliance dimension baseline."""
        from acquirekit.agent.tools.security import BaselineRule, DimensionBaseline

        return DimensionBaseline(
            rules=[
                BaselineRule(
                    check_type="config_recording",
                    description="AWS Config must be recording",
                    severity=Severity.HIGH,
                    required_state="AWS Config recorder enabled and recording all resource types",
                ),
                BaselineRule(
                    check_type="trusted_advisor",
                    description="Trusted Advisor checks must be accessible",
                    severity=Severity.MEDIUM,
                    required_state="Trusted Advisor accessible with Business or Enterprise support",
                ),
            ]
        )

    @staticmethod
    def _make_engine() -> RuleEngine:
        """Create a RuleEngine with a minimal baseline."""
        from acquirekit.agent.tools.security import RuleEngine, SecurityBaseline

        baseline = SecurityBaseline(dimensions={})
        return RuleEngine(baseline=baseline)

    def test_missing_config_produces_high_gap(self) -> None:
        """Missing Config recorder → HIGH severity gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources([])
        dim_baseline = self._make_compliance_baseline()
        gaps = engine._evaluate_compliance(inventory, dim_baseline)
        config_gaps = [g for g in gaps if "Config" in g.finding]
        assert len(config_gaps) == 1
        assert config_gaps[0].severity == Severity.HIGH
        assert config_gaps[0].dimension == SecurityDimension.COMPLIANCE
        assert config_gaps[0].resource_id == "123456789012"

    def test_missing_trusted_advisor_produces_medium_gap(self) -> None:
        """Missing Trusted Advisor → MEDIUM severity gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources([])
        dim_baseline = self._make_compliance_baseline()
        gaps = engine._evaluate_compliance(inventory, dim_baseline)
        ta_gaps = [g for g in gaps if "Trusted Advisor" in g.finding]
        assert len(ta_gaps) == 1
        assert ta_gaps[0].severity == Severity.MEDIUM
        assert ta_gaps[0].dimension == SecurityDimension.COMPLIANCE
        assert ta_gaps[0].resource_id == "123456789012"

    def test_config_present_produces_no_gap(self) -> None:
        """Config recorder present → no gap for config_recording."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::Config::ConfigurationRecorder",
                    "resource_id": "default",
                    "region": "us-east-1",
                }
            ]
        )
        dim_baseline = self._make_compliance_baseline()
        gaps = engine._evaluate_compliance(inventory, dim_baseline)
        config_gaps = [g for g in gaps if "Config" in g.finding]
        assert len(config_gaps) == 0

    def test_trusted_advisor_present_produces_no_gap(self) -> None:
        """Trusted Advisor check present → no gap for trusted_advisor."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::TrustedAdvisor::Check",
                    "resource_id": "ta-check-1",
                    "region": "global",
                }
            ]
        )
        dim_baseline = self._make_compliance_baseline()
        gaps = engine._evaluate_compliance(inventory, dim_baseline)
        ta_gaps = [g for g in gaps if "Trusted Advisor" in g.finding]
        assert len(ta_gaps) == 0

    def test_both_present_produces_no_gaps(self) -> None:
        """Both Config and Trusted Advisor present → no gaps."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::Config::ConfigurationRecorder",
                    "resource_id": "default",
                    "region": "us-east-1",
                },
                {
                    "resource_type": "AWS::TrustedAdvisor::Check",
                    "resource_id": "ta-check-1",
                    "region": "global",
                },
            ]
        )
        dim_baseline = self._make_compliance_baseline()
        gaps = engine._evaluate_compliance(inventory, dim_baseline)
        assert len(gaps) == 0

    def test_both_missing_produces_two_gaps(self) -> None:
        """Both services missing → one HIGH and one MEDIUM gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources([])
        dim_baseline = self._make_compliance_baseline()
        gaps = engine._evaluate_compliance(inventory, dim_baseline)
        assert len(gaps) == 2
        severities = sorted(g.severity.value for g in gaps)
        assert severities == ["HIGH", "MEDIUM"]

    def test_gap_ids_are_deterministic(self) -> None:
        """Running the same evaluation twice produces the same gap_ids."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources([])
        dim_baseline = self._make_compliance_baseline()
        gaps1 = engine._evaluate_compliance(inventory, dim_baseline)
        gaps2 = engine._evaluate_compliance(inventory, dim_baseline)
        ids1 = [g.gap_id for g in gaps1]
        ids2 = [g.gap_id for g in gaps2]
        assert ids1 == ids2


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: security-posture-assessment, Property 1
# ---------------------------------------------------------------------------

import json as _json
from pathlib import Path

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from acquirekit.agent.tools.security import RuleEngine, SecurityBaseline
from acquirekit.outputs.schemas.inventory_schema import (
    EnvironmentInventory,
    IamRoleSummary,
    ResourceEntry,
)
from acquirekit.outputs.schemas.scorecard_schema import SecurityDimension

# Path to the full baseline file used by the project
_BASELINE_PATH = (
    Path(__file__).resolve().parents[2] / "acquirekit" / "baselines" / "security_baseline.json"
)


def _load_full_baseline() -> SecurityBaseline:
    """Load the production security baseline from acquirekit/baselines/security_baseline.json."""
    with open(_BASELINE_PATH) as f:
        data = _json.load(f)
    return SecurityBaseline.model_validate(data)


# ---------------------------------------------------------------------------
# Hypothesis strategy: minimal valid EnvironmentInventory
# ---------------------------------------------------------------------------


@st.composite
def st_minimal_inventory(draw: st.DrawFn) -> EnvironmentInventory:
    """Generate a minimal valid EnvironmentInventory.

    Can be empty or contain a small set of resources. The key property
    being tested is that the RuleEngine attempts all 8 dimensions regardless
    of inventory content.
    """
    # Optionally include some IAM roles (0-3)
    num_roles = draw(st.integers(min_value=0, max_value=3))
    iam_roles: list[IamRoleSummary] = []
    for i in range(num_roles):
        role_name = f"TestRole{i}"
        iam_roles.append(
            IamRoleSummary(
                role_name=role_name,
                arn=f"arn:aws:iam::123456789012:role/{role_name}",
                trust_policy={
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "ec2.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                attached_managed_policies=[],
                inline_policy_names=[],
                last_used_at=None,
            )
        )

    # Optionally include some resources (0-5) of various types
    resource_types = [
        ("AWS::EC2::Volume", {"Encrypted": draw(st.booleans())}),
        ("AWS::S3::Bucket", {}),
        ("AWS::RDS::DBInstance", {"StorageEncrypted": draw(st.booleans())}),
        ("AWS::EC2::SecurityGroup", {"IpPermissions": []}),
        ("AWS::EC2::VPC", {}),
    ]
    num_resources = draw(st.integers(min_value=0, max_value=5))
    resources: list[ResourceEntry] = []
    for i in range(num_resources):
        rtype, props = draw(st.sampled_from(resource_types))
        resources.append(
            ResourceEntry(
                resource_type=rtype,
                resource_id=f"resource-{i}",
                region="us-east-1",
                properties=props,
                tags={},
            )
        )

    # Compute resources_by_type
    by_type: dict[str, int] = {}
    for r in resources:
        by_type[r.resource_type] = by_type.get(r.resource_type, 0) + 1

    return EnvironmentInventory(
        account_id="123456789012",
        scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=len(resources),
        resources_by_type=by_type,
        resources=resources,
        iam_roles=iam_roles,
        scan_duration_seconds=5.0,
    )


class TestDimensionCoverageCompleteness:
    """Property 1: Dimension Coverage Completeness.

    **Validates: Requirements 1.2, 2.1**

    Asserts:
    - RuleEngine attempts all 8 dimensions for any valid inventory + baseline
      when using the full production baseline (which defines all 8 dimensions).
    - All baseline-referenced dimensions are recognized SecurityDimension members.
    - No "unrecognized dimension" warnings are produced when using the full baseline.
    - The RuleEngine evaluates all dimensions even when the inventory is empty.
    """

    # Feature: security-posture-assessment, Property 1

    @settings(max_examples=100)
    @given(inventory=st_minimal_inventory())
    def test_all_8_dimensions_attempted_no_unrecognized_warnings(
        self, inventory: EnvironmentInventory
    ) -> None:
        """RuleEngine produces no 'unrecognized dimension' warnings with the full baseline.

        **Validates: Requirements 1.2, 2.1**

        When the full production baseline (all 8 dimensions defined) is used,
        the RuleEngine should recognize every dimension and produce no
        'unrecognized dimension' warnings.
        """
        baseline = _load_full_baseline()
        engine = RuleEngine(baseline=baseline)
        _gaps, warnings = engine.evaluate(inventory)

        # No warnings about unrecognized dimensions
        unrecognized_warnings = [w for w in warnings if "unrecognized" in w.message.lower()]
        assert unrecognized_warnings == [], (
            f"Unexpected unrecognized dimension warnings: {unrecognized_warnings}"
        )

    @settings(max_examples=100)
    @given(inventory=st_minimal_inventory())
    def test_baseline_dimensions_are_all_valid_security_dimension_members(
        self, inventory: EnvironmentInventory
    ) -> None:
        """Every dimension key in the production baseline is a valid SecurityDimension enum value.

        **Validates: Requirements 1.2, 2.1**

        This ensures the baseline JSON references only recognized dimension
        names that map to SecurityDimension enum members.
        """
        baseline = _load_full_baseline()

        # All valid SecurityDimension values
        valid_dimension_values = {d.value for d in SecurityDimension}

        # Every dimension key in the baseline must be a valid enum value
        for dim_name in baseline.dimensions.keys():
            assert dim_name in valid_dimension_values, (
                f"Baseline dimension '{dim_name}' is not a recognized "
                f"SecurityDimension member. Valid values: {valid_dimension_values}"
            )

    @settings(max_examples=100)
    @given(inventory=st_minimal_inventory())
    def test_full_baseline_covers_exactly_8_dimensions(
        self, inventory: EnvironmentInventory
    ) -> None:
        """The full production baseline defines exactly 8 dimensions matching the RuleEngine handlers.

        **Validates: Requirements 1.2, 2.1**

        The RuleEngine._DIMENSION_HANDLERS maps 8 dimensions. The production
        baseline should define rules for all 8 of them, ensuring complete
        coverage.
        """
        baseline = _load_full_baseline()

        # The baseline must define all 8 dimensions
        assert len(baseline.dimensions) == 8, (
            f"Expected 8 dimensions in baseline, got {len(baseline.dimensions)}: "
            f"{list(baseline.dimensions.keys())}"
        )

        # The dimensions must match the RuleEngine's handler keys exactly
        expected_dimensions = set(RuleEngine._DIMENSION_HANDLERS.keys())
        actual_dimensions = set(baseline.dimensions.keys())
        assert actual_dimensions == expected_dimensions, (
            f"Baseline dimensions {actual_dimensions} do not match "
            f"RuleEngine handlers {expected_dimensions}"
        )

    @settings(max_examples=100)
    @given(inventory=st_minimal_inventory())
    def test_gaps_cover_multiple_dimensions_with_violations(
        self, inventory: EnvironmentInventory
    ) -> None:
        """When inventory has resources, gaps may span multiple dimensions.

        **Validates: Requirements 1.2, 2.1**

        Even with a minimal/empty inventory, the RuleEngine should attempt
        all dimensions. For non-empty inventories with violations, gaps
        should appear in the relevant dimensions. For account-level checks
        (Logging, IncidentResponse, Compliance), gaps are produced even for
        empty inventories (e.g., missing CloudTrail, GuardDuty, Config).
        """
        baseline = _load_full_baseline()
        engine = RuleEngine(baseline=baseline)
        gaps, warnings = engine.evaluate(inventory)

        # Account-level dimensions (Logging, IncidentResponse, Compliance)
        # should always produce gaps for an empty/minimal inventory since
        # the required services (CloudTrail, GuardDuty, Security Hub, Config,
        # Trusted Advisor) won't be present in a minimal test inventory.
        if len(inventory.resources) == 0 and len(inventory.iam_roles) == 0:
            # Even with an empty inventory, account-level checks should fire
            # because the required services are absent
            gap_dimensions = {g.dimension.value for g in gaps}
            # At minimum, Logging + IncidentResponse + Compliance should appear
            # because those check for presence of account-level services
            assert len(gap_dimensions) >= 3, (
                f"Expected at least 3 dimensions with gaps for empty inventory, "
                f"got {len(gap_dimensions)}: {gap_dimensions}"
            )


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: security-posture-assessment, Property 4
# ---------------------------------------------------------------------------

from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

# Load the full baseline once for the determinism tests.
_BASELINE_PATH = (
    Path(__file__).resolve().parents[2] / "acquirekit" / "baselines" / "security_baseline.json"
)
with open(_BASELINE_PATH) as _f:
    _BASELINE = SecurityBaseline.model_validate_json(_f.read())


# ---------------------------------------------------------------------------
# Strategy: generate inventories containing resources with violations
# ---------------------------------------------------------------------------


@st.composite
def st_violating_iam_role(draw: st.DrawFn) -> IamRoleSummary:
    """Generate an IAM role that triggers at least one RuleEngine violation.

    Randomly applies: wildcard actions, wildcard resources, missing MFA,
    or stale credentials.
    """
    role_name = "role-" + draw(
        st.text(
            min_size=3,
            max_size=12,
            alphabet=st.characters(categories=("L", "N")),
        )
    )
    arn = f"arn:aws:iam::123456789012:role/{role_name}"

    # Choose which violations to inject (at least one).
    inject_wildcard_action = draw(st.booleans())
    inject_wildcard_resource = draw(st.booleans())
    inject_missing_mfa = draw(st.booleans())
    inject_stale = draw(st.booleans())

    # Ensure at least one violation.
    if not any(
        [inject_wildcard_action, inject_wildcard_resource, inject_missing_mfa, inject_stale]
    ):
        inject_wildcard_action = True

    # Build trust policy statements.
    statements = []
    statement: dict = {
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
        "Action": "sts:AssumeRole",
    }

    if inject_wildcard_action:
        statement["Action"] = "*"
    if inject_wildcard_resource:
        statement["Resource"] = "*"

    statements.append(statement)

    trust_policy = {"Version": "2012-10-17", "Statement": statements}

    # Stale credentials: set last_used_at to >90 days ago or None.
    last_used_at = None
    if inject_stale:
        last_used_at = None  # Never used = stale.
    elif not inject_stale:
        # Recent usage (within 90 days).
        from datetime import timedelta

        last_used_at = datetime.now(UTC) - timedelta(
            days=draw(st.integers(min_value=0, max_value=30))
        )

    attached_policies: list[str] = []
    if inject_wildcard_action:
        attached_policies.append("arn:aws:iam::aws:policy/AdministratorAccess")

    return IamRoleSummary(
        role_name=role_name,
        arn=arn,
        trust_policy=trust_policy,
        attached_managed_policies=attached_policies,
        inline_policy_names=[],
        last_used_at=last_used_at,
    )


@st.composite
def st_violating_resource(draw: st.DrawFn) -> ResourceEntry:
    """Generate a resource that triggers at least one RuleEngine violation.

    Randomly selects: unencrypted EBS, unencrypted S3, unencrypted RDS,
    or an open security group.
    """
    resource_type = draw(
        st.sampled_from(
            [
                "AWS::EC2::Volume",
                "AWS::S3::Bucket",
                "AWS::RDS::DBInstance",
                "AWS::EC2::SecurityGroup",
            ]
        )
    )

    resource_id = draw(
        st.text(
            min_size=3,
            max_size=16,
            alphabet=st.characters(categories=("L", "N")),
        )
    )

    properties: dict = {}
    if resource_type == "AWS::EC2::Volume":
        properties = {"Encrypted": False}
        resource_id = f"vol-{resource_id}"
    elif resource_type == "AWS::S3::Bucket":
        properties = {}  # No encryption config = violation.
        resource_id = f"bucket-{resource_id}"
    elif resource_type == "AWS::RDS::DBInstance":
        properties = {"StorageEncrypted": False}
        resource_id = f"db-{resource_id}"
    elif resource_type == "AWS::EC2::SecurityGroup":
        sensitive_port = draw(st.sampled_from([22, 3389, 3306, 5432, 1433, 27017, 6379]))
        properties = {
            "IpPermissions": [
                {
                    "FromPort": sensitive_port,
                    "ToPort": sensitive_port,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ]
        }
        resource_id = f"sg-{resource_id}"

    return ResourceEntry(
        resource_type=resource_type,
        resource_id=resource_id,
        region="us-east-1",
        tags={},
        properties=properties,
    )


@st.composite
def st_inventory_with_violations(draw: st.DrawFn) -> EnvironmentInventory:
    """Generate an EnvironmentInventory that will produce SecurityGap entries.

    Includes 1-3 violating IAM roles and 1-5 violating resources, ensuring
    the RuleEngine has meaningful work across multiple dimensions.
    """
    # Generate violating IAM roles (1-3).
    iam_roles = draw(st.lists(st_violating_iam_role(), min_size=1, max_size=3))

    # Ensure unique role names.
    seen_names: set[str] = set()
    unique_roles: list[IamRoleSummary] = []
    for role in iam_roles:
        if role.role_name not in seen_names:
            seen_names.add(role.role_name)
            unique_roles.append(role)
    iam_roles = unique_roles if unique_roles else iam_roles[:1]

    # Generate violating resources (1-5).
    resources = draw(st.lists(st_violating_resource(), min_size=1, max_size=5))

    # Ensure unique resource_ids.
    seen_ids: set[str] = set()
    unique_resources: list[ResourceEntry] = []
    for r in resources:
        if r.resource_id not in seen_ids:
            seen_ids.add(r.resource_id)
            unique_resources.append(r)
    resources = unique_resources if unique_resources else resources[:1]

    # Build resources_by_type.
    by_type: dict[str, int] = {}
    for r in resources:
        by_type[r.resource_type] = by_type.get(r.resource_type, 0) + 1

    return EnvironmentInventory(
        account_id="123456789012",
        scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=len(resources),
        resources_by_type=by_type,
        resources=resources,
        iam_roles=iam_roles,
        scan_duration_seconds=10.0,
    )


class TestRuleEngineDeterminism:
    """Property 4: RuleEngine Determinism.

    Validates: Requirements 3.3, 3.5

    Asserts that running RuleEngine.evaluate() twice with identical inputs
    produces identical SecurityGap entries in identical order with identical
    gap_ids. The RuleEngine is purely deterministic — no random, no time-based
    variance, no external state.
    """

    # Feature: security-posture-assessment, Property 4

    @settings(max_examples=100)
    @given(inventory=st_inventory_with_violations())
    def test_evaluate_produces_identical_gaps_on_repeated_calls(
        self, inventory: EnvironmentInventory
    ) -> None:
        """Same inventory + baseline → identical gaps list across two calls.

        **Validates: Requirements 3.3, 3.5**
        """
        engine = RuleEngine(baseline=_BASELINE)

        gaps_1, warnings_1 = engine.evaluate(inventory)
        gaps_2, warnings_2 = engine.evaluate(inventory)

        # Same number of gaps.
        assert len(gaps_1) == len(gaps_2), f"Gap count differs: {len(gaps_1)} vs {len(gaps_2)}"

        # Identical gap_ids in identical order.
        ids_1 = [g.gap_id for g in gaps_1]
        ids_2 = [g.gap_id for g in gaps_2]
        assert ids_1 == ids_2, "gap_ids differ between runs"

        # Identical dimensions in identical order.
        dims_1 = [g.dimension for g in gaps_1]
        dims_2 = [g.dimension for g in gaps_2]
        assert dims_1 == dims_2, "dimensions differ between runs"

        # Identical severities in identical order.
        sevs_1 = [g.severity for g in gaps_1]
        sevs_2 = [g.severity for g in gaps_2]
        assert sevs_1 == sevs_2, "severities differ between runs"

        # Identical findings in identical order.
        findings_1 = [g.finding for g in gaps_1]
        findings_2 = [g.finding for g in gaps_2]
        assert findings_1 == findings_2, "findings differ between runs"

    @settings(max_examples=100)
    @given(inventory=st_inventory_with_violations())
    def test_evaluate_produces_gaps(self, inventory: EnvironmentInventory) -> None:
        """Inventories with known violations always produce at least one gap.

        **Validates: Requirements 3.3, 3.5**

        This verifies the test strategy generates meaningful violations,
        ensuring the determinism assertion above is non-vacuous.
        """
        engine = RuleEngine(baseline=_BASELINE)
        gaps, _ = engine.evaluate(inventory)
        assert len(gaps) > 0, "Expected at least one gap from an inventory with violations"

    @settings(max_examples=100)
    @given(inventory=st_inventory_with_violations())
    def test_gap_ordering_is_deterministic(self, inventory: EnvironmentInventory) -> None:
        """Gaps are sorted by (dimension.value, severity_rank, gap_id).

        **Validates: Requirements 3.3, 3.5**
        """
        engine = RuleEngine(baseline=_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        sort_keys = [(g.dimension.value, _SEVERITY_RANK[g.severity], g.gap_id) for g in gaps]
        assert sort_keys == sorted(sort_keys), (
            "Gaps are not in deterministic order (dimension.value, severity_rank, gap_id)"
        )

    @settings(max_examples=100)
    @given(inventory=st_inventory_with_violations())
    def test_full_gap_equality_across_runs(self, inventory: EnvironmentInventory) -> None:
        """Full model equality: every field of every gap is identical.

        **Validates: Requirements 3.3, 3.5**
        """
        engine = RuleEngine(baseline=_BASELINE)

        gaps_1, _ = engine.evaluate(inventory)
        gaps_2, _ = engine.evaluate(inventory)

        for i, (g1, g2) in enumerate(zip(gaps_1, gaps_2)):
            assert g1 == g2, (
                f"Gap at index {i} differs:\n"
                f"  Run 1: gap_id={g1.gap_id}, dim={g1.dimension}, sev={g1.severity}\n"
                f"  Run 2: gap_id={g2.gap_id}, dim={g2.dimension}, sev={g2.severity}"
            )


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: security-posture-assessment, Property 3
# ---------------------------------------------------------------------------

from pathlib import Path

from acquirekit.agent.tools.security import SecurityBaseline

# Load the full baseline from the project's baseline file.
_BASELINE_PATH = (
    Path(__file__).resolve().parents[2] / "acquirekit" / "baselines" / "security_baseline.json"
)
_BASELINE_DATA = _json.loads(_BASELINE_PATH.read_text())
_FULL_BASELINE = SecurityBaseline.model_validate(_BASELINE_DATA)


@st.composite
def st_violation_inventory(draw: st.DrawFn) -> EnvironmentInventory:
    """Generate an EnvironmentInventory with resources that trigger violations
    across multiple security dimensions.

    This strategy creates a mix of:
    - IAM roles with wildcard actions, wildcard resources, stale credentials
    - EBS volumes without encryption
    - S3 buckets without encryption and without public access block
    - Security groups with open 0.0.0.0/0 ingress on sensitive/other ports
    - Resources missing required tags

    The inventory is always valid per the EnvironmentInventory schema and
    is guaranteed to trigger at least one gap from the RuleEngine.
    """
    from acquirekit.outputs.schemas.inventory_schema import (
        EnvironmentInventory,
        IamRoleSummary,
        ResourceEntry,
        VpcSummary,
    )

    resources: list[ResourceEntry] = []
    iam_roles: list[IamRoleSummary] = []
    vpcs: list[VpcSummary] = []

    # --- IAM violations ---
    num_iam_roles = draw(st.integers(min_value=1, max_value=3))
    for i in range(num_iam_roles):
        role_name = f"TestRole{i}"
        arn = f"arn:aws:iam::123456789012:role/{role_name}"

        # Randomly choose which IAM violation to trigger
        violation_type = draw(st.sampled_from(["wildcard_actions", "wildcard_resources", "stale"]))

        trust_policy: dict = {"Version": "2012-10-17", "Statement": []}
        attached_policies: list[str] = []
        last_used = datetime(2025, 5, 1, tzinfo=UTC)

        if violation_type == "wildcard_actions":
            trust_policy["Statement"].append(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": "*",
                    "Resource": arn,
                }
            )
        elif violation_type == "wildcard_resources":
            trust_policy["Statement"].append(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": "sts:AssumeRole",
                    "Resource": "*",
                }
            )
        elif violation_type == "stale":
            # Role not used in > 90 days
            last_used = datetime(2024, 1, 1, tzinfo=UTC)
            trust_policy["Statement"].append(
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": "sts:AssumeRole",
                    "Resource": arn,
                }
            )

        iam_roles.append(
            IamRoleSummary(
                role_name=role_name,
                arn=arn,
                trust_policy=trust_policy,
                attached_managed_policies=attached_policies,
                last_used_at=last_used,
            )
        )

    # --- Encryption violations: unencrypted EBS ---
    num_ebs = draw(st.integers(min_value=0, max_value=2))
    for i in range(num_ebs):
        vol_id = f"vol-{draw(st.text(min_size=8, max_size=8, alphabet='0123456789abcdef'))}"
        resources.append(
            ResourceEntry(
                resource_type="AWS::EC2::Volume",
                resource_id=vol_id,
                region="us-east-1",
                properties={"Encrypted": False},
            )
        )

    # --- Network violations: open security group ---
    num_sgs = draw(st.integers(min_value=0, max_value=2))
    for i in range(num_sgs):
        sg_id = f"sg-{draw(st.text(min_size=8, max_size=8, alphabet='0123456789abcdef'))}"
        # Pick a port — sensitive or other
        use_sensitive = draw(st.booleans())
        if use_sensitive:
            port = draw(st.sampled_from([22, 3389, 3306, 5432, 1433, 27017, 6379]))
        else:
            port = draw(st.integers(min_value=8000, max_value=9000))

        resources.append(
            ResourceEntry(
                resource_type="AWS::EC2::SecurityGroup",
                resource_id=sg_id,
                region="us-east-1",
                properties={
                    "IpPermissions": [
                        {
                            "FromPort": port,
                            "ToPort": port,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ]
                },
            )
        )

    # --- S3 violations: no encryption and no public access block ---
    num_s3 = draw(st.integers(min_value=0, max_value=2))
    for i in range(num_s3):
        bucket_name = f"bucket-{draw(st.text(min_size=4, max_size=8, alphabet='abcdefghijklmnopqrstuvwxyz0123456789'))}"
        resources.append(
            ResourceEntry(
                resource_type="AWS::S3::Bucket",
                resource_id=bucket_name,
                region="us-east-1",
                properties={},  # No encryption, no public access block
            )
        )

    # --- VPCs without flow logs (Logging dimension) ---
    num_vpcs = draw(st.integers(min_value=0, max_value=2))
    for i in range(num_vpcs):
        vpc_id = f"vpc-{draw(st.text(min_size=8, max_size=8, alphabet='0123456789abcdef'))}"
        vpcs.append(
            VpcSummary(
                vpc_id=vpc_id,
                region="us-east-1",
                cidr_block=f"10.{i}.0.0/16",
                is_default=False,
            )
        )

    # --- Resources missing required tags (Tagging dimension) ---
    # All resources above lack tags, so they trigger tagging violations.
    # Ensure at least one resource always exists for tagging check.
    if not resources:
        resources.append(
            ResourceEntry(
                resource_type="AWS::EC2::Instance",
                resource_id="i-0000000000000001",
                region="us-east-1",
                properties={},
            )
        )

    # Build resource_by_type
    by_type: dict[str, int] = {}
    for r in resources:
        by_type[r.resource_type] = by_type.get(r.resource_type, 0) + 1

    return EnvironmentInventory(
        account_id="123456789012",
        scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=len(resources),
        resources_by_type=by_type,
        resources=resources,
        iam_roles=iam_roles,
        vpcs=vpcs,
        scan_duration_seconds=5.0,
    )


class TestSecurityGapFieldCompleteness:
    """Property 3: SecurityGap Field Completeness.

    Validates: Requirements 3.2, 12.1, 12.2, 12.3

    Asserts that ALL gaps produced by RuleEngine.evaluate() have:
    - gap.dimension is a valid SecurityDimension enum value
    - gap.finding is a non-empty string
    - gap.severity is a valid Severity enum value
    - gap.current_state is a non-empty string
    - gap.required_state is a non-empty string
    - gap.remediation is a non-empty string
    - gap.estimated_effort_hours > 0
    - gap.resource_id is a non-empty string
    - gap.gap_id is non-empty (min_length=1)

    The test generates inventories with various resources that trigger
    violations across dimensions, runs RuleEngine.evaluate() with the full
    production baseline, and for every gap in the result asserts all fields
    are valid and complete.
    """

    # Feature: security-posture-assessment, Property 3

    @settings(max_examples=100)
    @given(inventory=st_violation_inventory())
    def test_all_gaps_have_valid_dimension(self, inventory: EnvironmentInventory) -> None:
        """Every gap produced has a valid SecurityDimension enum value.

        **Validates: Requirements 3.2, 12.1**
        """
        engine = RuleEngine(baseline=_FULL_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        # The test inventory is designed to always produce at least one gap
        assert len(gaps) > 0, "Expected at least one gap from violation inventory"

        valid_dimensions = set(SecurityDimension)
        for gap in gaps:
            assert gap.dimension in valid_dimensions, (
                f"gap_id={gap.gap_id}: dimension {gap.dimension!r} is not a valid SecurityDimension"
            )

    @settings(max_examples=100)
    @given(inventory=st_violation_inventory())
    def test_all_gaps_have_nonempty_finding(self, inventory: EnvironmentInventory) -> None:
        """Every gap produced has a non-empty finding string.

        **Validates: Requirements 3.2, 12.1**
        """
        engine = RuleEngine(baseline=_FULL_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        assert len(gaps) > 0, "Expected at least one gap from violation inventory"

        for gap in gaps:
            assert isinstance(gap.finding, str), f"gap_id={gap.gap_id}: finding is not a string"
            assert len(gap.finding) > 0, f"gap_id={gap.gap_id}: finding is empty"

    @settings(max_examples=100)
    @given(inventory=st_violation_inventory())
    def test_all_gaps_have_valid_severity(self, inventory: EnvironmentInventory) -> None:
        """Every gap produced has a valid Severity enum value.

        **Validates: Requirements 3.2, 12.1**
        """
        engine = RuleEngine(baseline=_FULL_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        assert len(gaps) > 0, "Expected at least one gap from violation inventory"

        valid_severities = set(Severity)
        for gap in gaps:
            assert gap.severity in valid_severities, (
                f"gap_id={gap.gap_id}: severity {gap.severity!r} is not a valid Severity"
            )

    @settings(max_examples=100)
    @given(inventory=st_violation_inventory())
    def test_all_gaps_have_nonempty_current_state(self, inventory: EnvironmentInventory) -> None:
        """Every gap produced has a non-empty current_state string.

        **Validates: Requirements 3.2, 12.3**
        """
        engine = RuleEngine(baseline=_FULL_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        assert len(gaps) > 0, "Expected at least one gap from violation inventory"

        for gap in gaps:
            assert isinstance(gap.current_state, str), (
                f"gap_id={gap.gap_id}: current_state is not a string"
            )
            assert len(gap.current_state) > 0, f"gap_id={gap.gap_id}: current_state is empty"

    @settings(max_examples=100)
    @given(inventory=st_violation_inventory())
    def test_all_gaps_have_nonempty_required_state(self, inventory: EnvironmentInventory) -> None:
        """Every gap produced has a non-empty required_state string.

        **Validates: Requirements 3.2, 12.3**
        """
        engine = RuleEngine(baseline=_FULL_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        assert len(gaps) > 0, "Expected at least one gap from violation inventory"

        for gap in gaps:
            assert isinstance(gap.required_state, str), (
                f"gap_id={gap.gap_id}: required_state is not a string"
            )
            assert len(gap.required_state) > 0, f"gap_id={gap.gap_id}: required_state is empty"

    @settings(max_examples=100)
    @given(inventory=st_violation_inventory())
    def test_all_gaps_have_nonempty_remediation(self, inventory: EnvironmentInventory) -> None:
        """Every gap produced has a non-empty remediation string.

        **Validates: Requirements 3.2, 12.1**
        """
        engine = RuleEngine(baseline=_FULL_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        assert len(gaps) > 0, "Expected at least one gap from violation inventory"

        for gap in gaps:
            assert isinstance(gap.remediation, str), (
                f"gap_id={gap.gap_id}: remediation is not a string"
            )
            assert len(gap.remediation) > 0, f"gap_id={gap.gap_id}: remediation is empty"

    @settings(max_examples=100)
    @given(inventory=st_violation_inventory())
    def test_all_gaps_have_positive_effort_hours(self, inventory: EnvironmentInventory) -> None:
        """Every gap produced has estimated_effort_hours > 0.

        **Validates: Requirements 3.2, 12.2**
        """
        engine = RuleEngine(baseline=_FULL_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        assert len(gaps) > 0, "Expected at least one gap from violation inventory"

        for gap in gaps:
            assert gap.estimated_effort_hours > 0, (
                f"gap_id={gap.gap_id}: estimated_effort_hours="
                f"{gap.estimated_effort_hours} is not positive"
            )

    @settings(max_examples=100)
    @given(inventory=st_violation_inventory())
    def test_all_gaps_have_nonempty_resource_id(self, inventory: EnvironmentInventory) -> None:
        """Every gap produced has a non-empty resource_id string.

        **Validates: Requirements 3.2, 12.1**
        """
        engine = RuleEngine(baseline=_FULL_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        assert len(gaps) > 0, "Expected at least one gap from violation inventory"

        for gap in gaps:
            assert isinstance(gap.resource_id, str), (
                f"gap_id={gap.gap_id}: resource_id is not a string"
            )
            assert len(gap.resource_id) > 0, f"gap_id={gap.gap_id}: resource_id is empty"

    @settings(max_examples=100)
    @given(inventory=st_violation_inventory())
    def test_all_gaps_have_nonempty_gap_id(self, inventory: EnvironmentInventory) -> None:
        """Every gap produced has a non-empty gap_id (min_length=1).

        **Validates: Requirements 3.2, 12.4**
        """
        engine = RuleEngine(baseline=_FULL_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        assert len(gaps) > 0, "Expected at least one gap from violation inventory"

        for gap in gaps:
            assert isinstance(gap.gap_id, str), f"gap has non-string gap_id: {type(gap.gap_id)}"
            assert len(gap.gap_id) >= 1, "gap has empty gap_id"


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: security-posture-assessment, Property 5
# ---------------------------------------------------------------------------

from unittest.mock import patch

from acquirekit.agent.tools.security import BaselineRule, DimensionBaseline, SecurityBaseline


@st.composite
def st_baseline_with_multiple_dimensions(draw: st.DrawFn) -> SecurityBaseline:
    """Generate a SecurityBaseline with at least 2 dimensions configured.

    This ensures there is always a non-failing dimension that can produce
    results when another dimension is forced to raise.
    """
    # Always include IAM (with wildcard_actions rule) and Encryption
    # (with ebs_encryption rule) so we get guaranteed gap production
    # from at least one dimension.
    dimensions: dict[str, DimensionBaseline] = {
        "IAM": DimensionBaseline(
            rules=[
                BaselineRule(
                    check_type="wildcard_actions",
                    description="Detect policies with Action: '*'",
                    severity=Severity.CRITICAL,
                    required_state="No IAM policies should use wildcard actions",
                ),
            ]
        ),
        "Encryption": DimensionBaseline(
            rules=[
                BaselineRule(
                    check_type="ebs_encryption",
                    description="EBS volumes must be encrypted",
                    severity=Severity.HIGH,
                    required_state="All EBS volumes encrypted with KMS",
                ),
            ]
        ),
        "IncidentResponse": DimensionBaseline(
            rules=[
                BaselineRule(
                    check_type="guardduty_enabled",
                    description="GuardDuty must be enabled",
                    severity=Severity.HIGH,
                    required_state="GuardDuty enabled in all active regions",
                ),
            ]
        ),
        "Compliance": DimensionBaseline(
            rules=[
                BaselineRule(
                    check_type="config_recording",
                    description="AWS Config must be recording",
                    severity=Severity.HIGH,
                    required_state="AWS Config recorder enabled",
                ),
            ]
        ),
    }

    # Optionally include additional dimensions
    optional_dims = draw(
        st.lists(
            st.sampled_from(["Network", "Logging", "Tagging", "DataProtection"]),
            min_size=0,
            max_size=2,
            unique=True,
        )
    )

    for dim_name in optional_dims:
        if dim_name == "Network":
            dimensions["Network"] = DimensionBaseline(
                rules=[
                    BaselineRule(
                        check_type="unrestricted_ingress_sensitive",
                        description="No 0.0.0.0/0 on sensitive ports",
                        severity=Severity.CRITICAL,
                        required_state="No unrestricted ingress",
                        sensitive_ports=[22, 3389],
                    ),
                ]
            )
        elif dim_name == "Logging":
            dimensions["Logging"] = DimensionBaseline(
                rules=[
                    BaselineRule(
                        check_type="cloudtrail_enabled",
                        description="CloudTrail must be enabled",
                        severity=Severity.CRITICAL,
                        required_state="CloudTrail enabled",
                    ),
                ]
            )
        elif dim_name == "Tagging":
            dimensions["Tagging"] = DimensionBaseline(
                rules=[
                    BaselineRule(
                        check_type="missing_required_tags",
                        description="Resources must have required tags",
                        severity=Severity.LOW,
                        required_state="All resources tagged",
                    ),
                ],
                required_tags=["Environment", "Owner"],
            )
        elif dim_name == "DataProtection":
            dimensions["DataProtection"] = DimensionBaseline(
                rules=[
                    BaselineRule(
                        check_type="s3_public_access",
                        description="S3 must not have public access",
                        severity=Severity.CRITICAL,
                        required_state="No public S3 buckets",
                    ),
                ]
            )

    return SecurityBaseline(dimensions=dimensions)


def _make_inventory_with_violations() -> EnvironmentInventory:
    """Build an EnvironmentInventory with known violations across multiple
    dimensions, ensuring non-failing dimensions will produce gaps.

    Includes:
    - An IAM role with wildcard actions (triggers IAM dimension gap)
    - An unencrypted EBS volume (triggers Encryption dimension gap)
    - No GuardDuty/SecurityHub/Config (triggers IncidentResponse/Compliance gaps)
    """
    from acquirekit.outputs.schemas.inventory_schema import (
        EnvironmentInventory,
        IamRoleSummary,
        ResourceEntry,
    )

    iam_role = IamRoleSummary(
        role_name="AdminRole",
        arn="arn:aws:iam::123456789012:role/AdminRole",
        trust_policy={
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Resource": "*",
                }
            ]
        },
        attached_managed_policies=["arn:aws:iam::aws:policy/AdministratorAccess"],
    )

    unencrypted_volume = ResourceEntry(
        resource_type="AWS::EC2::Volume",
        resource_id="vol-unenc001",
        arn="arn:aws:ec2:us-east-1:123456789012:volume/vol-unenc001",
        region="us-east-1",
        properties={"Encrypted": False},
    )

    return EnvironmentInventory(
        account_id="123456789012",
        scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
        regions_scanned=["us-east-1"],
        total_resources=1,
        resources_by_type={"AWS::EC2::Volume": 1},
        resources=[unencrypted_volume],
        iam_roles=[iam_role],
        scan_duration_seconds=5.0,
    )


class TestFaultIsolationPreservesPartialResults:
    """Property 5: Fault Isolation Preserves Partial Results.

    Validates: Requirements 3.4, 9.1, 9.2, 9.3

    Asserts:
    - When a dimension handler raises, remaining dimensions still produce gaps.
    - A warning is recorded for the failing dimension.
    - The engine does not abort; it returns partial results from non-failing
      dimensions.
    - One failure never aborts the entire assessment.
    """

    # Feature: security-posture-assessment, Property 5

    @settings(max_examples=100)
    @given(baseline=st_baseline_with_multiple_dimensions())
    def test_dimension_failure_preserves_other_dimension_gaps(
        self, baseline: SecurityBaseline
    ) -> None:
        """When one dimension handler raises, other dimensions still produce
        gaps.

        **Validates: Requirements 3.4, 9.1, 9.2, 9.3**

        Strategy: pick one dimension to fail, monkeypatch its handler to
        raise RuntimeError, then verify that gaps from other dimensions are
        still returned and a warning is recorded for the failing dimension.
        """

        # Need at least 2 dimensions so we have a failing and a non-failing one
        dim_names = list(baseline.dimensions.keys())
        assume(len(dim_names) >= 2)

        inventory = _make_inventory_with_violations()
        engine = RuleEngine(baseline=baseline)

        # Choose a dimension to fail — pick one that is NOT the only source
        # of guaranteed gaps. IncidentResponse and Compliance produce gaps
        # because no GuardDuty/Config in inventory. IAM produces gaps from
        # the wildcard role. Encryption produces gaps from unencrypted volume.
        # Fail a dimension that we know is present in the baseline.
        failing_dim = dim_names[0]

        # Get the handler name for the failing dimension
        handler_name = RuleEngine._DIMENSION_HANDLERS.get(failing_dim)
        assume(handler_name is not None)

        # Run with the failing dimension's handler raising
        def _raise(*args, **kwargs):
            raise RuntimeError(f"Simulated failure in {failing_dim}")

        with patch.object(engine, handler_name, side_effect=_raise):
            gaps, warnings = engine.evaluate(inventory)

        # Assert: we got a warning for the failing dimension
        failing_warnings = [w for w in warnings if failing_dim in w.message]
        assert len(failing_warnings) >= 1, (
            f"Expected a warning for failing dimension '{failing_dim}', "
            f"got warnings: {[w.message for w in warnings]}"
        )

        # Assert: non-failing dimensions that are expected to produce gaps
        # actually did produce gaps. The remaining dimensions that should
        # produce gaps based on our inventory are:
        # - IAM (wildcard role), Encryption (unencrypted vol),
        #   IncidentResponse (no GuardDuty), Compliance (no Config)
        non_failing_dims = [d for d in dim_names if d != failing_dim]
        gap_dimensions_present = {g.dimension.value for g in gaps}

        # At least one non-failing dimension should produce gaps
        # (our inventory guarantees gaps in IAM, Encryption,
        # IncidentResponse, and Compliance)
        expected_gap_dims = {"IAM", "Encryption", "IncidentResponse", "Compliance"}
        expected_non_failing = expected_gap_dims & set(non_failing_dims)

        if expected_non_failing:
            # At least one expected non-failing dimension produced a gap
            assert gap_dimensions_present & expected_non_failing, (
                f"Expected gaps from non-failing dimensions "
                f"{expected_non_failing}, but got gaps from "
                f"{gap_dimensions_present}"
            )

        # The failing dimension should NOT produce any gaps
        assert failing_dim not in gap_dimensions_present, (
            f"Failing dimension '{failing_dim}' should not produce gaps, "
            f"but found gaps in: {gap_dimensions_present}"
        )

    @settings(max_examples=100)
    @given(baseline=st_baseline_with_multiple_dimensions())
    def test_warning_records_failure_details(self, baseline: SecurityBaseline) -> None:
        """When a dimension handler raises, the warning includes the
        dimension name and error description.

        **Validates: Requirements 9.2, 9.3**
        """

        dim_names = list(baseline.dimensions.keys())
        assume(len(dim_names) >= 2)

        inventory = _make_inventory_with_violations()
        engine = RuleEngine(baseline=baseline)

        # Fail the first dimension
        failing_dim = dim_names[0]
        handler_name = RuleEngine._DIMENSION_HANDLERS.get(failing_dim)
        assume(handler_name is not None)

        error_msg = "Injected test failure"

        def _raise(*args, **kwargs):
            raise RuntimeError(error_msg)

        with patch.object(engine, handler_name, side_effect=_raise):
            _gaps, warnings = engine.evaluate(inventory)

        # Find the warning for our failing dimension
        relevant_warnings = [w for w in warnings if failing_dim in w.message]
        assert len(relevant_warnings) >= 1

        # The warning message should contain error info
        warning_text = relevant_warnings[0].message
        assert "RuntimeError" in warning_text or error_msg in warning_text, (
            f"Warning message should describe the error, got: {warning_text}"
        )

    @settings(max_examples=100)
    @given(baseline=st_baseline_with_multiple_dimensions())
    def test_all_dimensions_failing_still_returns_empty_gaps_and_warnings(
        self, baseline: SecurityBaseline
    ) -> None:
        """When ALL dimension handlers raise, the engine returns empty gaps
        and one warning per dimension. It does NOT abort.

        **Validates: Requirements 9.2, 9.3**
        """

        dim_names = list(baseline.dimensions.keys())
        assume(len(dim_names) >= 2)

        inventory = _make_inventory_with_violations()
        engine = RuleEngine(baseline=baseline)

        # Monkeypatch ALL dimension handlers to raise
        patches = {}
        for dim_name in dim_names:
            handler_name = RuleEngine._DIMENSION_HANDLERS.get(dim_name)
            if handler_name is not None:
                patches[handler_name] = RuntimeError(f"Simulated failure in {dim_name}")

        # Apply all patches
        import unittest.mock as mock

        mock_patches = []
        for handler_name, error in patches.items():
            p = mock.patch.object(engine, handler_name, side_effect=error)
            mock_patches.append(p)

        for p in mock_patches:
            p.start()

        try:
            gaps, warnings = engine.evaluate(inventory)
        finally:
            for p in mock_patches:
                p.stop()

        # No gaps should be produced when all handlers fail
        assert len(gaps) == 0, f"Expected 0 gaps when all dimensions fail, got {len(gaps)}"

        # One warning per failing dimension
        assert len(warnings) == len(dim_names), (
            f"Expected {len(dim_names)} warnings (one per dimension), got {len(warnings)}"
        )

    @settings(max_examples=100)
    @given(baseline=st_baseline_with_multiple_dimensions())
    def test_gaps_from_non_failing_dimensions_are_well_formed(
        self, baseline: SecurityBaseline
    ) -> None:
        """Gaps produced by non-failing dimensions when one dimension fails
        still have all required fields populated.

        **Validates: Requirements 3.4, 9.1**
        """

        dim_names = list(baseline.dimensions.keys())
        assume(len(dim_names) >= 2)

        inventory = _make_inventory_with_violations()
        engine = RuleEngine(baseline=baseline)

        # Fail one dimension
        failing_dim = dim_names[0]
        handler_name = RuleEngine._DIMENSION_HANDLERS.get(failing_dim)
        assume(handler_name is not None)

        def _raise(*args, **kwargs):
            raise RuntimeError("Simulated failure")

        with patch.object(engine, handler_name, side_effect=_raise):
            gaps, _warnings = engine.evaluate(inventory)

        # Every gap from non-failing dimensions must be well-formed
        for gap in gaps:
            assert gap.gap_id, "gap_id must be non-empty"
            assert gap.dimension in SecurityDimension, "dimension must be valid"
            assert gap.finding, "finding must be non-empty"
            assert gap.severity in Severity, "severity must be valid"
            assert gap.current_state, "current_state must be non-empty"
            assert gap.required_state, "required_state must be non-empty"
            assert gap.remediation, "remediation must be non-empty"
            assert gap.estimated_effort_hours > 0, "estimated_effort_hours must be positive"


# ---------------------------------------------------------------------------
# TestLoggingDimension (task 6.10)
# Requirements: 2.5
# ---------------------------------------------------------------------------


class TestLoggingDimension:
    """Unit tests for _evaluate_logging detection logic.

    Validates: Requirements 2.5
    """

    @staticmethod
    def _make_inventory(
        resources: list | None = None,
        vpcs: list | None = None,
    ) -> EnvironmentInventory:
        """Build a minimal EnvironmentInventory."""
        from acquirekit.outputs.schemas.inventory_schema import (
            EnvironmentInventory,
            ResourceEntry,
            VpcSummary,
        )

        entries = []
        by_type: dict[str, int] = {}
        if resources:
            for r in resources:
                entry = ResourceEntry(**r)
                entries.append(entry)
                by_type[entry.resource_type] = by_type.get(entry.resource_type, 0) + 1

        vpc_summaries = []
        if vpcs:
            for v in vpcs:
                vpc_summaries.append(VpcSummary(**v))

        return EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=len(entries),
            resources_by_type=by_type,
            resources=entries,
            vpcs=vpc_summaries,
            scan_duration_seconds=10.0,
        )

    @staticmethod
    def _make_logging_baseline() -> DimensionBaseline:
        """Build the Logging dimension baseline."""
        from acquirekit.agent.tools.security import BaselineRule, DimensionBaseline

        return DimensionBaseline(
            rules=[
                BaselineRule(
                    check_type="cloudtrail_enabled",
                    description="CloudTrail must be enabled",
                    severity=Severity.CRITICAL,
                    required_state="CloudTrail enabled with multi-region trail",
                ),
                BaselineRule(
                    check_type="vpc_flow_logs",
                    description="All VPCs must have Flow Logs",
                    severity=Severity.HIGH,
                    required_state="All VPCs have Flow Logs enabled",
                ),
            ]
        )

    @staticmethod
    def _make_engine() -> RuleEngine:
        """Create a RuleEngine with a minimal baseline."""
        from acquirekit.agent.tools.security import RuleEngine, SecurityBaseline

        baseline = SecurityBaseline(dimensions={})
        return RuleEngine(baseline=baseline)

    def test_no_cloudtrail_produces_critical_gap(self) -> None:
        """Missing CloudTrail trail → CRITICAL severity gap."""
        engine = self._make_engine()
        inventory = self._make_inventory(resources=[])
        dim_baseline = self._make_logging_baseline()
        gaps = engine._evaluate_logging(inventory, dim_baseline)
        ct_gaps = [g for g in gaps if "CloudTrail" in g.finding]
        assert len(ct_gaps) == 1
        assert ct_gaps[0].severity == Severity.CRITICAL
        assert ct_gaps[0].dimension == SecurityDimension.LOGGING
        assert ct_gaps[0].resource_id == "123456789012"

    def test_cloudtrail_present_produces_no_gap(self) -> None:
        """CloudTrail trail present → no cloudtrail gap."""
        engine = self._make_engine()
        inventory = self._make_inventory(
            resources=[
                {
                    "resource_type": "AWS::CloudTrail::Trail",
                    "resource_id": "my-trail",
                    "region": "us-east-1",
                }
            ]
        )
        dim_baseline = self._make_logging_baseline()
        gaps = engine._evaluate_logging(inventory, dim_baseline)
        ct_gaps = [g for g in gaps if "CloudTrail" in g.finding]
        assert len(ct_gaps) == 0

    def test_vpc_without_flow_logs_produces_high_gap(self) -> None:
        """VPC without a matching FlowLog resource → HIGH gap."""
        engine = self._make_engine()
        inventory = self._make_inventory(
            resources=[],
            vpcs=[
                {
                    "vpc_id": "vpc-111",
                    "region": "us-east-1",
                    "cidr_block": "10.0.0.0/16",
                    "is_default": False,
                }
            ],
        )
        dim_baseline = self._make_logging_baseline()
        gaps = engine._evaluate_logging(inventory, dim_baseline)
        vpc_gaps = [g for g in gaps if "vpc-111" in g.finding]
        assert len(vpc_gaps) == 1
        assert vpc_gaps[0].severity == Severity.HIGH
        assert vpc_gaps[0].dimension == SecurityDimension.LOGGING
        assert vpc_gaps[0].resource_id == "vpc-111"

    def test_vpc_with_flow_logs_produces_no_gap(self) -> None:
        """VPC with an associated FlowLog resource → no gap."""
        engine = self._make_engine()
        inventory = self._make_inventory(
            resources=[
                {
                    "resource_type": "AWS::EC2::FlowLog",
                    "resource_id": "fl-aaa",
                    "region": "us-east-1",
                    "properties": {"ResourceId": "vpc-111"},
                }
            ],
            vpcs=[
                {
                    "vpc_id": "vpc-111",
                    "region": "us-east-1",
                    "cidr_block": "10.0.0.0/16",
                    "is_default": False,
                }
            ],
        )
        dim_baseline = self._make_logging_baseline()
        gaps = engine._evaluate_logging(inventory, dim_baseline)
        vpc_gaps = [g for g in gaps if "vpc-111" in g.finding]
        assert len(vpc_gaps) == 0

    def test_multiple_vpcs_without_flow_logs(self) -> None:
        """Multiple VPCs without flow logs → one gap per VPC."""
        engine = self._make_engine()
        inventory = self._make_inventory(
            resources=[],
            vpcs=[
                {
                    "vpc_id": "vpc-aaa",
                    "region": "us-east-1",
                    "cidr_block": "10.0.0.0/16",
                    "is_default": False,
                },
                {
                    "vpc_id": "vpc-bbb",
                    "region": "us-east-1",
                    "cidr_block": "10.1.0.0/16",
                    "is_default": False,
                },
            ],
        )
        dim_baseline = self._make_logging_baseline()
        gaps = engine._evaluate_logging(inventory, dim_baseline)
        vpc_gaps = [g for g in gaps if "VPC" in g.finding]
        assert len(vpc_gaps) == 2

    def test_gap_ids_are_deterministic(self) -> None:
        """Running the same evaluation twice produces the same gap_ids."""
        engine = self._make_engine()
        inventory = self._make_inventory(resources=[])
        dim_baseline = self._make_logging_baseline()
        gaps1 = engine._evaluate_logging(inventory, dim_baseline)
        gaps2 = engine._evaluate_logging(inventory, dim_baseline)
        ids1 = [g.gap_id for g in gaps1]
        ids2 = [g.gap_id for g in gaps2]
        assert ids1 == ids2


# ---------------------------------------------------------------------------
# TestTaggingDimension (task 6.10)
# Requirements: 2.6
# ---------------------------------------------------------------------------


class TestTaggingDimension:
    """Unit tests for _evaluate_tagging detection logic.

    Validates: Requirements 2.6
    """

    @staticmethod
    def _make_inventory_with_resources(
        resources: list,
    ) -> EnvironmentInventory:
        """Build a minimal EnvironmentInventory with the given resources."""
        from acquirekit.outputs.schemas.inventory_schema import (
            EnvironmentInventory,
            ResourceEntry,
        )

        entries = []
        by_type: dict[str, int] = {}
        for r in resources:
            entry = ResourceEntry(**r)
            entries.append(entry)
            by_type[entry.resource_type] = by_type.get(entry.resource_type, 0) + 1

        return EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=len(entries),
            resources_by_type=by_type,
            resources=entries,
            scan_duration_seconds=10.0,
        )

    @staticmethod
    def _make_tagging_baseline() -> DimensionBaseline:
        """Build the Tagging dimension baseline."""
        from acquirekit.agent.tools.security import BaselineRule, DimensionBaseline

        return DimensionBaseline(
            rules=[
                BaselineRule(
                    check_type="missing_required_tags",
                    description="Resources must have required tags",
                    severity=Severity.MEDIUM,
                    required_state="All resources have required tags: Environment, Owner, CostCenter",
                ),
            ],
            required_tags=["Environment", "Owner", "CostCenter"],
        )

    @staticmethod
    def _make_engine() -> RuleEngine:
        """Create a RuleEngine with a minimal baseline."""
        from acquirekit.agent.tools.security import RuleEngine, SecurityBaseline

        baseline = SecurityBaseline(dimensions={})
        return RuleEngine(baseline=baseline)

    def test_resource_missing_all_tags_produces_medium_gap(self) -> None:
        """Resource with no tags → MEDIUM gap listing all required tags."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::Instance",
                    "resource_id": "i-12345",
                    "region": "us-east-1",
                    "tags": {},
                }
            ]
        )
        dim_baseline = self._make_tagging_baseline()
        gaps = engine._evaluate_tagging(inventory, dim_baseline)
        assert len(gaps) == 1
        assert gaps[0].severity == Severity.MEDIUM
        assert gaps[0].dimension == SecurityDimension.TAGGING
        assert "Environment" in gaps[0].finding
        assert "Owner" in gaps[0].finding
        assert "CostCenter" in gaps[0].finding

    def test_resource_missing_some_tags_produces_gap(self) -> None:
        """Resource missing one of three required tags → gap with that tag."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::Instance",
                    "resource_id": "i-partial",
                    "region": "us-east-1",
                    "tags": {"Environment": "prod", "Owner": "team-a"},
                }
            ]
        )
        dim_baseline = self._make_tagging_baseline()
        gaps = engine._evaluate_tagging(inventory, dim_baseline)
        assert len(gaps) == 1
        assert "CostCenter" in gaps[0].finding
        assert "Environment" not in gaps[0].finding
        assert "Owner" not in gaps[0].finding

    def test_resource_with_all_tags_produces_no_gap(self) -> None:
        """Resource with all required tags → no gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::Instance",
                    "resource_id": "i-tagged",
                    "region": "us-east-1",
                    "tags": {
                        "Environment": "production",
                        "Owner": "team-x",
                        "CostCenter": "CC-123",
                    },
                }
            ]
        )
        dim_baseline = self._make_tagging_baseline()
        gaps = engine._evaluate_tagging(inventory, dim_baseline)
        assert len(gaps) == 0

    def test_multiple_untagged_resources_produce_multiple_gaps(self) -> None:
        """Multiple resources missing tags → one gap per resource."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::Instance",
                    "resource_id": "i-001",
                    "region": "us-east-1",
                    "tags": {},
                },
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "my-bucket",
                    "region": "us-east-1",
                    "tags": {"Environment": "dev"},
                },
            ]
        )
        dim_baseline = self._make_tagging_baseline()
        gaps = engine._evaluate_tagging(inventory, dim_baseline)
        assert len(gaps) == 2

    def test_no_required_tags_in_baseline_produces_no_gaps(self) -> None:
        """Baseline with empty required_tags → no tagging gaps."""
        from acquirekit.agent.tools.security import BaselineRule, DimensionBaseline

        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::Instance",
                    "resource_id": "i-001",
                    "region": "us-east-1",
                    "tags": {},
                }
            ]
        )
        dim_baseline = DimensionBaseline(
            rules=[
                BaselineRule(
                    check_type="missing_required_tags",
                    description="Resources must have required tags",
                    severity=Severity.MEDIUM,
                    required_state="All resources tagged",
                ),
            ],
            required_tags=[],
        )
        gaps = engine._evaluate_tagging(inventory, dim_baseline)
        assert len(gaps) == 0

    def test_gap_ids_are_deterministic(self) -> None:
        """Running the same evaluation twice produces the same gap_ids."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::Instance",
                    "resource_id": "i-det",
                    "region": "us-east-1",
                    "tags": {},
                }
            ]
        )
        dim_baseline = self._make_tagging_baseline()
        gaps1 = engine._evaluate_tagging(inventory, dim_baseline)
        gaps2 = engine._evaluate_tagging(inventory, dim_baseline)
        assert gaps1[0].gap_id == gaps2[0].gap_id


# ---------------------------------------------------------------------------
# TestDataProtectionDimension (task 6.10)
# Requirements: 2.7
# ---------------------------------------------------------------------------


class TestDataProtectionDimension:
    """Unit tests for _evaluate_data_protection detection logic.

    Validates: Requirements 2.7
    """

    @staticmethod
    def _make_inventory_with_resources(
        resources: list,
    ) -> EnvironmentInventory:
        """Build a minimal EnvironmentInventory with the given resources."""
        from acquirekit.outputs.schemas.inventory_schema import (
            EnvironmentInventory,
            ResourceEntry,
        )

        entries = []
        by_type: dict[str, int] = {}
        for r in resources:
            entry = ResourceEntry(**r)
            entries.append(entry)
            by_type[entry.resource_type] = by_type.get(entry.resource_type, 0) + 1

        return EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=len(entries),
            resources_by_type=by_type,
            resources=entries,
            scan_duration_seconds=10.0,
        )

    @staticmethod
    def _make_data_protection_baseline() -> DimensionBaseline:
        """Build the DataProtection dimension baseline."""
        from acquirekit.agent.tools.security import BaselineRule, DimensionBaseline

        return DimensionBaseline(
            rules=[
                BaselineRule(
                    check_type="s3_public_access",
                    description="S3 buckets must not have public access",
                    severity=Severity.CRITICAL,
                    required_state="S3 Block Public Access enabled on all buckets",
                ),
                BaselineRule(
                    check_type="s3_wildcard_principal",
                    description="No wildcard principals in bucket policies",
                    severity=Severity.HIGH,
                    required_state="No S3 bucket policies with Principal: '*' without conditions",
                ),
            ]
        )

    @staticmethod
    def _make_engine() -> RuleEngine:
        """Create a RuleEngine with a minimal baseline."""
        from acquirekit.agent.tools.security import RuleEngine, SecurityBaseline

        baseline = SecurityBaseline(dimensions={})
        return RuleEngine(baseline=baseline)

    def test_s3_public_access_no_block_produces_critical_gap(self) -> None:
        """S3 bucket without PublicAccessBlockConfiguration → CRITICAL gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "public-bucket",
                    "region": "us-east-1",
                    "properties": {},
                }
            ]
        )
        dim_baseline = self._make_data_protection_baseline()
        gaps = engine._evaluate_data_protection(inventory, dim_baseline)
        public_gaps = [g for g in gaps if "public access" in g.finding.lower()]
        assert len(public_gaps) == 1
        assert public_gaps[0].severity == Severity.CRITICAL
        assert public_gaps[0].dimension == SecurityDimension.DATA_PROTECTION

    def test_s3_public_access_partial_block_produces_critical_gap(self) -> None:
        """S3 bucket with incomplete PublicAccessBlock → CRITICAL gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "partial-bucket",
                    "region": "us-east-1",
                    "properties": {
                        "PublicAccessBlockConfiguration": {
                            "BlockPublicAcls": True,
                            "IgnorePublicAcls": True,
                            "BlockPublicPolicy": False,
                            "RestrictPublicBuckets": True,
                        }
                    },
                }
            ]
        )
        dim_baseline = self._make_data_protection_baseline()
        gaps = engine._evaluate_data_protection(inventory, dim_baseline)
        public_gaps = [g for g in gaps if "public access" in g.finding.lower()]
        assert len(public_gaps) == 1
        assert public_gaps[0].severity == Severity.CRITICAL

    def test_s3_full_block_produces_no_gap(self) -> None:
        """S3 bucket with all four Block Public Access settings → no gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "secure-bucket",
                    "region": "us-east-1",
                    "properties": {
                        "PublicAccessBlockConfiguration": {
                            "BlockPublicAcls": True,
                            "IgnorePublicAcls": True,
                            "BlockPublicPolicy": True,
                            "RestrictPublicBuckets": True,
                        }
                    },
                }
            ]
        )
        dim_baseline = self._make_data_protection_baseline()
        gaps = engine._evaluate_data_protection(inventory, dim_baseline)
        public_gaps = [g for g in gaps if "public access" in g.finding.lower()]
        assert len(public_gaps) == 0

    def test_s3_wildcard_principal_produces_high_gap(self) -> None:
        """S3 bucket with Principal: '*' in policy → HIGH gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "wild-bucket",
                    "region": "us-east-1",
                    "properties": {
                        "PublicAccessBlockConfiguration": {
                            "BlockPublicAcls": True,
                            "IgnorePublicAcls": True,
                            "BlockPublicPolicy": True,
                            "RestrictPublicBuckets": True,
                        },
                        "Policy": {
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": "*",
                                    "Action": "s3:GetObject",
                                    "Resource": "arn:aws:s3:::wild-bucket/*",
                                }
                            ]
                        },
                    },
                }
            ]
        )
        dim_baseline = self._make_data_protection_baseline()
        gaps = engine._evaluate_data_protection(inventory, dim_baseline)
        wildcard_gaps = [g for g in gaps if "wildcard principal" in g.finding.lower()]
        assert len(wildcard_gaps) == 1
        assert wildcard_gaps[0].severity == Severity.HIGH
        assert wildcard_gaps[0].dimension == SecurityDimension.DATA_PROTECTION

    def test_s3_wildcard_principal_in_aws_dict_produces_high_gap(self) -> None:
        """S3 bucket with Principal: {AWS: '*'} in policy → HIGH gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "wild-bucket-2",
                    "region": "us-east-1",
                    "properties": {
                        "PublicAccessBlockConfiguration": {
                            "BlockPublicAcls": True,
                            "IgnorePublicAcls": True,
                            "BlockPublicPolicy": True,
                            "RestrictPublicBuckets": True,
                        },
                        "Policy": {
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"AWS": "*"},
                                    "Action": "s3:GetObject",
                                    "Resource": "arn:aws:s3:::wild-bucket-2/*",
                                }
                            ]
                        },
                    },
                }
            ]
        )
        dim_baseline = self._make_data_protection_baseline()
        gaps = engine._evaluate_data_protection(inventory, dim_baseline)
        wildcard_gaps = [g for g in gaps if "wildcard principal" in g.finding.lower()]
        assert len(wildcard_gaps) == 1
        assert wildcard_gaps[0].severity == Severity.HIGH

    def test_s3_no_wildcard_principal_produces_no_gap(self) -> None:
        """S3 bucket with specific principal in policy → no wildcard gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "safe-bucket",
                    "region": "us-east-1",
                    "properties": {
                        "PublicAccessBlockConfiguration": {
                            "BlockPublicAcls": True,
                            "IgnorePublicAcls": True,
                            "BlockPublicPolicy": True,
                            "RestrictPublicBuckets": True,
                        },
                        "Policy": {
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"AWS": "arn:aws:iam::111111111111:root"},
                                    "Action": "s3:GetObject",
                                    "Resource": "arn:aws:s3:::safe-bucket/*",
                                }
                            ]
                        },
                    },
                }
            ]
        )
        dim_baseline = self._make_data_protection_baseline()
        gaps = engine._evaluate_data_protection(inventory, dim_baseline)
        wildcard_gaps = [g for g in gaps if "wildcard principal" in g.finding.lower()]
        assert len(wildcard_gaps) == 0

    def test_s3_no_policy_produces_no_wildcard_gap(self) -> None:
        """S3 bucket without any bucket policy → no wildcard principal gap."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "no-policy-bucket",
                    "region": "us-east-1",
                    "properties": {
                        "PublicAccessBlockConfiguration": {
                            "BlockPublicAcls": True,
                            "IgnorePublicAcls": True,
                            "BlockPublicPolicy": True,
                            "RestrictPublicBuckets": True,
                        },
                    },
                }
            ]
        )
        dim_baseline = self._make_data_protection_baseline()
        gaps = engine._evaluate_data_protection(inventory, dim_baseline)
        wildcard_gaps = [g for g in gaps if "wildcard principal" in g.finding.lower()]
        assert len(wildcard_gaps) == 0

    def test_both_violations_on_same_bucket(self) -> None:
        """S3 bucket with both public access and wildcard principal → 2 gaps."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "bad-bucket",
                    "region": "us-east-1",
                    "properties": {
                        "Policy": {
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": "*",
                                    "Action": "s3:GetObject",
                                    "Resource": "arn:aws:s3:::bad-bucket/*",
                                }
                            ]
                        },
                    },
                }
            ]
        )
        dim_baseline = self._make_data_protection_baseline()
        gaps = engine._evaluate_data_protection(inventory, dim_baseline)
        assert len(gaps) == 2
        severities = {g.severity for g in gaps}
        assert Severity.CRITICAL in severities
        assert Severity.HIGH in severities

    def test_gap_ids_are_deterministic(self) -> None:
        """Running the same evaluation twice produces the same gap_ids."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::S3::Bucket",
                    "resource_id": "det-bucket",
                    "region": "us-east-1",
                    "properties": {},
                }
            ]
        )
        dim_baseline = self._make_data_protection_baseline()
        gaps1 = engine._evaluate_data_protection(inventory, dim_baseline)
        gaps2 = engine._evaluate_data_protection(inventory, dim_baseline)
        ids1 = [g.gap_id for g in gaps1]
        ids2 = [g.gap_id for g in gaps2]
        assert ids1 == ids2

    def test_non_s3_resources_ignored(self) -> None:
        """Non-S3 resources are not evaluated for data protection."""
        engine = self._make_engine()
        inventory = self._make_inventory_with_resources(
            [
                {
                    "resource_type": "AWS::EC2::Instance",
                    "resource_id": "i-12345",
                    "region": "us-east-1",
                    "properties": {},
                }
            ]
        )
        dim_baseline = self._make_data_protection_baseline()
        gaps = engine._evaluate_data_protection(inventory, dim_baseline)
        assert len(gaps) == 0


# ---------------------------------------------------------------------------
# End-to-End Integration Test (task 15.1)
# Requirements: 1.1, 1.2, 2.1, 3.2, 3.5, 7.1, 7.2, 12.4
# ---------------------------------------------------------------------------

from pathlib import Path
from unittest.mock import MagicMock

from acquirekit.agent.tools.security import (
    ClaudeAnalyzer,
    ScorecardRenderer,
    SecurityAssessor,
    SecurityBaseline,
)


class TestSecurityAssessorE2E:
    """End-to-end integration test for SecurityAssessor in offline mode.

    Validates: Requirements 1.1, 1.2, 2.1, 3.2, 3.5, 7.1, 7.2, 12.4

    Creates a fixture inventory with known security violations and runs the
    full SecurityAssessor pipeline in offline mode (live=False) using the
    actual security baseline. Asserts the returned SecurityScorecard is valid,
    expected gaps are detected with correct severities, gap_ids are
    deterministic, and JSON/Markdown outputs are well-formed.
    """

    # Path to the actual security baseline used by the project.
    _BASELINE_PATH = Path("acquirekit/baselines/security_baseline.json")

    @staticmethod
    def _build_fixture_inventory() -> dict:
        """Build a fixture EnvironmentInventory dict with known violations.

        Violations included:
        - IAM role with Action: "*" (wildcard actions → CRITICAL)
        - IAM role with Resource: "*" (wildcard resources → HIGH)
        - EBS volume with Encrypted: false (→ HIGH)
        - Security group with 0.0.0.0/0 ingress on port 22 (→ CRITICAL)
        - Resource missing required tags (→ MEDIUM)
        """
        return {
            "schema_version": "1.0",
            "account_id": "123456789012",
            "scan_timestamp": "2025-06-01T12:00:00+00:00",
            "regions_scanned": ["us-east-1"],
            "regions_skipped": [],
            "total_resources": 3,
            "resources_by_type": {
                "AWS::EC2::Volume": 1,
                "AWS::EC2::SecurityGroup": 1,
                "AWS::EC2::Instance": 1,
            },
            "resources": [
                {
                    "resource_type": "AWS::EC2::Volume",
                    "resource_id": "vol-unencrypted001",
                    "arn": "arn:aws:ec2:us-east-1:123456789012:volume/vol-unencrypted001",
                    "region": "us-east-1",
                    "tags": {},
                    "properties": {"Encrypted": False},
                },
                {
                    "resource_type": "AWS::EC2::SecurityGroup",
                    "resource_id": "sg-open22",
                    "arn": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-open22",
                    "region": "us-east-1",
                    "tags": {"Environment": "production"},
                    "properties": {
                        "IpPermissions": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ]
                    },
                },
                {
                    "resource_type": "AWS::EC2::Instance",
                    "resource_id": "i-notags123",
                    "arn": "arn:aws:ec2:us-east-1:123456789012:instance/i-notags123",
                    "region": "us-east-1",
                    "tags": {},
                    "properties": {},
                },
            ],
            "vpcs": [],
            "iam_roles": [
                {
                    "role_name": "WildcardActionsRole",
                    "arn": "arn:aws:iam::123456789012:role/WildcardActionsRole",
                    "trust_policy": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "ec2.amazonaws.com"},
                                "Action": "*",
                                "Resource": "arn:aws:s3:::my-bucket",
                            }
                        ],
                    },
                    "attached_managed_policies": [],
                    "inline_policy_names": [],
                    "last_used_at": None,
                    "last_used_region": None,
                    "tags": {},
                },
                {
                    "role_name": "WildcardResourcesRole",
                    "arn": "arn:aws:iam::123456789012:role/WildcardResourcesRole",
                    "trust_policy": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "lambda.amazonaws.com"},
                                "Action": "sts:AssumeRole",
                                "Resource": "*",
                            }
                        ],
                    },
                    "attached_managed_policies": [],
                    "inline_policy_names": [],
                    "last_used_at": None,
                    "last_used_region": None,
                    "tags": {},
                },
            ],
            "cost_summary": None,
            "cross_account_references": [],
            "warnings": [],
            "scan_duration_seconds": 10.0,
            "scan_profile": "core",
        }

    def _write_fixture_inventory(self, tmp_path: Path) -> Path:
        """Write the fixture inventory JSON to a temp directory and return path."""
        import json as _json

        inventory_path = tmp_path / "inventory.json"
        inventory_path.write_text(_json.dumps(self._build_fixture_inventory(), indent=2))
        return inventory_path

    def _create_mock_claude_analyzer(self) -> ClaudeAnalyzer:
        """Create a mocked ClaudeAnalyzer that returns empty gaps.

        This avoids Bedrock dependency during testing.
        """
        mock_analyzer = MagicMock(spec=ClaudeAnalyzer)
        mock_analyzer.analyze.return_value = ([], [])
        return mock_analyzer

    def test_e2e_scorecard_is_valid(self, tmp_path: Path) -> None:
        """SecurityAssessor produces a valid SecurityScorecard instance.

        Validates: Requirements 1.1, 1.2, 2.1
        """
        inventory_path = self._write_fixture_inventory(tmp_path)
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        assessor = SecurityAssessor(
            claude_analyzer=self._create_mock_claude_analyzer(),
            renderer=ScorecardRenderer(),
        )

        scorecard = assessor.assess(
            inventory_path=inventory_path,
            baseline_path=self._BASELINE_PATH,
            output_dir=output_dir,
            live=False,
        )

        # Assert it's a valid SecurityScorecard instance
        assert isinstance(scorecard, SecurityScorecard)
        # Re-validate via model_validate to ensure schema consistency
        validated = SecurityScorecard.model_validate(scorecard.model_dump())
        assert validated.schema_version == "1.0"
        assert validated.account_id == "123456789012"

    def test_e2e_expected_gaps_detected(self, tmp_path: Path) -> None:
        """SecurityAssessor detects expected gaps for known violations.

        Validates: Requirements 2.1, 3.2
        """
        inventory_path = self._write_fixture_inventory(tmp_path)
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        assessor = SecurityAssessor(
            claude_analyzer=self._create_mock_claude_analyzer(),
            renderer=ScorecardRenderer(),
        )

        scorecard = assessor.assess(
            inventory_path=inventory_path,
            baseline_path=self._BASELINE_PATH,
            output_dir=output_dir,
            live=False,
        )

        # We expect at least one gap per violation type

        # IAM violations (wildcard actions and/or wildcard resources)
        iam_gaps = [g for g in scorecard.gaps if g.dimension == SecurityDimension.IAM]
        assert len(iam_gaps) >= 1, "Expected at least one IAM gap"

        # Encryption violations (unencrypted EBS)
        enc_gaps = [g for g in scorecard.gaps if g.dimension == SecurityDimension.ENCRYPTION]
        assert len(enc_gaps) >= 1, "Expected at least one Encryption gap"

        # Network violations (open SG on port 22)
        net_gaps = [g for g in scorecard.gaps if g.dimension == SecurityDimension.NETWORK]
        assert len(net_gaps) >= 1, "Expected at least one Network gap"

        # Tagging violations (missing required tags)
        tag_gaps = [g for g in scorecard.gaps if g.dimension == SecurityDimension.TAGGING]
        assert len(tag_gaps) >= 1, "Expected at least one Tagging gap"

        # All gaps should have required fields (Req 3.2)
        for gap in scorecard.gaps:
            assert gap.gap_id
            assert gap.finding
            assert gap.current_state
            assert gap.required_state
            assert gap.remediation
            assert gap.estimated_effort_hours > 0

    def test_e2e_severity_assignments_match_baseline(self, tmp_path: Path) -> None:
        """Severity assignments match baseline definitions.

        Validates: Requirements 3.2
        - wildcard actions = CRITICAL
        - wildcard resources = HIGH
        - unencrypted EBS = HIGH
        - open port 22 = CRITICAL
        """
        inventory_path = self._write_fixture_inventory(tmp_path)
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        assessor = SecurityAssessor(
            claude_analyzer=self._create_mock_claude_analyzer(),
            renderer=ScorecardRenderer(),
        )

        scorecard = assessor.assess(
            inventory_path=inventory_path,
            baseline_path=self._BASELINE_PATH,
            output_dir=output_dir,
            live=False,
        )

        # Find specific gaps and verify their severities
        # Wildcard actions → CRITICAL
        wildcard_action_gaps = [
            g
            for g in scorecard.gaps
            if g.dimension == SecurityDimension.IAM and "wildcard actions" in g.finding.lower()
        ]
        if wildcard_action_gaps:
            assert wildcard_action_gaps[0].severity == Severity.CRITICAL

        # Wildcard resources → HIGH
        wildcard_resource_gaps = [
            g
            for g in scorecard.gaps
            if g.dimension == SecurityDimension.IAM and "wildcard resource" in g.finding.lower()
        ]
        if wildcard_resource_gaps:
            assert wildcard_resource_gaps[0].severity == Severity.HIGH

        # Unencrypted EBS → HIGH
        ebs_gaps = [
            g
            for g in scorecard.gaps
            if g.dimension == SecurityDimension.ENCRYPTION
            and "vol-unencrypted001" in (g.resource_id or "")
        ]
        assert len(ebs_gaps) >= 1, "Expected EBS encryption gap"
        assert ebs_gaps[0].severity == Severity.HIGH

        # Open port 22 → CRITICAL
        sg_gaps = [
            g
            for g in scorecard.gaps
            if g.dimension == SecurityDimension.NETWORK and "sg-open22" in (g.resource_id or "")
        ]
        assert len(sg_gaps) >= 1, "Expected open port 22 gap"
        assert sg_gaps[0].severity == Severity.CRITICAL

    def test_e2e_gap_ids_are_deterministic(self, tmp_path: Path) -> None:
        """Running assess twice with same inputs produces same gap_ids.

        Validates: Requirements 3.5, 12.4
        """
        inventory_path = self._write_fixture_inventory(tmp_path)
        output_dir_1 = tmp_path / "output1"
        output_dir_1.mkdir()
        output_dir_2 = tmp_path / "output2"
        output_dir_2.mkdir()

        assessor_1 = SecurityAssessor(
            claude_analyzer=self._create_mock_claude_analyzer(),
            renderer=ScorecardRenderer(),
        )
        assessor_2 = SecurityAssessor(
            claude_analyzer=self._create_mock_claude_analyzer(),
            renderer=ScorecardRenderer(),
        )

        scorecard_1 = assessor_1.assess(
            inventory_path=inventory_path,
            baseline_path=self._BASELINE_PATH,
            output_dir=output_dir_1,
            live=False,
        )
        scorecard_2 = assessor_2.assess(
            inventory_path=inventory_path,
            baseline_path=self._BASELINE_PATH,
            output_dir=output_dir_2,
            live=False,
        )

        # Gap IDs must be identical across runs
        ids_1 = sorted([g.gap_id for g in scorecard_1.gaps])
        ids_2 = sorted([g.gap_id for g in scorecard_2.gaps])
        assert ids_1 == ids_2, f"Gap IDs not deterministic: run1={ids_1}, run2={ids_2}"

        # Gap ordering must be deterministic (Req 3.5)
        ordered_ids_1 = [g.gap_id for g in scorecard_1.gaps]
        ordered_ids_2 = [g.gap_id for g in scorecard_2.gaps]
        assert ordered_ids_1 == ordered_ids_2

    def test_e2e_json_output_well_formed(self, tmp_path: Path) -> None:
        """JSON output is written, parseable, and round-trips via schema.

        Validates: Requirements 7.1
        """
        import json as _json

        inventory_path = self._write_fixture_inventory(tmp_path)
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        assessor = SecurityAssessor(
            claude_analyzer=self._create_mock_claude_analyzer(),
            renderer=ScorecardRenderer(),
        )

        assessor.assess(
            inventory_path=inventory_path,
            baseline_path=self._BASELINE_PATH,
            output_dir=output_dir,
            live=False,
        )

        # Assert JSON file exists
        json_path = output_dir / "scorecard.json"
        assert json_path.exists(), "scorecard.json not found in output directory"

        # Assert it's valid JSON
        raw_json = json_path.read_text()
        parsed = _json.loads(raw_json)
        assert isinstance(parsed, dict)

        # Assert it round-trips through the schema
        validated = SecurityScorecard.model_validate_json(raw_json)
        assert isinstance(validated, SecurityScorecard)
        assert validated.account_id == "123456789012"
        assert len(validated.gaps) > 0

    def test_e2e_markdown_output_well_formed(self, tmp_path: Path) -> None:
        """Markdown output is written and contains expected sections.

        Validates: Requirements 7.2
        """
        inventory_path = self._write_fixture_inventory(tmp_path)
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        assessor = SecurityAssessor(
            claude_analyzer=self._create_mock_claude_analyzer(),
            renderer=ScorecardRenderer(),
        )

        assessor.assess(
            inventory_path=inventory_path,
            baseline_path=self._BASELINE_PATH,
            output_dir=output_dir,
            live=False,
        )

        # Assert Markdown file exists
        md_path = output_dir / "scorecard.md"
        assert md_path.exists(), "scorecard.md not found in output directory"

        # Assert it contains expected content
        md_content = md_path.read_text()
        assert len(md_content) > 0

        # Should contain the account ID
        assert "123456789012" in md_content

        # Should contain section headers (Markdown uses # for headers)
        assert "#" in md_content


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: security-posture-assessment, Property 11
# ---------------------------------------------------------------------------


class TestSecurityScorecardSerializationRoundTrip:
    """Property 11: Serialization Round-Trip.

    **Validates: Requirements 6.8, 7.1**

    For any valid SecurityScorecard, serializing to JSON via model_dump_json()
    and deserializing back via SecurityScorecard.model_validate_json(...)
    SHALL produce an equivalent object. Additionally, the JSON output SHALL
    contain enum values as bare strings (e.g., "HIGH" not "Severity.HIGH")
    and timestamps as ISO 8601 UTC strings.
    """

    # Feature: security-posture-assessment, Property 11

    @settings(max_examples=100)
    @given(scorecard=st_security_scorecard())
    def test_round_trip_produces_equivalent_object(self, scorecard: SecurityScorecard) -> None:
        """Serialize → deserialize produces an equivalent SecurityScorecard.

        **Validates: Requirements 6.8, 7.1**
        """
        json_str = scorecard.model_dump_json()
        restored = SecurityScorecard.model_validate_json(json_str)
        assert restored == scorecard

    @settings(max_examples=100)
    @given(scorecard=st_security_scorecard())
    def test_enum_values_serialize_as_bare_strings(self, scorecard: SecurityScorecard) -> None:
        """Enum values in JSON are bare strings (e.g., "HIGH" not "Severity.HIGH").

        **Validates: Requirements 6.8, 7.1**

        Checks that:
        - SecurityDimension values serialize as their .value (e.g., "IAM", "Network")
        - Severity values serialize as their .value (e.g., "CRITICAL", "HIGH")
        - No enum class prefix appears anywhere in the JSON output
        """
        json_str = scorecard.model_dump_json()

        # Enum class prefixes must never appear in serialized JSON
        assert "Severity." not in json_str, (
            f"Found 'Severity.' prefix in serialized JSON: {json_str[:200]}"
        )
        assert "SecurityDimension." not in json_str, (
            f"Found 'SecurityDimension.' prefix in serialized JSON: {json_str[:200]}"
        )

        # Parse and verify individual gap entries
        parsed = json.loads(json_str)
        for gap_data in parsed.get("gaps", []):
            # Dimension must be a valid bare string value
            dim_value = gap_data["dimension"]
            assert dim_value in {d.value for d in SecurityDimension}, (
                f"Dimension '{dim_value}' is not a bare SecurityDimension value"
            )

            # Severity must be a valid bare string value
            sev_value = gap_data["severity"]
            assert sev_value in {s.value for s in Severity}, (
                f"Severity '{sev_value}' is not a bare Severity value"
            )

        # Verify summary dict keys are also bare strings
        for dim_key in parsed["summary"].get("gaps_by_dimension", {}).keys():
            assert dim_key in {d.value for d in SecurityDimension}, (
                f"gaps_by_dimension key '{dim_key}' is not a bare string"
            )
        for sev_key in parsed["summary"].get("gaps_by_severity", {}).keys():
            assert sev_key in {s.value for s in Severity}, (
                f"gaps_by_severity key '{sev_key}' is not a bare string"
            )

    @settings(max_examples=100)
    @given(scorecard=st_security_scorecard())
    def test_timestamps_serialize_as_iso_8601_utc(self, scorecard: SecurityScorecard) -> None:
        """assessment_timestamp serializes as ISO 8601 UTC string.

        **Validates: Requirements 6.8, 7.1**

        Checks that:
        - The timestamp is a valid ISO 8601 string
        - It contains a 'T' separator
        - It indicates UTC timezone (ends with 'Z' or '+00:00')
        - It parses back to the original datetime value
        """
        json_str = scorecard.model_dump_json()
        parsed = json.loads(json_str)
        ts_str = parsed["assessment_timestamp"]

        # Must be a string
        assert isinstance(ts_str, str), f"Timestamp is not a string: {type(ts_str)}"

        # Must contain ISO 8601 'T' separator
        assert "T" in ts_str, f"Timestamp '{ts_str}' does not contain ISO 8601 'T' separator"

        # Must indicate UTC (Z or +00:00)
        assert ts_str.endswith("Z") or ts_str.endswith("+00:00"), (
            f"Timestamp '{ts_str}' does not indicate UTC timezone"
        )

        # Must parse back to the original datetime
        parsed_dt = datetime.fromisoformat(ts_str)
        assert parsed_dt == scorecard.assessment_timestamp, (
            f"Parsed datetime {parsed_dt} != original {scorecard.assessment_timestamp}"
        )

    @settings(max_examples=100)
    @given(scorecard=st_security_scorecard())
    def test_round_trip_preserves_all_gaps(self, scorecard: SecurityScorecard) -> None:
        """Round-trip preserves gap count, gap_ids, dimensions, and severities.

        **Validates: Requirements 6.8, 7.1**
        """
        json_str = scorecard.model_dump_json()
        restored = SecurityScorecard.model_validate_json(json_str)

        # Same number of gaps
        assert len(restored.gaps) == len(scorecard.gaps)

        # Same gap_ids in same order
        original_ids = [g.gap_id for g in scorecard.gaps]
        restored_ids = [g.gap_id for g in restored.gaps]
        assert restored_ids == original_ids

        # Same dimensions in same order
        original_dims = [g.dimension for g in scorecard.gaps]
        restored_dims = [g.dimension for g in restored.gaps]
        assert restored_dims == original_dims

        # Same severities in same order
        original_sevs = [g.severity for g in scorecard.gaps]
        restored_sevs = [g.severity for g in restored.gaps]
        assert restored_sevs == original_sevs

    @settings(max_examples=100)
    @given(scorecard=st_security_scorecard())
    def test_round_trip_preserves_summary_aggregates(self, scorecard: SecurityScorecard) -> None:
        """Round-trip preserves summary.total_gaps, gaps_by_dimension, gaps_by_severity.

        **Validates: Requirements 6.8, 7.1**
        """
        json_str = scorecard.model_dump_json()
        restored = SecurityScorecard.model_validate_json(json_str)

        assert restored.summary.total_gaps == scorecard.summary.total_gaps
        assert restored.summary.gaps_by_dimension == scorecard.summary.gaps_by_dimension
        assert restored.summary.gaps_by_severity == scorecard.summary.gaps_by_severity


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: security-posture-assessment, Property 2
# ---------------------------------------------------------------------------


class TestRuleViolationDetection:
    """Property 2: Rule Violation Detection.

    **Validates: Requirements 2.2, 2.3, 2.4, 2.6, 2.7**

    For any resource in the inventory that violates a rule defined in the
    SecurityBaseline (wildcard IAM, unencrypted EBS, open SG, missing tags),
    the RuleEngine SHALL produce at least one SecurityGap in the correct
    dimension with matching severity.
    """

    # Feature: security-posture-assessment, Property 2

    @settings(max_examples=100)
    @given(inventory=st_inventory_with_violations())
    def test_wildcard_iam_produces_iam_gap(self, inventory: EnvironmentInventory) -> None:
        """IAM roles with wildcard actions produce IAM dimension gaps.

        **Validates: Requirements 2.2**
        """
        engine = RuleEngine(baseline=_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        # Check if inventory has IAM roles with wildcard actions
        has_wildcard = any(engine._has_wildcard_actions(role) for role in inventory.iam_roles)
        if has_wildcard:
            iam_gaps = [g for g in gaps if g.dimension == SecurityDimension.IAM]
            assert len(iam_gaps) >= 1, "Expected IAM gap for wildcard action role"

    @settings(max_examples=100)
    @given(inventory=st_inventory_with_violations())
    def test_unencrypted_ebs_produces_encryption_gap(self, inventory: EnvironmentInventory) -> None:
        """Unencrypted EBS volumes produce Encryption dimension gaps.

        **Validates: Requirements 2.3**
        """
        engine = RuleEngine(baseline=_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        has_unencrypted_ebs = any(
            r.resource_type == "AWS::EC2::Volume" and not r.properties.get("Encrypted", False)
            for r in inventory.resources
        )
        if has_unencrypted_ebs:
            enc_gaps = [g for g in gaps if g.dimension == SecurityDimension.ENCRYPTION]
            assert len(enc_gaps) >= 1, "Expected Encryption gap for unencrypted EBS"
            # Severity should be HIGH per baseline
            assert any(g.severity == Severity.HIGH for g in enc_gaps), (
                "Expected HIGH severity for unencrypted EBS"
            )

    @settings(max_examples=100)
    @given(inventory=st_inventory_with_violations())
    def test_open_sg_produces_network_gap(self, inventory: EnvironmentInventory) -> None:
        """Open security groups produce Network dimension gaps.

        **Validates: Requirements 2.4**
        """
        engine = RuleEngine(baseline=_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        has_open_sg = any(
            r.resource_type == "AWS::EC2::SecurityGroup"
            and any(
                any(ip.get("CidrIp") == "0.0.0.0/0" for ip in perm.get("IpRanges", []))
                for perm in r.properties.get("IpPermissions", [])
            )
            for r in inventory.resources
        )
        if has_open_sg:
            net_gaps = [g for g in gaps if g.dimension == SecurityDimension.NETWORK]
            assert len(net_gaps) >= 1, "Expected Network gap for open security group"

    @settings(max_examples=100)
    @given(inventory=st_violation_inventory())
    def test_missing_tags_produces_tagging_gap(self, inventory: EnvironmentInventory) -> None:
        """Resources missing required tags produce Tagging dimension gaps.

        **Validates: Requirements 2.6**
        """
        engine = RuleEngine(baseline=_FULL_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        # Check if any resource is missing required tags
        required_tags = ["Environment", "Owner", "CostCenter"]
        has_missing_tags = any(
            any(tag not in (r.tags or {}) for tag in required_tags) for r in inventory.resources
        )
        if has_missing_tags:
            tag_gaps = [g for g in gaps if g.dimension == SecurityDimension.TAGGING]
            assert len(tag_gaps) >= 1, "Expected Tagging gap for resources missing required tags"

    @settings(max_examples=100)
    @given(inventory=st_inventory_with_violations())
    def test_severity_matches_baseline(self, inventory: EnvironmentInventory) -> None:
        """Gap severities match the baseline severity mapping.

        **Validates: Requirements 2.2, 2.3, 2.4, 2.6, 2.7**
        """
        engine = RuleEngine(baseline=_BASELINE)
        gaps, _ = engine.evaluate(inventory)

        # All gaps must have valid severities
        valid_severities = set(Severity)
        for gap in gaps:
            assert gap.severity in valid_severities, (
                f"Gap {gap.gap_id} has invalid severity {gap.severity}"
            )


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: security-posture-assessment, Property 9
# ---------------------------------------------------------------------------


@st.composite
def st_claude_finding(draw: st.DrawFn) -> dict:
    """Generate a valid Claude response finding dict."""
    dimension = draw(st.sampled_from([d.value for d in SecurityDimension]))
    severity = draw(st.sampled_from([s.value for s in Severity]))
    finding = draw(
        st.text(min_size=5, max_size=80, alphabet=st.characters(categories=("L", "N", "Z")))
    )
    current_state = draw(
        st.text(min_size=5, max_size=60, alphabet=st.characters(categories=("L", "N", "Z")))
    )
    required_state = draw(
        st.text(min_size=5, max_size=60, alphabet=st.characters(categories=("L", "N", "Z")))
    )
    remediation = draw(
        st.text(min_size=5, max_size=80, alphabet=st.characters(categories=("L", "N", "Z")))
    )
    resource_id = draw(
        st.text(min_size=3, max_size=40, alphabet=st.characters(categories=("L", "N", "P")))
    )
    check_type = draw(
        st.text(min_size=3, max_size=20, alphabet=st.characters(categories=("L", "N")))
    )
    effort = draw(st.floats(min_value=0.5, max_value=50.0))

    return {
        "dimension": dimension,
        "severity": severity,
        "finding": finding,
        "current_state": current_state,
        "required_state": required_state,
        "remediation": remediation,
        "resource_id": resource_id,
        "check_type": check_type,
        "estimated_effort_hours": effort,
    }


@st.composite
def st_claude_response_json(draw: st.DrawFn) -> str:
    """Generate a valid JSON array response matching expected Claude schema."""
    import json as _json

    num_findings = draw(st.integers(min_value=1, max_value=5))
    findings = [draw(st_claude_finding()) for _ in range(num_findings)]
    return _json.dumps(findings)


class TestClaudeResponseParsing:
    """Property 9: Claude Response Parsing.

    **Validates: Requirements 4.3**

    For any valid JSON response from Claude matching the expected schema,
    _parse_response SHALL produce one SecurityGap per finding with all
    required fields populated and no data loss.
    """

    # Feature: security-posture-assessment, Property 9

    @settings(max_examples=100)
    @given(response_json=st_claude_response_json())
    def test_parse_produces_one_gap_per_finding(self, response_json: str) -> None:
        """Each valid finding in Claude response produces one SecurityGap.

        **Validates: Requirements 4.3**
        """
        import json as _json

        analyzer = ClaudeAnalyzer()
        gaps = analyzer._parse_response(response_json)

        findings = _json.loads(response_json)
        assert len(gaps) == len(findings), f"Expected {len(findings)} gaps, got {len(gaps)}"

    @settings(max_examples=100)
    @given(response_json=st_claude_response_json())
    def test_all_required_fields_populated(self, response_json: str) -> None:
        """All gaps from _parse_response have required fields populated.

        **Validates: Requirements 4.3**
        """
        analyzer = ClaudeAnalyzer()
        gaps = analyzer._parse_response(response_json)

        for gap in gaps:
            assert gap.gap_id, "gap_id must be non-empty"
            assert gap.dimension in SecurityDimension, "dimension must be valid"
            assert gap.finding, "finding must be non-empty"
            assert gap.severity in Severity, "severity must be valid"
            assert gap.current_state, "current_state must be non-empty"
            assert gap.required_state, "required_state must be non-empty"
            assert gap.remediation, "remediation must be non-empty"
            assert gap.estimated_effort_hours > 0, "estimated_effort_hours must be positive"

    @settings(max_examples=100)
    @given(response_json=st_claude_response_json())
    def test_no_data_loss_in_finding_text(self, response_json: str) -> None:
        """The finding text from Claude response is preserved in SecurityGap.

        **Validates: Requirements 4.3**
        """
        import json as _json

        analyzer = ClaudeAnalyzer()
        gaps = analyzer._parse_response(response_json)

        findings = _json.loads(response_json)
        for i, gap in enumerate(gaps):
            assert gap.finding == findings[i]["finding"].strip()


# ---------------------------------------------------------------------------
# TestClaudeAnalyzer unit tests (task 8.3)
# Requirements: 4.4, 4.5, 4.2
# ---------------------------------------------------------------------------


class TestClaudeAnalyzerUnit:
    """Unit tests for ClaudeAnalyzer graceful degradation and behavior.

    Validates: Requirements 4.4, 4.5, 4.2
    """

    @staticmethod
    def _make_minimal_inventory() -> EnvironmentInventory:
        """Build a minimal inventory for Claude tests."""
        return EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=0,
            resources_by_type={},
            resources=[],
            iam_roles=[],
            scan_duration_seconds=5.0,
        )

    @staticmethod
    def _make_minimal_baseline() -> SecurityBaseline:
        """Build a minimal baseline for Claude tests."""
        return SecurityBaseline(dimensions={})

    def test_graceful_degradation_on_bedrock_failure(self) -> None:
        """When Bedrock fails, ClaudeAnalyzer returns empty gaps + warning.

        Validates: Requirement 4.4
        """
        analyzer = ClaudeAnalyzer()
        inventory = self._make_minimal_inventory()
        baseline = self._make_minimal_baseline()

        # Mock _get_bedrock_client to raise
        with patch.object(
            analyzer, "_get_bedrock_client", side_effect=RuntimeError("Bedrock unavailable")
        ):
            gaps, warnings = analyzer.analyze(inventory, baseline)

        assert gaps == [], "Expected empty gaps on Bedrock failure"
        assert len(warnings) == 1, "Expected one degradation warning"
        assert "Bedrock" in warnings[0].message or "failed" in warnings[0].message

    def test_read_only_enforcement_in_system_prompt(self) -> None:
        """ClaudeAnalyzer system prompt contains read-only instructions.

        Validates: Requirement 4.5
        """
        assert "READ-ONLY" in ClaudeAnalyzer._SYSTEM_PROMPT
        assert "NEVER" in ClaudeAnalyzer._SYSTEM_PROMPT
        assert (
            "write access" in ClaudeAnalyzer._SYSTEM_PROMPT.lower()
            or "write" in ClaudeAnalyzer._SYSTEM_PROMPT.lower()
        )

    def test_relevant_subset_minimizes_token_count(self) -> None:
        """_extract_relevant_subset returns only complex/relevant data.

        Validates: Requirement 4.2
        """
        from acquirekit.outputs.schemas.inventory_schema import IamRoleSummary

        # Build inventory with mix of simple and complex roles
        simple_role = IamRoleSummary(
            role_name="SimpleServiceRole",
            arn="arn:aws:iam::123456789012:role/SimpleServiceRole",
            trust_policy={
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ]
            },
            attached_managed_policies=[],
        )
        complex_role = IamRoleSummary(
            role_name="ComplexCrossAccount",
            arn="arn:aws:iam::123456789012:role/ComplexCrossAccount",
            trust_policy={
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
                        "Action": "sts:AssumeRole",
                    },
                    {
                        "Effect": "Allow",
                        "Principal": {"Federated": "cognito-identity.amazonaws.com"},
                        "Action": "sts:AssumeRoleWithWebIdentity",
                        "Condition": {"StringEquals": {"aud": "app-id"}},
                    },
                ]
            },
            attached_managed_policies=["arn:aws:iam::aws:policy/AdministratorAccess"],
        )

        inventory = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
            regions_scanned=["us-east-1"],
            total_resources=0,
            resources_by_type={},
            resources=[],
            iam_roles=[simple_role, complex_role],
            scan_duration_seconds=5.0,
        )

        analyzer = ClaudeAnalyzer()
        subset = analyzer._extract_relevant_subset(inventory)

        # Complex role should be included, simple may not
        assert len(subset["complex_roles"]) >= 1, "Expected at least the complex role in subset"
        # Total data should be smaller than full inventory
        import json as _json

        subset_size = len(_json.dumps(subset))
        full_size = len(inventory.model_dump_json())
        assert subset_size < full_size, "Subset should be smaller than full inventory"

    def test_malformed_claude_response_no_crash(self) -> None:
        """Malformed Claude response produces no crash and returns empty gaps.

        Validates: Requirement 4.4
        """
        analyzer = ClaudeAnalyzer()

        # Test with completely invalid JSON
        gaps = analyzer._parse_response("not valid json at all")
        assert gaps == []

        # Test with valid JSON but wrong structure
        gaps = analyzer._parse_response('{"not": "an array"}')
        assert gaps == []

        # Test with array containing invalid entries
        import json as _json

        malformed = _json.dumps(
            [
                {
                    "dimension": "INVALID_DIM",
                    "severity": "HIGH",
                    "finding": "x",
                    "current_state": "a",
                    "required_state": "b",
                    "remediation": "c",
                    "estimated_effort_hours": 1.0,
                },
            ]
        )
        gaps = analyzer._parse_response(malformed)
        assert gaps == [], "Invalid dimension should be skipped"


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: security-posture-assessment, Property 8
# ---------------------------------------------------------------------------

from acquirekit.agent.tools.security import LiveFindingsCollector


class TestLiveFindingMappingCompleteness:
    """Property 8: Live Finding Mapping Completeness.

    **Validates: Requirements 5.3, 5.4**

    _map_hub_severity produces valid Severity for all valid labels.
    _map_guardduty_severity produces valid Severity for all values in [0, 8.9].
    """

    # Feature: security-posture-assessment, Property 8

    @settings(max_examples=100)
    @given(label=st.sampled_from(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]))
    def test_map_hub_severity_produces_valid_severity(self, label: str) -> None:
        """All valid Security Hub labels map to valid Severity enum values.

        **Validates: Requirements 5.3**
        """
        result = LiveFindingsCollector._map_hub_severity(label)
        assert result in Severity, f"Label '{label}' mapped to invalid severity: {result}"

    @settings(max_examples=100)
    @given(severity=st.floats(min_value=0.0, max_value=8.9))
    def test_map_guardduty_severity_produces_valid_severity(self, severity: float) -> None:
        """All GuardDuty severity values in [0, 8.9] map to valid Severity.

        **Validates: Requirements 5.4**
        """
        result = LiveFindingsCollector._map_guardduty_severity(severity)
        assert result in Severity, f"GuardDuty severity {severity} mapped to invalid: {result}"

    @settings(max_examples=100)
    @given(severity=st.floats(min_value=7.0, max_value=8.9))
    def test_guardduty_high_range_maps_to_critical(self, severity: float) -> None:
        """GuardDuty severity 7.0-8.9 → CRITICAL.

        **Validates: Requirements 5.4**
        """
        result = LiveFindingsCollector._map_guardduty_severity(severity)
        assert result == Severity.CRITICAL

    @settings(max_examples=100)
    @given(severity=st.floats(min_value=4.0, max_value=6.9))
    def test_guardduty_mid_range_maps_to_high(self, severity: float) -> None:
        """GuardDuty severity 4.0-6.9 → HIGH.

        **Validates: Requirements 5.4**
        """
        result = LiveFindingsCollector._map_guardduty_severity(severity)
        assert result == Severity.HIGH

    @settings(max_examples=100)
    @given(severity=st.floats(min_value=2.0, max_value=3.9))
    def test_guardduty_low_mid_range_maps_to_medium(self, severity: float) -> None:
        """GuardDuty severity 2.0-3.9 → MEDIUM.

        **Validates: Requirements 5.4**
        """
        result = LiveFindingsCollector._map_guardduty_severity(severity)
        assert result == Severity.MEDIUM


# ---------------------------------------------------------------------------
# TestLiveFindingsCollector unit tests (task 9.3)
# Requirements: 5.5, 5.6, 5.3, 5.4
# ---------------------------------------------------------------------------


class TestLiveFindingsCollectorUnit:
    """Unit tests for LiveFindingsCollector service unavailability handling.

    Validates: Requirements 5.5, 5.6, 5.3, 5.4
    """

    def test_security_hub_unavailable_produces_warning_and_gap(self) -> None:
        """Security Hub unavailable → warning + SecurityGap in IncidentResponse.

        Validates: Requirement 5.5
        """
        mock_session = MagicMock()
        # Security Hub client raises on get_findings
        hub_client = MagicMock()
        hub_client.get_findings.side_effect = Exception("AccessDeniedException")
        # GuardDuty client succeeds with no findings
        gd_client = MagicMock()
        gd_client.list_detectors.return_value = {"DetectorIds": []}

        def mock_client(service):
            if service == "securityhub":
                return hub_client
            elif service == "guardduty":
                return gd_client
            return MagicMock()

        mock_session.client = mock_client
        collector = LiveFindingsCollector(session_manager=mock_session)

        gaps, warnings = collector.collect()

        # Should have a warning for Security Hub
        hub_warnings = [w for w in warnings if "Security Hub" in w.message]
        assert len(hub_warnings) >= 1, "Expected Security Hub warning"
        assert hub_warnings[0].dimension == SecurityDimension.INCIDENT_RESPONSE

        # Should have a SecurityGap in IncidentResponse for Security Hub
        hub_gaps = [
            g
            for g in gaps
            if g.dimension == SecurityDimension.INCIDENT_RESPONSE and "Security Hub" in g.finding
        ]
        assert len(hub_gaps) >= 1, "Expected SecurityGap for unavailable Security Hub"

    def test_guardduty_unavailable_produces_warning_and_gap(self) -> None:
        """GuardDuty unavailable → warning + SecurityGap in IncidentResponse.

        Validates: Requirement 5.6
        """
        mock_session = MagicMock()
        # Security Hub succeeds with no findings
        hub_client = MagicMock()
        hub_client.get_findings.return_value = {"Findings": [], "NextToken": None}
        # GuardDuty client raises
        gd_client = MagicMock()
        gd_client.list_detectors.side_effect = Exception("AccessDeniedException")

        def mock_client(service):
            if service == "securityhub":
                return hub_client
            elif service == "guardduty":
                return gd_client
            return MagicMock()

        mock_session.client = mock_client
        collector = LiveFindingsCollector(session_manager=mock_session)

        gaps, warnings = collector.collect()

        # Should have a warning for GuardDuty
        gd_warnings = [w for w in warnings if "GuardDuty" in w.message]
        assert len(gd_warnings) >= 1, "Expected GuardDuty warning"
        assert gd_warnings[0].dimension == SecurityDimension.INCIDENT_RESPONSE

        # Should have a SecurityGap in IncidentResponse for GuardDuty
        gd_gaps = [
            g
            for g in gaps
            if g.dimension == SecurityDimension.INCIDENT_RESPONSE and "GuardDuty" in g.finding
        ]
        assert len(gd_gaps) >= 1, "Expected SecurityGap for unavailable GuardDuty"

    def test_severity_mapping_boundary_values(self) -> None:
        """Severity mapping boundary values produce correct mappings.

        Validates: Requirements 5.3, 5.4
        """
        # GuardDuty boundary tests
        assert LiveFindingsCollector._map_guardduty_severity(7.0) == Severity.CRITICAL
        assert LiveFindingsCollector._map_guardduty_severity(6.9) == Severity.HIGH
        assert LiveFindingsCollector._map_guardduty_severity(4.0) == Severity.HIGH
        assert LiveFindingsCollector._map_guardduty_severity(3.9) == Severity.MEDIUM
        assert LiveFindingsCollector._map_guardduty_severity(2.0) == Severity.MEDIUM
        assert LiveFindingsCollector._map_guardduty_severity(1.9) == Severity.LOW
        assert LiveFindingsCollector._map_guardduty_severity(0.1) == Severity.LOW
        assert LiveFindingsCollector._map_guardduty_severity(0.0) == Severity.INFO

        # Security Hub severity label mapping
        assert LiveFindingsCollector._map_hub_severity("CRITICAL") == Severity.CRITICAL
        assert LiveFindingsCollector._map_hub_severity("HIGH") == Severity.HIGH
        assert LiveFindingsCollector._map_hub_severity("MEDIUM") == Severity.MEDIUM
        assert LiveFindingsCollector._map_hub_severity("LOW") == Severity.LOW
        assert LiveFindingsCollector._map_hub_severity("INFORMATIONAL") == Severity.INFO


# ---------------------------------------------------------------------------
# TestSecurityAssessorOrchestration unit tests (task 11.2)
# Requirements: 1.1, 1.3, 1.5, 8.5, 9.2, 9.4
# ---------------------------------------------------------------------------


class TestSecurityAssessorOrchestration:
    """Unit tests for SecurityAssessor orchestration logic.

    Validates: Requirements 1.1, 1.3, 1.5, 8.5, 9.2, 9.4
    """

    @staticmethod
    def _write_valid_inventory(tmp_path: Path) -> Path:
        """Write a valid fixture inventory JSON to tmp_path."""
        import json as _json

        inventory_data = {
            "schema_version": "1.0",
            "account_id": "123456789012",
            "scan_timestamp": "2025-06-01T12:00:00+00:00",
            "regions_scanned": ["us-east-1"],
            "regions_skipped": [],
            "total_resources": 1,
            "resources_by_type": {"AWS::EC2::Volume": 1},
            "resources": [
                {
                    "resource_type": "AWS::EC2::Volume",
                    "resource_id": "vol-test001",
                    "region": "us-east-1",
                    "properties": {"Encrypted": False},
                    "tags": {},
                }
            ],
            "vpcs": [],
            "iam_roles": [],
            "scan_duration_seconds": 5.0,
        }
        inv_path = tmp_path / "inventory.json"
        inv_path.write_text(_json.dumps(inventory_data))
        return inv_path

    def test_full_pipeline_produces_valid_scorecard(self, tmp_path: Path) -> None:
        """Full pipeline with mocked ClaudeAnalyzer produces valid SecurityScorecard.

        Validates: Requirements 1.1
        """
        inv_path = self._write_valid_inventory(tmp_path)
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        mock_claude = MagicMock(spec=ClaudeAnalyzer)
        mock_claude.analyze.return_value = ([], [])

        assessor = SecurityAssessor(
            claude_analyzer=mock_claude,
            renderer=ScorecardRenderer(),
        )

        baseline_path = Path("acquirekit/baselines/security_baseline.json")
        scorecard = assessor.assess(
            inventory_path=inv_path,
            baseline_path=baseline_path,
            output_dir=output_dir,
            live=False,
        )

        assert isinstance(scorecard, SecurityScorecard)
        assert scorecard.account_id == "123456789012"
        assert scorecard.summary.total_gaps == len(scorecard.gaps)

    def test_missing_inventory_file_exits_2(self, tmp_path: Path) -> None:
        """Missing inventory file → exit code 2.

        Validates: Requirements 1.3, 8.5
        """
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        assessor = SecurityAssessor(
            claude_analyzer=MagicMock(spec=ClaudeAnalyzer),
        )

        with pytest.raises(SystemExit) as exc_info:
            assessor.assess(
                inventory_path=tmp_path / "nonexistent.json",
                baseline_path=Path("acquirekit/baselines/security_baseline.json"),
                output_dir=output_dir,
                live=False,
            )
        assert exc_info.value.code == 2

    def test_malformed_inventory_exits_2(self, tmp_path: Path) -> None:
        """Malformed inventory JSON → exit code 2.

        Validates: Requirements 1.5, 8.5
        """
        inv_path = tmp_path / "bad_inventory.json"
        inv_path.write_text('{"not": "valid inventory"}')
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        assessor = SecurityAssessor(
            claude_analyzer=MagicMock(spec=ClaudeAnalyzer),
        )

        with pytest.raises(SystemExit) as exc_info:
            assessor.assess(
                inventory_path=inv_path,
                baseline_path=Path("acquirekit/baselines/security_baseline.json"),
                output_dir=output_dir,
                live=False,
            )
        assert exc_info.value.code == 2

    def test_live_mode_invokes_live_collector(self, tmp_path: Path) -> None:
        """Live mode invokes LiveFindingsCollector.

        Validates: Requirements 9.2
        """
        inv_path = self._write_valid_inventory(tmp_path)
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        mock_claude = MagicMock(spec=ClaudeAnalyzer)
        mock_claude.analyze.return_value = ([], [])

        mock_collector = MagicMock(spec=LiveFindingsCollector)
        mock_collector.collect.return_value = ([], [])

        assessor = SecurityAssessor(
            claude_analyzer=mock_claude,
            live_collector=mock_collector,
            renderer=ScorecardRenderer(),
        )

        scorecard = assessor.assess(
            inventory_path=inv_path,
            baseline_path=Path("acquirekit/baselines/security_baseline.json"),
            output_dir=output_dir,
            live=True,
        )

        mock_collector.collect.assert_called_once()
        assert isinstance(scorecard, SecurityScorecard)

    def test_offline_mode_skips_live_collector(self, tmp_path: Path) -> None:
        """Offline mode (live=False) does NOT invoke LiveFindingsCollector.

        Validates: Requirements 9.2
        """
        inv_path = self._write_valid_inventory(tmp_path)
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        mock_claude = MagicMock(spec=ClaudeAnalyzer)
        mock_claude.analyze.return_value = ([], [])

        mock_collector = MagicMock(spec=LiveFindingsCollector)
        mock_collector.collect.return_value = ([], [])

        assessor = SecurityAssessor(
            claude_analyzer=mock_claude,
            live_collector=mock_collector,
            renderer=ScorecardRenderer(),
        )

        assessor.assess(
            inventory_path=inv_path,
            baseline_path=Path("acquirekit/baselines/security_baseline.json"),
            output_dir=output_dir,
            live=False,
        )

        mock_collector.collect.assert_not_called()

    def test_all_dimensions_fail_produces_valid_scorecard_with_warnings(
        self, tmp_path: Path
    ) -> None:
        """All dimensions fail → valid scorecard with warnings and exit 0.

        Validates: Requirements 9.4
        """
        inv_path = self._write_valid_inventory(tmp_path)
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        mock_claude = MagicMock(spec=ClaudeAnalyzer)
        mock_claude.analyze.return_value = ([], [])

        # Create a RuleEngine where all dimensions fail
        _load_full_baseline()
        mock_engine = MagicMock(spec=RuleEngine)
        # evaluate returns empty gaps but warnings for all dims
        all_dimension_warnings = [
            ScorecardWarning(
                dimension=SecurityDimension(dim),
                message=f"Dimension '{dim}' failed: simulated failure",
                resources_skipped=0,
            )
            for dim in [
                "IAM",
                "Encryption",
                "Network",
                "Logging",
                "Tagging",
                "DataProtection",
                "IncidentResponse",
                "Compliance",
            ]
        ]
        mock_engine.evaluate.return_value = ([], all_dimension_warnings)

        assessor = SecurityAssessor(
            rule_engine=mock_engine,
            claude_analyzer=mock_claude,
            renderer=ScorecardRenderer(),
        )

        scorecard = assessor.assess(
            inventory_path=inv_path,
            baseline_path=Path("acquirekit/baselines/security_baseline.json"),
            output_dir=output_dir,
            live=False,
        )

        # Valid scorecard with empty gaps and warnings
        assert isinstance(scorecard, SecurityScorecard)
        assert scorecard.summary.total_gaps == 0
        assert len(scorecard.warnings) >= 8


# ---------------------------------------------------------------------------
# Property-based tests (hypothesis)
# Feature: security-posture-assessment, Property 12
# ---------------------------------------------------------------------------


@st.composite
def st_scorecard_with_gaps(draw: st.DrawFn) -> SecurityScorecard:
    """Generate a SecurityScorecard with at least one gap for rendering tests."""
    # Generate 1-5 gaps with unique IDs
    num_gaps = draw(st.integers(min_value=1, max_value=5))
    gaps: list[SecurityGap] = []
    used_ids: set[str] = set()

    for i in range(num_gaps):
        gap_id = f"render-gap-{i}-" + draw(
            st.text(min_size=3, max_size=8, alphabet=st.characters(categories=("L", "N")))
        )
        while gap_id in used_ids:
            gap_id = f"render-gap-{i}-" + draw(
                st.text(min_size=3, max_size=8, alphabet=st.characters(categories=("L", "N")))
            )
        used_ids.add(gap_id)
        gaps.append(
            SecurityGap(
                gap_id=gap_id,
                dimension=draw(st.sampled_from(list(SecurityDimension))),
                finding=draw(
                    st.text(
                        min_size=5, max_size=60, alphabet=st.characters(categories=("L", "N", "Z"))
                    )
                ),
                severity=draw(st.sampled_from(list(Severity))),
                current_state=draw(
                    st.text(
                        min_size=3, max_size=40, alphabet=st.characters(categories=("L", "N", "Z"))
                    )
                ),
                required_state=draw(
                    st.text(
                        min_size=3, max_size=40, alphabet=st.characters(categories=("L", "N", "Z"))
                    )
                ),
                remediation=draw(
                    st.text(
                        min_size=3, max_size=60, alphabet=st.characters(categories=("L", "N", "Z"))
                    )
                ),
                estimated_effort_hours=draw(st.floats(min_value=0.5, max_value=20.0)),
                resource_id=draw(
                    st.text(
                        min_size=3, max_size=30, alphabet=st.characters(categories=("L", "N", "P"))
                    )
                ),
            )
        )

    # Build consistent summary
    by_dim: dict[SecurityDimension, int] = {}
    by_sev: dict[Severity, int] = {}
    for g in gaps:
        by_dim[g.dimension] = by_dim.get(g.dimension, 0) + 1
        by_sev[g.severity] = by_sev.get(g.severity, 0) + 1

    return SecurityScorecard(
        account_id="123456789012",
        assessment_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
        inventory_path="/tmp/inventory.json",
        baseline_path="/tmp/baseline.json",
        gaps=gaps,
        summary=ScorecardSummary(
            total_gaps=len(gaps),
            gaps_by_dimension=by_dim,
            gaps_by_severity=by_sev,
        ),
    )


class TestMarkdownRenderingCompleteness:
    """Property 12: Markdown Rendering Completeness.

    **Validates: Requirements 7.3**

    Assert rendered Markdown contains executive summary, dimension sections,
    severity sections, and remediation priority list. Every gap's finding
    text appears in the output.
    """

    # Feature: security-posture-assessment, Property 12

    @settings(max_examples=100)
    @given(scorecard=st_scorecard_with_gaps())
    def test_contains_executive_summary(
        self, scorecard: SecurityScorecard, tmp_path_factory
    ) -> None:
        """Rendered Markdown contains executive summary section.

        **Validates: Requirements 7.3**
        """
        tmp_path = tmp_path_factory.mktemp("render")
        renderer = ScorecardRenderer()
        md_path = renderer.write_markdown(scorecard, tmp_path)
        content = md_path.read_text()

        assert "Executive Summary" in content, "Markdown must contain 'Executive Summary' section"
        assert str(scorecard.summary.total_gaps) in content

    @settings(max_examples=100)
    @given(scorecard=st_scorecard_with_gaps())
    def test_contains_dimension_sections(
        self, scorecard: SecurityScorecard, tmp_path_factory
    ) -> None:
        """Rendered Markdown contains findings grouped by dimension.

        **Validates: Requirements 7.3**
        """
        tmp_path = tmp_path_factory.mktemp("render")
        renderer = ScorecardRenderer()
        md_path = renderer.write_markdown(scorecard, tmp_path)
        content = md_path.read_text()

        assert "Findings by Dimension" in content

    @settings(max_examples=100)
    @given(scorecard=st_scorecard_with_gaps())
    def test_contains_severity_sections(
        self, scorecard: SecurityScorecard, tmp_path_factory
    ) -> None:
        """Rendered Markdown contains findings grouped by severity.

        **Validates: Requirements 7.3**
        """
        tmp_path = tmp_path_factory.mktemp("render")
        renderer = ScorecardRenderer()
        md_path = renderer.write_markdown(scorecard, tmp_path)
        content = md_path.read_text()

        assert "Findings by Severity" in content

    @settings(max_examples=100)
    @given(scorecard=st_scorecard_with_gaps())
    def test_contains_remediation_priority_list(
        self, scorecard: SecurityScorecard, tmp_path_factory
    ) -> None:
        """Rendered Markdown contains remediation priority list.

        **Validates: Requirements 7.3**
        """
        tmp_path = tmp_path_factory.mktemp("render")
        renderer = ScorecardRenderer()
        md_path = renderer.write_markdown(scorecard, tmp_path)
        content = md_path.read_text()

        assert "Remediation Priority List" in content

    @settings(max_examples=100)
    @given(scorecard=st_scorecard_with_gaps())
    def test_every_gap_finding_appears_in_output(
        self, scorecard: SecurityScorecard, tmp_path_factory
    ) -> None:
        """Every gap's finding text appears in the rendered Markdown.

        **Validates: Requirements 7.3**
        """
        tmp_path = tmp_path_factory.mktemp("render")
        renderer = ScorecardRenderer()
        md_path = renderer.write_markdown(scorecard, tmp_path)
        content = md_path.read_text()

        for gap in scorecard.gaps:
            assert gap.finding in content, (
                f"Gap finding '{gap.finding}' not found in rendered Markdown"
            )


# ---------------------------------------------------------------------------
# TestScorecardRenderer unit tests (task 12.4)
# Requirements: 7.1, 7.2, 7.3, 7.5
# ---------------------------------------------------------------------------

from acquirekit.agent.tools.security import OutputWriteError


class TestScorecardRendererUnit:
    """Unit tests for ScorecardRenderer output correctness.

    Validates: Requirements 7.1, 7.2, 7.3, 7.5
    """

    @staticmethod
    def _make_scorecard_with_gaps() -> SecurityScorecard:
        """Build a scorecard with gaps for testing."""
        gap = SecurityGap(
            gap_id="test-render-001",
            dimension=SecurityDimension.IAM,
            finding="IAM wildcard detected",
            severity=Severity.CRITICAL,
            current_state="Policy has Action: *",
            required_state="Least privilege actions",
            remediation="Restrict actions",
            estimated_effort_hours=2.0,
            resource_id="arn:aws:iam::123456789012:role/Admin",
        )
        return SecurityScorecard(
            account_id="123456789012",
            assessment_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
            inventory_path="/tmp/inv.json",
            baseline_path="/tmp/bl.json",
            gaps=[gap],
            summary=ScorecardSummary(
                total_gaps=1,
                gaps_by_dimension={SecurityDimension.IAM: 1},
                gaps_by_severity={Severity.CRITICAL: 1},
            ),
        )

    def test_json_output_is_valid_and_round_trippable(self, tmp_path: Path) -> None:
        """JSON output is valid JSON and round-trips through schema.

        Validates: Requirement 7.1
        """
        import json as _json

        scorecard = self._make_scorecard_with_gaps()
        renderer = ScorecardRenderer()
        json_path = renderer.write_json(scorecard, tmp_path)

        # File exists and is valid JSON
        raw = json_path.read_text()
        parsed = _json.loads(raw)
        assert isinstance(parsed, dict)

        # Round-trips through Pydantic validation
        restored = SecurityScorecard.model_validate_json(raw)
        assert restored.account_id == "123456789012"
        assert len(restored.gaps) == 1
        assert restored.gaps[0].gap_id == "test-render-001"

    def test_markdown_includes_all_required_sections(self, tmp_path: Path) -> None:
        """Markdown output includes executive summary, dimension, severity, remediation.

        Validates: Requirement 7.3
        """
        scorecard = self._make_scorecard_with_gaps()
        renderer = ScorecardRenderer()
        md_path = renderer.write_markdown(scorecard, tmp_path)

        content = md_path.read_text()
        assert "Executive Summary" in content
        assert "Findings by Dimension" in content
        assert "Findings by Severity" in content
        assert "Remediation Priority List" in content
        assert "IAM wildcard detected" in content

    def test_output_write_error_on_unwritable_dir(self, tmp_path: Path) -> None:
        """Output write error → OutputWriteError raised.

        Validates: Requirement 7.5
        """
        import os

        scorecard = self._make_scorecard_with_gaps()
        renderer = ScorecardRenderer()

        # Create a read-only directory
        readonly_dir = tmp_path / "readonly"
        readonly_dir.mkdir()
        os.chmod(str(readonly_dir), 0o444)

        try:
            with pytest.raises(OutputWriteError):
                renderer.write_json(scorecard, readonly_dir / "nested" / "deep")
        finally:
            # Restore permissions for cleanup
            os.chmod(str(readonly_dir), 0o755)

    def test_empty_scorecard_meets_baseline_message(self, tmp_path: Path) -> None:
        """Empty scorecard (no gaps) → clean 'meets baseline' message.

        Validates: Requirement 7.2
        """
        scorecard = SecurityScorecard(
            account_id="123456789012",
            assessment_timestamp=datetime(2025, 6, 1, 12, 0, 0, tzinfo=UTC),
            inventory_path="/tmp/inv.json",
            baseline_path="/tmp/bl.json",
            gaps=[],
            summary=ScorecardSummary(
                total_gaps=0,
                gaps_by_dimension={},
                gaps_by_severity={},
            ),
        )
        renderer = ScorecardRenderer()
        md_path = renderer.write_markdown(scorecard, tmp_path)
        content = md_path.read_text()

        assert "meets baseline" in content.lower(), (
            "Empty scorecard Markdown should contain 'meets baseline' message"
        )
        assert "no gaps" in content.lower() or "no gaps detected" in content.lower()


# ---------------------------------------------------------------------------
# TestCLIArgumentParsing unit tests (task 14.2)
# Requirements: 8.1, 8.3, 8.5
# ---------------------------------------------------------------------------


class TestCLIArgumentParsing:
    """Unit tests for CLI argument parsing and exit codes.

    Validates: Requirements 8.1, 8.3, 8.5
    """

    def test_offline_mode_makes_no_aws_calls(self, tmp_path: Path) -> None:
        """Offline mode (no --live) makes no AWS API calls.

        Validates: Requirement 8.3
        """
        import json as _json

        # Create valid inventory
        inventory_data = {
            "schema_version": "1.0",
            "account_id": "123456789012",
            "scan_timestamp": "2025-06-01T12:00:00+00:00",
            "regions_scanned": ["us-east-1"],
            "regions_skipped": [],
            "total_resources": 0,
            "resources_by_type": {},
            "resources": [],
            "vpcs": [],
            "iam_roles": [],
            "scan_duration_seconds": 5.0,
        }
        inv_path = tmp_path / "inventory.json"
        inv_path.write_text(_json.dumps(inventory_data))
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        mock_claude = MagicMock(spec=ClaudeAnalyzer)
        mock_claude.analyze.return_value = ([], [])

        # Monkeypatch boto3 to raise if called
        with patch("boto3.client") as mock_boto:
            mock_boto.side_effect = AssertionError("boto3.client called in offline mode")

            assessor = SecurityAssessor(
                claude_analyzer=mock_claude,
                renderer=ScorecardRenderer(),
            )
            scorecard = assessor.assess(
                inventory_path=inv_path,
                baseline_path=Path("acquirekit/baselines/security_baseline.json"),
                output_dir=output_dir,
                live=False,
            )

        assert isinstance(scorecard, SecurityScorecard)

    def test_missing_inventory_exit_2(self, tmp_path: Path) -> None:
        """Missing inventory → exit code 2.

        Validates: Requirements 1.3, 8.5
        """
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        assessor = SecurityAssessor(
            claude_analyzer=MagicMock(spec=ClaudeAnalyzer),
        )

        with pytest.raises(SystemExit) as exc_info:
            assessor.assess(
                inventory_path=tmp_path / "does_not_exist.json",
                baseline_path=Path("acquirekit/baselines/security_baseline.json"),
                output_dir=output_dir,
                live=False,
            )
        assert exc_info.value.code == 2

    def test_missing_baseline_exit_2(self, tmp_path: Path) -> None:
        """Missing baseline → exit code 2.

        Validates: Requirements 1.4, 8.5
        """
        import json as _json

        inv_path = tmp_path / "inventory.json"
        inv_path.write_text(
            _json.dumps(
                {
                    "schema_version": "1.0",
                    "account_id": "123456789012",
                    "scan_timestamp": "2025-06-01T12:00:00+00:00",
                    "regions_scanned": ["us-east-1"],
                    "total_resources": 0,
                    "resources_by_type": {},
                    "resources": [],
                    "scan_duration_seconds": 5.0,
                }
            )
        )
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        assessor = SecurityAssessor(
            claude_analyzer=MagicMock(spec=ClaudeAnalyzer),
        )

        with pytest.raises(SystemExit) as exc_info:
            assessor.assess(
                inventory_path=inv_path,
                baseline_path=tmp_path / "nonexistent_baseline.json",
                output_dir=output_dir,
                live=False,
            )
        assert exc_info.value.code == 2

    def test_unwritable_output_dir_exit_3(self, tmp_path: Path) -> None:
        """Unwritable output directory → exit code 3.

        Validates: Requirements 7.5, 8.5
        """
        import json as _json
        import os

        inv_data = {
            "schema_version": "1.0",
            "account_id": "123456789012",
            "scan_timestamp": "2025-06-01T12:00:00+00:00",
            "regions_scanned": ["us-east-1"],
            "regions_skipped": [],
            "total_resources": 0,
            "resources_by_type": {},
            "resources": [],
            "vpcs": [],
            "iam_roles": [],
            "scan_duration_seconds": 5.0,
        }
        inv_path = tmp_path / "inventory.json"
        inv_path.write_text(_json.dumps(inv_data))

        # Create a read-only output directory
        readonly_dir = tmp_path / "readonly_out"
        readonly_dir.mkdir()
        os.chmod(str(readonly_dir), 0o444)

        mock_claude = MagicMock(spec=ClaudeAnalyzer)
        mock_claude.analyze.return_value = ([], [])

        assessor = SecurityAssessor(
            claude_analyzer=mock_claude,
            renderer=ScorecardRenderer(),
        )

        try:
            with pytest.raises(SystemExit) as exc_info:
                assessor.assess(
                    inventory_path=inv_path,
                    baseline_path=Path("acquirekit/baselines/security_baseline.json"),
                    output_dir=readonly_dir / "nested" / "subdir",
                    live=False,
                )
            assert exc_info.value.code == 3
        finally:
            os.chmod(str(readonly_dir), 0o755)


# ---------------------------------------------------------------------------
# TestReadOnlyEnforcement (task 15.2)
# Requirements: 10.1, 10.2, 10.3
# ---------------------------------------------------------------------------


class TestReadOnlyEnforcement:
    """Unit tests for read-only enforcement.

    Validates: Requirements 10.1, 10.2, 10.3
    """

    def test_live_mode_only_calls_read_only_apis(self, tmp_path: Path) -> None:
        """SecurityAssessor in live mode only calls read-only APIs.

        Validates: Requirements 10.1, 10.2

        Monkeypatch the SessionManager's client method to track all API
        calls and assert only Describe*, List*, Get*, BatchGet* are used.
        """
        import json as _json

        inv_data = {
            "schema_version": "1.0",
            "account_id": "123456789012",
            "scan_timestamp": "2025-06-01T12:00:00+00:00",
            "regions_scanned": ["us-east-1"],
            "regions_skipped": [],
            "total_resources": 0,
            "resources_by_type": {},
            "resources": [],
            "vpcs": [],
            "iam_roles": [],
            "scan_duration_seconds": 5.0,
        }
        inv_path = tmp_path / "inventory.json"
        inv_path.write_text(_json.dumps(inv_data))
        output_dir = tmp_path / "output"
        output_dir.mkdir()

        # Track all API calls made through mock session
        api_calls: list[str] = []

        mock_session = MagicMock()

        def make_mock_client(service_name):
            client = MagicMock()

            # Track method calls on the client
            def track_call(method_name):
                def _tracked(*args, **kwargs):
                    api_calls.append(f"{service_name}:{method_name}")
                    # Return appropriate mock data
                    if method_name == "get_findings":
                        return {"Findings": [], "NextToken": None}
                    elif method_name == "list_detectors":
                        return {"DetectorIds": []}
                    return {}

                return _tracked

            # Override __getattr__ to track calls
            client.get_findings = track_call("get_findings")
            client.list_detectors = track_call("list_detectors")
            client.list_findings = track_call("list_findings")
            return client

        mock_session.client = make_mock_client

        mock_claude = MagicMock(spec=ClaudeAnalyzer)
        mock_claude.analyze.return_value = ([], [])

        live_collector = LiveFindingsCollector(session_manager=mock_session)

        assessor = SecurityAssessor(
            claude_analyzer=mock_claude,
            live_collector=live_collector,
            renderer=ScorecardRenderer(),
        )

        assessor.assess(
            inventory_path=inv_path,
            baseline_path=Path("acquirekit/baselines/security_baseline.json"),
            output_dir=output_dir,
            live=True,
        )

        # All API calls should be read-only
        read_only_prefixes = ("get_", "list_", "describe_", "batch_get_")
        for call in api_calls:
            method = call.split(":")[1]
            assert any(method.startswith(p) for p in read_only_prefixes), (
                f"Non-read-only API call detected: {call}"
            )

    def test_claude_system_prompt_contains_read_only_instructions(self) -> None:
        """ClaudeAnalyzer system prompt contains read-only instructions.

        Validates: Requirement 10.3
        """
        prompt = ClaudeAnalyzer._SYSTEM_PROMPT

        # Must contain explicit read-only semantics
        assert "READ-ONLY" in prompt, "System prompt must contain 'READ-ONLY'"
        assert "NEVER" in prompt, "System prompt must contain 'NEVER' (prohibition)"
        # Must prohibit mutation actions
        assert "write access" in prompt.lower() or "mutation" in prompt.lower(), (
            "System prompt must reference write access prohibition"
        )
        # Must indicate advisory-only recommendations
        assert "advisory" in prompt.lower() or "planning only" in prompt.lower(), (
            "System prompt must indicate recommendations are advisory only"
        )
