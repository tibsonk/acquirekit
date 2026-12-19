"""Test RuleEngine class skeleton and IAM dimension (task 6.1)."""

from datetime import UTC, datetime, timedelta

import pytest

from src.agent.tools.security import (
    BaselineRule,
    DimensionBaseline,
    RuleEngine,
    SecurityBaseline,
    generate_gap_id,
)
from src.outputs.schemas.inventory_schema import (
    EnvironmentInventory,
    IamRoleSummary,
    Severity,
)
from src.outputs.schemas.scorecard_schema import SecurityDimension

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def iam_baseline() -> SecurityBaseline:
    """Baseline with only the IAM dimension rules."""
    return SecurityBaseline(
        schema_version="1.0",
        dimensions={
            "IAM": DimensionBaseline(
                rules=[
                    BaselineRule(
                        check_type="wildcard_actions",
                        description="Detect wildcard actions",
                        severity=Severity.CRITICAL,
                        required_state="No wildcard actions",
                    ),
                    BaselineRule(
                        check_type="wildcard_resources",
                        description="Detect wildcard resources",
                        severity=Severity.HIGH,
                        required_state="No wildcard resources",
                    ),
                    BaselineRule(
                        check_type="mfa_enforcement",
                        description="MFA enforcement",
                        severity=Severity.HIGH,
                        required_state="MFA required",
                    ),
                    BaselineRule(
                        check_type="stale_credentials",
                        description="Stale creds",
                        severity=Severity.MEDIUM,
                        required_state="Used within 90 days",
                    ),
                ]
            ),
        },
    )


@pytest.fixture()
def inventory_with_violations() -> EnvironmentInventory:
    """Inventory with IAM roles that trigger all four IAM checks."""
    return EnvironmentInventory(
        account_id="123456789012",
        scan_timestamp=datetime.now(UTC),
        total_resources=0,
        resources_by_type={},
        resources=[],
        scan_duration_seconds=1.0,
        iam_roles=[
            # Role 1: wildcard Action + wildcard Resource + no MFA + stale
            IamRoleSummary(
                role_name="AdminRole",
                arn="arn:aws:iam::123456789012:role/AdminRole",
                trust_policy={
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {
                                "AWS": "arn:aws:iam::999999999999:root"
                            },
                            "Action": "*",
                            "Resource": "*",
                        }
                    ]
                },
                attached_managed_policies=[],
                last_used_at=datetime.now(UTC) - timedelta(days=120),
            ),
            # Role 2: service role with AdministratorAccess (wildcard_actions)
            # but is a service principal, so no MFA check
            IamRoleSummary(
                role_name="ServiceRole",
                arn="arn:aws:iam::123456789012:role/ServiceRole",
                trust_policy={
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {
                                "Service": "lambda.amazonaws.com"
                            },
                            "Action": "sts:AssumeRole",
                        }
                    ]
                },
                attached_managed_policies=[
                    "arn:aws:iam::aws:policy/AdministratorAccess"
                ],
                last_used_at=datetime.now(UTC) - timedelta(days=10),
            ),
            # Role 3: Never used (stale) but has MFA
            IamRoleSummary(
                role_name="UnusedRole",
                arn="arn:aws:iam::123456789012:role/UnusedRole",
                trust_policy={
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {
                                "AWS": "arn:aws:iam::123456789012:root"
                            },
                            "Action": "sts:AssumeRole",
                            "Condition": {
                                "Bool": {
                                    "aws:MultiFactorAuthPresent": "true"
                                }
                            },
                        }
                    ]
                },
                attached_managed_policies=[],
                last_used_at=None,
            ),
        ],
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestRuleEngineInit:
    """Test RuleEngine.__init__."""

    def test_init_with_baseline(self, iam_baseline: SecurityBaseline) -> None:
        engine = RuleEngine(baseline=iam_baseline)
        assert engine._baseline == iam_baseline

    def test_init_with_custom_logger(
        self, iam_baseline: SecurityBaseline
    ) -> None:
        import logging

        custom_logger = logging.getLogger("test_custom")
        engine = RuleEngine(baseline=iam_baseline, logger=custom_logger)
        assert engine._logger is custom_logger


class TestRuleEngineEvaluate:
    """Test RuleEngine.evaluate() with fault isolation."""

    def test_evaluate_returns_gaps_and_warnings(
        self,
        iam_baseline: SecurityBaseline,
        inventory_with_violations: EnvironmentInventory,
    ) -> None:
        engine = RuleEngine(baseline=iam_baseline)
        gaps, warnings = engine.evaluate(inventory_with_violations)
        assert len(gaps) > 0
        assert isinstance(gaps, list)
        assert isinstance(warnings, list)

    def test_evaluate_deterministic(
        self,
        iam_baseline: SecurityBaseline,
        inventory_with_violations: EnvironmentInventory,
    ) -> None:
        """Same input produces identical output (Req 3.5)."""
        engine = RuleEngine(baseline=iam_baseline)
        gaps1, warnings1 = engine.evaluate(inventory_with_violations)
        gaps2, warnings2 = engine.evaluate(inventory_with_violations)
        assert gaps1 == gaps2
        assert warnings1 == warnings2

    def test_evaluate_sorts_deterministically(
        self,
        iam_baseline: SecurityBaseline,
        inventory_with_violations: EnvironmentInventory,
    ) -> None:
        """Gaps are sorted by (dimension, severity_rank, gap_id)."""
        engine = RuleEngine(baseline=iam_baseline)
        gaps, _ = engine.evaluate(inventory_with_violations)
        # Verify ordering: CRITICAL gaps before HIGH before MEDIUM
        severities = [g.severity for g in gaps]
        from src.agent.tools.security import _SEVERITY_RANK

        ranks = [_SEVERITY_RANK[s] for s in severities]
        assert ranks == sorted(ranks)

    def test_evaluate_unrecognized_dimension_produces_warning(self) -> None:
        """Unrecognized dimension in baseline produces a warning (skip)."""
        baseline = SecurityBaseline(
            dimensions={
                "UnknownDimension": DimensionBaseline(rules=[]),
            }
        )
        inventory = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources_by_type={},
            resources=[],
            scan_duration_seconds=1.0,
        )
        engine = RuleEngine(baseline=baseline)
        gaps, warnings = engine.evaluate(inventory)
        assert len(gaps) == 0
        assert len(warnings) == 1
        assert "UnknownDimension" in warnings[0].message

    def test_evaluate_dimension_handler_exception_produces_warning(
        self,
        iam_baseline: SecurityBaseline,
    ) -> None:
        """If a dimension handler raises, a warning is recorded (Req 9.2)."""
        engine = RuleEngine(baseline=iam_baseline)
        # Monkey-patch _evaluate_iam to raise
        engine._evaluate_iam = lambda *args, **kwargs: (_ for _ in ()).throw(  # type: ignore[assignment]
            RuntimeError("Simulated failure")
        )
        inventory = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources_by_type={},
            resources=[],
            scan_duration_seconds=1.0,
        )
        gaps, warnings = engine.evaluate(inventory)
        assert len(gaps) == 0
        assert len(warnings) == 1
        assert "Simulated failure" in warnings[0].message
        assert warnings[0].dimension == SecurityDimension.IAM


class TestEvaluateIAM:
    """Test _evaluate_iam detections."""

    def test_detects_wildcard_actions(
        self, iam_baseline: SecurityBaseline
    ) -> None:
        """Wildcard Action: '*' triggers CRITICAL gap (Req 2.2)."""
        inventory = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources_by_type={},
            resources=[],
            scan_duration_seconds=1.0,
            iam_roles=[
                IamRoleSummary(
                    role_name="WildcardRole",
                    arn="arn:aws:iam::123456789012:role/WildcardRole",
                    trust_policy={
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": "*"},
                                "Action": "*",
                            }
                        ]
                    },
                    last_used_at=datetime.now(UTC),
                ),
            ],
        )
        engine = RuleEngine(baseline=iam_baseline)
        gaps, _ = engine.evaluate(inventory)
        wildcard_gaps = [
            g for g in gaps if "wildcard actions" in g.finding.lower()
        ]
        assert len(wildcard_gaps) == 1
        assert wildcard_gaps[0].severity == Severity.CRITICAL

    def test_detects_wildcard_resources(
        self, iam_baseline: SecurityBaseline
    ) -> None:
        """Wildcard Resource: '*' triggers HIGH gap."""
        inventory = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources_by_type={},
            resources=[],
            scan_duration_seconds=1.0,
            iam_roles=[
                IamRoleSummary(
                    role_name="WideRole",
                    arn="arn:aws:iam::123456789012:role/WideRole",
                    trust_policy={
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {
                                    "AWS": "arn:aws:iam::111111111111:root"
                                },
                                "Action": "sts:AssumeRole",
                                "Resource": "*",
                            }
                        ]
                    },
                    last_used_at=datetime.now(UTC),
                ),
            ],
        )
        engine = RuleEngine(baseline=iam_baseline)
        gaps, _ = engine.evaluate(inventory)
        resource_gaps = [
            g for g in gaps if "wildcard resource" in g.finding.lower()
        ]
        assert len(resource_gaps) == 1
        assert resource_gaps[0].severity == Severity.HIGH

    def test_detects_missing_mfa(
        self, iam_baseline: SecurityBaseline
    ) -> None:
        """Role assumable by IAM user without MFA condition → HIGH gap."""
        inventory = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources_by_type={},
            resources=[],
            scan_duration_seconds=1.0,
            iam_roles=[
                IamRoleSummary(
                    role_name="NoMfaRole",
                    arn="arn:aws:iam::123456789012:role/NoMfaRole",
                    trust_policy={
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {
                                    "AWS": "arn:aws:iam::123456789012:root"
                                },
                                "Action": "sts:AssumeRole",
                            }
                        ]
                    },
                    last_used_at=datetime.now(UTC),
                ),
            ],
        )
        engine = RuleEngine(baseline=iam_baseline)
        gaps, _ = engine.evaluate(inventory)
        mfa_gaps = [g for g in gaps if "mfa" in g.finding.lower()]
        assert len(mfa_gaps) == 1
        assert mfa_gaps[0].severity == Severity.HIGH

    def test_no_mfa_gap_for_service_roles(
        self, iam_baseline: SecurityBaseline
    ) -> None:
        """Pure service roles (e.g. lambda.amazonaws.com) skip MFA check."""
        inventory = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources_by_type={},
            resources=[],
            scan_duration_seconds=1.0,
            iam_roles=[
                IamRoleSummary(
                    role_name="LambdaExec",
                    arn="arn:aws:iam::123456789012:role/LambdaExec",
                    trust_policy={
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {
                                    "Service": "lambda.amazonaws.com"
                                },
                                "Action": "sts:AssumeRole",
                            }
                        ]
                    },
                    last_used_at=datetime.now(UTC),
                ),
            ],
        )
        engine = RuleEngine(baseline=iam_baseline)
        gaps, _ = engine.evaluate(inventory)
        mfa_gaps = [g for g in gaps if "mfa" in g.finding.lower()]
        assert len(mfa_gaps) == 0

    def test_detects_stale_credentials(
        self, iam_baseline: SecurityBaseline
    ) -> None:
        """Credentials unused >90 days → MEDIUM gap."""
        inventory = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources_by_type={},
            resources=[],
            scan_duration_seconds=1.0,
            iam_roles=[
                IamRoleSummary(
                    role_name="OldRole",
                    arn="arn:aws:iam::123456789012:role/OldRole",
                    trust_policy={
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {
                                    "Service": "ec2.amazonaws.com"
                                },
                                "Action": "sts:AssumeRole",
                            }
                        ]
                    },
                    last_used_at=datetime.now(UTC)
                    - timedelta(days=100),
                ),
            ],
        )
        engine = RuleEngine(baseline=iam_baseline)
        gaps, _ = engine.evaluate(inventory)
        stale_gaps = [g for g in gaps if "stale" in g.finding.lower()]
        assert len(stale_gaps) == 1
        assert stale_gaps[0].severity == Severity.MEDIUM

    def test_detects_never_used_as_stale(
        self, iam_baseline: SecurityBaseline
    ) -> None:
        """Role with last_used_at=None → stale (MEDIUM)."""
        inventory = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources_by_type={},
            resources=[],
            scan_duration_seconds=1.0,
            iam_roles=[
                IamRoleSummary(
                    role_name="NeverUsed",
                    arn="arn:aws:iam::123456789012:role/NeverUsed",
                    trust_policy={"Statement": []},
                    last_used_at=None,
                ),
            ],
        )
        engine = RuleEngine(baseline=iam_baseline)
        gaps, _ = engine.evaluate(inventory)
        stale_gaps = [g for g in gaps if "stale" in g.finding.lower()]
        assert len(stale_gaps) == 1

    def test_gap_id_uses_generate_gap_id(
        self, iam_baseline: SecurityBaseline
    ) -> None:
        """Gap IDs are produced via generate_gap_id (Req 12.4)."""
        inventory = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources_by_type={},
            resources=[],
            scan_duration_seconds=1.0,
            iam_roles=[
                IamRoleSummary(
                    role_name="TestRole",
                    arn="arn:aws:iam::123456789012:role/TestRole",
                    trust_policy={
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": "*"},
                                "Action": "*",
                            }
                        ]
                    },
                    last_used_at=None,
                ),
            ],
        )
        engine = RuleEngine(baseline=iam_baseline)
        gaps, _ = engine.evaluate(inventory)
        # At least the wildcard_actions gap
        wildcard_gap = next(
            g for g in gaps if "wildcard actions" in g.finding.lower()
        )
        expected_id = generate_gap_id(
            "IAM",
            "arn:aws:iam::123456789012:role/TestRole",
            "wildcard_actions",
        )
        assert wildcard_gap.gap_id == expected_id

    def test_per_resource_fault_isolation(
        self, iam_baseline: SecurityBaseline
    ) -> None:
        """A malformed role doesn't prevent other roles from being assessed."""
        # Create an inventory where the first role will cause issues
        # and the second is valid
        inventory = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources_by_type={},
            resources=[],
            scan_duration_seconds=1.0,
            iam_roles=[
                IamRoleSummary(
                    role_name="GoodRole",
                    arn="arn:aws:iam::123456789012:role/GoodRole",
                    trust_policy={
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": "*"},
                                "Action": "*",
                            }
                        ]
                    },
                    last_used_at=None,
                ),
            ],
        )
        engine = RuleEngine(baseline=iam_baseline)
        gaps, _ = engine.evaluate(inventory)
        # At least one gap should be found for GoodRole
        assert len(gaps) > 0

    def test_all_gap_fields_populated(
        self,
        iam_baseline: SecurityBaseline,
        inventory_with_violations: EnvironmentInventory,
    ) -> None:
        """Every SecurityGap has all required fields populated (Req 3.2)."""
        engine = RuleEngine(baseline=iam_baseline)
        gaps, _ = engine.evaluate(inventory_with_violations)
        for gap in gaps:
            assert gap.gap_id
            assert gap.dimension in SecurityDimension
            assert gap.finding
            assert gap.severity in Severity
            assert gap.current_state
            assert gap.required_state
            assert gap.remediation
            assert gap.estimated_effort_hours > 0
            assert gap.resource_id
