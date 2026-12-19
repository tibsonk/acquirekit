"""Smoke tests for ClaudeAnalyzer class (Task 8.1 verification)."""

import json
from datetime import UTC
from unittest.mock import MagicMock, patch

import pytest

from src.agent.tools.security import ClaudeAnalyzer
from src.outputs.schemas.inventory_schema import (
    EnvironmentInventory,
    IamRoleSummary,
    Severity,
)
from src.outputs.schemas.scorecard_schema import SecurityDimension


@pytest.fixture
def analyzer() -> ClaudeAnalyzer:
    """Create a ClaudeAnalyzer without SessionManager."""
    return ClaudeAnalyzer()


@pytest.fixture
def analyzer_with_session() -> ClaudeAnalyzer:
    """Create a ClaudeAnalyzer with a mocked SessionManager."""
    mock_session = MagicMock()
    return ClaudeAnalyzer(session_manager=mock_session)


class TestClaudeAnalyzerInit:
    """Test __init__ with optional SessionManager injection."""

    def test_init_no_session(self) -> None:
        ca = ClaudeAnalyzer()
        assert ca._session_manager is None

    def test_init_with_session(self) -> None:
        mock_session = MagicMock()
        ca = ClaudeAnalyzer(session_manager=mock_session)
        assert ca._session_manager is mock_session

    def test_model_id(self) -> None:
        assert ClaudeAnalyzer.MODEL_ID == "anthropic.claude-sonnet-4-20250514"

    def test_timeout_seconds(self) -> None:
        assert ClaudeAnalyzer.TIMEOUT_SECONDS == 60


class TestParseResponse:
    """Test _parse_response method."""

    def test_valid_json_array(self, analyzer: ClaudeAnalyzer) -> None:
        response = json.dumps(
            [
                {
                    "dimension": "IAM",
                    "finding": "Role X can assume Role Y with admin access",
                    "severity": "HIGH",
                    "current_state": "Role chaining enables privilege escalation",
                    "required_state": "No transitive admin access",
                    "remediation": "Review trust policies (advisory only)",
                    "estimated_effort_hours": 4.0,
                    "resource_id": "arn:aws:iam::123456789012:role/X",
                    "check_type": "privilege_escalation_chain",
                }
            ]
        )
        gaps = analyzer._parse_response(response)
        assert len(gaps) == 1
        assert gaps[0].dimension == SecurityDimension.IAM
        assert gaps[0].severity == Severity.HIGH
        assert gaps[0].estimated_effort_hours == 4.0
        assert gaps[0].resource_id == "arn:aws:iam::123456789012:role/X"

    def test_invalid_json(self, analyzer: ClaudeAnalyzer) -> None:
        gaps = analyzer._parse_response("not json at all")
        assert gaps == []

    def test_empty_array(self, analyzer: ClaudeAnalyzer) -> None:
        gaps = analyzer._parse_response("[]")
        assert gaps == []

    def test_markdown_fenced_json(self, analyzer: ClaudeAnalyzer) -> None:
        inner = json.dumps(
            [
                {
                    "dimension": "Network",
                    "finding": "Cross-service risk found",
                    "severity": "MEDIUM",
                    "current_state": "state",
                    "required_state": "expected",
                    "remediation": "fix it",
                    "estimated_effort_hours": 2.0,
                    "resource_id": "sg-123",
                    "check_type": "cross_service",
                }
            ]
        )
        fenced = f"```json\n{inner}\n```"
        gaps = analyzer._parse_response(fenced)
        assert len(gaps) == 1
        assert gaps[0].dimension == SecurityDimension.NETWORK

    def test_skips_invalid_dimension(self, analyzer: ClaudeAnalyzer) -> None:
        response = json.dumps(
            [
                {
                    "dimension": "INVALID",
                    "finding": "Should be skipped",
                    "severity": "HIGH",
                    "resource_id": "x",
                    "check_type": "y",
                },
                {
                    "dimension": "Encryption",
                    "finding": "Valid finding",
                    "severity": "LOW",
                    "current_state": "unencrypted",
                    "required_state": "encrypted",
                    "remediation": "enable encryption",
                    "estimated_effort_hours": 1.0,
                    "resource_id": "vol-abc",
                    "check_type": "enc_check",
                },
            ]
        )
        gaps = analyzer._parse_response(response)
        assert len(gaps) == 1
        assert gaps[0].dimension == SecurityDimension.ENCRYPTION

    def test_skips_invalid_severity(self, analyzer: ClaudeAnalyzer) -> None:
        response = json.dumps(
            [
                {
                    "dimension": "IAM",
                    "finding": "Bad severity",
                    "severity": "EXTREME",
                    "resource_id": "x",
                    "check_type": "y",
                }
            ]
        )
        gaps = analyzer._parse_response(response)
        assert gaps == []

    def test_gap_id_is_deterministic(self, analyzer: ClaudeAnalyzer) -> None:
        response = json.dumps(
            [
                {
                    "dimension": "IAM",
                    "finding": "test",
                    "severity": "HIGH",
                    "resource_id": "role/X",
                    "check_type": "chain",
                    "current_state": "a",
                    "required_state": "b",
                    "remediation": "c",
                    "estimated_effort_hours": 1.0,
                }
            ]
        )
        gaps1 = analyzer._parse_response(response)
        gaps2 = analyzer._parse_response(response)
        assert gaps1[0].gap_id == gaps2[0].gap_id


class TestExtractRelevantSubset:
    """Test _extract_relevant_subset method."""

    def test_empty_inventory(self, analyzer: ClaudeAnalyzer) -> None:
        from datetime import datetime

        inv = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources=[],
            iam_roles=[],
            scan_duration_seconds=1.0,
        )
        result = analyzer._extract_relevant_subset(inv)
        assert result["complex_roles"] == []
        assert result["cross_account_refs"] == []
        assert result["security_relevant_resources"] == []

    def test_complex_role_extracted(self, analyzer: ClaudeAnalyzer) -> None:
        from datetime import datetime

        role = IamRoleSummary(
            role_name="ComplexRole",
            arn="arn:aws:iam::123456789012:role/ComplexRole",
            trust_policy={
                "Statement": [
                    {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999999999999:root"}},
                    {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}},
                ]
            },
            attached_managed_policies=["arn:aws:iam::aws:policy/AdministratorAccess"],
        )
        inv = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources=[],
            iam_roles=[role],
            scan_duration_seconds=1.0,
        )
        result = analyzer._extract_relevant_subset(inv)
        assert len(result["complex_roles"]) == 1
        assert result["complex_roles"][0]["role_name"] == "ComplexRole"

    def test_simple_role_not_extracted(self, analyzer: ClaudeAnalyzer) -> None:
        from datetime import datetime

        role = IamRoleSummary(
            role_name="SimpleRole",
            arn="arn:aws:iam::123456789012:role/SimpleRole",
            trust_policy={
                "Statement": [
                    {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}},
                ]
            },
        )
        inv = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources=[],
            iam_roles=[role],
            scan_duration_seconds=1.0,
        )
        result = analyzer._extract_relevant_subset(inv)
        assert len(result["complex_roles"]) == 0


class TestBuildPrompt:
    """Test _build_prompt method."""

    def test_system_prompt_enforces_read_only(self, analyzer: ClaudeAnalyzer) -> None:
        from datetime import datetime

        from src.agent.tools.security import SecurityBaseline

        inv = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources=[],
            iam_roles=[],
            scan_duration_seconds=1.0,
        )
        baseline = SecurityBaseline(schema_version="1.0", dimensions={})
        system_prompt, _ = analyzer._build_prompt(inv, baseline)
        assert "READ-ONLY" in system_prompt
        assert "NEVER" in system_prompt
        assert "advisory" in system_prompt.lower()


class TestGracefulDegradation:
    """Test graceful degradation on Bedrock failure."""

    def test_bedrock_failure_returns_warning(self, analyzer: ClaudeAnalyzer) -> None:
        from datetime import datetime

        from src.agent.tools.security import SecurityBaseline

        inv = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources=[],
            iam_roles=[],
            scan_duration_seconds=1.0,
        )
        baseline = SecurityBaseline(schema_version="1.0", dimensions={})

        # Without real Bedrock credentials, this should gracefully degrade
        with patch.object(analyzer, "_get_bedrock_client") as mock_client:
            mock_client.side_effect = Exception("Bedrock unavailable")
            gaps, warnings = analyzer.analyze(inv, baseline)

        assert gaps == []
        assert len(warnings) == 1
        assert "Bedrock" in warnings[0].message or "failed" in warnings[0].message

    def test_bedrock_timeout_returns_warning(self, analyzer_with_session: ClaudeAnalyzer) -> None:
        from datetime import datetime

        from botocore.exceptions import ReadTimeoutError

        from src.agent.tools.security import SecurityBaseline

        inv = EnvironmentInventory(
            account_id="123456789012",
            scan_timestamp=datetime.now(UTC),
            total_resources=0,
            resources=[],
            iam_roles=[],
            scan_duration_seconds=1.0,
        )
        baseline = SecurityBaseline(schema_version="1.0", dimensions={})

        mock_client = MagicMock()
        mock_client.invoke_model.side_effect = ReadTimeoutError(
            endpoint_url="https://bedrock.us-east-1.amazonaws.com"
        )

        with patch.object(analyzer_with_session, "_get_bedrock_client", return_value=mock_client):
            gaps, warnings = analyzer_with_session.analyze(inv, baseline)

        assert gaps == []
        assert len(warnings) == 1
        assert "skipped" in warnings[0].message.lower() or "failed" in warnings[0].message.lower()
