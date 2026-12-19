"""Module 2: Security Posture Assessment.

Compares an ``EnvironmentInventory`` against a ``SecurityBaseline`` and, optionally, live
Security Hub and GuardDuty findings. Produces a ``SecurityScorecard`` with gaps across eight
security dimensions. All parts degrade on failure; partial results are still valid output.

Layout:

* ``baseline.py``: baseline models and errors.
* ``gaps.py``: gap id and de-duplication helpers.
* ``rules/``: ``RuleEngine`` (deterministic, offline), one file per security dimension.
* ``claude_analyzer.py``: Bedrock reasoning (optional).
* ``live_findings.py``: Security Hub and GuardDuty findings (optional).
* ``renderer.py``, ``assessor.py``: output and orchestration.
* ``cli.py``, ``handler.py``: ``python -m acquirekit.agent.tools.security`` and the Lambda entry point.
"""

from acquirekit.agent.tools.security.assessor import SecurityAssessor
from acquirekit.agent.tools.security.baseline import (
    BaselineLoadError,
    BaselineRule,
    DimensionBaseline,
    OutputWriteError,
    SecurityBaseline,
)
from acquirekit.agent.tools.security.claude_analyzer import ClaudeAnalyzer
from acquirekit.agent.tools.security.cli import main
from acquirekit.agent.tools.security.gaps import deduplicate_gaps, generate_gap_id
from acquirekit.agent.tools.security.handler import lambda_handler
from acquirekit.agent.tools.security.live_findings import LiveFindingsCollector
from acquirekit.agent.tools.security.renderer import ScorecardRenderer
from acquirekit.agent.tools.security.rules import RuleEngine

__all__ = [
    "BaselineLoadError",
    "BaselineRule",
    "ClaudeAnalyzer",
    "DimensionBaseline",
    "LiveFindingsCollector",
    "OutputWriteError",
    "RuleEngine",
    "ScorecardRenderer",
    "SecurityAssessor",
    "SecurityBaseline",
    "deduplicate_gaps",
    "generate_gap_id",
    "lambda_handler",
    "main",
]
