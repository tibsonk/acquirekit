"""Module 3: Conflict Detection.

Compares an acquired-account inventory with a parent inventory and reports CIDR overlaps,
naming collisions, IAM contradictions, security group problems and quota pressure as a
``ConflictReport``. Offline: it never calls AWS.

Layout:

* ``common.py``: errors, the analyzer protocol, id and CIDR helpers.
* ``analyzers/``: one file per analyzer (``cidr``, ``naming``, ``iam``, ``security_groups``, ``quotas``).
* ``baseline.py``: ``BaselineLoader``.
* ``detector.py``: ``ConflictDetector`` runs the analyzers and ranks the result.
* ``cli.py``, ``handler.py``: ``python -m acquirekit.agent.tools.conflicts`` and the Lambda entry point.
"""

from acquirekit.agent.tools.conflicts.analyzers import (
    CIDRAnalyzer,
    IAMAnalyzer,
    NamingAnalyzer,
    QuotaAnalyzer,
    SecurityGroupAnalyzer,
)
from acquirekit.agent.tools.conflicts.baseline import BaselineLoader
from acquirekit.agent.tools.conflicts.cli import main
from acquirekit.agent.tools.conflicts.common import (
    BaselineLoadError,
    ConflictAnalyzer,
    OutputWriteError,
)
from acquirekit.agent.tools.conflicts.detector import ConflictDetector
from acquirekit.agent.tools.conflicts.handler import lambda_handler

__all__ = [
    "BaselineLoadError",
    "BaselineLoader",
    "CIDRAnalyzer",
    "ConflictAnalyzer",
    "ConflictDetector",
    "IAMAnalyzer",
    "NamingAnalyzer",
    "OutputWriteError",
    "QuotaAnalyzer",
    "SecurityGroupAnalyzer",
    "lambda_handler",
    "main",
]
