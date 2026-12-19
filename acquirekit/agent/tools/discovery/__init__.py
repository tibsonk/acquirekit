"""Module 1: Discovery.

Read-only scan of an acquired AWS account. Produces an ``EnvironmentInventory``
(the contract in ``acquirekit/outputs/schemas/inventory_schema.py``) and a Markdown report.

Layout:

* ``models.py``: ``DiscoveryRequest`` and ``DiscoveryResult``.
* ``base.py``: the collector protocols and the defensive helpers every collector uses.
* ``collectors/``: one file per AWS service, plus ``registry.py`` (which collectors run).
* ``scanner.py``: ``DiscoveryScanner``.
* ``handler.py``: the AgentCore Gateway Lambda entry point.
* ``cli.py``: ``python -m acquirekit.agent.tools.discovery``.

The names below are the public API and are re-exported here.
"""

from acquirekit.agent.tools.discovery.base import GlobalCollector, RegionalCollector
from acquirekit.agent.tools.discovery.cli import cli_main
from acquirekit.agent.tools.discovery.collectors import *  # noqa: F403
from acquirekit.agent.tools.discovery.collectors import __all__ as _collectors_all
from acquirekit.agent.tools.discovery.handler import lambda_handler
from acquirekit.agent.tools.discovery.models import (
    ACCOUNT_ID_PATTERN,
    ROLE_ARN_PATTERN,
    DiscoveryRequest,
    DiscoveryResult,
)
from acquirekit.agent.tools.discovery.scanner import DiscoveryScanner

__all__ = [
    "ACCOUNT_ID_PATTERN",
    "ROLE_ARN_PATTERN",
    "DiscoveryRequest",
    "DiscoveryResult",
    "DiscoveryScanner",
    "GlobalCollector",
    "RegionalCollector",
    "cli_main",
    "lambda_handler",
    *_collectors_all,
]
