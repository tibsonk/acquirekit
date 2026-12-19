"""Shared state for the rule mixins."""

from __future__ import annotations

import logging

from acquirekit.agent.tools.security.baseline import SecurityBaseline

# ---------------------------------------------------------------------------
# RuleEngine — deterministic offline evaluation (Requirements 2.2, 3.1–3.5)
# ---------------------------------------------------------------------------


class _RuleBase:
    """State the dimension mixins read: the baseline and the logger."""

    _baseline: SecurityBaseline
    _logger: logging.Logger
