"""Landing-zone readiness: can this account join the parent AWS Organization or Control Tower?

Reads the parent organization (OUs, SCPs, RCPs, declarative policies, trusted access,
delegated administrators, Control Tower controls and baselines) and the acquired account
(organization membership, root user, Config, CloudTrail, GuardDuty, Security Hub), then
reports findings with a severity and a resolution, plus a suggested target OU.

Read-only. It never moves, invites or enrols an account.

Layout:

* ``collector.py``: ``collect_organization`` and ``collect_account_state`` (the only AWS calls).
* ``analyzer.py``: ``analyze``, a pure function over the schemas in
  ``acquirekit/outputs/schemas/landing_zone_schema.py``.
* ``cli.py``, ``handler.py``: ``acquirekit landing-zone`` and the Lambda entry point.
"""

from acquirekit.agent.tools.landing_zone.analyzer import analyze
from acquirekit.agent.tools.landing_zone.collector import (
    collect_account_state,
    collect_organization,
)
from acquirekit.agent.tools.landing_zone.handler import lambda_handler

__all__ = ["analyze", "collect_account_state", "collect_organization", "lambda_handler"]
