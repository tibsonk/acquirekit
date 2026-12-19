"""Management-account mapping and migration runbook for one acquired account.

Reads the schemas of the other modules (inventory, organization snapshot, account state,
landing-zone report) and writes ``account_mapping.json`` and ``runbook.json`` with Markdown,
and a script that only prints the commands. No AWS calls, no model. It never runs a command.

Layout:

* ``mapping.py``: ``build_mapping``, a pure function that returns an ``AccountMapping``.
* ``builder.py``: ``build_runbook``, a pure function that returns a ``Runbook``.
* ``render.py``: Markdown and the print-only script.
* ``cli.py``, ``handler.py``: ``acquirekit runbook`` and the Lambda entry point.
"""

from acquirekit.agent.tools.runbook.builder import build_runbook
from acquirekit.agent.tools.runbook.mapping import build_mapping

__all__ = ["build_mapping", "build_runbook"]
