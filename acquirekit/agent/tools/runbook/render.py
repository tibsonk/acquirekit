"""Markdown and the print-only script for the mapping and the runbook."""

from __future__ import annotations

from pathlib import Path

import jinja2

from acquirekit.outputs.schemas.account_mapping_schema import AccountMapping
from acquirekit.outputs.schemas.runbook_schema import Runbook

TEMPLATE_DIR = Path(__file__).resolve().parents[3] / "outputs" / "templates"
_DELIMITER = "ACQUIREKIT_PRINT_ONLY_EOF"


def _env() -> jinja2.Environment:
    # Bandit B701: the output is Markdown, not HTML. Escaping would corrupt the commands.
    return jinja2.Environment(  # nosec B701
        loader=jinja2.FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=False,
        undefined=jinja2.StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )


def render_mapping_markdown(mapping: AccountMapping) -> str:
    return _env().get_template("account_mapping_template.md").render(m=mapping)


def render_runbook_markdown(runbook: Runbook) -> str:
    return _env().get_template("runbook_template.md").render(rb=runbook)


def render_script(runbook: Runbook) -> str:
    """A bash file that only prints the runbook commands. It never runs any of them.

    Every command sits inside a quoted here-document, so the shell copies it as text:
    nothing is expanded or executed. Redirect the output to a file to read or copy it.
    """
    lines = [
        "#!/usr/bin/env bash",
        "# AcquireKit runbook, print only. This file PRINTS the commands. It runs none of them.",
        f"# Account {runbook.acquired_account_id}, target OU {runbook.target_ou_path}.",
        "# Copy each step into a shell that has credentials for the account named in its header.",
        "set -u",
        "",
    ]
    for var in runbook.variables:
        lines.append(f"# Set before you start: {var.name}: {var.description}")
    for phase in runbook.phases:
        lines += [
            "",
            f"cat <<'{_DELIMITER}'",
            f"=== {phase.phase_id}: {phase.name} ===",
            _DELIMITER,
        ]
        for s in phase.steps:
            who = f"{s.run_as.role.value} in {s.run_as.account_label}"
            if s.run_as.account_id:
                who += f" ({s.run_as.account_id})"
            body = [
                "",
                f"--- {s.step_id} {s.title}" + (" [HARD TO UNDO]" if s.hard_to_undo else ""),
                f"# Run as: {who}" + (f", Region {s.region}" if s.region else ""),
                f"# Why: {s.why}",
            ]
            if s.console_path:
                body.append(f"# Console: {s.console_path}")
            if s.recover:
                body.append("# New shell or account? First set the variables again:")
                body += list(s.recover)
                body.append("# Then:")
            body += list(s.commands)
            body.append("# Check:")
            body += s.check.commands
            body.append(f"# Expect: {s.check.expect}")
            body.append(f"# Rollback: {s.rollback.note}")
            body += [f"#   {c}" for c in s.rollback.commands]
            body = [b for b in body if _DELIMITER not in b]
            lines += [f"cat <<'{_DELIMITER}'", *body, _DELIMITER]
    return "\n".join(lines) + "\n"
