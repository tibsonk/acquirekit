"""Renderer for ``ConflictReport`` artifacts (JSON + Markdown).

This module hosts :class:`ConflictReportRenderer`, the Module 3 (Conflict
Detection) counterpart to Module 1's ``InventoryRenderer``. It persists a
:class:`~acquirekit.outputs.schemas.conflict_schema.ConflictReport` to disk in the two
formats required by the design (task 13.2 of the conflict-detection spec):

* JSON — a strict ``ConflictReport.model_dump_json(indent=2)`` dump that
  round-trips losslessly back into the schema (Requirement 12.1, 12.2).
* Markdown — a Jinja2-rendered human-readable report driven by
  ``acquirekit/outputs/templates/conflict_template.md`` (task 13.1, Requirement 8).

Both writers raise the Module 3
:class:`~acquirekit.agent.tools.conflicts.OutputWriteError` on ``OSError`` so callers
get a descriptive failure that includes the target path and the OS-level error
message (Requirement 8.1, 8.2). Unlike Module 1's ``OutputWriteError``, the
Module 3 variant carries no recovered model: the ``ConflictReport`` is a pure
in-memory product already held by the caller, so there is nothing to attach.

The renderer deliberately mirrors ``InventoryRenderer`` for consistency:
``autoescape=False`` (the artifact is Markdown, not HTML) and
``undefined=jinja2.StrictUndefined`` (a template typo or schema rename fails
loudly at render time rather than silently emitting blanks).
"""

from __future__ import annotations

from pathlib import Path

import jinja2

# Reuse Module 3's own write-failure type so the renderer, the CLI, and the
# detector all agree on a single exception type. Imported from conflicts.py per
# the spec (task 3.1 defines it there); conflicts.py does NOT import this module
# at top level, so there is no import cycle.
from acquirekit.agent.tools.conflicts import OutputWriteError
from acquirekit.outputs.schemas.conflict_schema import ConflictReport


class ConflictReportRenderer:
    """Serialize :class:`ConflictReport` instances to JSON / Markdown.

    The renderer is stateless apart from the Jinja2 template directory, which
    is resolved once at construction time so tests can inject a custom
    directory without monkeypatching the file system.

    Args:
        template_dir: Directory containing the Jinja2 templates. Defaults to
            ``acquirekit/outputs/templates/`` (resolved relative to this file). Used
            by :meth:`write_markdown`; ignored by :meth:`write_json`.
    """

    def __init__(self, template_dir: Path | None = None) -> None:
        if template_dir is None:
            template_dir = Path(__file__).parent / "templates"
        self._template_dir = template_dir

    def write_json(self, report: ConflictReport, path: Path) -> Path:
        """Serialize ``report`` to JSON and write it to ``path``.

        The output is produced via ``report.model_dump_json(indent=2)`` so that
        :meth:`ConflictReport.model_validate_json` round-trips the resulting
        file back to an equal model instance (Requirement 12.1, 12.2).

        ``path.parent`` is created with ``parents=True, exist_ok=True`` before
        writing, so callers can pass a path under a previously unseen output
        directory without creating it first.

        Args:
            report: Populated conflict report to persist.
            path: Destination file path for the JSON artifact.

        Returns:
            The same ``path`` that was written, for caller convenience.

        Raises:
            OutputWriteError: If creating ``path.parent`` or writing the file
                raises ``OSError``. The message includes the path and the
                OS-level error (Requirement 8.1).
        """
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        except OSError as exc:
            raise OutputWriteError(
                f"Failed to write conflict report JSON to {path}: {exc}"
            ) from exc
        return path

    def write_markdown(self, report: ConflictReport, path: Path) -> Path:
        """Render the conflict report Markdown and write it to ``path``.

        Constructs a fresh
        ``jinja2.Environment(loader=FileSystemLoader(self._template_dir),
        autoescape=False, undefined=jinja2.StrictUndefined)``, loads
        ``conflict_template.md`` (task 13.1), and renders it against
        ``report.model_dump(mode="json")`` (Requirement 8.2). Grouping by
        conflict type and CRITICAL→INFO ordering within each group are
        performed inside the template, matching the ``InventoryRenderer``
        contract.

        ``mode="json"`` (rather than the default python mode) is deliberate
        and load-bearing: ``ConflictType`` and ``Severity`` inherit from
        ``str``, but on Python 3.11+ ``str(SomeEnum.MEMBER)`` for a custom
        ``(str, Enum)`` returns ``"SomeEnum.MEMBER"``, so a python-mode dump
        leaks ``"Severity.CRITICAL"`` into any ``{{ conflict.severity }}``
        interpolation. JSON mode serializes both enums to their bare string
        values ("CRITICAL", "CIDR_OVERLAP", ...) — exactly the contract the
        template documents — and renders ``analysis_timestamp`` as an ISO 8601
        string. Enum equality/hashing means the template's ``selectattr`` and
        dict-key comparisons work identically either way; only the literal
        interpolations depend on this.

        ``path.parent`` is created with ``parents=True, exist_ok=True`` before
        writing. Any ``OSError`` from directory creation or the write is wrapped
        in :class:`OutputWriteError` (Requirement 8.1, 8.2).

        Args:
            report: Populated conflict report to render.
            path: Destination file path for the Markdown artifact.

        Returns:
            The same ``path`` that was written, for caller convenience.

        Raises:
            OutputWriteError: If creating ``path.parent`` or writing the file
                raises ``OSError``.
        """
        # Bandit B701 is a false positive here: output is Markdown, not HTML; escaping would corrupt it. HTML output must use autoescape=True
        env = jinja2.Environment(  # nosec B701
            loader=jinja2.FileSystemLoader(str(self._template_dir)),
            autoescape=False,
            undefined=jinja2.StrictUndefined,
        )
        template = env.get_template("conflict_template.md")

        rendered = template.render(**report.model_dump(mode="json"))

        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            raise OutputWriteError(
                f"Failed to write conflict report Markdown to {path}: {exc}"
            ) from exc
        return path


__all__ = ["ConflictReportRenderer"]
