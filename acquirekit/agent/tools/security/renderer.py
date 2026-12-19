"""ScorecardRenderer: JSON and Markdown output."""

from __future__ import annotations

import json
from pathlib import Path

import jinja2

from acquirekit.agent.tools.security.baseline import OutputWriteError
from acquirekit.outputs.schemas.scorecard_schema import SecurityScorecard

# ---------------------------------------------------------------------------
# ScorecardRenderer — JSON + Jinja2 Markdown output (Requirements 7.1–7.5)
# ---------------------------------------------------------------------------


class ScorecardRenderer:
    """Renders a :class:`SecurityScorecard` to JSON and Markdown outputs.

    The renderer is stateless apart from the Jinja2 template directory,
    resolved once at construction time so tests can inject a custom path
    without monkeypatching the file system.

    JSON output uses ``model_dump(mode="json")`` with ``json.dump(indent=2)``
    for human-readable output. Pydantic v2's ``mode="json"`` ensures enum
    values serialize as bare strings (e.g., ``"HIGH"`` not
    ``"Severity.HIGH"``) and datetime fields as ISO 8601 UTC strings
    (Requirement 6.8, 7.1).

    Markdown output loads ``scorecard_template.md`` from the template
    directory via Jinja2 and renders it with ``model_dump(mode="json")``
    data so template interpolations get bare-string enums and ISO timestamps
    (Requirement 7.4).

    Both writers raise :class:`OutputWriteError` on ``OSError`` so the
    ``SecurityAssessor`` can translate to exit code 3 (Requirement 7.5).

    Args:
        template_dir: Directory containing Jinja2 templates. Defaults to
            ``acquirekit/outputs/templates/`` resolved relative to this file's
            parent hierarchy.
    """

    def __init__(self, template_dir: Path | None = None) -> None:
        """Initialize the renderer with an optional custom template directory.

        Args:
            template_dir: Path to the directory containing
                ``scorecard_template.md``. Defaults to
                ``acquirekit/outputs/templates/`` (three levels up from this file:
                ``tools/ → agent/ → acquirekit/ → outputs/templates/``).
        """
        if template_dir is None:
            # Resolve: acquirekit/agent/tools/security/renderer.py → acquirekit/outputs/templates/
            template_dir = Path(__file__).resolve().parents[3] / "outputs" / "templates"
        self._template_dir = template_dir

    def write_json(self, scorecard: SecurityScorecard, output_dir: Path) -> Path:
        """Serialize ``scorecard`` to JSON and write to ``output_dir/scorecard.json``.

        Uses ``scorecard.model_dump(mode="json")`` for serialization, which
        ensures:
        - Enum values render as bare strings (``"CRITICAL"``, ``"IAM"``)
        - Datetime fields render as ISO 8601 UTC strings
        - All Pydantic field types are JSON-safe

        The output is formatted with ``json.dump(indent=2)`` for
        human-readability (Requirement 7.1).

        ``output_dir`` is created with ``parents=True, exist_ok=True`` before
        writing, so callers can pass a previously unseen directory.

        Args:
            scorecard: The validated ``SecurityScorecard`` to persist.
            output_dir: Directory where ``scorecard.json`` will be written.

        Returns:
            The ``Path`` to the written JSON file.

        Raises:
            OutputWriteError: If directory creation or file writing raises
                ``OSError``. The message includes the target path and
                OS-level error (Requirement 7.5).
        """
        output_path = output_dir / "scorecard.json"
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
            data = scorecard.model_dump(mode="json")
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except OSError as exc:
            raise OutputWriteError(
                f"Failed to write scorecard JSON to {output_path}: {exc}"
            ) from exc
        return output_path

    def write_markdown(self, scorecard: SecurityScorecard, output_dir: Path) -> Path:
        """Render scorecard Markdown via Jinja2 and write to ``output_dir/scorecard.md``.

        Loads ``scorecard_template.md`` from ``self._template_dir`` using a
        Jinja2 ``Environment`` with ``FileSystemLoader``. The template
        receives ``scorecard.model_dump(mode="json")`` as its data context,
        so all template interpolations get bare-string enum values and
        ISO 8601 timestamps (Requirement 7.4).

        ``autoescape=False`` because the output is Markdown, not HTML.
        ``undefined=jinja2.StrictUndefined`` ensures template typos or
        schema renames fail loudly at render time.

        ``output_dir`` is created with ``parents=True, exist_ok=True``
        before writing.

        Args:
            scorecard: The validated ``SecurityScorecard`` to render.
            output_dir: Directory where ``scorecard.md`` will be written.

        Returns:
            The ``Path`` to the written Markdown file.

        Raises:
            OutputWriteError: If directory creation, template rendering, or
                file writing raises ``OSError``. The message includes the
                target path and OS-level error (Requirement 7.5).
        """
        output_path = output_dir / "scorecard.md"
        try:
            output_dir.mkdir(parents=True, exist_ok=True)

            # Bandit B701 is a false positive here: output is Markdown, not HTML; escaping would corrupt it. HTML output must use autoescape=True
            env = jinja2.Environment(  # nosec B701
                loader=jinja2.FileSystemLoader(str(self._template_dir)),
                autoescape=False,
                undefined=jinja2.StrictUndefined,
            )
            template = env.get_template("scorecard_template.md")

            rendered = template.render(**scorecard.model_dump(mode="json"))

            with open(output_path, "w", encoding="utf-8") as f:
                f.write(rendered)
        except OSError as exc:
            raise OutputWriteError(
                f"Failed to write scorecard Markdown to {output_path}: {exc}"
            ) from exc
        return output_path
