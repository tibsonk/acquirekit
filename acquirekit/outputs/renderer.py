"""Renderer for ``EnvironmentInventory`` artifacts (JSON + Markdown).

This module hosts :class:`InventoryRenderer`, the single component
responsible for persisting Module 1's discovery output to disk in the two
formats required by the design:

* JSON — a strict ``EnvironmentInventory.model_dump_json(indent=2)`` dump
  that round-trips losslessly back into the schema (Property 6).
* Markdown — a Jinja2-rendered human-readable report driven by
  ``acquirekit/outputs/templates/inventory_template.md`` (task 10.2).

Both writers raise :class:`~acquirekit.agent.errors.OutputWriteError` on
``OSError`` so callers can recover the in-memory inventory even when
persistence fails (Requirement 7.6, Requirement 8.10, design
"Function 3" notes).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import jinja2

from acquirekit.agent.errors import OutputWriteError
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory


class InventoryRenderer:
    """Serialize :class:`EnvironmentInventory` instances to JSON / Markdown.

    The renderer is intentionally stateless apart from the Jinja2 template
    directory, which is resolved once at construction time so callers can
    inject a custom directory in tests without monkeypatching the file
    system.

    Args:
        template_dir: Directory containing the Jinja2 templates. Defaults
            to ``acquirekit/outputs/templates/`` (resolved relative to this file).
            Used by :meth:`write_markdown`; ignored by :meth:`write_json`.
    """

    def __init__(self, template_dir: Path | None = None) -> None:
        if template_dir is None:
            template_dir = Path(__file__).parent / "templates"
        self._template_dir = template_dir

    def write_json(self, inventory: EnvironmentInventory, path: Path) -> Path:
        """Serialize ``inventory`` to JSON and write it to ``path``.

        The output is produced via
        ``inventory.model_dump_json(indent=2)`` so that
        :meth:`EnvironmentInventory.model_validate_json` round-trips
        the resulting file back to an equal model instance
        (correctness Property 6).

        ``path.parent`` is created with ``parents=True, exist_ok=True``
        before writing — callers can therefore pass a freshly chosen
        output path under a previously unseen ``output_dir`` without
        first creating the directory themselves
        (Requirements 7.1, 7.2, 11.1, 11.2).

        Any ``OSError`` raised by the directory creation or the file
        write is wrapped in :class:`OutputWriteError` with the
        ``inventory`` attached, so the caller can recover the
        in-memory result even when persistence fails (Requirement 7.6).

        Args:
            inventory: Populated environment inventory to persist.
            path: Destination file path for the JSON artifact.

        Returns:
            The same ``path`` that was written, for caller convenience
            and to document that the function always returns the input
            path on success.

        Raises:
            OutputWriteError: If creating ``path.parent`` or writing the
                file raises ``OSError``. The inventory is attached as
                ``exc.inventory``.
        """
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(inventory.model_dump_json(indent=2), encoding="utf-8")
        except OSError as exc:
            raise OutputWriteError(
                f"Failed to write inventory JSON to {path}: {exc}",
                inventory,
            ) from exc
        return path

    def write_markdown(self, inventory: EnvironmentInventory, path: Path) -> Path:
        """Render the inventory Markdown report and write it to ``path``.

        The renderer constructs a fresh
        ``jinja2.Environment(loader=FileSystemLoader(self._template_dir),
        autoescape=False, undefined=jinja2.StrictUndefined)``,
        loads ``inventory_template.md`` (authored in task 10.2),
        and renders it against ``inventory.model_dump()``
        (Requirement 8.1).

        ``StrictUndefined`` is used deliberately so that a typo in the
        template — or a schema field rename that the template was not
        updated for — fails loudly at render time rather than silently
        producing a Markdown report with blanks. The template guards
        every optional field (``cost_summary``, ``warnings``,
        ``regions_skipped``, per-role ``last_used_at`` etc.) with
        ``{% if %}`` so ``StrictUndefined`` is only triggered by genuine
        bugs, not by valid empty inputs (Requirements 8.7, 8.9).

        ``autoescape=False`` because the artifact is Markdown, not HTML
        — escaping would corrupt back-ticked identifiers and pipe-tables.

        ``path.parent`` is created with ``parents=True, exist_ok=True``
        before writing — callers can therefore pass a freshly chosen
        output path under a previously unseen ``output_dir`` without
        first creating the directory themselves
        (Requirements 7.1, 7.2, 11.1, 11.2). Any ``OSError`` raised by
        the directory creation or the file write is wrapped in
        :class:`OutputWriteError` with the ``inventory`` attached, so
        the caller can recover the in-memory result even when
        persistence fails (Requirement 7.6, Requirement 8.10).

        The template context is augmented with computed variables for the
        "Extended Resources" conditional section (Requirements 18.1, 18.2):

        * ``extended_resources`` — list of resource dicts where
          ``properties["_source"] == "extended"``.
        * ``extended_resources_by_type`` — dict mapping each extended
          resource type to a sub-dict of ``{region: count}``.

        These are derived from ``inventory.resources`` at render time so the
        template can conditionally render the extended section without
        requiring additional schema fields.

        Args:
            inventory: Populated environment inventory to render.
            path: Destination file path for the Markdown artifact.

        Returns:
            The same ``path`` that was written, for caller convenience
            and to document that the function always returns the input
            path on success.

        Raises:
            OutputWriteError: If creating ``path.parent`` or writing the
                file raises ``OSError``. The inventory is attached as
                ``exc.inventory``.
        """
        # Bandit B701 is a false positive here: output is Markdown, not HTML; escaping would corrupt it. HTML output must use autoescape=True
        env = jinja2.Environment(  # nosec B701
            loader=jinja2.FileSystemLoader(str(self._template_dir)),
            autoescape=False,
            undefined=jinja2.StrictUndefined,
        )
        template = env.get_template("inventory_template.md")

        # Build the base template context from the inventory model.
        context = inventory.model_dump()

        # Compute extended resource context for the conditional
        # "Extended Resources" section (Requirements 18.1, 18.2).
        extended_resources: list[dict[str, Any]] = [
            r
            for r in context.get("resources", [])
            if isinstance(r, dict)
            and isinstance(r.get("properties"), dict)
            and r["properties"].get("_source") == "extended"
        ]

        # Group extended resources by type → region → count.
        extended_resources_by_type: dict[str, dict[str, int]] = {}
        for entry in extended_resources:
            rtype = entry.get("resource_type", "Unknown")
            region = entry.get("region", "unknown")
            if rtype not in extended_resources_by_type:
                extended_resources_by_type[rtype] = {}
            extended_resources_by_type[rtype][region] = (
                extended_resources_by_type[rtype].get(region, 0) + 1
            )

        context["extended_resources"] = extended_resources
        context["extended_resources_by_type"] = extended_resources_by_type

        rendered = template.render(**context)

        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            raise OutputWriteError(
                f"Failed to write inventory Markdown to {path}: {exc}",
                inventory,
            ) from exc
        return path


__all__ = ["InventoryRenderer"]
