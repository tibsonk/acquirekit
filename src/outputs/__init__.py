"""Output layer: Pydantic schemas, Jinja2 templates, and the renderers.

Renderers are intentionally **not** re-exported at package import time. Each
lives in its own submodule and is imported directly by callers::

    from src.outputs.renderer import InventoryRenderer
    from src.outputs.conflict_renderer import ConflictReportRenderer

This keeps the package ``__init__`` free of heavy/cyclic imports:
``conflict_renderer`` imports ``OutputWriteError`` from
``src.agent.tools.conflicts``, which in turn imports the schemas under this
package — re-exporting the renderer here would form an import cycle.
"""
