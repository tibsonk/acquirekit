"""BaselineLoader: reads the parent baseline."""

from __future__ import annotations

import logging
from pathlib import Path

from acquirekit.agent.tools.conflicts.common import BaselineLoadError
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# BaselineLoader (Requirement 1.6, 1.7, 1.3)
# ---------------------------------------------------------------------------


class BaselineLoader:
    """Load and validate a parent ``EnvironmentInventory`` from a JSON file.

    Per ``design.md`` §"Component 8", the ``BaselineLoader`` reads a parent
    baseline JSON file (from ``acquirekit/baselines/`` or any explicit path) and
    validates it as an :class:`EnvironmentInventory` before the
    ``ConflictDetector`` consumes it (Requirement 1.6).

    Two distinct failure conditions are surfaced differently, by design:

    * **Missing or unreadable file** — the path does not exist, points at a
      directory, or cannot be read because of OS-level permissions. This raises
      :class:`BaselineLoadError` with a descriptive message that includes both
      the offending path and the OS-level error message (Requirement 1.7).
    * **Malformed-but-readable content** — the file is readable but its bytes
      are not valid JSON, or the JSON does not satisfy the
      :class:`EnvironmentInventory` schema. This lets the underlying
      ``pydantic.ValidationError`` propagate unwrapped so the caller sees the
      offending field path (Requirement 1.3). ``model_validate_json`` raises a
      ``ValidationError`` for both invalid JSON syntax and schema violations,
      so a single code path covers both.

    The loader is pure with respect to AWS — it touches only the local
    filesystem and never calls any AWS API (Requirement 9.4).
    """

    def load(self, path: str | Path) -> EnvironmentInventory:
        """Read a parent baseline JSON file and validate it as an inventory.

        Args:
            path: Filesystem path to the parent baseline JSON file. Accepts a
                ``str`` or :class:`pathlib.Path`.

        Returns:
            The validated parent :class:`EnvironmentInventory`.

        Raises:
            BaselineLoadError: If the file does not exist, is a directory, or
                is otherwise unreadable at the OS level. The message includes
                the path and the OS-level error message (Requirement 1.7).
            pydantic.ValidationError: If the file is readable but its contents
                are not valid JSON or do not conform to the
                ``EnvironmentInventory`` schema. Propagated unwrapped so the
                field path is preserved (Requirement 1.3).
        """
        baseline_path = Path(path)

        # Read the raw bytes first so that filesystem failures (missing file,
        # directory, permission denied) are cleanly separated from content
        # validation failures. Only OSError-family exceptions become a
        # BaselineLoadError (Req 1.7); a successful read hands off to pydantic.
        try:
            raw = baseline_path.read_bytes()
        except OSError as exc:
            message = (
                f"Unable to read parent baseline file {str(baseline_path)!r}: {exc.strerror or exc}"
            )
            logger.error("BaselineLoader %s", message)
            raise BaselineLoadError(message) from exc

        # Readable content: validate as EnvironmentInventory. Invalid JSON
        # syntax and schema violations both raise pydantic.ValidationError with
        # a field path, which we deliberately let propagate unwrapped (Req 1.3).
        return EnvironmentInventory.model_validate_json(raw)
