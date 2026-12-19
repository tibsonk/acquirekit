"""Module-level fatal error types for AcquireKit Module 1 (Discovery).

The Discovery scanner is defensive by construction: per-resource, per-region,
and per-service failures are captured as ``PartialDataWarning`` entries and
the scan continues. Only three error conditions are fatal, and each maps to
exactly one exception type defined here:

* :class:`STSAssumeRoleError` — the ``SessionManager`` cannot assume the
  cross-account role (Requirement 1.8).
* :class:`RegionEnumerationError` — neither ``account.list_regions`` nor
  ``ec2.describe_regions`` succeeds (Requirement 2.3).
* :class:`OutputWriteError` — the JSON or Markdown artifact cannot be written
  to the requested output directory (Requirement 7.6, Requirement 8.10).

Per Requirement 7.6 and the design's "Function 3: ``DiscoveryScanner.run``"
section, ``OutputWriteError`` is raised *after* the scan has completed in
memory and MUST carry the populated :class:`EnvironmentInventory` so callers
can recover the in-memory inventory even when persistence fails.

These exceptions are also re-exported from :mod:`acquirekit.agent` so callers can
use the convenient::

    from acquirekit.agent import (
        STSAssumeRoleError,
        RegionEnumerationError,
        OutputWriteError,
    )

import path.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    # Avoid a runtime import of the schema module: at task 2.4 time the
    # ``EnvironmentInventory`` aggregate (task 2.3) may not yet be defined,
    # and downstream code that catches these errors does not need the schema
    # to be importable. The annotation below is sufficient for static type
    # checkers (mypy, pyright) and editor tooling.
    from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory


class STSAssumeRoleError(Exception):
    """Raised when ``SessionManager`` cannot assume the cross-account role.

    The ``SessionManager`` is the single component that calls
    ``sts:AssumeRole`` (Requirement 1.2). Any ``ClientError`` from that call
    — whether ``AccessDenied``, ``InvalidParameterValue``,
    ``RegionDisabledException``, or any other code — is wrapped in this
    exception type. The :class:`DiscoveryScanner` SHALL NOT proceed with
    region enumeration or any collector when this is raised
    (Requirement 1.8).
    """


class RegionEnumerationError(Exception):
    """Raised when both region-enumeration paths fail.

    Per Requirement 2.1–2.3, region enumeration first attempts
    ``account.list_regions`` and falls back to
    ``ec2.describe_regions(AllRegions=False)``. If both APIs fail, the
    :class:`DiscoveryScanner` raises this exception and SHALL NOT invoke any
    collector. This exception is fatal because a discovery scan with no
    region list cannot produce a meaningful :class:`EnvironmentInventory`.
    """


class OutputWriteError(Exception):
    """Raised when the JSON or Markdown artifact cannot be written.

    Per Requirement 7.6 (and 8.10 for the Markdown side), this exception is
    raised by the :class:`DiscoveryScanner` only *after* the in-memory scan
    has completed. The populated :class:`EnvironmentInventory` is attached to
    the exception so callers can recover the inventory (e.g., re-attempt
    persistence to a different location, log a summary, return it to the
    AgentCore caller in lieu of file paths).

    Attributes:
        inventory: The fully populated ``EnvironmentInventory`` produced by
            the scan. Always present — this is the contract that makes the
            in-memory result recoverable when persistence fails.

    Example:
        >>> try:
        ...     scanner.run(request)
        ... except OutputWriteError as exc:
        ...     # Inventory is still recoverable even though disk write failed.
        ...     send_to_agentcore_caller(exc.inventory)
    """

    def __init__(self, message: str, inventory: EnvironmentInventory) -> None:
        super().__init__(message)
        self.inventory: EnvironmentInventory = inventory


__all__ = [
    "OutputWriteError",
    "RegionEnumerationError",
    "STSAssumeRoleError",
]
