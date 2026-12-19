"""RuleEngine: deterministic, offline evaluation across the eight security dimensions."""

from __future__ import annotations

import logging

from acquirekit.agent.tools.security.baseline import SecurityBaseline
from acquirekit.agent.tools.security.gaps import _SEVERITY_RANK
from acquirekit.agent.tools.security.rules.compliance import ComplianceRules
from acquirekit.agent.tools.security.rules.data_protection import DataProtectionRules
from acquirekit.agent.tools.security.rules.encryption import EncryptionRules
from acquirekit.agent.tools.security.rules.iam import IamRules
from acquirekit.agent.tools.security.rules.incident_response import IncidentResponseRules
from acquirekit.agent.tools.security.rules.logging_rules import LoggingRules
from acquirekit.agent.tools.security.rules.network import NetworkRules
from acquirekit.agent.tools.security.rules.tagging import TaggingRules
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.scorecard_schema import (
    ScorecardWarning,
    SecurityDimension,
    SecurityGap,
)

logger = logging.getLogger(__name__)


class RuleEngine(
    IamRules,
    EncryptionRules,
    NetworkRules,
    IncidentResponseRules,
    ComplianceRules,
    LoggingRules,
    TaggingRules,
    DataProtectionRules,
):
    """Deterministic local evaluation engine across 8 security dimensions.

    Evaluates resources in an ``EnvironmentInventory`` against rules defined
    in a ``SecurityBaseline``. Never calls AWS APIs or AI services — all
    logic is mechanical and reproducible (Requirement 3.1).

    Fault isolation (Requirements 3.4, 9.1, 9.2):
    - Per-dimension: if a dimension handler raises, the engine logs a
      warning, records a ``ScorecardWarning``, and continues to the next
      dimension.
    - Per-resource: within each ``_evaluate_*`` method, individual resource
      failures are caught, logged, and counted as skipped.
    """

    # Maps SecurityDimension enum values to _evaluate_* method names.
    _DIMENSION_HANDLERS: dict[str, str] = {
        "IAM": "_evaluate_iam",
        "Encryption": "_evaluate_encryption",
        "Network": "_evaluate_network",
        "Logging": "_evaluate_logging",
        "Tagging": "_evaluate_tagging",
        "DataProtection": "_evaluate_data_protection",
        "IncidentResponse": "_evaluate_incident_response",
        "Compliance": "_evaluate_compliance",
    }

    def __init__(
        self,
        baseline: SecurityBaseline,
        logger: logging.Logger | None = None,
    ) -> None:
        """Initialize the RuleEngine with a baseline and optional logger.

        Args:
            baseline: The ``SecurityBaseline`` model loaded from JSON.
            logger: Optional logger instance; defaults to the module logger.
        """
        self._baseline = baseline
        self._logger = logger or logging.getLogger(__name__)

    def evaluate(
        self,
        inventory: EnvironmentInventory,
    ) -> tuple[list[SecurityGap], list[ScorecardWarning]]:
        """Evaluate all dimensions defined in the baseline.

        Iterates over each dimension present in ``self._baseline.dimensions``,
        dispatching to the appropriate ``_evaluate_*`` handler. Applies
        per-dimension fault isolation: if the handler raises, a
        ``ScorecardWarning`` is appended and evaluation continues.

        Results are sorted deterministically by
        ``(dimension.value, _SEVERITY_RANK[severity], gap_id)`` before
        returning (Requirement 3.5).

        Args:
            inventory: The validated ``EnvironmentInventory`` to assess.

        Returns:
            A tuple of ``(gaps, warnings)`` where gaps are in deterministic
            order.
        """
        all_gaps: list[SecurityGap] = []
        all_warnings: list[ScorecardWarning] = []

        for dim_name, dim_baseline in self._baseline.dimensions.items():
            handler_name = self._DIMENSION_HANDLERS.get(dim_name)

            if handler_name is None:
                # Unrecognized dimension in baseline — skip with warning.
                self._logger.warning(
                    "Unrecognized dimension '%s' in baseline; skipping.",
                    dim_name,
                )
                all_warnings.append(
                    ScorecardWarning(
                        dimension=SecurityDimension(dim_name)
                        if dim_name in SecurityDimension._value2member_map_
                        else SecurityDimension.IAM,  # fallback; shouldn't happen
                        message=(
                            f"Unrecognized dimension '{dim_name}' in baseline; "
                            "no handler available."
                        ),
                        resources_skipped=0,
                    )
                )
                continue

            try:
                handler = getattr(self, handler_name)
                gaps = handler(inventory, dim_baseline)
                all_gaps.extend(gaps)
            except Exception as exc:
                # Per-dimension fault isolation (Requirement 9.2).
                self._logger.warning(
                    "Dimension '%s' handler raised %s: %s; skipping dimension.",
                    dim_name,
                    type(exc).__name__,
                    exc,
                )
                # Determine the SecurityDimension enum for the warning.
                dim_enum = (
                    SecurityDimension(dim_name)
                    if dim_name in SecurityDimension._value2member_map_
                    else SecurityDimension.IAM
                )
                all_warnings.append(
                    ScorecardWarning(
                        dimension=dim_enum,
                        message=(
                            f"Dimension '{dim_name}' evaluation failed: {type(exc).__name__}: {exc}"
                        ),
                        resources_skipped=0,
                    )
                )

        # Deterministic ordering (Requirement 3.5).
        all_gaps.sort(
            key=lambda g: (
                g.dimension.value,
                _SEVERITY_RANK[g.severity],
                g.gap_id,
            )
        )

        return all_gaps, all_warnings
