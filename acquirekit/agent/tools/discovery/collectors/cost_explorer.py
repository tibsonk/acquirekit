"""Collector for Cost Explorer spend history (Module 1: Discovery)."""

from __future__ import annotations

from datetime import date

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _extract_client_error_code
from acquirekit.outputs.schemas.inventory_schema import (
    CostSummary,
    MonthlyCostEntry,
    PartialDataWarning,
)

# ---------------------------------------------------------------------------
# CostExplorerCollector — global Cost Explorer roll-up (task 7.3)
# (design.md §"Component 3" Cost Explorer row; Requirements 3.3, 3.4, 12.3)
# ---------------------------------------------------------------------------


def _first_of_month(d: date) -> date:
    """Return ``d`` rounded down to the first day of its calendar month."""
    return d.replace(day=1)


def _first_of_next_month(d: date) -> date:
    """Return the first day of the calendar month after ``d``.

    Used to compute the *exclusive* ``End`` boundary of the Cost Explorer
    ``TimePeriod`` so that the current (in-progress) month is included in
    the response.
    """
    if d.month == 12:
        return date(d.year + 1, 1, 1)
    return date(d.year, d.month + 1, 1)


def _months_back(d: date, months: int) -> date:
    """Return the first day of the calendar month ``months`` months before ``d``.

    Pure stdlib calendar arithmetic — no ``dateutil`` dependency. Subtracts
    whole calendar months (NOT 30-day windows) so that the resulting
    Cost Explorer ``TimePeriod`` aligns to month boundaries regardless of
    today's day-of-month.

    Examples (with ``today = 2025-03-15``)::

        _months_back(today, 0) == date(2025, 3, 1)
        _months_back(today, 3) == date(2024, 12, 1)
        _months_back(today, 12) == date(2024, 3, 1)
    """
    if months < 0:
        raise ValueError("months must be non-negative")
    base = _first_of_month(d)
    # Compute zero-based month index then walk back ``months`` months.
    total_months = base.year * 12 + (base.month - 1) - months
    year, month0 = divmod(total_months, 12)
    return date(year, month0 + 1, 1)


class CostExplorerCollector:
    """Global collector for the acquired account's Cost Explorer roll-up.

    Cost Explorer is a global service anchored at us-east-1 in the AWS
    partition. Per Requirements 3.3, 3.4, and 12.3, this collector issues
    **exactly one** ``ce.get_cost_and_usage`` call with:

    * ``Granularity = "MONTHLY"``
    * ``TimePeriod`` = first day of the month ``lookback_months`` calendar
      months before the current month, through the first day of the current
      month (Cost Explorer's ``End`` date is exclusive)
    * ``Metrics = ["UnblendedCost"]``
    * ``GroupBy = [{"Type": "DIMENSION", "Key": "SERVICE"}]``

    The single-call constraint exists because Cost Explorer charges $0.01
    per paginated request (see ``design.md`` §"Performance Considerations")
    and because Module 1's MVP scope only needs one snapshot of the
    monthly-by-service breakdown.

    Output shape
    ------------
    Unlike the standard collectors, this class does **not** return
    ``(list[ResourceEntry], list[PartialDataWarning])``. Cost Explorer
    output is not a per-resource artifact — it is a typed
    :class:`CostSummary` aggregate that lives at
    ``EnvironmentInventory.cost_summary``. The scanner consumes the result
    of :meth:`collect` accordingly.

    Defensive contract
    ------------------
    Per ``design.md`` §"Function 4" / Property 4 (defensive scan
    completion), this collector never raises out of :meth:`collect`. Any
    construction-, network-, or normalization-level failure converts to a
    single :class:`PartialDataWarning` and the function returns
    ``(None, [warning])``. The scanner leaves
    ``EnvironmentInventory.cost_summary = None`` in that case — which is
    indistinguishable from the ``include_cost_data=False`` path. That is
    intentional: a downstream consumer must check ``cost_summary is not
    None`` either way.

    Scanner-side contract (Requirement 3.4)
    ---------------------------------------
    When ``DiscoveryRequest.include_cost_data`` is ``False``, the scanner
    SHALL NOT instantiate or invoke this collector. The scanner — not this
    class — is responsible for that check; this class assumes it was only
    constructed because cost data was requested.
    """

    service_name: str = "ce"

    def __init__(
        self,
        session: SessionManager,
        lookback_months: int = 3,
    ) -> None:
        self._session = session
        self._lookback_months = lookback_months

    def collect(
        self,
    ) -> tuple[CostSummary | None, list[PartialDataWarning]]:
        """Fetch the monthly-by-service cost roll-up for the lookback window.

        Returns
        -------
        tuple[CostSummary | None, list[PartialDataWarning]]
            On success: a populated :class:`CostSummary` and an empty
            warning list (or one warning per malformed result row).
            On any failure (client construction, AWS error, parse error):
            ``(None, [warning])`` — exactly one warning describing the
            failure. The function is total: it never raises.
        """
        warnings: list[PartialDataWarning] = []

        try:
            return self._collect_inner(warnings)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            warnings.append(
                PartialDataWarning(
                    service="ce",
                    region="global",
                    error_code="UnexpectedError",
                    message=(
                        f"ce.get_cost_and_usage unexpected failure "
                        f"({exc.__class__.__name__}): {exc}"
                    ),
                )
            )
            return (None, warnings)

    def _collect_inner(
        self, warnings: list[PartialDataWarning]
    ) -> tuple[CostSummary | None, list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        # ------------------------------------------------------------------
        # 1. Build the time window. Cost Explorer's ``End`` is exclusive,
        #    so to cover the last N *complete* calendar months plus the
        #    current month-to-date we set:
        #        Start = first day of (today - lookback_months) months ago
        #        End   = first day of the *next* month (so the current
        #                month is fully included)
        #    For the MVP we follow the design's "TimePeriod covering the
        #    last cost_lookback_months calendar months" wording, which we
        #    interpret as: include the current month plus the prior
        #    (lookback_months - 1) full months. End = first of next month
        #    so today's data is included.
        # ------------------------------------------------------------------
        today = date.today()
        # Start = first of (lookback_months - 1) full months before this month.
        # Example: lookback_months=3 on 2025-03-15 → Start=2025-01-01,
        # End=2025-04-01, covering Jan/Feb/Mar 2025.
        start_date = _months_back(today, self._lookback_months - 1)
        # End is the first day of the month *after* today's month so the
        # current month-to-date is included (Cost Explorer treats ``End``
        # as exclusive).
        end_date = _first_of_next_month(today)
        start_str = start_date.isoformat()
        end_str = end_date.isoformat()

        # ------------------------------------------------------------------
        # 2. Build a Cost Explorer client. Cost Explorer is global but the
        #    SDK requires a region; us-east-1 is the canonical anchor in
        #    the AWS partition.
        # ------------------------------------------------------------------
        try:
            ce_client = self._session.client("ce", region="us-east-1")
        except Exception as exc:  # noqa: BLE001 — defensive contract
            warnings.append(
                PartialDataWarning(
                    service="ce",
                    region="global",
                    error_code="ClientConstructionError",
                    message=f"failed to build ce client: {exc}",
                )
            )
            return (None, warnings)

        # ------------------------------------------------------------------
        # 3. Single get_cost_and_usage call — enforced by Requirement 12.3.
        # ------------------------------------------------------------------
        try:
            response = ce_client.get_cost_and_usage(
                TimePeriod={"Start": start_str, "End": end_str},
                Granularity="MONTHLY",
                Metrics=["UnblendedCost"],
                GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
            )
        except ClientError as exc:
            code = _extract_client_error_code(exc)
            warnings.append(
                PartialDataWarning(
                    service="ce",
                    region="global",
                    error_code=code or "ClientError",
                    message=f"ce.get_cost_and_usage failed: {exc}",
                )
            )
            return (None, warnings)
        except EndpointConnectionError as exc:
            warnings.append(
                PartialDataWarning(
                    service="ce",
                    region="global",
                    error_code="EndpointConnectionError",
                    message=f"ce.get_cost_and_usage unreachable: {exc}",
                )
            )
            return (None, warnings)

        # ------------------------------------------------------------------
        # 4. Normalize ResultsByTime → list[MonthlyCostEntry]. A single
        #    malformed row produces one warning and is skipped — the
        #    overall summary is still returned.
        # ------------------------------------------------------------------
        if not isinstance(response, dict):
            warnings.append(
                PartialDataWarning(
                    service="ce",
                    region="global",
                    error_code="NormalizationError",
                    message=(
                        "ce.get_cost_and_usage returned non-dict response: "
                        f"{type(response).__name__}"
                    ),
                )
            )
            return (None, warnings)

        results = response.get("ResultsByTime")
        if not isinstance(results, list):
            # Empty or absent ResultsByTime is a valid "zero spend"
            # response from Cost Explorer (e.g., a brand-new account).
            # Build an empty summary rather than treating it as a failure.
            return (
                CostSummary(
                    lookback_months=self._lookback_months,
                    granularity="MONTHLY",
                    entries=[],
                    total_usd=0.0,
                ),
                warnings,
            )

        entries: list[MonthlyCostEntry] = []
        total = 0.0
        for result in results:
            if not isinstance(result, dict):
                warnings.append(
                    PartialDataWarning(
                        service="ce",
                        region="global",
                        error_code="NormalizationError",
                        message=(
                            "ce.get_cost_and_usage ResultsByTime row is "
                            f"non-dict: {type(result).__name__}"
                        ),
                    )
                )
                continue
            time_period = result.get("TimePeriod")
            if not isinstance(time_period, dict):
                warnings.append(
                    PartialDataWarning(
                        service="ce",
                        region="global",
                        error_code="NormalizationError",
                        message="ce.get_cost_and_usage row missing TimePeriod",
                    )
                )
                continue
            row_start = time_period.get("Start")
            if not isinstance(row_start, str) or len(row_start) < 7:
                warnings.append(
                    PartialDataWarning(
                        service="ce",
                        region="global",
                        error_code="NormalizationError",
                        message=(
                            "ce.get_cost_and_usage row TimePeriod.Start is "
                            f"malformed: {row_start!r}"
                        ),
                    )
                )
                continue
            # Cost Explorer returns Start as ``YYYY-MM-DD``; the schema
            # expects ``YYYY-MM``.
            month = row_start[:7]

            groups = result.get("Groups")
            if not isinstance(groups, list):
                # No groups for this month is valid (zero spend); skip.
                continue

            for group in groups:
                if not isinstance(group, dict):
                    warnings.append(
                        PartialDataWarning(
                            service="ce",
                            region="global",
                            error_code="NormalizationError",
                            message=(
                                f"ce.get_cost_and_usage group is non-dict: {type(group).__name__}"
                            ),
                        )
                    )
                    continue
                keys = group.get("Keys")
                service_name = (
                    keys[0]
                    if isinstance(keys, list) and keys and isinstance(keys[0], str)
                    else None
                )
                if not service_name:
                    warnings.append(
                        PartialDataWarning(
                            service="ce",
                            region="global",
                            error_code="NormalizationError",
                            message=("ce.get_cost_and_usage group missing service key"),
                        )
                    )
                    continue

                metrics = group.get("Metrics")
                if not isinstance(metrics, dict):
                    warnings.append(
                        PartialDataWarning(
                            service="ce",
                            region="global",
                            error_code="NormalizationError",
                            message=("ce.get_cost_and_usage group missing Metrics"),
                        )
                    )
                    continue
                unblended = metrics.get("UnblendedCost")
                if not isinstance(unblended, dict):
                    warnings.append(
                        PartialDataWarning(
                            service="ce",
                            region="global",
                            resource_id=service_name,
                            error_code="NormalizationError",
                            message=("ce.get_cost_and_usage group missing UnblendedCost"),
                        )
                    )
                    continue
                amount_raw = unblended.get("Amount")
                unit = unblended.get("Unit")
                try:
                    amount = float(amount_raw)  # type: ignore[arg-type]
                except (TypeError, ValueError):
                    warnings.append(
                        PartialDataWarning(
                            service="ce",
                            region="global",
                            resource_id=service_name,
                            error_code="NormalizationError",
                            message=(
                                "ce.get_cost_and_usage UnblendedCost.Amount "
                                f"is not numeric: {amount_raw!r}"
                            ),
                        )
                    )
                    continue

                try:
                    entry = MonthlyCostEntry(
                        month=month,
                        service=service_name,
                        amount_usd=amount,
                        unit=unit if isinstance(unit, str) and unit else "USD",
                    )
                except Exception as exc:  # noqa: BLE001 — defensive
                    warnings.append(
                        PartialDataWarning(
                            service="ce",
                            region="global",
                            resource_id=service_name,
                            error_code="NormalizationError",
                            message=(
                                f"ce.get_cost_and_usage failed to build MonthlyCostEntry: {exc}"
                            ),
                        )
                    )
                    continue
                entries.append(entry)
                total += amount

        try:
            summary = CostSummary(
                lookback_months=self._lookback_months,
                granularity="MONTHLY",
                entries=entries,
                total_usd=total,
            )
        except Exception as exc:  # noqa: BLE001 — defensive
            warnings.append(
                PartialDataWarning(
                    service="ce",
                    region="global",
                    error_code="NormalizationError",
                    message=f"failed to build CostSummary: {exc}",
                )
            )
            return (None, warnings)

        return (summary, warnings)
