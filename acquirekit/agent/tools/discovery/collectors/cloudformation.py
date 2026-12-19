"""Collector for cloudformation resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _collect_paginated, _normalize_to_resource_entry
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry


class CloudFormationCollector:
    """Regional collector for ``AWS::CloudFormation::Stack`` resources.

    Issues a single paginated ``cloudformation.describe_stacks`` call per
    region. ``StackName`` is promoted to ``ResourceEntry.resource_id`` and
    ``StackId`` (the stack ARN) is promoted to ``ResourceEntry.arn`` so
    Module 3 can correlate cross-stack references and Module 4 can suggest
    reusing existing stacks.

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 4 (defensive scan completion), every per-call / per-item
    failure is converted into a single ``PartialDataWarning`` by
    :func:`_collect_paginated`; this class never raises out of ``collect``.
    """

    service_name: str = "cloudformation"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every CloudFormation stack in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm" any unexpected top-level error is converted
        into a single ``PartialDataWarning`` so the surrounding scan never
        aborts.
        """
        try:
            client = self._session.client("cloudformation", region=region)

            def _cfn_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                entry = _normalize_to_resource_entry(
                    "AWS::CloudFormation::Stack",
                    raw,
                    region,
                    "StackName",
                    arn_field="StackId",
                )
                entry.properties["_source"] = "core"
                return entry

            return _collect_paginated(
                client=client,
                operation="describe_stacks",
                items_path=("Stacks",),
                service="cloudformation",
                region=region,
                normalize=_cfn_normalize,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="cloudformation",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )
