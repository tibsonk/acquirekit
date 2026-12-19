"""Collector for sns resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _collect_paginated, _extract_client_error_code
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# Extended regional collectors — SNS (task 8.2)
# (design.md §"Component 5: Source Tagging"; Requirements 11.1-11.4)
# ---------------------------------------------------------------------------


class SnsCollector:
    """Regional collector for ``AWS::SNS::Topic`` resources.

    Walks SNS in two steps per region:

    1. ``sns.list_topics`` (paginated) → list of dicts with ``TopicArn``.
    2. For each topic ARN, ``sns.get_topic_attributes(TopicArn=...)`` →
       attributes dict, normalized into an ``AWS::SNS::Topic`` entry.

    Per-topic ``get_topic_attributes`` failures (AccessDenied, throttle,
    NotFoundException for race conditions) emit a single
    ``PartialDataWarning`` and leave the rest of the region's topics intact
    (Property 4: defensive scan completion, Property 15: extended collector
    defensive completion).

    Properties captured: ``topic_arn``, ``display_name``,
    ``subscription_count``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 11.4, Property 11: source tagging invariant).
    """

    service_name: str = "sns"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every SNS topic in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region``. The function never raises — any unexpected top-level
        error is converted into a single ``PartialDataWarning``.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="sns",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("sns", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: paginate list_topics → list of dicts with TopicArn.
        # list_topics returns {"Topics": [{"TopicArn": "arn:..."}, ...]}
        topic_arns: list[str] = []

        def _extract_topic_arn(raw: dict[str, Any]) -> ResourceEntry | None:
            """Extract TopicArn from list_topics item into the arns list.

            Returns None (silent skip) — we only use _collect_paginated
            to handle pagination defensively; actual ResourceEntry creation
            happens in step 2 after get_topic_attributes.
            """
            arn = raw.get("TopicArn", "")
            if isinstance(arn, str) and arn:
                topic_arns.append(arn)
            return None

        _, list_warnings = _collect_paginated(
            client=client,
            operation="list_topics",
            items_path=("Topics",),
            service="sns",
            region=region,
            normalize=_extract_topic_arn,
        )
        warnings.extend(list_warnings)

        if not topic_arns:
            return (resources, warnings)

        # Step 2: per-topic get_topic_attributes.
        for topic_arn in topic_arns:
            try:
                response = client.get_topic_attributes(TopicArn=topic_arn)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="sns",
                        region=region,
                        resource_id=topic_arn,
                        error_code=code or "ClientError",
                        message=f"sns.get_topic_attributes failed for {topic_arn}: {exc}",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="sns",
                        region=region,
                        resource_id=topic_arn,
                        error_code="UnexpectedError",
                        message=(
                            f"sns.get_topic_attributes unexpected failure for "
                            f"{topic_arn} ({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                continue

            if not isinstance(response, dict):
                continue
            attributes = response.get("Attributes")
            if not isinstance(attributes, dict):
                warnings.append(
                    PartialDataWarning(
                        service="sns",
                        region=region,
                        resource_id=topic_arn,
                        error_code="NormalizationError",
                        message=("sns.get_topic_attributes returned no 'Attributes' payload"),
                    )
                )
                continue

            # Extract properties per Requirement 11.2.
            display_name = attributes.get("DisplayName", "")
            subscription_count = attributes.get("SubscriptionsConfirmed", "0")
            # SubscriptionsConfirmed is returned as a string by the API.
            try:
                subscription_count_int = int(subscription_count)
            except (ValueError, TypeError):
                subscription_count_int = 0

            # Use topic ARN as resource_id (SNS topics are identified by ARN).
            entry = ResourceEntry(
                resource_type="AWS::SNS::Topic",
                resource_id=topic_arn,
                arn=topic_arn,
                region=region,
                tags={},  # Tags not returned by get_topic_attributes
                properties={
                    "topic_arn": topic_arn,
                    "display_name": display_name,
                    "subscription_count": subscription_count_int,
                    "_source": "extended",
                },
            )
            resources.append(entry)

        return (resources, warnings)
