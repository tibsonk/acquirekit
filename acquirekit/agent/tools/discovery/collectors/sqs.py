"""Collector for sqs resources (Module 1: Discovery)."""

from __future__ import annotations

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _extract_client_error_code, _paginate_string_items
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# SqsCollector — extended regional collector (task 8.1)
# (design.md §"Function 2: SqsCollector.collect";
#  Requirements 10.1, 10.2, 10.3, 10.4)
# ---------------------------------------------------------------------------


class SqsCollector:
    """Regional collector for ``AWS::SQS::Queue`` resources.

    Walks SQS in two steps per region:

    1. ``sqs.list_queues`` (paginated) → flat list of queue URL strings.
    2. For each queue URL, ``sqs.get_queue_attributes(QueueUrl=url,
       AttributeNames=["All"])`` → full attribute map.

    Per-queue ``get_queue_attributes`` failures (AccessDenied, throttle,
    QueueDoesNotExist for race conditions) emit a single
    ``PartialDataWarning`` and leave the rest of the region's queues intact
    (Property 4: defensive scan completion, Property 15: extended collector
    defensive completion).

    Properties captured: ``queue_url``, ``queue_arn``,
    ``approximate_message_count``, ``is_fifo``.

    The queue URL is used as ``resource_id`` because SQS queues do not have
    a short ID.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 10.4, Property 11: source tagging invariant).
    """

    service_name: str = "sqs"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every SQS queue in ``region``.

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
                        service="sqs",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("sqs", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: paginate list_queues → list of queue URL strings (bare
        # strings under the ``QueueUrls`` key).
        queue_urls: list[str] = []
        _, list_warnings = _paginate_string_items(
            client=client,
            operation="list_queues",
            page_key="QueueUrls",
            service="sqs",
            region=region,
            collected=queue_urls,
        )
        warnings.extend(list_warnings)

        if not queue_urls:
            return (resources, warnings)

        # Step 2: per-queue get_queue_attributes.
        for queue_url in queue_urls:
            try:
                response = client.get_queue_attributes(
                    QueueUrl=queue_url,
                    AttributeNames=["All"],
                )
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="sqs",
                        region=region,
                        resource_id=queue_url,
                        error_code=code or "ClientError",
                        message=f"sqs.get_queue_attributes failed for {queue_url}: {exc}",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="sqs",
                        region=region,
                        resource_id=queue_url,
                        error_code="UnexpectedError",
                        message=(
                            f"sqs.get_queue_attributes unexpected failure for "
                            f"{queue_url} ({exc.__class__.__name__}): {exc}"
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
                        service="sqs",
                        region=region,
                        resource_id=queue_url,
                        error_code="NormalizationError",
                        message=("sqs.get_queue_attributes returned no 'Attributes' payload"),
                    )
                )
                continue

            # Extract properties per Requirement 10.2.
            queue_arn = attributes.get("QueueArn", "")
            approximate_message_count = int(attributes.get("ApproximateNumberOfMessages", "0"))

            # Determine FIFO: queue URL ends with .fifo OR FifoQueue attribute
            # is "true".
            is_fifo = queue_url.endswith(".fifo") or attributes.get("FifoQueue", "false") == "true"

            entry = ResourceEntry(
                resource_type="AWS::SQS::Queue",
                resource_id=queue_url,
                arn=queue_arn if isinstance(queue_arn, str) and queue_arn else None,
                region=region,
                tags={},
                properties={
                    "queue_url": queue_url,
                    "queue_arn": queue_arn,
                    "approximate_message_count": approximate_message_count,
                    "is_fifo": is_fifo,
                    "_source": "extended",
                },
            )
            resources.append(entry)

        return (resources, warnings)
