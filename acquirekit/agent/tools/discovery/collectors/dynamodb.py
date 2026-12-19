"""Collector for dynamodb resources (Module 1: Discovery)."""

from __future__ import annotations

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _extract_client_error_code, _paginate_string_items
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# DynamoDbCollector — extended regional collector (task 6.1)
# (design.md §"Function 1: DynamoDbCollector.collect";
#  Requirements 3.1, 3.2, 3.3, 3.4)
# ---------------------------------------------------------------------------


class DynamoDbCollector:
    """Regional collector for ``AWS::DynamoDB::Table`` resources.

    Walks DynamoDB in two steps per region:

    1. ``dynamodb.list_tables`` (paginated) → flat list of table name strings.
    2. For each table name, ``dynamodb.describe_table(TableName=...)`` → full
       payload, normalized into an ``AWS::DynamoDB::Table`` entry.

    Per-table ``describe_table`` failures (AccessDenied, throttle,
    ResourceNotFoundException for race conditions) emit a single
    ``PartialDataWarning`` and leave the rest of the region's tables intact
    (Property 4: defensive scan completion, Property 15: extended collector
    defensive completion).

    Properties captured: ``table_name``, ``table_status``, ``billing_mode``,
    ``key_schema``, ``gsi_names``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 3.4, Property 11: source tagging invariant).
    """

    service_name: str = "dynamodb"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every DynamoDB table in ``region``.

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
                        service="dynamodb",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("dynamodb", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: paginate list_tables → list of table names (bare strings
        # under the ``TableNames`` key).
        table_names: list[str] = []
        _, list_warnings = _paginate_string_items(
            client=client,
            operation="list_tables",
            page_key="TableNames",
            service="dynamodb",
            region=region,
            collected=table_names,
        )
        warnings.extend(list_warnings)

        if not table_names:
            return (resources, warnings)

        # Step 2: per-table describe_table.
        for table_name in table_names:
            try:
                response = client.describe_table(TableName=table_name)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="dynamodb",
                        region=region,
                        resource_id=table_name,
                        error_code=code or "ClientError",
                        message=f"dynamodb.describe_table failed for {table_name}: {exc}",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="dynamodb",
                        region=region,
                        resource_id=table_name,
                        error_code="UnexpectedError",
                        message=(
                            f"dynamodb.describe_table unexpected failure for "
                            f"{table_name} ({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                continue

            if not isinstance(response, dict):
                continue
            raw_table = response.get("Table")
            if not isinstance(raw_table, dict):
                warnings.append(
                    PartialDataWarning(
                        service="dynamodb",
                        region=region,
                        resource_id=table_name,
                        error_code="NormalizationError",
                        message=("dynamodb.describe_table returned no 'Table' payload"),
                    )
                )
                continue

            # Extract the specific properties required by Requirement 3.2.
            table_status = raw_table.get("TableStatus", "UNKNOWN")
            billing_summary = raw_table.get("BillingModeSummary", {})
            billing_mode = billing_summary.get(
                "BillingMode",
                "PROVISIONED",  # DynamoDB defaults to provisioned if summary absent
            )
            key_schema = raw_table.get("KeySchema", [])
            gsi_list = raw_table.get("GlobalSecondaryIndexes", [])
            gsi_names = [gsi.get("IndexName", "") for gsi in gsi_list if isinstance(gsi, dict)]

            # Build ResourceEntry directly (the raw dict shape doesn't map
            # cleanly to _normalize_to_resource_entry's id_field pattern).
            table_arn = raw_table.get("TableArn")
            entry = ResourceEntry(
                resource_type="AWS::DynamoDB::Table",
                resource_id=table_name,
                arn=table_arn if isinstance(table_arn, str) else None,
                region=region,
                tags={},  # Tags not returned by describe_table (requires list_tags_of_resource)
                properties={
                    "table_name": table_name,
                    "table_status": table_status,
                    "billing_mode": billing_mode,
                    "key_schema": key_schema,
                    "gsi_names": gsi_names,
                    "_source": "extended",
                },
            )
            resources.append(entry)

        return (resources, warnings)
