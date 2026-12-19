"""Collector for kms resources (Module 1: Discovery)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _collect_paginated, _extract_client_error_code
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# KmsCollector — extended regional collector (task 9.2)
# (design.md §"Function 3: KmsCollector.collect";
#  Requirements 13.1, 13.2, 13.3, 13.4, 13.5, 13.6)
# ---------------------------------------------------------------------------


class KmsCollector:
    """Regional collector for ``AWS::KMS::Key`` resources (customer-managed only).

    Walks KMS in two steps per region:

    1. ``kms.list_keys`` (paginated) → list of key metadata dicts containing
       ``KeyId`` and ``KeyArn``.
    2. For each key, ``kms.describe_key(KeyId=...)`` → full ``KeyMetadata``.
       Only keys where ``KeyManager == "CUSTOMER"`` are retained (AWS-managed
       keys are skipped).

    CRITICAL SAFETY CONSTRAINTS (Requirements 13.4, 13.6; Property 16):
    - This collector NEVER invokes ``Decrypt``, ``Encrypt``,
      ``GenerateDataKey``, or any other data-plane KMS API.
    - Only read-only management-plane APIs are used: ``list_keys`` and
      ``describe_key``.

    Per-key ``describe_key`` failures (AccessDenied from customer key policies,
    throttle, race conditions) emit a single ``PartialDataWarning`` and leave
    the rest of the region's keys intact (Property 4, Property 15).

    Properties captured: ``key_id``, ``arn``, ``key_state``, ``key_usage``,
    ``description``, ``creation_date``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 13.3, Property 11: source tagging invariant).
    """

    service_name: str = "kms"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every customer-managed KMS key in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` and ``properties["_source"] == "extended"``. Only keys
        with ``KeyManager == "CUSTOMER"`` are included. The function never
        raises — any unexpected top-level error is converted into a single
        ``PartialDataWarning``.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="kms",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("kms", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: paginate list_keys → list of key metadata dicts.
        # Each item is {"KeyId": "...", "KeyArn": "..."}.
        key_items: list[dict[str, Any]] = []

        def _list_keys_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
            """Accumulate key items for later describe_key calls.

            Returns None — we don't produce ResourceEntry from list_keys
            directly. The actual entries are built from describe_key results.
            """
            key_items.append(raw)
            return None

        _, list_warnings = _collect_paginated(
            client=client,
            operation="list_keys",
            items_path=("Keys",),
            service="kms",
            region=region,
            normalize=_list_keys_normalize,
        )
        warnings.extend(list_warnings)

        if not key_items:
            return (resources, warnings)

        # Step 2: per-key describe_key, filtering to CUSTOMER-managed only.
        for key_item in key_items:
            key_id = key_item.get("KeyId", "")
            if not isinstance(key_id, str) or key_id == "":
                continue

            try:
                response = client.describe_key(KeyId=key_id)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="kms",
                        region=region,
                        resource_id=key_id,
                        error_code=code or "ClientError",
                        message=f"kms.describe_key failed for {key_id}: {exc}",
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="kms",
                        region=region,
                        resource_id=key_id,
                        error_code="UnexpectedError",
                        message=(
                            f"kms.describe_key unexpected failure for "
                            f"{key_id} ({exc.__class__.__name__}): {exc}"
                        ),
                    )
                )
                continue

            if not isinstance(response, dict):
                continue
            key_metadata = response.get("KeyMetadata")
            if not isinstance(key_metadata, dict):
                warnings.append(
                    PartialDataWarning(
                        service="kms",
                        region=region,
                        resource_id=key_id,
                        error_code="NormalizationError",
                        message=("kms.describe_key returned no 'KeyMetadata' payload"),
                    )
                )
                continue

            # Filter: only include customer-managed keys (Requirement 13.2).
            key_manager = key_metadata.get("KeyManager", "")
            if key_manager != "CUSTOMER":
                continue

            # Extract properties required by Requirement 13.3.
            key_arn = key_metadata.get("Arn", "")
            key_state = key_metadata.get("KeyState", "")
            key_usage = key_metadata.get("KeyUsage", "")
            description = key_metadata.get("Description", "")
            creation_date = key_metadata.get("CreationDate")

            # Serialize creation_date as ISO string.
            creation_date_str = ""
            if isinstance(creation_date, datetime):
                creation_date_str = creation_date.isoformat()
            elif isinstance(creation_date, str):
                creation_date_str = creation_date

            entry = ResourceEntry(
                resource_type="AWS::KMS::Key",
                resource_id=key_id,
                arn=key_arn if isinstance(key_arn, str) and key_arn else None,
                region=region,
                tags={},
                properties={
                    "key_id": key_id,
                    "arn": key_arn,
                    "key_state": key_state,
                    "key_usage": key_usage,
                    "description": description,
                    "creation_date": creation_date_str,
                    "_source": "extended",
                },
            )
            resources.append(entry)

        return (resources, warnings)
