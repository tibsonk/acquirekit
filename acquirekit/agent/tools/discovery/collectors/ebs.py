"""Collector for ebs resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _collect_paginated
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# EbsCollector — extended regional collector (task 7.2)
# (design.md §"Per-Collector API Call Table";
#  Requirements 8.1, 8.2, 8.3, 8.4)
# ---------------------------------------------------------------------------


class EbsCollector:
    """Regional collector for standalone ``AWS::EC2::Volume`` resources.

    Discovers EBS volumes that are in the ``available`` state — i.e., not
    attached to any EC2 instance. These standalone volumes are worth
    flagging during M&A integration because they represent cost without
    utility and may contain data that needs disposition planning.

    Uses the EC2 client's ``describe_volumes`` API with a filter of
    ``status=available`` and the ``_collect_paginated`` helper for
    defensive pagination (Property 4, Property 15).

    Properties captured: ``volume_id``, ``size_gib``, ``volume_type``,
    ``availability_zone``, ``state``, ``encrypted``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 8.4, Property 11: source tagging invariant).
    """

    service_name: str = "ebs"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every standalone (available) EBS volume in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region``. The function never raises — any unexpected top-level
        error is converted into a single ``PartialDataWarning``.
        """
        try:
            client = self._session.client("ec2", region=region)
            return _collect_paginated(
                client=client,
                operation="describe_volumes",
                items_path=("Volumes",),
                service="ebs",
                region=region,
                normalize=lambda raw: _ebs_volume_normalize(raw, region),
                paginate_kwargs={
                    "Filters": [
                        {"Name": "status", "Values": ["available"]},
                    ],
                },
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="ebs",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


def _ebs_volume_normalize(raw: dict[str, Any], region: str) -> ResourceEntry | None:
    """Normalize one EBS volume dict into a ``ResourceEntry``.

    Extracts the specific properties required by Requirement 8.2:
    ``volume_id``, ``size_gib``, ``volume_type``, ``availability_zone``,
    ``state``, ``encrypted``.

    Returns ``None`` only if the volume dict is missing a ``VolumeId``
    (should not happen with real API responses, but defensive coding
    requires it).
    """
    volume_id = raw.get("VolumeId")
    if not isinstance(volume_id, str) or volume_id == "":
        return None

    # Flatten tags if present (EBS volumes can have Tags in describe_volumes).
    tags: dict[str, str] = {}
    raw_tags = raw.get("Tags")
    if isinstance(raw_tags, list):
        for tag_entry in raw_tags:
            if not isinstance(tag_entry, dict):
                continue
            key = tag_entry.get("Key")
            value = tag_entry.get("Value")
            if not isinstance(key, str) or key == "":
                continue
            tags[key] = value if isinstance(value, str) else str(value) if value is not None else ""

    entry = ResourceEntry(
        resource_type="AWS::EC2::Volume",
        resource_id=volume_id,
        arn=None,  # EBS volumes don't have an ARN in describe_volumes response
        region=region,
        tags=tags,
        properties={
            "volume_id": volume_id,
            "size_gib": raw.get("Size", 0),
            "volume_type": raw.get("VolumeType", "unknown"),
            "availability_zone": raw.get("AvailabilityZone", ""),
            "state": raw.get("State", "unknown"),
            "encrypted": raw.get("Encrypted", False),
            "_source": "extended",
        },
    )

    return entry
