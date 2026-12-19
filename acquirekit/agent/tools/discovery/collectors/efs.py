"""Collector for efs resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _collect_paginated
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# EfsCollector — extended regional collector (task 7.3)
# (design.md §"Per-Collector API Call Table";
#  Requirements 9.1, 9.2, 9.3, 9.4)
# ---------------------------------------------------------------------------


class EfsCollector:
    """Regional collector for ``AWS::EFS::FileSystem`` resources.

    Issues a single paginated ``efs.describe_file_systems`` call per region
    and normalizes each file system into a ``ResourceEntry``.

    Properties captured: ``file_system_id``, ``name`` (from the EFS-native
    Name field, not the Tags list), ``lifecycle_state``, ``performance_mode``,
    ``throughput_mode``.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 9.4, Property 11: source tagging invariant).

    Per Property 4 / Property 15 (defensive scan completion), this class
    never raises out of ``collect``.
    """

    service_name: str = "efs"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every EFS file system in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per the defensive collector contract,
        any unexpected top-level error is converted into a single
        ``PartialDataWarning`` so the surrounding scan never aborts.
        """
        try:
            client = self._session.client("efs", region=region)

            def _efs_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                fs_id = raw.get("FileSystemId", "")
                if not isinstance(fs_id, str) or fs_id == "":
                    return None

                fs_arn = raw.get("FileSystemArn")
                name = raw.get("Name", "")
                lifecycle_state = raw.get("LifeCycleState", "")
                performance_mode = raw.get("PerformanceMode", "")
                throughput_mode = raw.get("ThroughputMode", "")

                return ResourceEntry(
                    resource_type="AWS::EFS::FileSystem",
                    resource_id=fs_id,
                    arn=fs_arn if isinstance(fs_arn, str) else None,
                    region=region,
                    tags={},
                    properties={
                        "file_system_id": fs_id,
                        "name": name if isinstance(name, str) else "",
                        "lifecycle_state": lifecycle_state,
                        "performance_mode": performance_mode,
                        "throughput_mode": throughput_mode,
                        "_source": "extended",
                    },
                )

            return _collect_paginated(
                client=client,
                operation="describe_file_systems",
                items_path=("FileSystems",),
                service="efs",
                region=region,
                normalize=_efs_normalize,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="efs",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )
