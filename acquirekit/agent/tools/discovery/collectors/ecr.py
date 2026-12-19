"""Collector for ecr resources (Module 1: Discovery)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _collect_paginated
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# Extended regional collectors — ECR (task 10.1)
# (design.md §"Component 5: Source Tagging"; Requirements 14.1-14.4)
# ---------------------------------------------------------------------------


class EcrCollector:
    """Regional collector for ``AWS::ECR::Repository`` resources.

    Issues a single paginated ``ecr.describe_repositories`` call per region
    and normalizes each repository into a ``ResourceEntry`` with key ECR
    properties (repository name, URI, image tag mutability, creation date).

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 15 (extended collector defensive completion), every per-call /
    per-item failure is converted into a single ``PartialDataWarning``; this
    class never raises out of ``collect``.
    """

    service_name: str = "ecr"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every ECR repository in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` and ``properties["_source"] == "extended"``
        (Requirements 14.1–14.4).
        """
        try:
            client = self._session.client("ecr", region=region)

            def _ecr_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                repo_name = raw.get("repositoryName", "")
                if not isinstance(repo_name, str) or repo_name == "":
                    return None

                repo_uri = raw.get("repositoryUri", "")
                image_tag_mutability = raw.get("imageTagMutability", "")
                created_at = raw.get("createdAt")

                # Serialize created_at as ISO string (it's a datetime object)
                created_at_str = ""
                if isinstance(created_at, datetime):
                    created_at_str = created_at.isoformat()
                elif isinstance(created_at, str):
                    created_at_str = created_at

                repo_arn = raw.get("repositoryArn")

                return ResourceEntry(
                    resource_type="AWS::ECR::Repository",
                    resource_id=repo_name,
                    arn=repo_arn if isinstance(repo_arn, str) else None,
                    region=region,
                    tags={},
                    properties={
                        "repository_name": repo_name,
                        "repository_uri": repo_uri,
                        "image_tag_mutability": image_tag_mutability,
                        "created_at": created_at_str,
                        "_source": "extended",
                    },
                )

            return _collect_paginated(
                client=client,
                operation="describe_repositories",
                items_path=("repositories",),
                service="ecr",
                region=region,
                normalize=_ecr_normalize,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="ecr",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )
