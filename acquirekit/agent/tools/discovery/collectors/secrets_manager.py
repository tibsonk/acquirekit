"""Collector for secrets manager resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _collect_paginated
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# SecretsManagerCollector — extended regional collector (task 9.1)
# (design.md §"Function 4: SecretsManagerCollector.collect";
#  Requirements 12.1, 12.2, 12.3, 12.4, 12.5, 12.6)
# ---------------------------------------------------------------------------


class SecretsManagerCollector:
    """Regional collector for ``AWS::SecretsManager::Secret`` metadata.

    Issues a single paginated ``secretsmanager.list_secrets`` call per region
    and normalizes each secret's *metadata* into a ``ResourceEntry``.

    **SECURITY CRITICAL**: This collector NEVER calls ``GetSecretValue`` or
    any API that returns secret content. Only metadata (name, ARN, rotation
    info, description) is collected. The serialized ``ResourceEntry`` must
    never contain credential-like keys or values (Property 17, Req 12.3,
    12.4).

    Per ``design.md`` §"Function 4: SecretsManagerCollector.collect" and
    Property 15 (extended collector defensive completion), every per-call /
    per-item failure is converted into a single ``PartialDataWarning``; this
    class never raises out of ``collect``.
    """

    service_name: str = "secretsmanager"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect metadata for every Secrets Manager secret in ``region``.

        Postconditions:
        - Every emitted ``ResourceEntry.region`` equals ``region``.
        - ``resource_type == "AWS::SecretsManager::Secret"`` on every entry.
        - ``properties["_source"] == "extended"`` on every entry.
        - NEVER invokes ``GetSecretValue`` (Req 12.3).
        - Serialized output contains no credential-like keys (Req 12.4).
        """
        try:
            client = self._session.client("secretsmanager", region=region)

            def _secrets_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                secret_name = raw.get("Name", "")
                arn = raw.get("ARN", "")
                if not secret_name and not arn:
                    return None

                # Serialize LastRotatedDate as ISO string if present
                last_rotated = raw.get("LastRotatedDate")
                last_rotated_str: str | None = None
                if last_rotated is not None:
                    try:
                        last_rotated_str = last_rotated.isoformat()
                    except (AttributeError, TypeError):
                        # Already a string or not a datetime — use str()
                        last_rotated_str = str(last_rotated) if last_rotated else None

                entry = ResourceEntry(
                    resource_type="AWS::SecretsManager::Secret",
                    resource_id=arn or secret_name,
                    arn=arn or None,
                    region=region,
                    tags={
                        t["Key"]: t.get("Value", "")
                        for t in raw.get("Tags", [])
                        if isinstance(t, dict) and isinstance(t.get("Key"), str)
                    },
                    properties={
                        "secret_name": secret_name,
                        "arn": arn,
                        "last_rotated_date": last_rotated_str,
                        "rotation_enabled": raw.get("RotationEnabled", False),
                        "description": raw.get("Description", ""),
                        "_source": "extended",
                    },
                )
                return entry

            return _collect_paginated(
                client=client,
                operation="list_secrets",
                items_path=("SecretList",),
                service="secretsmanager",
                region=region,
                normalize=_secrets_normalize,
            )
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="secretsmanager",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )
