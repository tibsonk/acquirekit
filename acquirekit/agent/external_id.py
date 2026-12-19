"""Resolve the customer-role ExternalId from AWS Secrets Manager.

The ExternalId is a shared secret. It must never be an agent function
parameter, because anything the model sees ends up in agent traces and logs.
The model passes only an account alias; the Lambda reads the secret here.

Secret name: ``<ACQUIREKIT_EXTERNAL_ID_SECRET_PREFIX><account_alias>``.
The secret value is the plain ExternalId string, or JSON with an
``external_id`` key.
"""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

import boto3
from botocore.exceptions import ClientError

from acquirekit.agent.logging_config import register_secret

logger = logging.getLogger(__name__)

# Bandit B105 is a false positive here: an env var name, not a secret
SECRET_PREFIX_ENV = "ACQUIREKIT_EXTERNAL_ID_SECRET_PREFIX"  # nosec B105
_ALIAS_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class ExternalIdLookupError(RuntimeError):
    """The ExternalId secret could not be read."""


def resolve_external_id(account_alias: str | None, client: Any | None = None) -> str:
    """Return the ExternalId stored for ``account_alias``.

    Raises:
        ExternalIdLookupError: prefix env var unset, alias invalid, or the
            secret is missing or unreadable. The message never holds the value.
    """
    prefix = os.environ.get(SECRET_PREFIX_ENV, "")
    if not prefix:
        raise ExternalIdLookupError(
            f"{SECRET_PREFIX_ENV} is not set; cannot look up the ExternalId secret"
        )
    if not account_alias or not _ALIAS_RE.match(account_alias):
        raise ExternalIdLookupError(
            "account_alias is required (1-64 chars: letters, digits, '_', '.', '-')"
        )
    secret_id = f"{prefix}{account_alias}"
    sm = client or boto3.client("secretsmanager")
    try:
        raw = sm.get_secret_value(SecretId=secret_id)["SecretString"]
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "Unknown")
        raise ExternalIdLookupError(
            f"cannot read secret {secret_id!r} (code={code}); check the alias and IAM access"
        ) from exc
    value: str = str(raw)
    if raw.lstrip().startswith("{"):
        try:
            value = str(json.loads(raw)["external_id"])
        except (ValueError, KeyError) as exc:
            raise ExternalIdLookupError(
                f"secret {secret_id!r} is JSON without an 'external_id' key"
            ) from exc
    if not value.strip():
        raise ExternalIdLookupError(f"secret {secret_id!r} is empty")
    register_secret(value)
    return value
