"""ExternalId is read from Secrets Manager and never passes through the model (B-06)."""

from __future__ import annotations

import json
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from acquirekit.agent.external_id import (
    SECRET_PREFIX_ENV,
    ExternalIdLookupError,
    resolve_external_id,
)

ROOT = Path(__file__).resolve().parents[2]


@mock_aws
def test_resolve_plain_and_json_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv(SECRET_PREFIX_ENV, "acquirekit/external-id/")
    sm = boto3.client("secretsmanager")
    sm.create_secret(Name="acquirekit/external-id/plain", SecretString="abc-123")
    sm.create_secret(
        Name="acquirekit/external-id/js", SecretString=json.dumps({"external_id": "xyz-9"})
    )
    assert resolve_external_id("plain") == "abc-123"
    assert resolve_external_id("js") == "xyz-9"


@mock_aws
def test_missing_secret_error_hides_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv(SECRET_PREFIX_ENV, "p/")
    with pytest.raises(ExternalIdLookupError, match="cannot read secret"):
        resolve_external_id("nope")


def test_requires_prefix_and_valid_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SECRET_PREFIX_ENV, raising=False)
    with pytest.raises(ExternalIdLookupError, match=SECRET_PREFIX_ENV):
        resolve_external_id("a")
    monkeypatch.setenv(SECRET_PREFIX_ENV, "p/")
    for bad in (None, "", "../x", "a b"):
        with pytest.raises(ExternalIdLookupError, match="account_alias"):
            resolve_external_id(bad)


def test_gateway_tools_have_no_external_id_parameter() -> None:
    from acquirekit.agent import tool_schemas

    for entry in tool_schemas.load():
        assert "external_id" not in entry["tool"]["inputSchema"]["properties"], entry["target"]


def test_read_local_external_id_prefers_file_then_flag_then_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from acquirekit.agent.external_id import ExternalIdLookupError, read_local_external_id

    f = tmp_path / "eid"
    f.write_text("from-file-value-123\n")
    monkeypatch.setenv("ACQUIREKIT_EXTERNAL_ID", "from-env-value-1234")
    assert read_local_external_id("flag-value-1234567", str(f)) == "from-file-value-123"
    assert read_local_external_id("flag-value-1234567", None) == "flag-value-1234567"
    assert read_local_external_id(None, None) == "from-env-value-1234"
    monkeypatch.delenv("ACQUIREKIT_EXTERNAL_ID")
    assert read_local_external_id(None, None) is None
    f.write_text("  \n")
    with pytest.raises(ExternalIdLookupError):
        read_local_external_id(None, str(f))
    with pytest.raises(ExternalIdLookupError):
        read_local_external_id(None, str(tmp_path / "missing"))
