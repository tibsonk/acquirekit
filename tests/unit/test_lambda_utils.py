"""Tests for the AgentCore Gateway Lambda adapter."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import boto3
import pytest
from moto import mock_aws

from acquirekit.agent import lambda_utils
from acquirekit.agent.lambda_utils import (
    build_response,
    coerce_bool,
    parse_parameters,
    require,
    tool_name,
)

BUCKET = "acquirekit-outputs-test"


def _context(tool: str) -> Any:
    custom = {"bedrockAgentCoreToolName": tool}
    return SimpleNamespace(client_context=SimpleNamespace(custom=custom))


def test_tool_name_strips_target_prefix() -> None:
    assert tool_name(_context("merge-plan___generate")) == "generate"
    assert tool_name(_context("plain")) == "plain"
    assert tool_name(None) is None
    assert tool_name(SimpleNamespace(client_context=None)) is None


def test_parse_parameters_passes_flat_event_through() -> None:
    assert parse_parameters({"a": "1", "b": True}, None) == {"a": "1", "b": True}
    assert parse_parameters({}, None) == {}


def test_parse_parameters_rejects_another_tool() -> None:
    with pytest.raises(ValueError, match="not 'other'"):
        parse_parameters({}, _context("t___other"), tool="assess")
    assert parse_parameters({}, _context("t___assess"), tool="assess") == {}


def test_require_and_coerce_bool() -> None:
    require({"a": "x"}, "a")
    with pytest.raises(ValueError, match="b, c"):
        require({"a": "x"}, "a", "b", "c")
    assert coerce_bool(True) and coerce_bool("Yes") and not coerce_bool("no")


def test_local_mode_returns_payload_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ACQUIREKIT_OUTPUT_BUCKET", raising=False)
    payload = {"json_path": "/x/y.json"}
    assert build_response({"output_dir": "/x"}, payload) == payload


@pytest.fixture
def deployed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    monkeypatch.setenv("ACQUIREKIT_OUTPUT_BUCKET", BUCKET)
    monkeypatch.setenv("ACQUIREKIT_OUTPUT_PREFIX", "security/")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setattr(lambda_utils, "DEFAULT_OUTPUT_DIR", str(tmp_path / "out"))
    monkeypatch.setattr(lambda_utils, "_INPUT_DIR", tmp_path / "in")
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket=BUCKET)
        yield s3


def test_deployed_mode_stages_inputs_and_publishes_outputs(deployed: Any) -> None:
    deployed.put_object(Bucket=BUCKET, Key="discovery/run1/inventory.json", Body=b'{"a": 1}')
    params = parse_parameters(
        {"inventory_path": f"s3://{BUCKET}/discovery/run1/inventory.json", "output_dir": "/etc"},
        None,
    )
    assert Path(params["inventory_path"]).read_text() == '{"a": 1}'
    # The model cannot choose where the Lambda writes.
    out = Path(params["output_dir"])
    assert out.parent.name == "out"
    out.mkdir(parents=True)
    (out / "scorecard.json").write_text("{}")

    result = build_response(params, {"json_path": str(out / "scorecard.json"), "n": 2})

    key = f"security/{out.name}/scorecard.json"
    assert result["json_path"] == f"s3://{BUCKET}/{key}"
    assert result["output_location"] == f"s3://{BUCKET}/security/{out.name}/"
    assert result["n"] == 2
    assert deployed.get_object(Bucket=BUCKET, Key=key)["Body"].read() == b"{}"


@pytest.mark.parametrize(
    "value",
    [
        "/etc/passwd",
        "s3://other-bucket/k.json",
        f"s3://{BUCKET}/../secret.json",
    ],
)
def test_deployed_mode_rejects_other_locations(deployed: Any, value: str) -> None:
    with pytest.raises(ValueError, match="path arguments must be"):
        parse_parameters({"plan_path": value}, None)


def test_uploads_use_the_bucket_kms_key(deployed: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Live bug: the bucket policy denies a PutObject without SSE-KMS and the project key."""
    key_arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"
    monkeypatch.setenv("ACQUIREKIT_OUTPUT_KMS_KEY_ARN", key_arn)
    params = parse_parameters({"output_dir": "/etc"}, None)
    out = Path(params["output_dir"])
    out.mkdir(parents=True)
    (out / "x.json").write_text("{}")
    build_response(params, {"json_path": str(out / "x.json")})
    head = deployed.head_object(Bucket=BUCKET, Key=f"security/{out.name}/x.json")
    assert head["ServerSideEncryption"] == "aws:kms"
    assert head["SSEKMSKeyId"] == key_arn
