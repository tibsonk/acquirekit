"""Adapter for the Lambda tools behind an Amazon Bedrock AgentCore Gateway.

Gateway shape (see the AgentCore Gateway Lambda target guide):

* ``event`` is the flat map of tool arguments, as declared in the tool's
  ``inputSchema``. There is no ``parameters`` list and no wrapper.
* ``context.client_context.custom["bedrockAgentCoreToolName"]`` names the
  tool as ``<target>___<tool>``.
* The return value is any JSON-serialisable object. The Gateway passes it on.

Files cannot move between Lambda invocations, so tools hand data over through
the outputs bucket. When ``ACQUIREKIT_OUTPUT_BUCKET`` is set (deployed mode):

* ``*_path`` arguments must be ``s3://<outputs bucket>/<key>`` and are
  downloaded to ``/tmp`` before the handler runs. A model cannot point a tool
  at any other bucket or at a local file.
* Every file a handler writes is uploaded to
  ``s3://<bucket>/<ACQUIREKIT_OUTPUT_PREFIX><run id>/`` and the ``*_path``
  and ``output_dir`` values in the result become those S3 URIs.

Without the bucket variable (local runs, tests) paths pass through unchanged.
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import Any

import boto3

# Bandit B108 is a false positive here: the only writable path in Lambda
DEFAULT_OUTPUT_DIR = "/tmp/outputs"  # noqa: S108  # nosec B108
_INPUT_DIR = Path("/tmp/inputs")  # noqa: S108  # nosec B108
_TOOL_NAME_DELIMITER = "___"
_BUCKET_ENV = "ACQUIREKIT_OUTPUT_BUCKET"
_PREFIX_ENV = "ACQUIREKIT_OUTPUT_PREFIX"
_KMS_KEY_ENV = "ACQUIREKIT_OUTPUT_KMS_KEY_ARN"


def tool_name(context: Any) -> str | None:
    """Tool name from the Gateway context, with the ``<target>___`` prefix removed."""
    custom = getattr(getattr(context, "client_context", None), "custom", None) or {}
    full = custom.get("bedrockAgentCoreToolName")
    if not isinstance(full, str) or not full:
        return None
    return full.split(_TOOL_NAME_DELIMITER, 1)[-1]


def _bucket() -> str:
    return os.environ.get(_BUCKET_ENV, "").strip()


def _s3_client() -> Any:
    return boto3.client("s3")


def _stage_input(value: str, bucket: str) -> str:
    """Download ``s3://<bucket>/<key>`` into /tmp and return the local path."""
    prefix = f"s3://{bucket}/"
    if not value.startswith(prefix) or ".." in value.split("/"):
        raise ValueError(f"path arguments must be s3://{bucket}/<key>")
    key = value[len(prefix) :]
    target = _INPUT_DIR / uuid.uuid4().hex / Path(key).name
    target.parent.mkdir(parents=True, exist_ok=True)
    _s3_client().download_file(bucket, key, str(target))
    return str(target)


def parse_parameters(
    event: dict[str, Any], context: Any = None, *, tool: str | None = None
) -> dict[str, Any]:
    """Return the tool arguments from a Gateway ``event``.

    ``tool`` is the tool this handler implements; a different tool name in the
    context raises ``ValueError``. In deployed mode this also stages ``*_path``
    inputs and fixes ``output_dir`` to a per-invocation directory.
    """
    called = tool_name(context)
    if tool and called and called != tool:
        raise ValueError(f"this function implements {tool!r}, not {called!r}")
    params = {k: v for k, v in (event or {}).items() if isinstance(k, str) and k}
    bucket = _bucket()
    if bucket:
        for name, value in params.items():
            if name.endswith("_path") and isinstance(value, str) and value:
                params[name] = _stage_input(value, bucket)
        params["output_dir"] = str(Path(DEFAULT_OUTPUT_DIR) / uuid.uuid4().hex)
    return params


def require(params: dict[str, Any], *names: str) -> None:
    """Raise ``ValueError`` naming every required parameter that is missing."""
    missing = [n for n in names if not params.get(n)]
    if missing:
        raise ValueError(f"missing required parameter(s): {', '.join(missing)}")


def coerce_bool(value: Any) -> bool:
    """Interpret the bool or string forms a caller may send for a boolean."""
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"true", "1", "yes"}


def _rewrite(value: Any, local_root: str, s3_root: str) -> Any:
    if isinstance(value, str) and value.startswith(local_root):
        return s3_root + value[len(local_root) :]
    if isinstance(value, dict):
        return {k: _rewrite(v, local_root, s3_root) for k, v in value.items()}
    if isinstance(value, list):
        return [_rewrite(v, local_root, s3_root) for v in value]
    return value


def build_response(params: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    """Return ``payload``; in deployed mode first upload the handler's output files.

    File paths in the result become ``s3://`` URIs that the next tool can take
    as a ``*_path`` argument.
    """
    bucket = _bucket()
    output_dir = params.get("output_dir")
    if not bucket or not output_dir or not Path(output_dir).is_dir():
        return payload
    run_id = Path(output_dir).name
    prefix = f"{os.environ.get(_PREFIX_ENV, '')}{run_id}/"
    client = _s3_client()
    for path in sorted(p for p in Path(output_dir).rglob("*") if p.is_file()):
        key = prefix + path.relative_to(output_dir).as_posix()
        # Live bug: the bucket policy denies a PutObject without SSE-KMS and this key, so the
        # upload failed with AccessDenied.
        encryption: dict[str, str] = {}
        key_arn = os.environ.get(_KMS_KEY_ENV, "").strip()
        if key_arn:
            encryption = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": key_arn}
        client.put_object(Bucket=bucket, Key=key, Body=path.read_bytes(), **encryption)
    result = _rewrite(payload, str(output_dir), f"s3://{bucket}/{prefix.rstrip('/')}")
    result["output_location"] = f"s3://{bucket}/{prefix}"
    return result  # type: ignore[no-any-return]
