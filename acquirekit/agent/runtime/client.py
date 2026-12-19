"""Call a deployed AgentCore Runtime (boto3 ``bedrock-agentcore``, SigV4)."""

from __future__ import annotations

import json
import uuid
from typing import Any

import boto3
from botocore.config import Config

# A turn can run several tools in a row; the Runtime allows 15 minutes per request.
_READ_TIMEOUT_SECONDS = 900


def invoke_runtime(
    runtime_arn: str,
    prompt: str,
    *,
    region: str,
    session_id: str | None = None,
    client: Any | None = None,
) -> str:
    """Send ``prompt`` to the Runtime and return the agent's reply text.

    ``session_id`` must be at least 33 characters (an AgentCore rule). A new
    one is generated when omitted; reuse it to continue a conversation.
    """
    if not runtime_arn.startswith("arn:") or ":runtime/" not in runtime_arn:
        raise ValueError(
            "runtime ARN must look like arn:aws:bedrock-agentcore:<region>:<account>:runtime/<id>"
        )
    agentcore = client or boto3.client(
        "bedrock-agentcore",
        region_name=region,
        config=Config(read_timeout=_READ_TIMEOUT_SECONDS, retries={"max_attempts": 2}),
    )
    response = agentcore.invoke_agent_runtime(
        agentRuntimeArn=runtime_arn,
        runtimeSessionId=session_id or f"acquirekit-{uuid.uuid4().hex}",
        contentType="application/json",
        accept="application/json",
        payload=json.dumps({"prompt": prompt}).encode("utf-8"),
    )
    body: str = response["response"].read().decode("utf-8")
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return body
    if isinstance(parsed, dict) and "result" in parsed:
        return str(parsed["result"])
    return json.dumps(parsed, indent=2)
