"""AgentCore Runtime entry point (HTTP protocol: POST /invocations, GET /ping, port 8080).

Request:  ``{"prompt": "Assess account 123456789012 ..."}``
Response: ``{"result": "<agent reply>"}``

Run locally with ``python -m acquirekit.agent.runtime.app`` (needs the ``agent`` extra
and AWS credentials), or use ``acquirekit agent local`` for an offline run.
"""

from __future__ import annotations

import logging
from typing import Any

from bedrock_agentcore.runtime import BedrockAgentCoreApp

from acquirekit.agent.runtime.agent import AgentFactory, build_agent, run_prompt, validate_prompt
from acquirekit.agent.runtime.settings import RuntimeSettings

logger = logging.getLogger(__name__)
app = BedrockAgentCoreApp()


def handle(
    payload: dict[str, Any],
    settings: RuntimeSettings | None = None,
    *,
    tool_client: Any | None = None,
    agent_factory: AgentFactory = build_agent,
) -> dict[str, str]:
    """Run one request. Bad input raises ``ValueError``; the SDK reports it as an error."""
    prompt = validate_prompt(payload.get("prompt") if isinstance(payload, dict) else None)
    result = run_prompt(
        prompt,
        settings or RuntimeSettings.from_env(),
        tool_client=tool_client,
        agent_factory=agent_factory,
    )
    return {"result": result}


@app.entrypoint
def invoke(payload: dict[str, Any], context: Any = None) -> dict[str, str]:  # noqa: ARG001
    """AgentCore Runtime handler."""
    return handle(payload)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    app.run()
