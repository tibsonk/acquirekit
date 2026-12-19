"""Build the Strands agent and run one prompt against it."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from acquirekit.agent.runtime.settings import (
    GATEWAY_SIGNING_SERVICE,
    RuntimeSettings,
    system_prompt,
)

logger = logging.getLogger(__name__)

MAX_PROMPT_CHARS = 20_000

# Live bug: the MCP client waits 30 s for a reply by default, but the security and merge-plan
# tools call Claude for about a minute and discovery can run up to the Lambda limit of 900 s.
TOOL_TIMEOUT_SECONDS = 900

# ``(settings, tools) -> callable(prompt) -> reply``. Tests and the local mode
# pass their own factory.
AgentFactory = Callable[[RuntimeSettings, list[Any]], Callable[[str], Any]]


def gateway_client(settings: RuntimeSettings) -> Any:
    """MCP client for the Gateway. Requests are signed with SigV4 by the runtime role."""
    from mcp_proxy_for_aws.client import aws_iam_streamablehttp_client  # type: ignore[import-untyped]
    from strands.tools.mcp import MCPClient

    if not settings.gateway_url:
        raise ValueError("ACQUIREKIT_GATEWAY_URL is not set")
    return MCPClient(
        lambda: aws_iam_streamablehttp_client(
            endpoint=settings.gateway_url,
            aws_service=GATEWAY_SIGNING_SERVICE,
            aws_region=settings.region,
            timeout=TOOL_TIMEOUT_SECONDS,
        )
    )


def build_agent(settings: RuntimeSettings, tools: list[Any]) -> Callable[[str], Any]:
    """Strands agent on Claude through the inference profile, with the optional Guardrail."""
    from strands import Agent
    from strands.models import BedrockModel

    model_config: dict[str, Any] = {
        "model_id": settings.model_id,
        "max_tokens": settings.max_tokens,
        "temperature": 0.0,
    }
    if settings.guardrail_id:
        model_config["guardrail_id"] = settings.guardrail_id
        model_config["guardrail_version"] = settings.guardrail_version or "DRAFT"
    model = BedrockModel(region_name=settings.region, **model_config)
    return Agent(model=model, tools=tools, system_prompt=system_prompt(), callback_handler=None)


def validate_prompt(prompt: object) -> str:
    """Return the prompt, or raise ``ValueError`` for a missing, non-text or oversized one."""
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("payload needs a non-empty 'prompt' string")
    if len(prompt) > MAX_PROMPT_CHARS:
        raise ValueError(f"prompt is longer than {MAX_PROMPT_CHARS} characters")
    return prompt


def run_prompt(
    prompt: str,
    settings: RuntimeSettings,
    *,
    tool_client: Any | None = None,
    agent_factory: AgentFactory = build_agent,
) -> str:
    """Connect to the tools, run the agent on ``prompt`` and return its reply as text."""
    client = tool_client if tool_client is not None else gateway_client(settings)
    with client:
        tools = list(client.list_tools_sync())
        logger.info("agent starting", extra={"tool_count": len(tools)})
        agent = agent_factory(settings, tools)
        return str(agent(validate_prompt(prompt)))
