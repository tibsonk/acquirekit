"""Runtime settings, read from the environment the Runtime container is given."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from acquirekit.agent import bedrock_config

GATEWAY_URL_ENV = "ACQUIREKIT_GATEWAY_URL"
SYSTEM_PROMPT_FILE = Path(__file__).resolve().parents[1] / "prompts" / "system_prompt.txt"
# The agent calls the Gateway as this AWS service when it signs requests (SigV4).
GATEWAY_SIGNING_SERVICE = "bedrock-agentcore"


@dataclass(frozen=True)
class RuntimeSettings:
    """Where the agent finds its model and its tools."""

    region: str
    model_id: str
    gateway_url: str
    guardrail_id: str | None = None
    guardrail_version: str | None = None
    max_tokens: int = 4096

    @classmethod
    def from_env(cls) -> RuntimeSettings:
        """Build the settings; raises ``BedrockConfigError`` when the region is unset."""
        region = bedrock_config.resolve_region()
        guardrail = bedrock_config.guardrail_kwargs()
        return cls(
            region=region,
            model_id=bedrock_config.resolve_model_id(region=region),
            gateway_url=os.environ.get(GATEWAY_URL_ENV, "").strip(),
            guardrail_id=guardrail.get("guardrailIdentifier"),
            guardrail_version=guardrail.get("guardrailVersion"),
            max_tokens=bedrock_config.max_tokens(4096),
        )


def system_prompt() -> str:
    """The agent's system prompt."""
    return SYSTEM_PROMPT_FILE.read_text(encoding="utf-8")
