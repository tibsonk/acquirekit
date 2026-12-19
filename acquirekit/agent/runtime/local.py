"""Run the agent flow offline: bundled sample data, in-process tools, canned model answers.

``acquirekit agent local`` uses this. It exercises the same ``run_prompt`` path as
the deployed Runtime. Two parts differ: the tools are the Lambda handlers called
in-process (through the Gateway adapter) instead of a Gateway, and a scripted agent
that calls the tools in order replaces the Claude agent. No AWS call is made.

Discovery is skipped because it needs a live account; the sample inventory stands in.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from acquirekit.agent.runtime.agent import run_prompt
from acquirekit.agent.runtime.settings import RuntimeSettings

_DATA = Path(__file__).resolve().parents[2] / "demo_data"
_PARENT_ACCOUNT_ID = "987654321098"


@dataclass(frozen=True)
class LocalTool:
    """A Gateway tool backed by an in-process handler."""

    name: str  # <target>___<tool>, as the Gateway names it
    handler: Callable[[dict[str, Any], Any], Any]

    def __call__(self, **arguments: Any) -> dict[str, Any]:
        context = SimpleNamespace(
            client_context=SimpleNamespace(custom={"bedrockAgentCoreToolName": self.name})
        )
        result: dict[str, Any] = self.handler(arguments, context)
        return result


class LocalGateway:
    """Stands in for the MCP client: a context manager that lists tools."""

    def __enter__(self) -> LocalGateway:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def list_tools_sync(self) -> list[LocalTool]:
        from acquirekit.agent.tools import conflicts, merge_plan, security, tracker

        return [
            LocalTool("security___assess", security.lambda_handler),
            LocalTool("conflicts___detect", conflicts.lambda_handler),
            LocalTool("merge-plan___generate", merge_plan.lambda_handler),
            LocalTool("tracker___track", tracker.lambda_handler),
        ]


def scripted_agent_factory(output_dir: Path) -> Callable[..., Callable[[str], str]]:
    """An agent that runs assess, detect, generate and track in order on the sample data."""

    def factory(_settings: RuntimeSettings, tools: list[Any]) -> Callable[[str], str]:
        by_name = {t.name.split("___", 1)[1]: t for t in tools}

        def agent(prompt: str) -> str:
            inventory = _DATA / "acquired_inventory.json"
            out = str(output_dir)
            scorecard = by_name["assess"](inventory_path=str(inventory), output_dir=out)
            conflicts = by_name["detect"](
                acquired_path=str(inventory),
                parent_path=str(_DATA / "sample_parent_baseline.json"),
                output_dir=out,
            )
            plan = by_name["generate"](
                inventory_path=str(inventory),
                conflicts_path=conflicts["json_path"],
                parent_account_id=_PARENT_ACCOUNT_ID,
                output_dir=out,
            )
            status = by_name["track"](plan_path=plan["paths"]["json"], output_dir=out)
            return (
                f"Request: {prompt}\n"
                f"Security gaps: {scorecard['total_gaps']}\n"
                f"Conflicts: {conflicts['total_conflicts']}\n"
                f"Merge plan: {plan['phases']} phases, {plan['total_estimated_weeks']} weeks\n"
                f"Plan completion: {status['completion_percentage']}%\n"
                f"Reports: {out}"
            )

        return agent

    return factory


def run_local(prompt: str, output_dir: Path) -> str:
    """Run ``prompt`` through the offline agent and return its reply."""
    from acquirekit.demo import offline_bedrock

    output_dir.mkdir(parents=True, exist_ok=True)
    settings = RuntimeSettings(
        region="us-east-1", model_id="demo-offline-model", gateway_url="local"
    )
    with offline_bedrock(output_dir):
        return run_prompt(
            prompt,
            settings,
            tool_client=LocalGateway(),
            agent_factory=scripted_agent_factory(output_dir),
        )
