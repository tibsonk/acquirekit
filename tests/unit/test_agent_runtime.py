"""AgentCore Runtime app: settings, prompt handling, tool wiring (Bedrock and Gateway mocked)."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from acquirekit import cli
from acquirekit.agent.bedrock_config import BedrockConfigError
from acquirekit.agent.runtime import agent as runtime_agent
from acquirekit.agent.runtime.client import invoke_runtime
from acquirekit.agent.runtime.local import run_local
from acquirekit.agent.runtime.settings import RuntimeSettings, system_prompt

ARN = "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/acquirekit_agent-AbCdEfGhIj"
SETTINGS = RuntimeSettings(
    region="us-east-1", model_id="us.model", gateway_url="https://gw.test/mcp"
)


class FakeToolClient:
    """Stands in for the Gateway MCP client."""

    def __init__(self) -> None:
        self.entered = 0
        self.exited = 0

    def __enter__(self) -> FakeToolClient:
        self.entered += 1
        return self

    def __exit__(self, *_: object) -> None:
        self.exited += 1

    def list_tools_sync(self) -> list[str]:
        return ["tool-a", "tool-b"]


def test_settings_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACQUIREKIT_REGION", "eu-west-1")
    monkeypatch.setenv("ACQUIREKIT_GATEWAY_URL", " https://gw.test/mcp ")
    monkeypatch.setenv("ACQUIREKIT_GUARDRAIL_ID", "gr-1")
    monkeypatch.setenv("ACQUIREKIT_GUARDRAIL_VERSION", "3")
    monkeypatch.delenv("ACQUIREKIT_MODEL_ID", raising=False)
    s = RuntimeSettings.from_env()
    assert s.region == "eu-west-1"
    assert s.model_id == "eu.anthropic.claude-sonnet-4-6"
    assert s.gateway_url == "https://gw.test/mcp"
    assert (s.guardrail_id, s.guardrail_version) == ("gr-1", "3")


def test_settings_need_a_region(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("ACQUIREKIT_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", "/nonexistent")
    with pytest.raises(BedrockConfigError):
        RuntimeSettings.from_env()


def test_system_prompt_is_read_only() -> None:
    assert "read-only" in system_prompt()


@pytest.mark.parametrize("bad", [None, "", "   ", 5, "x" * (runtime_agent.MAX_PROMPT_CHARS + 1)])
def test_validate_prompt_rejects(bad: object) -> None:
    with pytest.raises(ValueError):
        runtime_agent.validate_prompt(bad)


def test_run_prompt_connects_lists_tools_and_runs_the_agent() -> None:
    client = FakeToolClient()
    seen: dict[str, Any] = {}

    def factory(settings: RuntimeSettings, tools: list[Any]) -> Any:
        seen["tools"] = tools
        return lambda prompt: f"echo: {prompt}"

    out = runtime_agent.run_prompt("hi", SETTINGS, tool_client=client, agent_factory=factory)
    assert out == "echo: hi"
    assert seen["tools"] == ["tool-a", "tool-b"]
    assert (client.entered, client.exited) == (1, 1)


def test_run_prompt_closes_the_client_when_the_agent_fails() -> None:
    client = FakeToolClient()

    def factory(settings: RuntimeSettings, tools: list[Any]) -> Any:
        def boom(prompt: str) -> str:
            raise RuntimeError("model failed")

        return boom

    with pytest.raises(RuntimeError):
        runtime_agent.run_prompt("hi", SETTINGS, tool_client=client, agent_factory=factory)
    assert client.exited == 1


def test_gateway_client_needs_a_url() -> None:
    pytest.importorskip("strands")
    pytest.importorskip("mcp_proxy_for_aws")
    empty = RuntimeSettings(region="us-east-1", model_id="m", gateway_url="")
    with pytest.raises(ValueError, match="ACQUIREKIT_GATEWAY_URL"):
        runtime_agent.gateway_client(empty)
    assert runtime_agent.gateway_client(SETTINGS) is not None


def test_build_agent_uses_profile_and_guardrail() -> None:
    pytest.importorskip("strands")
    s = RuntimeSettings(
        region="us-east-1",
        model_id="us.anthropic.claude-sonnet-4-6",
        gateway_url="x",
        guardrail_id="gr-1",
        guardrail_version="2",
    )
    agent: Any = runtime_agent.build_agent(s, [])
    config = agent.model.get_config()
    assert config["model_id"] == "us.anthropic.claude-sonnet-4-6"
    assert (config["guardrail_id"], config["guardrail_version"]) == ("gr-1", "2")
    assert "read-only" in str(agent.system_prompt)


def test_handle_and_http_entrypoint(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("bedrock_agentcore")
    from starlette.testclient import TestClient

    from acquirekit.agent.runtime import app as runtime_app

    result = runtime_app.handle(
        {"prompt": "go"},
        SETTINGS,
        tool_client=FakeToolClient(),
        agent_factory=lambda s, t: lambda p: "done",
    )
    assert result == {"result": "done"}
    for bad in ({}, {"prompt": 3}, "text"):
        with pytest.raises(ValueError):
            runtime_app.handle(bad, SETTINGS, tool_client=FakeToolClient())  # type: ignore[arg-type]

    monkeypatch.setattr(runtime_app, "handle", lambda payload: {"result": payload["prompt"]})
    http = TestClient(runtime_app.app)
    assert http.get("/ping").status_code == 200
    reply = http.post("/invocations", json={"prompt": "hello"})
    assert reply.status_code == 200
    assert reply.json() == {"result": "hello"}


def test_local_flow_runs_all_tools_offline(tmp_path: Path) -> None:
    text = run_local("Assess it.", tmp_path)
    assert "Security gaps:" in text and "Conflicts:" in text and "Merge plan: 3 phases" in text
    assert (tmp_path / "conflict_report.json").exists()
    assert (tmp_path / "merge_plan.json").exists()


def test_cli_agent_local(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["agent", "local", "--output-dir", str(tmp_path)]) == 0
    assert "Merge plan:" in capsys.readouterr().out


class FakeAgentCore:
    def __init__(self, body: bytes) -> None:
        self.body = body
        self.kwargs: dict[str, Any] = {}

    def invoke_agent_runtime(self, **kwargs: Any) -> dict[str, Any]:
        self.kwargs = kwargs
        return {"response": io.BytesIO(self.body)}


def test_invoke_runtime_sends_prompt_and_returns_result() -> None:
    fake = FakeAgentCore(json.dumps({"result": "the plan"}).encode())
    assert invoke_runtime(ARN, "plan it", region="us-east-1", client=fake) == "the plan"
    assert fake.kwargs["agentRuntimeArn"] == ARN
    assert json.loads(fake.kwargs["payload"]) == {"prompt": "plan it"}
    assert len(fake.kwargs["runtimeSessionId"]) >= 33


def test_invoke_runtime_keeps_session_and_handles_other_bodies() -> None:
    session = "s" * 40
    fake = FakeAgentCore(b"plain text")
    out = invoke_runtime(ARN, "x", region="us-east-1", session_id=session, client=fake)
    assert out == "plain text"
    assert fake.kwargs["runtimeSessionId"] == session
    other = FakeAgentCore(b'{"error": "bad"}')
    assert '"error"' in invoke_runtime(ARN, "x", region="us-east-1", client=other)


def test_invoke_runtime_rejects_a_bad_arn() -> None:
    with pytest.raises(ValueError, match="runtime ARN"):
        invoke_runtime("arn:aws:s3:::bucket", "x", region="us-east-1", client=FakeAgentCore(b""))


def test_cli_agent_invoke(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("ACQUIREKIT_AGENT_RUNTIME_ARN", raising=False)
    assert cli.main(["agent", "invoke", "--prompt", "x"]) == 2
    assert "runtime-arn" in capsys.readouterr().err

    import acquirekit.agent.runtime.client as client_module

    monkeypatch.setattr(
        client_module, "invoke_runtime", lambda arn, prompt, **kw: f"{arn}|{prompt}"
    )
    argv = ["agent", "invoke", "--prompt", "hi", "--runtime-arn", ARN, "--region", "us-east-1"]
    assert cli.main(argv) == 0
    assert f"{ARN}|hi" in capsys.readouterr().out
