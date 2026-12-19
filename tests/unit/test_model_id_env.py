"""ACQUIREKIT_MODEL_ID overrides the default Bedrock model ID (gap G-39)."""

from __future__ import annotations

import json
from io import BytesIO
from typing import Any
from unittest.mock import MagicMock

import pytest

from src.agent.tools.merge_plan import MergePlanGenerator
from src.agent.tools.security import ClaudeAnalyzer, EnvironmentInventory, SecurityBaseline

_DEFAULT = "anthropic.claude-sonnet-4-20250514"


def test_merge_plan_model_id_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ACQUIREKIT_MODEL_ID", raising=False)
    assert MergePlanGenerator()._model_id == _DEFAULT
    monkeypatch.setenv("ACQUIREKIT_MODEL_ID", "example.model-v1")
    assert MergePlanGenerator()._model_id == "example.model-v1"
    assert MergePlanGenerator(model_id="explicit.model")._model_id == "explicit.model"


def test_security_analyzer_uses_env_model_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACQUIREKIT_MODEL_ID", "example.model-v1")
    client = MagicMock()
    body = json.dumps({"content": [{"text": "[]"}]}).encode()
    client.invoke_model.return_value = {"body": BytesIO(body)}
    analyzer = ClaudeAnalyzer()
    monkeypatch.setattr(analyzer, "_get_bedrock_client", lambda: client)
    inventory: Any = MagicMock(spec=EnvironmentInventory)
    baseline: Any = MagicMock(spec=SecurityBaseline)
    monkeypatch.setattr(analyzer, "_build_prompt", lambda inv, base: ("system", "user"))
    analyzer.analyze(inventory, baseline)
    assert client.invoke_model.call_args.kwargs["modelId"] == "example.model-v1"
