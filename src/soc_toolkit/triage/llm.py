"""LLM clients behind one small interface.

``AnthropicLLM`` calls the Claude Messages API with tool use. ``ScriptedLLM`` replays a
fixed list of model turns: the tests use it, and so does the offline demo, which lets
anyone run the full agent loop (tools, guardrails, report) without an API key.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

DEFAULT_MODEL = "claude-sonnet-5-5"


@dataclass
class LLMResponse:
    content: list[dict[str, Any]]
    stop_reason: str


class LLMClient(Protocol):
    def create(self, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse: ...


class AnthropicLLM:
    def __init__(self, model: str = DEFAULT_MODEL, max_tokens: int = 4096, client: Any = None) -> None:
        if client is None:
            try:
                import anthropic
            except ImportError as exc:  # pragma: no cover - depends on the environment
                raise RuntimeError("Install the AI extra: pip install -e '.[ai]'") from exc
            client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY
        self.client = client
        self.model = model
        self.max_tokens = max_tokens

    def create(self, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse:
        response = self.client.messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=system,
            tools=tools,
            messages=messages,
        )
        content = []
        for block in response.content:
            if block.type == "text":
                content.append({"type": "text", "text": block.text})
            elif block.type == "tool_use":
                content.append({"type": "tool_use", "id": block.id, "name": block.name, "input": block.input})
        return LLMResponse(content=content, stop_reason=response.stop_reason)


class ScriptedLLM:
    """Returns pre-written turns in order and records what it was sent."""

    def __init__(self, turns: list[list[dict[str, Any]]]) -> None:
        self._turns = list(turns)
        self.requests: list[list[dict]] = []

    @classmethod
    def from_file(cls, path: str | Path) -> ScriptedLLM:
        with Path(path).open(encoding="utf-8") as handle:
            return cls(json.load(handle)["turns"])

    def create(self, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse:
        self.requests.append(json.loads(json.dumps(messages)))
        if not self._turns:
            raise RuntimeError("scripted model has no turns left")
        content = self._turns.pop(0)
        uses_tools = any(block["type"] == "tool_use" for block in content)
        return LLMResponse(content=content, stop_reason="tool_use" if uses_tools else "end_turn")
