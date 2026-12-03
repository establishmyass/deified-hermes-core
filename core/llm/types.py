"""Shared request, response, endpoint and streaming contracts for native model wires."""

from __future__ import annotations

import json
import math
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

WireStyle = Literal["openai_chat", "openai_responses", "anthropic", "gemini"]
Json = dict[str, Any]


@dataclass(frozen=True)
class ProviderEndpoint:
    """A bare origin uses the native API version. A URL with a path is the full API base."""

    id: str
    name: str
    wire_style: WireStyle | str  # Registered plugins may supply additional names.
    base_url: str
    default_model: str
    models: list[str] = field(default_factory=list)
    api_key_ciphertext: str = field(default="", repr=False)
    extra_headers: dict[str, str] = field(default_factory=dict, repr=False)
    timeout_sec: float = 60
    enabled: bool = True
    api_key_hint: str = ""
    auth_mode: Literal["api_key", "bearer"] = "api_key"

    def __post_init__(self):
        url = urlsplit(self.base_url)
        if (
            url.scheme not in {"http", "https"}
            or not url.hostname
            or url.username is not None
            or url.password is not None
            or url.query
            or url.fragment
        ):
            raise ValueError(
                "Supply an HTTP(S) base URL without credentials, query or fragment"
            )
        if not all((self.id, self.name, self.wire_style, self.default_model)):
            raise ValueError(
                "An endpoint requires an id, name, wire style and default model"
            )
        if not math.isfinite(self.timeout_sec) or self.timeout_sec <= 0:
            raise ValueError("Endpoint timeout must be positive and finite")
        if not isinstance(self.enabled, bool):
            raise ValueError("Endpoint enabled must be a boolean")
        if not isinstance(self.models, list) or not all(
            isinstance(m, str) for m in self.models
        ):
            raise ValueError("Endpoint models must be a list of model names")
        if self.auth_mode not in ("api_key", "bearer"):
            raise ValueError("Unknown endpoint authentication mode")

    def to_public_dict(self) -> Json:
        # Even an arbitrary custom header can carry a credential.
        return dict(
            id=self.id,
            name=self.name,
            wire_style=self.wire_style,
            base_url=self.base_url,
            default_model=self.default_model,
            models=list(self.models),
            enabled=self.enabled,
            timeout_sec=self.timeout_sec,
            auth_mode=self.auth_mode,
            extra_headers=dict.fromkeys(self.extra_headers, "***"),
            api_key_hint=self.api_key_hint[-4:] if self.api_key_hint else "",
        )


@dataclass(frozen=True)
class FailoverGroup:
    id: str
    ordered_targets: list[tuple[str, str]]
    cooldown_seconds: int = 60

    def __post_init__(self):
        if (
            not self.id
            or type(self.cooldown_seconds) is not int
            or self.cooldown_seconds < 0
        ):
            raise ValueError("A group requires an id and a nonnegative cooldown")


@dataclass(frozen=True)
class NormalizedRequest:
    """Chat-format history and function tools, shared by all four adapters."""

    messages: list[Json]
    tools: list[Json] = field(default_factory=list)
    max_tokens: int | None = None
    temperature: float | None = None
    thinking: Json | None = None  # Native Anthropic thinking configuration.
    # Indexed by transcript position and supplied only by the request-local cache planner.
    tool_cache_breakpoints: dict[int, Json] = field(default_factory=dict)


@dataclass(frozen=True)
class UsageMetrics:
    """Inclusive input and output counts. Cached and reasoning counts are subsets."""

    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    cached_tokens: int = 0
    reasoning_tokens: int = 0
    cache_write_tokens: int = 0

    @classmethod
    def openai(cls, usage: Json):
        inputs = usage.get("input_tokens", usage.get("prompt_tokens", 0))
        outputs = usage.get("output_tokens", usage.get("completion_tokens", 0))
        inputs_detail = (
            usage.get("input_tokens_details")
            or usage.get("prompt_tokens_details")
            or {}
        )
        outputs_detail = (
            usage.get("output_tokens_details")
            or usage.get("completion_tokens_details")
            or {}
        )
        return cls(
            inputs,
            outputs,
            usage.get("total_tokens", inputs + outputs),
            inputs_detail.get("cached_tokens", 0),
            outputs_detail.get("reasoning_tokens", 0),
        )


def tool_call(call_id: str, name: str, arguments: Any) -> Json:
    return {
        "type": "function",
        "id": call_id,
        "function": {
            "name": name,
            "arguments": arguments
            if isinstance(arguments, str)
            else json.dumps(arguments),
        },
    }


@dataclass(frozen=True)
class NormalizedResponse:
    content: str = ""
    tool_calls: list[Json] = field(default_factory=list)
    reasoning: str = ""
    usage: UsageMetrics = field(default_factory=UsageMetrics)
    finish_reason: str = "stop"
    replay: Json = field(default_factory=dict, repr=False)
    model: str = ""

    def to_message(self) -> Json:
        """Append this assistant message before tool results to retain native replay data."""
        message = {"role": "assistant", "content": self.content, **self.replay}
        if self.tool_calls:
            message["tool_calls"] = self.tool_calls
        return message


@dataclass(frozen=True)
class StreamEvent:
    """Incremental visible/thinking text followed by one complete, replayable response."""

    type: Literal["text", "reasoning", "done"]
    text: str = ""
    response: NormalizedResponse | None = None


class WireAdapter(Protocol):
    version: str
    auth_header: str

    def request(
        self, request: NormalizedRequest, model: str, stream: bool
    ) -> tuple[str, Json]: ...
    def parse(self, body: Json) -> NormalizedResponse: ...
    def events(self, frames: Iterable[Json]) -> Iterator[StreamEvent]: ...
