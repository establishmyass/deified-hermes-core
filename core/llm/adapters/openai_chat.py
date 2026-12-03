"""OpenAI-compatible chat completions, including interleaved parallel tool-call deltas."""

from collections.abc import Iterable, Iterator

from ..types import (
    Json,
    NormalizedRequest,
    NormalizedResponse,
    StreamEvent,
    UsageMetrics,
    tool_call,
)


class ChatAdapter:
    version = "v1"
    auth_header = "Authorization"

    def request(
        self, request: NormalizedRequest, model: str, stream: bool
    ) -> tuple[str, Json]:
        messages = []
        for message in request.messages:
            item = {
                key: message[key]
                for key in (
                    "role",
                    "name",
                    "content",
                    "tool_calls",
                    "tool_call_id",
                    "reasoning_content",
                )
                if key in message
            }
            if isinstance(item.get("content"), list):
                item["content"] = [
                    {k: v for k, v in part.items() if k != "cache_control"}
                    for part in item["content"]
                ]
            if item.get("tool_calls"):
                item["tool_calls"] = [
                    tool_call(
                        c["id"], c["function"]["name"], c["function"]["arguments"]
                    )
                    for c in item["tool_calls"]
                ]
            messages.append(item)
        body = {"model": model, "messages": messages, "stream": stream}
        if stream:
            body["stream_options"] = {"include_usage": True}
        if request.tools:
            body["tools"] = [
                {"type": t["type"], "function": t["function"]} for t in request.tools
            ]
        if request.max_tokens is not None:
            body["max_completion_tokens"] = request.max_tokens
        if request.temperature is not None:
            body["temperature"] = request.temperature
        return "chat/completions", body

    def parse(self, body: Json) -> NormalizedResponse:
        choice = body["choices"][0]
        msg = choice["message"]
        reasoning = msg.get("reasoning_content") or msg.get("reasoning") or ""
        return NormalizedResponse(
            msg.get("content") or msg.get("refusal") or "",
            msg.get("tool_calls") or [],
            reasoning,
            UsageMetrics.openai(body.get("usage") or {}),
            choice.get("finish_reason") or "stop",
            {"reasoning_content": reasoning} if reasoning else {},
            body.get("model", ""),
        )

    def events(self, frames: Iterable[Json]) -> Iterator[StreamEvent]:
        content, reasoning, calls = [], [], {}
        model, finish, usage = "", None, {}
        for frame in frames:
            model = frame.get("model", model)
            usage = frame.get("usage") or usage
            for choice in frame["choices"]:
                if choice.get("index", 0) != 0:
                    continue
                finish = choice.get("finish_reason") or finish
                delta = choice["delta"]
                if text := delta.get("content") or delta.get("refusal"):
                    content.append(text)
                    yield StreamEvent("text", text)
                if thought := delta.get("reasoning_content") or delta.get("reasoning"):
                    reasoning.append(thought)
                    yield StreamEvent("reasoning", thought)
                for chunk in delta.get("tool_calls") or []:
                    call = calls.setdefault(
                        chunk["index"],
                        {
                            "id": "",
                            "type": "function",
                            "function": {"name": "", "arguments": ""},
                        },
                    )
                    call["id"] += chunk.get("id") or ""
                    for key in ("name", "arguments"):
                        call["function"][key] += (chunk.get("function") or {}).get(
                            key
                        ) or ""
        if not finish:
            raise EOFError("Incomplete chat stream")
        message = {
            "content": "".join(content),
            "reasoning_content": "".join(reasoning),
            "tool_calls": [calls[i] for i in sorted(calls)],
        }
        yield StreamEvent(
            "done",
            response=self.parse(
                {
                    "model": model,
                    "usage": usage,
                    "choices": [{"message": message, "finish_reason": finish}],
                }
            ),
        )
