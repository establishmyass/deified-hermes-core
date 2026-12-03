"""Native Responses input items, reasoning summaries and terminal streaming responses."""

from collections.abc import Iterable, Iterator

from ..types import (
    Json,
    NormalizedRequest,
    NormalizedResponse,
    StreamEvent,
    UsageMetrics,
    tool_call,
)


def _content(message: Json):
    content = message.get("content") or ""
    if isinstance(content, str):
        return content
    parts = []
    for part in content:
        if part["type"] == "image_url":
            image = {"type": "input_image", "image_url": part["image_url"]["url"]}
            if "detail" in part["image_url"]:
                image["detail"] = part["image_url"]["detail"]
            parts.append(image)
        else:
            parts.append({"type": "input_text", "text": part["text"]})
    return parts


class ResponsesAdapter:
    version = "v1"
    auth_header = "Authorization"

    def request(
        self, request: NormalizedRequest, model: str, stream: bool
    ) -> tuple[str, Json]:
        items = []
        for msg in request.messages:
            if msg["role"] == "tool":
                items.append(
                    {
                        "type": "function_call_output",
                        "call_id": msg["tool_call_id"],
                        "output": _content(msg),
                    }
                )
                continue
            items.extend(msg.get("codex_reasoning_items", []))
            if msg.get("content") or not msg.get("tool_calls"):
                items.append({"role": msg["role"], "content": _content(msg)})
            for call in msg.get("tool_calls", []):
                fn = call["function"]
                items.append(
                    {
                        "type": "function_call",
                        "call_id": call["id"],
                        "name": fn["name"],
                        "arguments": fn["arguments"],
                    }
                )
        body = {
            "model": model,
            "input": items,
            "stream": stream,
            "store": False,
            "include": ["reasoning.encrypted_content"],
        }
        if request.tools:
            body["tools"] = [
                {"type": "function", **tool["function"]} for tool in request.tools
            ]
        if request.max_tokens is not None:
            body["max_output_tokens"] = request.max_tokens
        if request.temperature is not None:
            body["temperature"] = request.temperature
        return "responses", body

    def parse(self, body: Json) -> NormalizedResponse:
        text, calls, reasoning, summaries = [], [], [], []
        for item in body["output"]:
            if item["type"] == "message":
                text.extend(
                    p.get("text") or p.get("refusal", "") for p in item["content"]
                )
            elif item["type"] == "function_call":
                calls.append(
                    tool_call(item["call_id"], item["name"], item["arguments"])
                )
            elif item["type"] == "reasoning":
                reasoning.append(
                    {
                        k: v
                        for k, v in item.items()
                        if k
                        in ("type", "id", "summary", "encrypted_content", "content")
                    }
                )
                summaries.extend(s["text"] for s in item.get("summary", []))
        stop = "tool_calls" if calls else "stop"
        if body.get("status") == "incomplete":
            reason = (body.get("incomplete_details") or {}).get("reason")
            stop = "content_filter" if reason == "content_filter" else "length"
        return NormalizedResponse(
            "".join(text),
            calls,
            "\n".join(summaries),
            UsageMetrics.openai(body.get("usage") or {}),
            stop,
            {"codex_reasoning_items": reasoning} if reasoning else {},
            body.get("model", ""),
        )

    def events(self, frames: Iterable[Json]) -> Iterator[StreamEvent]:
        for frame in frames:
            kind = frame["type"]
            if kind in ("response.output_text.delta", "response.refusal.delta"):
                yield StreamEvent("text", frame["delta"])
            elif kind == "response.reasoning_summary_text.delta":
                yield StreamEvent("reasoning", frame["delta"])
            elif kind in ("response.completed", "response.incomplete"):
                yield StreamEvent("done", response=self.parse(frame["response"]))
                return
        raise EOFError("Incomplete Responses stream")
