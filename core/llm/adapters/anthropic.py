"""Anthropic Messages with ordered signed content blocks and explicit cache breakpoints."""

import json
from collections.abc import Iterable, Iterator

from ..types import (
    Json,
    NormalizedRequest,
    NormalizedResponse,
    StreamEvent,
    UsageMetrics,
    tool_call,
)


def _block(part: Json) -> Json:
    if part["type"] != "image_url":
        return dict(part)
    url = part["image_url"]["url"]
    if url.startswith("data:"):
        mime, data = url[5:].split(";base64,", 1)
        source = {"type": "base64", "media_type": mime, "data": data}
    else:
        source = {"type": "url", "url": url}
    block = {"type": "image", "source": source}
    if "cache_control" in part:
        block["cache_control"] = part["cache_control"]
    return block


_INPUT_BLOCKS = {"text", "image", "image_url", "document", "search_result"}


def _input_data(value, *, tool=False):
    if isinstance(value, list):
        return [
            _input_data(v, tool=tool)
            for v in value
            if not isinstance(v, dict)
            or v.get("type") not in {"thinking", "redacted_thinking", "tool_use"}
        ]
    if isinstance(value, dict):
        tool = tool or value.get("type") == "tool_result"
        return {
            k: _input_data(v, tool=tool)
            for k, v in value.items()
            if not tool or k != "cache_control"
        }
    return value


def _tool_result(block: Json) -> Json:
    result = _input_data(block, tool=True)
    if isinstance(result.get("content"), list):
        result["content"] = [
            _block(p) for p in result["content"] if p["type"] in _INPUT_BLOCKS
        ]
    return result


_NON_CACHEABLE_ASSISTANT_BLOCKS = {"thinking", "redacted_thinking", "tool_result"}


def _apply_planned_cache_control(blocks: list[Json], cache_control: Json | None) -> None:
    if not cache_control:
        return
    for idx in range(len(blocks) - 1, -1, -1):
        if blocks[idx].get("type") not in _NON_CACHEABLE_ASSISTANT_BLOCKS:
            blocks[idx] = {**blocks[idx], "cache_control": cache_control}
            return


def _blocks(msg: Json) -> list[Json]:
    content = msg.get("content")
    inline_cc = (
        next(
            (
                part["cache_control"]
                for part in content
                if isinstance(part, dict)
                and part.get("type") != "tool_result"
                and "cache_control" in part
            ),
            None,
        )
        if msg["role"] == "assistant" and isinstance(content, list)
        else None
    )
    planned_cc = msg.get("cache_control") or inline_cc
    if msg["role"] == "assistant" and msg.get("anthropic_content_blocks"):
        blocks = [
            _tool_result(b) if b["type"] == "tool_result" else dict(b)
            for b in msg["anthropic_content_blocks"]
        ]
        _apply_planned_cache_control(blocks, planned_cc)
        return blocks
    if msg["role"] == "tool":
        return [
            _tool_result(
                {
                    "type": "tool_result",
                    "tool_use_id": msg["tool_call_id"],
                    "content": content,
                }
            )
        ]
    blocks = []
    if msg["role"] == "assistant" and isinstance(msg.get("reasoning_details"), list):
        for detail in msg["reasoning_details"]:
            if isinstance(detail, dict) and detail.get("type") in ("thinking", "redacted_thinking"):
                blocks.append(dict(detail))
    if isinstance(content, list):
        for part in content:
            if part["type"] == "tool_result":
                blocks.append(_tool_result(part))
            elif msg["role"] == "assistant":
                blocks.append(_block(part))
            elif part["type"] in _INPUT_BLOCKS:
                blocks.append(_block(_input_data(part)))
    if isinstance(content, str) and content:
        blocks.append({"type": "text", "text": content})
    for call in msg.get("tool_calls", []) if msg["role"] == "assistant" else ():
        fn = call["function"]
        blocks.append(
            {
                "type": "tool_use",
                "id": call["id"],
                "name": fn["name"],
                "input": json.loads(fn["arguments"]),
            }
        )
    if msg["role"] == "assistant":
        _apply_planned_cache_control(blocks, planned_cc)
    elif blocks and blocks[-1]["type"] != "tool_result" and "cache_control" in msg:
        blocks[-1]["cache_control"] = msg["cache_control"]
    return blocks


class AnthropicAdapter:
    version = "v1"
    auth_header = "x-api-key"
    default_headers = {"anthropic-version": "2023-06-01"}

    def request(
        self, request: NormalizedRequest, model: str, stream: bool
    ) -> tuple[str, Json]:
        system, messages = [], []
        for index, msg in enumerate(request.messages):
            blocks = _blocks(msg)
            if msg["role"] == "tool" and index in request.tool_cache_breakpoints:
                blocks[0]["cache_control"] = request.tool_cache_breakpoints[index]
            if msg["role"] in ("system", "developer"):
                system.extend(blocks)
                continue
            role = "user" if msg["role"] == "tool" else msg["role"]
            if messages and messages[-1]["role"] == role:
                messages[-1]["content"].extend(blocks)
            else:
                messages.append({"role": role, "content": blocks})
        body = {
            "model": model,
            "stream": stream,
            "messages": messages,
            "max_tokens": request.max_tokens
            if request.max_tokens is not None
            else 4096,
        }
        if system:
            body["system"] = system
        if request.tools:
            tools = []
            for tool in request.tools:
                fn = tool["function"]
                item = {
                    "name": fn["name"],
                    "description": fn.get("description", ""),
                    "input_schema": fn.get("parameters", {"type": "object"}),
                }
                if "cache_control" in tool:
                    item["cache_control"] = tool["cache_control"]
                tools.append(item)
            body["tools"] = tools
        if request.thinking is not None:
            body["thinking"] = request.thinking
        if request.temperature is not None:
            body["temperature"] = request.temperature
        return "messages", body

    def parse(self, body: Json) -> NormalizedResponse:
        blocks = body["content"]
        text = "".join(b["text"] for b in blocks if b["type"] == "text")
        thoughts = "".join(b["thinking"] for b in blocks if b["type"] == "thinking")
        calls = [
            tool_call(b["id"], b["name"], b["input"])
            for b in blocks
            if b["type"] == "tool_use"
        ]
        raw = body.get("usage") or {}
        cached = raw.get("cache_read_input_tokens", 0)
        created = raw.get("cache_creation_input_tokens", 0)
        inputs = raw.get("input_tokens", 0) + cached + created
        outputs = raw.get("output_tokens", 0)
        thoughts_used = (raw.get("output_tokens_details") or {}).get(
            "thinking_tokens", 0
        )
        stop = {
            "max_tokens": "length",
            "tool_use": "tool_calls",
            "refusal": "content_filter",
        }.get(body.get("stop_reason"), "stop")
        replay: Json = {"anthropic_content_blocks": blocks}
        reasoning_details = [
            dict(b) for b in blocks if b.get("type") in ("thinking", "redacted_thinking")
        ]
        if reasoning_details:
            replay["reasoning_details"] = reasoning_details
        return NormalizedResponse(
            text,
            calls,
            thoughts,
            UsageMetrics(
                inputs, outputs, inputs + outputs, cached, thoughts_used, created
            ),
            stop,
            replay,
            body.get("model", ""),
        )

    def events(self, frames: Iterable[Json]) -> Iterator[StreamEvent]:
        blocks, arguments, message = {}, {}, {}
        for frame in frames:
            kind = frame["type"]
            if kind == "message_start":
                message = frame["message"]
            elif kind == "content_block_start":
                blocks[frame["index"]] = frame["content_block"]
            elif kind == "content_block_delta":
                index, delta = frame["index"], frame["delta"]
                block = blocks[index]
                field = {
                    "text_delta": "text",
                    "thinking_delta": "thinking",
                    "signature_delta": "signature",
                }.get(delta["type"])
                if field:
                    block[field] = block.get(field, "") + delta[field]
                    if field != "signature":
                        yield StreamEvent(
                            "text" if field == "text" else "reasoning", delta[field]
                        )
                elif delta["type"] == "input_json_delta":
                    arguments.setdefault(index, []).append(delta["partial_json"])
            elif kind == "content_block_stop":
                index = frame["index"]
                if index in arguments:
                    blocks[index]["input"] = json.loads("".join(arguments.pop(index)))
            elif kind == "message_delta":
                message.update(frame["delta"])
                message.setdefault("usage", {}).update(frame.get("usage") or {})
            elif kind == "message_stop":
                message["content"] = [blocks[i] for i in sorted(blocks)]
                yield StreamEvent("done", response=self.parse(message))
                return
        raise EOFError("Incomplete Anthropic stream")
