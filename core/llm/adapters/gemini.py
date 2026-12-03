"""Gemini generateContent. Retain native parts for signed multi-turn function calling."""

import json
from collections.abc import Iterable, Iterator
from urllib.parse import quote
from uuid import uuid4

from ..types import (
    Json,
    NormalizedRequest,
    NormalizedResponse,
    StreamEvent,
    UsageMetrics,
    tool_call,
)


def _parts(content) -> list[Json]:
    if isinstance(content, str):
        return [{"text": content}] if content else []
    result = []
    for part in content or []:
        if part["type"] == "text":
            result.append({"text": part["text"]})
        elif part["type"] == "image_url":
            url = part["image_url"]["url"]
            if url.startswith("data:"):
                mime, data = url[5:].split(";base64,", 1)
                result.append({"inlineData": {"mimeType": mime, "data": data}})
            else:
                result.append({"fileData": {"fileUri": url}})
        else:
            raise ValueError("Unsupported Gemini content part")
    return result


def _history(messages: list[Json]) -> Json:
    contents, system, functions = [], [], {}
    for msg in messages:
        if msg["role"] in ("system", "developer"):
            system.extend(_parts(msg["content"]))
            continue
        role = "model" if msg["role"] == "assistant" else "user"
        if msg["role"] == "tool":
            name, native_id = functions[msg["tool_call_id"]]
            response = {"name": name, "response": {"output": msg["content"]}}
            if native_id:
                response["id"] = native_id
            parts = [{"functionResponse": response}]
        else:
            native = msg.get("gemini_parts")
            parts = list(native) if native else _parts(msg.get("content"))
            native_calls = [p["functionCall"] for p in parts if "functionCall" in p]
            for index, call in enumerate(msg.get("tool_calls", [])):
                fn = call["function"]
                if native:
                    native_id = native_calls[index].get("id")
                else:
                    native_id = None
                    parts.append(
                        {
                            "functionCall": {
                                "name": fn["name"],
                                "args": json.loads(fn["arguments"]),
                            }
                        }
                    )
                functions[call["id"]] = (fn["name"], native_id)
        if contents and contents[-1]["role"] == role:
            contents[-1]["parts"].extend(parts)
        else:
            contents.append({"role": role, "parts": parts})
    body = {"contents": contents}
    if system:
        body["systemInstruction"] = {"parts": system}
    return body


class GeminiAdapter:
    version = "v1beta"
    auth_header = "x-goog-api-key"

    def request(
        self, request: NormalizedRequest, model: str, stream: bool
    ) -> tuple[str, Json]:
        body = _history(request.messages)
        if request.tools:
            declarations = []
            for tool in request.tools:
                fn = tool["function"]
                decl = {"name": fn["name"], "description": fn.get("description", "")}
                if "parameters" in fn:
                    decl["parametersJsonSchema"] = fn["parameters"]
                declarations.append(decl)
            body["tools"] = [{"functionDeclarations": declarations}]
        config = {
            "maxOutputTokens": request.max_tokens,
            "temperature": request.temperature,
        }
        if any(value is not None for value in config.values()):
            body["generationConfig"] = {
                k: v for k, v in config.items() if v is not None
            }
        method = "streamGenerateContent?alt=sse" if stream else "generateContent"
        return f"models/{quote(model.removeprefix('models/'), safe='')}:{method}", body

    def parse(self, body: Json) -> NormalizedResponse:
        if not body.get("candidates") and (body.get("promptFeedback") or {}).get(
            "blockReason"
        ):
            candidate = {"finishReason": "SAFETY"}
        else:
            candidate = body["candidates"][0]
        parts = candidate.get("content", {}).get("parts", [])
        calls = []
        for part in parts:
            if "functionCall" in part:
                fn = part["functionCall"]
                calls.append(
                    tool_call(
                        fn.get("id") or f"call_{uuid4().hex}",
                        fn["name"],
                        fn.get("args", {}),
                    )
                )
        text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        reasoning = "".join(p.get("text", "") for p in parts if p.get("thought"))
        raw = body.get("usageMetadata") or {}
        thoughts = raw.get("thoughtsTokenCount", 0)
        inputs = raw.get("promptTokenCount", 0)
        outputs = raw.get("candidatesTokenCount", 0) + thoughts
        usage = UsageMetrics(
            inputs,
            outputs,
            raw.get("totalTokenCount", inputs + outputs),
            raw.get("cachedContentTokenCount", 0),
            thoughts,
        )
        stop = {
            "MAX_TOKENS": "length",
            "SAFETY": "content_filter",
            "RECITATION": "content_filter",
            "BLOCKLIST": "content_filter",
            "PROHIBITED_CONTENT": "content_filter",
        }.get(candidate.get("finishReason"), "tool_calls" if calls else "stop")
        return NormalizedResponse(
            text,
            calls,
            reasoning,
            usage,
            stop,
            {"gemini_parts": parts},
            body.get("modelVersion", ""),
        )

    def events(self, frames: Iterable[Json]) -> Iterator[StreamEvent]:
        parts, usage, finish, model = [], {}, "", ""
        for frame in frames:
            usage = frame.get("usageMetadata") or usage
            model = frame.get("modelVersion", model)
            if not frame.get("candidates"):
                if (frame.get("promptFeedback") or {}).get("blockReason"):
                    yield StreamEvent("done", response=self.parse(frame))
                    return
                continue
            candidate = frame["candidates"][0]
            finish = candidate.get("finishReason") or finish
            for part in candidate.get("content", {}).get("parts", []):
                parts.append(part)
                if text := part.get("text"):
                    yield StreamEvent(
                        "reasoning" if part.get("thought") else "text", text
                    )
        if not finish:
            raise EOFError("Incomplete Gemini stream")
        yield StreamEvent(
            "done",
            response=self.parse(
                {
                    "modelVersion": model,
                    "usageMetadata": usage,
                    "candidates": [
                        {"content": {"parts": parts}, "finishReason": finish}
                    ],
                }
            ),
        )
