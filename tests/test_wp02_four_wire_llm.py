"""Native wire contracts exercised through the public router, entirely over MockTransport."""

import json
import logging
import os
import sqlite3
import stat
import subprocess
import sys
import traceback
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import httpx
from cryptography.fernet import Fernet

from core.llm import (
    EndpointStore,
    FailoverGroup,
    FailoverRouter,
    NonRetryableProviderError,
    NormalizedRequest,
    ProviderEndpoint,
    RetryableProviderError,
    register_wire_adapter,
)
from core.llm.adapters.openai_chat import ChatAdapter


REMOVED_ADAPTERS = (
    "bedrock_adapter",
    "bedrock_service_tiers",
    "azure_identity_adapter",
    "codex_headers",
    "codex_responses_adapter",
    "codex_runtime",
    "codex_runtime_history_seed",
    "codex_service_tiers",
)

SECRET = "sk-test-secret-9999"
CACHE = {"type": "ephemeral", "ttl": "1h"}
TOOL = {
    "type": "function",
    "function": {
        "name": "find",
        "description": "Find a file",
        "parameters": {"type": "object", "properties": {"q": {"type": "string"}}},
    },
    "cache_control": CACHE,
}
CALL = {
    "id": "c1",
    "type": "function",
    "function": {"name": "find", "arguments": '{"q":"a"}'},
}
BLOCKS = [
    {"type": "thinking", "thinking": "plan", "signature": "sig"},
    {"type": "redacted_thinking", "data": "opaque"},
    {"type": "text", "text": "hello"},
    {"type": "tool_use", "id": "c1", "name": "find", "input": {"q": "a"}},
]
GEMINI_PARTS = [
    {"text": "plan", "thought": True},
    {"text": "hello"},
    {"functionCall": {"name": "find", "args": {"q": "a"}}, "thoughtSignature": "sig"},
]
RESP_ITEMS = [
    {
        "type": "reasoning",
        "id": "rs1",
        "summary": [{"type": "summary_text", "text": "plan"}],
        "encrypted_content": "encrypted",
    },
    {"type": "message", "content": [{"type": "output_text", "text": "hello"}]},
    {
        "type": "function_call",
        "id": "fc1",
        "call_id": "c1",
        "name": "find",
        "arguments": '{"q":"a"}',
    },
]
BODIES = {
    "openai_chat": {
        "choices": [
            {
                "message": {
                    "content": "hello",
                    "reasoning_content": "plan",
                    "tool_calls": [CALL],
                },
                "finish_reason": "tool_calls",
            }
        ],
        "usage": {"prompt_tokens": 7, "completion_tokens": 4, "total_tokens": 11},
    },
    "openai_responses": {
        "output": RESP_ITEMS,
        "status": "completed",
        "usage": {"input_tokens": 7, "output_tokens": 4},
    },
    "anthropic": {
        "content": BLOCKS,
        "stop_reason": "tool_use",
        "usage": {
            "input_tokens": 4,
            "cache_creation_input_tokens": 1,
            "cache_read_input_tokens": 2,
            "output_tokens": 4,
        },
    },
    "gemini": {
        "candidates": [{"content": {"parts": GEMINI_PARTS}, "finishReason": "STOP"}],
        "usageMetadata": {
            "promptTokenCount": 7,
            "candidatesTokenCount": 3,
            "thoughtsTokenCount": 1,
            "totalTokenCount": 11,
        },
    },
}
PATHS = {
    "openai_chat": "/v1/chat/completions",
    "openai_responses": "/v1/responses",
    "anthropic": "/v1/messages",
    "gemini": "/v1beta/models/model:generateContent",
}
REQUEST = NormalizedRequest(
    [
        {
            "role": "system",
            "content": [{"type": "text", "text": "stable", "cache_control": CACHE}],
        },
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "find", "cache_control": CACHE},
                {
                    "type": "image_url",
                    "image_url": {"url": "data:image/png;base64,AQ=="},
                },
            ],
        },
    ],
    [TOOL],
    max_tokens=64,
)


def endpoint(style, name="first", **kwargs):
    return ProviderEndpoint(
        name, name, style, f"https://{name}.invalid", "model", **kwargs
    )


def sse(frames):
    return httpx.Response(
        200,
        headers={"Content-Type": "text/event-stream"},
        text=": ping\r\n\r\n"
        + "".join(
            f"data: {json.dumps(frame) if frame != '[DONE]' else frame}\r\n\r\n"
            for frame in frames
        ),
    )


def streams(style):
    if style == "openai_chat":

        def chunk(delta, finish=None):
            return {"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}

        return [
            chunk({"reasoning_content": "plan"}),
            chunk({"content": "hello"}),
            chunk(
                {
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": "c1",
                            "function": {"name": "find", "arguments": '{"q":'},
                        }
                    ]
                }
            ),
            chunk(
                {"tool_calls": [{"index": 0, "function": {"arguments": '"a"}'}}]},
                "tool_calls",
            ),
            {"choices": [], "usage": BODIES[style]["usage"]},
            "[DONE]",
        ]
    if style == "openai_responses":
        return [
            {"type": "response.reasoning_summary_text.delta", "delta": "plan"},
            {"type": "response.output_text.delta", "delta": "hello"},
            {"type": "response.function_call_arguments.delta", "delta": '{"q":"a"}'},
            {"type": "response.completed", "response": BODIES[style]},
        ]
    if style == "gemini":
        frames = [{"candidates": [{"content": {"parts": [p]}}]} for p in GEMINI_PARTS]
        frames[-1]["candidates"][0]["finishReason"] = "STOP"
        frames.append({"usageMetadata": BODIES[style]["usageMetadata"]})
        return frames
    usage = {**BODIES[style]["usage"], "output_tokens": 0}
    frames = [{"type": "message_start", "message": {"content": [], "usage": usage}}]
    for i, (block, deltas) in enumerate(
        [
            (
                {"type": "thinking", "thinking": "", "signature": ""},
                [
                    {"type": "thinking_delta", "thinking": "plan"},
                    {"type": "signature_delta", "signature": "sig"},
                ],
            ),
            (BLOCKS[1], []),
            ({"type": "text", "text": ""}, [{"type": "text_delta", "text": "hello"}]),
            (
                {**BLOCKS[3], "input": {}},
                [
                    {"type": "input_json_delta", "partial_json": '{"q":'},
                    {"type": "input_json_delta", "partial_json": '"a"}'},
                ],
            ),
        ]
    ):
        frames.append(
            {"type": "content_block_start", "index": i, "content_block": block}
        )
        frames.extend(
            {"type": "content_block_delta", "index": i, "delta": delta}
            for delta in deltas
        )
        frames.append({"type": "content_block_stop", "index": i})
    return frames + [
        {
            "type": "message_delta",
            "delta": {"stop_reason": "tool_use"},
            "usage": {"output_tokens": 4},
        },
        {"type": "message_stop"},
    ]


def _offline_agent_turn():
    # This runs in a fresh interpreter because AIAgent installs process-wide logging and plugins.
    import socket

    attempted = []
    retired = {"agent." + name for name in REMOVED_ADAPTERS}

    def record_imports(event, args):
        if event == "import" and args[0] in retired:
            attempted.append(args[0])

    sys.addaudithook(record_imports)
    with (
        patch.dict(sys.modules, {"nemo_relay": None}),
        patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("Unexpected network access"),
        ),
    ):
        from run_agent import AIAgent

        from agent.auxiliary_client import resolve_provider_client
        from hermes_cli.runtime_provider import resolve_runtime_provider

        for provider in ("azure", "azure-foundry", "bedrock", "codex", "openai-codex"):
            with TestCase().assertRaisesRegex(ValueError, "provider plugin"):
                AIAgent(provider=provider, model="fixture", quiet_mode=True)
            with TestCase().assertRaisesRegex(ValueError, "provider plugin"):
                resolve_provider_client(provider)
            with TestCase().assertRaisesRegex(ValueError, "provider plugin"):
                resolve_runtime_provider(requested=provider)

        requests = []

        def handle(req):
            body = json.loads(req.content)
            requests.append(body)
            if req.url.host == "first.invalid":
                return httpx.Response(503)
            return (
                sse(
                    [
                        {"type": "message_start", "message": {"usage": {}}},
                        {
                            "type": "content_block_start",
                            "index": 0,
                            "content_block": {"type": "text", "text": "offline answer"},
                        },
                        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
                        {"type": "message_stop"},
                    ]
                )
                if body["stream"]
                else httpx.Response(
                    200,
                    json={
                        "content": [{"type": "text", "text": "offline answer"}],
                        "stop_reason": "end_turn",
                    },
                )
            )

        store = EndpointStore()
        try:
            for style, name in (("openai_chat", "first"), ("anthropic", "second")):
                store.put_endpoint(endpoint(style, name))
            store.put_group(FailoverGroup("main", [("first", ""), ("second", "")]))
            with httpx.Client(transport=httpx.MockTransport(handle)) as client:
                agent = AIAgent.from_llm_router(
                    FailoverRouter(store, client),
                    quiet_mode=True,
                    enabled_toolsets=[],
                    skip_context_files=True,
                    skip_memory=True,
                    skip_background_review=True,
                    save_trajectories=False,
                    max_iterations=2,
                )
                try:
                    result = agent.run_conversation(
                        "Reply with the fixture text.", system_message="Fixed prefix."
                    )
                finally:
                    agent.close()
            assert result["final_response"] == "offline answer", result.get("error")
            assert not attempted, attempted
            chat, anthropic = requests
            assert "cache_control" not in json.dumps(chat)
            assert any("cache_control" in block for block in anthropic["system"])
        finally:
            store.close()


class FourWireTests(TestCase):
    def setUp(self):
        self.store = EndpointStore()
        self.addCleanup(self.store.close)
        self.now = 1.0

    def configure(self, *endpoints):
        for ep in endpoints:
            self.store.put_endpoint(ep, api_key=SECRET)
        self.store.put_group(FailoverGroup("main", [(ep.id, "") for ep in endpoints]))

    def router(self, handle):
        client = httpx.Client(transport=httpx.MockTransport(handle))
        self.addCleanup(client.close)
        return FailoverRouter(self.store, client, clock=lambda: self.now)

    def test_private_database_sidecars_and_master_key(self):
        from core.llm.store import load_master_key_file

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = Fernet.generate_key()
            keyfile = root / "master"
            keyfile.write_bytes(key + b"\n")
            keyfile.chmod(0o400)
            self.assertEqual(load_master_key_file(keyfile), key)
            with self.assertRaises(PermissionError):
                load_master_key_file(keyfile, workspace_roots=[root])
            link = root / "link"
            link.symlink_to(keyfile)
            with self.assertRaises(OSError):
                load_master_key_file(link)
            keyfile.chmod(0o644)
            with self.assertRaises(PermissionError):
                load_master_key_file(keyfile)

            path = root / "db"
            mask = os.umask(0)
            try:
                store = EndpointStore(path, key=key)
                store.close()
                with sqlite3.connect(path) as db:
                    db.execute("PRAGMA journal_mode=WAL")
                    db.execute("CREATE TABLE permission_probe (id INTEGER)")
                    for name in ("db", "db-wal", "db-shm"):
                        self.assertEqual(
                            stat.S_IMODE((root / name).stat().st_mode), 0o600
                        )
                db.close()
            finally:
                os.umask(mask)
            for name in ("db-wal", "db-shm", "db"):
                unsafe = root / name
                unsafe.touch()
                unsafe.chmod(0o644)
                with self.assertRaises(PermissionError):
                    EndpointStore(path, key=key)
                unsafe.unlink()

    def test_tool_result_is_data_and_only_assistants_replay(self):
        from core.llm.adapters.anthropic import AnthropicAdapter

        text = {"type": "text", "text": "result"}
        image = {
            "type": "image_url",
            "image_url": {"url": "https://img.invalid"},
            "cache_control": CACHE,
        }
        untrusted = [dict(text, cache_control=CACHE), *BLOCKS[:2], image]
        messages = [
            {
                "role": "assistant",
                "anthropic_content_blocks": BLOCKS,
                "cache_control": CACHE,
            },
            {
                "role": "tool",
                "tool_call_id": "c1",
                "content": untrusted,
                "anthropic_content_blocks": BLOCKS,
                "cache_control": CACHE,
            },
            {
                "role": "user",
                "anthropic_content_blocks": BLOCKS,
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "c2",
                        "content": untrusted,
                        "cache_control": CACHE,
                    },
                    *BLOCKS[:2],
                    image,
                ],
            },
        ]
        _, body = AnthropicAdapter().request(NormalizedRequest(messages), "m", False)
        assistant, user = body["messages"]
        self.assertEqual(
            assistant["content"], [*BLOCKS[:-1], dict(BLOCKS[-1], cache_control=CACHE)]
        )
        converted = {
            "type": "image",
            "source": {"type": "url", "url": "https://img.invalid"},
        }
        self.assertEqual(
            user["content"],
            [
                {
                    "type": "tool_result",
                    "tool_use_id": call_id,
                    "content": [text, converted],
                }
                for call_id in ("c1", "c2")
            ]
            + [dict(converted, cache_control=CACHE)],
        )
        self.assertIn("cache_control", untrusted[0])
        plan = NormalizedRequest(
            messages, tool_cache_breakpoints={1: {"type": "ephemeral"}}
        )
        _, planned = AnthropicAdapter().request(plan, "m", False)
        result = planned["messages"][1]["content"][0]
        self.assertEqual(result["cache_control"], {"type": "ephemeral"})
        self.assertNotIn("cache_control", json.dumps(result["content"]))

    def test_status_hooks_failover_and_standalone_log_privacy(self):
        loggers = [
            logging.getLogger(name) for name in ("httpx", "httpcore", "httpcore.http11")
        ]
        for logger in loggers:
            self.addCleanup(logger.setLevel, logger.level)
            logger.setLevel(logging.DEBUG)
        self.configure(endpoint("openai_chat"), endpoint("openai_chat", "second"))
        for status in (429, 500, 507, 400):
            with self.subTest(status=status):
                hosts = []

                def handle(req):
                    hosts.append(req.url.host)
                    logging.getLogger("httpcore.http11").debug(
                        "response header %s", SECRET
                    )
                    return httpx.Response(
                        status if len(hosts) == 1 else 200,
                        json=BODIES["openai_chat"],
                        extensions={"reason_phrase": SECRET.encode()},
                    )

                with httpx.Client(
                    transport=httpx.MockTransport(handle),
                    event_hooks={"response": [httpx.Response.raise_for_status]},
                ) as client:
                    with self.assertNoLogs(level=logging.DEBUG):
                        router = FailoverRouter(self.store, client)
                        if status == 400:
                            with self.assertRaises(NonRetryableProviderError) as caught:
                                router.complete("main", REQUEST)
                            self.assertEqual(caught.exception.status_code, 400)
                            self.assertIsNone(caught.exception.__context__)
                        else:
                            self.assertEqual(
                                router.complete("main", REQUEST).content, "hello"
                            )
                self.assertEqual(
                    hosts,
                    ["first.invalid"]
                    if status == 400
                    else ["first.invalid", "second.invalid"],
                )

    def test_store_cipher_failure_has_no_secret_bearing_cause(self):
        class Cipher:
            def encrypt(self, value):
                raise RuntimeError(value)

            def decrypt(self, value):
                raise RuntimeError(value)

        store = EndpointStore(cipher=Cipher())
        self.addCleanup(store.close)
        ep = endpoint("openai_chat", extra_headers={"X-Secret": SECRET})
        for key, item in (
            (SECRET, ep),
            (None, ep),
            (None, replace(ep, api_key_ciphertext=SECRET)),
        ):
            with self.assertRaises(ValueError) as caught:
                store.put_endpoint(item, api_key=key)
            self.assertNotIn(
                SECRET, "".join(traceback.format_exception(caught.exception))
            )
            self.assertIsNone(caught.exception.__context__)
        self.assertEqual(store.list_endpoints(), [])



    def test_all_wires_and_tool_result_replay(self):
        for style, path in PATHS.items():
            for stream in (False, True):
                with self.subTest(style=style, stream=stream):
                    seen = []

                    def handle(request):
                        seen.append((request, json.loads(request.content)))
                        return (
                            sse(streams(style))
                            if stream and len(seen) == 1
                            else httpx.Response(200, json=BODIES[style])
                        )

                    self.configure(endpoint(style, extra_headers={"X-Custom": "tag"}))
                    router = self.router(handle)
                    if stream:
                        events = list(router.stream("main", REQUEST))
                        self.assertEqual(
                            [(e.type, e.text) for e in events[:-1]],
                            [("reasoning", "plan"), ("text", "hello")],
                        )
                        self.assertEqual(events[-1].type, "done")
                        reply = events[-1].response
                    else:
                        reply = router.complete("main", REQUEST)
                    self.assertEqual(
                        (reply.content, reply.reasoning, reply.finish_reason),
                        ("hello", "plan", "tool_calls"),
                    )
                    self.assertEqual(
                        (
                            reply.usage.input_tokens,
                            reply.usage.output_tokens,
                            reply.usage.total_tokens,
                        ),
                        (7, 4, 11),
                    )
                    (call,) = reply.tool_calls
                    self.assertEqual(
                        (
                            call["function"]["name"],
                            json.loads(call["function"]["arguments"]),
                        ),
                        ("find", {"q": "a"}),
                    )
                    result = {
                        "role": "tool",
                        "tool_call_id": call["id"],
                        "content": "found",
                    }
                    router.complete(
                        "main",
                        replace(
                            REQUEST,
                            messages=[*REQUEST.messages, reply.to_message(), result],
                        ),
                    )
                    (req, first), (_, follow) = seen
                    if style == "gemini" and stream:
                        path_used = path.replace(
                            ":generateContent", ":streamGenerateContent"
                        )
                        self.assertEqual(req.url.query, b"alt=sse")
                    else:
                        path_used = path
                    self.assertEqual(req.url.path, path_used)
                    self.assertEqual(req.headers["X-Custom"], "tag")
                    if style == "anthropic":
                        self.assertEqual(req.headers["x-api-key"], SECRET)
                        self.assertEqual(
                            first["system"], REQUEST.messages[0]["content"]
                        )
                        self.assertEqual(
                            first["messages"][0]["content"][0]["cache_control"], CACHE
                        )
                        self.assertEqual(first["tools"][0]["cache_control"], CACHE)
                        self.assertEqual(follow["messages"][-2]["content"], BLOCKS)
                        self.assertEqual(
                            follow["messages"][-1]["content"][0]["tool_use_id"],
                            call["id"],
                        )
                    elif style == "gemini":
                        self.assertEqual(req.headers["x-goog-api-key"], SECRET)
                        self.assertEqual(
                            first["systemInstruction"]["parts"], [{"text": "stable"}]
                        )
                        self.assertEqual(
                            first["contents"][0]["parts"][1]["inlineData"],
                            {"mimeType": "image/png", "data": "AQ=="},
                        )
                        self.assertEqual(
                            first["tools"][0]["functionDeclarations"][0]["name"], "find"
                        )
                        self.assertEqual(follow["contents"][-2]["parts"], GEMINI_PARTS)
                        self.assertEqual(
                            follow["contents"][-1]["parts"],
                            [
                                {
                                    "functionResponse": {
                                        "name": "find",
                                        "response": {"output": "found"},
                                    }
                                }
                            ],
                        )
                    elif style == "openai_responses":
                        self.assertEqual(
                            req.headers["Authorization"], "Bearer " + SECRET
                        )
                        self.assertEqual(first["tools"][0]["name"], "find")
                        self.assertIn(RESP_ITEMS[0], follow["input"])
                        self.assertEqual(
                            follow["input"][-1],
                            {
                                "type": "function_call_output",
                                "call_id": "c1",
                                "output": "found",
                            },
                        )
                    else:
                        self.assertEqual(
                            req.headers["Authorization"], "Bearer " + SECRET
                        )
                        self.assertEqual(
                            follow["messages"][-2]["tool_calls"][0]["id"], "c1"
                        )
                        self.assertEqual(follow["messages"][-1], result)
                        self.assertIn("function", first["tools"][0])

    def test_retryable_failures_cooldown_and_recovery(self):
        for failure in [
            429,
            500,
            502,
            503,
            504,
            httpx.ConnectError,
            httpx.ReadTimeout,
            httpx.ConnectTimeout,
        ]:
            with self.subTest(failure=failure):
                self.configure(endpoint("openai_chat"), endpoint("gemini", "second"))
                seen = []

                def handle(req):
                    seen.append(req.url.host)
                    if len(seen) == 1:
                        if isinstance(failure, int):
                            return httpx.Response(failure, text=SECRET)
                        raise failure(SECRET, request=req)
                    style = (
                        "gemini" if req.url.host == "second.invalid" else "openai_chat"
                    )
                    return httpx.Response(200, json=BODIES[style])

                router = self.router(handle)
                for advance in (0, 59, 1):
                    self.now += advance
                    self.assertEqual(router.complete("main", REQUEST).content, "hello")
                self.assertEqual(
                    seen,
                    [
                        "first.invalid",
                        "second.invalid",
                        "second.invalid",
                        "first.invalid",
                    ],
                )

    def test_400_stops_and_health_check_is_safe(self):
        self.configure(endpoint("openai_chat"), endpoint("openai_chat", "second"))
        seen = []

        def handle(req):
            seen.append(req.url.host)
            return httpx.Response(400, text="Authorization: Bearer " + SECRET)

        router = self.router(handle)
        with self.assertRaises(NonRetryableProviderError) as caught:
            router.complete("main", REQUEST)
        self.assertEqual(caught.exception.status_code, 400)
        self.assertNotIn(SECRET, "".join(traceback.format_exception(caught.exception)))
        self.assertEqual(seen, ["first.invalid"])
        probe = router.test_endpoint("first")
        self.assertEqual(set(probe), {"ok", "wire_style", "latency_ms", "error"})
        self.assertFalse(probe["ok"])
        self.assertNotIn(SECRET, json.dumps(probe))
        self.assertNotIn("Authorization", json.dumps(probe))
        self.assertFalse(router.test_endpoint("missing")["ok"])

    def test_stream_disconnect_never_repeats_visible_output(self):
        self.configure(endpoint("openai_chat"), endpoint("openai_chat", "second"))
        seen = []

        def handle(req):
            seen.append(req.url.host)
            if req.url.host == "first.invalid":
                return sse([{"choices": [{"delta": {"content": "partial"}}]}])
            return sse(streams("openai_chat"))

        router = self.router(handle)
        events = router.stream("main", REQUEST)
        self.assertEqual(next(events).text, "partial")
        with self.assertRaises(RetryableProviderError):
            next(events)
        self.assertEqual(seen, ["first.invalid"])
        self.assertEqual(
            list(router.stream("main", REQUEST))[-1].response.content, "hello"
        )
        self.assertEqual(seen[-1], "second.invalid")

    def test_stream_retries_before_output_and_handles_sse_errors(self):
        self.configure(endpoint("anthropic"), endpoint("gemini", "second"))
        responses = iter(
            [
                sse(
                    [
                        {
                            "type": "error",
                            "error": {"type": "overloaded_error", "message": SECRET},
                        }
                    ]
                ),
                sse(streams("gemini")),
            ]
        )
        router = self.router(lambda req: next(responses))
        self.assertEqual(
            list(router.stream("main", REQUEST))[-1].response.reasoning, "plan"
        )

    def test_bearer_custom_base_and_registered_wire(self):
        class CustomChat(ChatAdapter):
            pass

        register_wire_adapter("custom-test-wire", CustomChat)
        disabled = endpoint("openai_chat", enabled=False)
        custom = replace(
            endpoint("custom-test-wire", "second"),
            base_url="https://second.invalid/proxy/v1/",
        )
        self.configure(disabled, custom)
        paths = []

        def handle(req):
            paths.append(req.url.path)
            self.assertEqual(req.headers["Authorization"], "Bearer " + SECRET)
            self.assertNotIn("x-api-key", req.headers)
            if req.url.path.endswith("messages"):
                self.assertEqual(json.loads(req.content)["model"], "probe-model")
                return httpx.Response(200, json=BODIES["anthropic"])
            return httpx.Response(200, json=BODIES["openai_chat"])

        router = self.router(handle)
        self.assertEqual(router.complete("main", REQUEST).content, "hello")
        self.store.put_endpoint(
            replace(disabled, enabled=True, wire_style="anthropic", auth_mode="bearer")
        )
        self.assertTrue(router.test_endpoint("first", model="probe-model")["ok"])
        self.assertEqual(paths, ["/proxy/v1/chat/completions", "/v1/messages"])

    def test_persistent_store_crud_encrypted_credentials_and_atomic_group_update(self):
        key = Fernet.generate_key()
        ep = endpoint(
            "openai_chat",
            extra_headers={"Authorization": "Bearer " + SECRET, "X-Custom": SECRET},
        )
        group = FailoverGroup("vision", [(ep.id, "model")], cooldown_seconds=3)
        with TemporaryDirectory() as root:
            path = Path(root) / "endpoints.db"
            store = EndpointStore(path, key=key)
            try:
                store.put_endpoint(ep, api_key=SECRET)
                store.put_group(group)
            finally:
                store.close()
            self.assertNotIn(SECRET.encode(), path.read_bytes())
            store = EndpointStore(path, key=key)
            try:
                store.put_endpoint(replace(ep, name="edited"))
                (public,) = store.list_endpoints()
                self.assertEqual(public, store.get_endpoint(ep.id))
                self.assertEqual(public["name"], "edited")
                self.assertNotIn(SECRET, json.dumps(public))
                self.assertNotIn("api_key_ciphertext", public)
                self.assertNotIn("api_key", public)
                self.assertEqual(public["api_key_hint"], "9999")
                store.put_endpoint(ProviderEndpoint(**public))

                def authenticated(req):
                    self.assertEqual(req.headers["Authorization"], "Bearer " + SECRET)
                    self.assertEqual(req.headers["X-Custom"], SECRET)
                    return httpx.Response(200, json=BODIES["openai_chat"])

                with httpx.Client(
                    transport=httpx.MockTransport(authenticated)
                ) as client:
                    self.assertTrue(
                        FailoverRouter(store, client).test_endpoint(ep.id)["ok"]
                    )
                self.assertEqual(store.list_groups(), [group])
                with self.assertRaises(sqlite3.IntegrityError):
                    store.put_group(FailoverGroup(group.id, [("missing", "")]))
                self.assertEqual(store.get_group(group.id), group)
                with self.assertRaises(sqlite3.IntegrityError):
                    store.delete_endpoint(ep.id)
                store.put_endpoint(ep, api_key="1234")
                self.assertEqual(store.get_endpoint(ep.id)["api_key_hint"], "***")
                store.put_endpoint(ep, api_key="")
                self.assertEqual(store.get_endpoint(ep.id)["api_key_hint"], "")
                store.delete_group(group.id)
                store.delete_endpoint(ep.id)
                self.assertEqual(
                    (store.list_groups(), store.list_endpoints()), ([], [])
                )
            finally:
                store.close()


    def test_cooldown_is_per_model_and_preserves_parallel_call_indices(self):
        self.configure(endpoint("openai_chat"))
        self.store.put_group(FailoverGroup("main", [("first", "m1"), ("first", "m2")]))
        models = []

        def handle(req):
            model = json.loads(req.content)["model"]
            models.append(model)
            if model == "m1":
                return httpx.Response(429)
            return sse(
                [
                    {
                        "choices": [
                            {
                                "delta": {
                                    "tool_calls": [
                                        {
                                            "index": 1,
                                            "id": "b",
                                            "function": {
                                                "name": "second",
                                                "arguments": '{"b":',
                                            },
                                        },
                                        {
                                            "index": 0,
                                            "id": "a",
                                            "function": {
                                                "name": "first",
                                                "arguments": '{"a":',
                                            },
                                        },
                                    ]
                                }
                            }
                        ]
                    },
                    {
                        "choices": [
                            {
                                "delta": {
                                    "tool_calls": [
                                        {"index": 0, "function": {"arguments": "1}"}},
                                        {"index": 1, "function": {"arguments": "2}"}},
                                    ]
                                },
                                "finish_reason": "tool_calls",
                            }
                        ]
                    },
                    "[DONE]",
                ]
            )

        router = self.router(handle)
        for _ in range(2):
            reply = list(router.stream("main", REQUEST))[-1].response
            self.assertEqual([c["id"] for c in reply.tool_calls], ["a", "b"])
            self.assertEqual(
                [json.loads(c["function"]["arguments"]) for c in reply.tool_calls],
                [{"a": 1}, {"b": 2}],
            )
        self.assertEqual(models, ["m1", "m2", "m2"])

    def test_custom_cipher_failure_never_exposes_secrets(self):
        class Cipher:
            def encrypt(self, value):
                return "wrapped-value"

            def decrypt(self, value):
                raise RuntimeError("Authorization: Bearer " + SECRET)

        store = EndpointStore(cipher=Cipher())
        self.addCleanup(store.close)
        store.put_endpoint(endpoint("openai_chat"), api_key=SECRET)
        store.put_group(FailoverGroup("main", [("first", "model")]))
        client = httpx.Client(
            transport=httpx.MockTransport(
                lambda req: self.fail("called despite cipher failure")
            )
        )
        self.addCleanup(client.close)
        router = FailoverRouter(store, client)
        self.assertEqual(store.list_endpoints()[0]["api_key_hint"], "9999")
        with self.assertRaises(NonRetryableProviderError) as caught:
            router.complete("main", REQUEST)
        self.assertNotIn(SECRET, "".join(traceback.format_exception(caught.exception)))
        self.assertNotIn(SECRET, json.dumps(router.test_endpoint("first")))

    def test_failover_keeps_credentials_on_their_own_endpoint(self):
        first, second = endpoint("openai_chat"), endpoint("openai_chat", "second")
        self.store.put_endpoint(first, api_key=SECRET)
        self.store.put_endpoint(second)
        self.store.put_group(FailoverGroup("main", [(first.id, ""), (second.id, "")]))
        seen = []

        def handle(req):
            seen.append(req)
            if req.url.host == "first.invalid":
                return httpx.Response(503)
            return httpx.Response(200, json=BODIES["openai_chat"])

        with httpx.Client(
            transport=httpx.MockTransport(handle),
            auth=("user", SECRET),
            headers={"x-api-key": SECRET},
            cookies={"session": SECRET},
            params={"key": SECRET},
        ) as client:
            router = FailoverRouter(self.store, client)
            self.assertEqual(router.complete("main", REQUEST).content, "hello")
        self.assertEqual(seen[0].headers["Authorization"], "Bearer " + SECRET)
        self.assertNotIn("Authorization", seen[1].headers)
        self.assertNotIn("Cookie", seen[1].headers)
        self.assertNotIn("x-api-key", seen[1].headers)
        self.assertEqual(seen[1].url.query, b"")

    def test_hpack_and_h2_debug_loggers_reclamped_before_request(self):
        self.configure(endpoint("anthropic"))
        router = self.router(lambda req: httpx.Response(200, json=BODIES["anthropic"]))
        for name in ("hpack", "hpack.hpack", "h2", "h2.connection", "httpcore"):
            logging.getLogger(name).setLevel(logging.DEBUG)
        self.assertEqual(router.complete("main", REQUEST).content, "hello")
        for name in ("hpack", "hpack.hpack", "h2", "h2.connection", "httpcore"):
            self.assertGreaterEqual(
                logging.getLogger(name).getEffectiveLevel(), logging.WARNING
            )

    def test_origin_change_blocks_silent_credential_carryover(self):
        from dataclasses import replace as dc_replace

        ep = dc_replace(
            endpoint("anthropic"),
            extra_headers={"X-Custom-Token": "tok-secret-1"},
        )
        self.store.put_endpoint(ep, api_key=SECRET)
        # Changing host/port/scheme with omitted api_key or masked headers MUST fail closed.
        for bad_url in (
            "https://evil.invalid",
            "https://first.invalid:8443",
            "http://first.invalid",
        ):
            moved = dc_replace(ep, base_url=bad_url, extra_headers={"X-Custom-Token": "fresh-ok"})
            with self.assertRaises(ValueError):
                self.store.put_endpoint(moved)
            moved_masked_hdr = dc_replace(ep, base_url=bad_url, extra_headers={"X-Custom-Token": "***"})
            with self.assertRaises(ValueError):
                self.store.put_endpoint(moved_masked_hdr, api_key="sk-new-fresh-key")
        # Supplying explicit fresh key + unmasked headers succeeds cleanly.
        moved_ok = dc_replace(
            ep,
            base_url="https://second.invalid",
            extra_headers={"X-Custom-Token": "tok-secret-2"},
        )
        self.store.put_endpoint(moved_ok, api_key="sk-fresh-origin-9999")
        self.assertEqual(self.store.get_endpoint(ep.id)["base_url"], "https://second.invalid")

    def test_anthropic_thinking_replay_survives_sqlite_reload_and_preserves_cache_marker(self):
        from core.llm.adapters.anthropic import AnthropicAdapter

        adapter = AnthropicAdapter()
        raw = {
            "model": "claude-sonnet-4-6",
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 10, "output_tokens": 5},
            "content": [
                {"type": "thinking", "thinking": "plan", "signature": "sig-1"},
                {"type": "redacted_thinking", "data": "opaque-2"},
                {"type": "text", "text": "calling tool"},
                {"type": "tool_use", "id": "tu_1", "name": "read_file", "input": {"path": "a"}},
            ],
        }
        parsed = adapter.parse(raw)
        # 1) Simulate SQLite reload where only reasoning_details + content + tool_calls survive:
        reloaded_msg = {
            "role": "assistant",
            "content": [{"type": "text", "text": parsed.content, "cache_control": {"type": "ephemeral"}}],
            "tool_calls": parsed.tool_calls,
            "reasoning_details": parsed.replay["reasoning_details"],
        }
        _, body_reloaded = adapter.request(
            NormalizedRequest([{"role": "user", "content": "hi"}, reloaded_msg]),
            "claude-sonnet-4-6",
            False,
        )
        types_reloaded = [b["type"] for b in body_reloaded["messages"][1]["content"]]
        self.assertEqual(types_reloaded, ["thinking", "redacted_thinking", "text", "tool_use"])
        self.assertEqual(body_reloaded["messages"][1]["content"][0]["signature"], "sig-1")
        self.assertEqual(body_reloaded["messages"][1]["content"][1]["data"], "opaque-2")
        self.assertEqual(
            body_reloaded["messages"][1]["content"][-1].get("cache_control"),
            {"type": "ephemeral"},
        )
        # 2) Native anthropic_content_blocks replay ALSO preserves inline planned cache_control:
        native_msg = {
            "role": "assistant",
            "content": [{"type": "text", "text": parsed.content, "cache_control": {"type": "ephemeral"}}],
            "anthropic_content_blocks": parsed.replay["anthropic_content_blocks"],
        }
        _, body_native = adapter.request(
            NormalizedRequest([{"role": "user", "content": "hi"}, native_msg]),
            "claude-sonnet-4-6",
            False,
        )
        self.assertEqual(
            body_native["messages"][1]["content"][-1].get("cache_control"),
            {"type": "ephemeral"},
        )
