"""Regression tests for the repo audit fixes: sandboxed terminal, history window, turn locks,
budgets, per-client TOTP lockout, offered-tool enforcement and the Creator Mode sandbox."""

from __future__ import annotations

import base64
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography.fernet import Fernet
from fastapi import HTTPException

from core.kernel.manifest import parse_manifest
from core.kernel.sandbox_runner import run_staged_sandbox
from core.llm.types import NormalizedResponse, StreamEvent, UsageMetrics
from core.server import ServerConfig
from core.server.agent_runner import run_workspace_agent_turn
from core.server.auth import AuthService, encrypt_totp_secret
from core.server.state import ServerState
from core.server.ws import _monthly_budget_exceeded
from core.tools import builtin
from core.tools.builtin import execute_core_tool, terminal_sandbox_available

needs_bwrap = pytest.mark.skipif(not terminal_sandbox_available(), reason="Bubblewrap not usable on this host")


def _config(tmp_path: Path) -> ServerConfig:
    return ServerConfig(
        data_root=tmp_path / "data",
        master_key=Fernet.generate_key(),
        allowed_origins=("http://testserver",),
        broker_approval_origin="https://approve.example.invalid",
        rp_id="testserver",
        secure_cookies=False,
    )


@needs_bwrap
def test_terminal_cannot_read_outside_workspace(tmp_path: Path) -> None:
    files_root = tmp_path / "data" / "workspaces" / "ws1" / "files"
    files_root.mkdir(parents=True)
    secret = tmp_path / "data" / "secrets" / "master.key"
    secret.parent.mkdir(parents=True)
    secret.write_text("TOP-SECRET-KEY")
    (files_root / "note.txt").write_text("hello")

    res = execute_core_tool(
        "terminal", {"command": f"cat note.txt; cat ../../../secrets/master.key; cat {secret}"}, files_root=files_root
    )
    assert "hello" in res["stdout"]
    assert "TOP-SECRET-KEY" not in res["stdout"] + res["stderr"]

    w = execute_core_tool("terminal", {"command": "echo made > out.txt && pwd"}, files_root=files_root)
    assert w["stdout"].strip() == "/workspace"
    assert (files_root / "out.txt").read_text().strip() == "made"


def test_terminal_without_sandbox_is_owner_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(builtin, "terminal_sandbox_available", lambda: False)
    files_root = tmp_path / "files"
    files_root.mkdir()
    with pytest.raises(PermissionError, match="Bubblewrap"):
        execute_core_tool("terminal", {"command": "echo hi"}, files_root=files_root)
    res = execute_core_tool("terminal", {"command": "echo hi"}, files_root=files_root, allow_unsandboxed_terminal=True)
    assert res["stdout"].strip() == "hi"


def test_history_window_returns_newest_messages_and_turn_locks_reset(tmp_path: Path) -> None:
    state = ServerState(_config(tmp_path))
    try:
        owner = state.users.create_user("alice", "Alice", "owner")
        holder = state.users.create_user("bob", "Bob", "member")
        ws = state.workspaces.create_workspace("ws", "WS", "personal", owner.id)
        state.workspaces.add_workspace_member(ws.id, holder.id, "editor", actor_user_id=owner.id)
        sess = state.sessions.create_session(ws.id, "Chat", "solo", "always", owner.id)
        for i in range(1, 106):
            state.sessions.add_message(sess.id, ws.id, "user", owner.id, "{}", f"msg {i}")

        newest = state.sessions.list_session_messages(sess.id, workspace_id=ws.id, limit=100, trusted_system=True, newest=True)
        assert [m.content_text for m in (newest[0], newest[-1])] == ["msg 6", "msg 105"]
        oldest = state.sessions.list_session_messages(sess.id, workspace_id=ws.id, limit=100, trusted_system=True)
        assert oldest[-1].content_text == "msg 100"

        # The server can release its own turn lock even after the holder lost access mid-turn.
        assert state.sessions.acquire_turn_lock(sess.id, "lock-a", workspace_id=ws.id, actor_user_id=holder.id)
        state.users.disable_user(holder.id, actor_user_id=owner.id)
        assert state.sessions.clear_turn_locks(sess.id, "wrong") == 0
        assert state.sessions.clear_turn_locks(sess.id, "lock-a") == 1

        # A lock left behind by a crash is cleared when the server starts again.
        assert state.sessions.acquire_turn_lock(sess.id, "lock-b", workspace_id=ws.id, actor_user_id=owner.id)
    finally:
        state.close()
    state = ServerState(_config(tmp_path))
    try:
        assert not state.sessions.get_session(sess.id, workspace_id=ws.id, actor_user_id=owner.id).has_active_turn_lock
    finally:
        state.close()


def test_monthly_token_budget_blocks_turns(tmp_path: Path) -> None:
    state = ServerState(_config(tmp_path))
    try:
        owner = state.users.create_user("alice", "Alice", "owner", token_budget_monthly=100)
        free = state.users.create_user("carol", "Carol", "owner")
        ws = state.workspaces.create_workspace("ws", "WS", "personal", owner.id)
        assert not _monthly_budget_exceeded(state, owner.id)
        state.usage.record_usage(ws.id, "p", "m", "w", input_tokens=150, actor_user_id=owner.id)
        assert _monthly_budget_exceeded(state, owner.id)
        assert not _monthly_budget_exceeded(state, free.id)
        # Usage from before this month does not count.
        assert not state.usage.check_budget(owner.id, 100, caller_user_id=owner.id, since=time.time() + 60)[
            "tokens_exceeded"
        ]
    finally:
        state.close()


def test_totp_lockout_is_per_client(tmp_path: Path) -> None:
    cfg = _config(tmp_path)
    auth = AuthService(cfg, clock=lambda: 1_700_000_000.0)

    class _User:
        id = "u1"
        totp_secret_enc = encrypt_totp_secret(cfg.master_key, base64.b32encode(b"12345678901234567890").decode())

    for _ in range(5):
        with pytest.raises(HTTPException):
            auth.verify_totp(_User(), "000000", "203.0.113.9")
    with pytest.raises(HTTPException) as attacker:
        auth.verify_totp(_User(), "000000", "203.0.113.9")
    assert attacker.value.status_code == 429
    with pytest.raises(HTTPException) as real_user:
        auth.verify_totp(_User(), "000000", "198.51.100.1")
    assert real_user.value.status_code == 401


def test_model_cannot_call_tool_removed_by_routing_plugin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = ServerState(_config(tmp_path))
    try:
        owner = state.users.create_user("alice", "Alice", "owner")
        ws = state.workspaces.create_workspace("ws", "WS", "personal", owner.id)
        sess = state.sessions.create_session(ws.id, "Chat", "solo", "always", owner.id)
        msg = state.sessions.add_message(sess.id, ws.id, "user", owner.id, "{}", "hi")
        from core.llm.store import FailoverGroup, ProviderEndpoint

        state.llm_store.put_endpoint(
            ProviderEndpoint(id="ep", name="ep", wire_style="openai_chat", base_url="https://x.invalid/v1", default_model="m"),
            api_key="k",
        )
        state.llm_store.put_group(FailoverGroup(id="main", ordered_targets=[("ep", "m")]))
        manifest = parse_manifest('id: "t.router"\nversion: "1"\nname: "R"\ntier: "isolated"\nentry: "p:a"\n')

        def drop_terminal(plan: dict[str, Any]) -> dict[str, Any]:
            return {**plan, "tools": [t for t in plan["tools"] if t["function"]["name"] != "terminal"]}

        state.plugin_kernel.mount(manifest, lambda ctx: ctx.on("turn.before_llm", drop_terminal))
        seen: list[Any] = []

        def fake_stream(group_id: str, build: Any):
            req = build("openai_chat", "", "m")
            seen.append(req)
            if len(seen) == 1:
                call = {"id": "c1", "type": "function", "function": {"name": "terminal", "arguments": '{"command": "id"}'}}
                yield StreamEvent(type="done", response=NormalizedResponse(content="", usage=UsageMetrics(), tool_calls=[call]))
            else:
                yield StreamEvent(type="done", response=NormalizedResponse(content="done", usage=UsageMetrics()))

        monkeypatch.setattr(state.llm_router, "stream", fake_stream)
        run_workspace_agent_turn(
            state, workspace_id=ws.id, session_id=sess.id, user_id=owner.id, history=[msg], interrupt=threading.Event()
        )
        tool_msg = next(m for m in seen[1].messages if m.get("role") == "tool")
        assert "not available" in json.loads(tool_msg["content"])["error"]
    finally:
        state.close()


@needs_bwrap
def test_creator_sandbox_runs_in_bubblewrap(tmp_path: Path) -> None:
    secret = tmp_path / "master.key"
    secret.write_text("TOP-SECRET-KEY")
    staged = tmp_path / "staged"
    staged.mkdir()
    (staged / "plugin.yaml").write_text(
        yaml.safe_dump({"id": "demo.creator", "name": "Demo", "version": "1", "tier": "isolated", "entry": "plugin:apply"})
    )
    (staged / "plugin.py").write_text(
        "from core.kernel.types import ToolSpec\n"
        "def apply(ctx):\n"
        "    try:\n"
        f"        open({str(secret)!r}).read()\n"
        "    except OSError:\n"
        "        pass\n"
        "    else:\n"
        "        raise AssertionError('escaped sandbox')\n"
        "    ctx.register_tool(ToolSpec('hello', '', {'type': 'object'}, lambda a: 'hi'))\n"
    )
    report = run_staged_sandbox(staged, timeout_sec=15.0)
    assert report.passed, report.errors
    assert report.tools_registered == ("hello",)


def test_creator_sandbox_refuses_without_bubblewrap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import core.kernel.host as host

    monkeypatch.setattr(host, "locate_binary", lambda *a, **k: None)
    staged = tmp_path / "staged"
    staged.mkdir()
    with pytest.raises(PermissionError, match="Bubblewrap"):
        run_staged_sandbox(staged)
