"""One-use 30s WebSocket tickets and multi-human team-room hub with live agent streaming."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import inspect
import json
import logging
import re
import threading
import uuid
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, Field

from core.storage.models import MessageRecord, SessionRecord, UserRecord
from core.storage.workspaces import authorize_workspace_action

from .agent_runner import run_workspace_agent_turn
from .auth import assert_workspace_permission, get_state, require_user
from .config import normalize_origin

_MAX_WS_FRAME_BYTES = 256 * 1024
_MENTION_RE = re.compile(r"(?:^|\s)@agent\b", re.IGNORECASE)
_log = logging.getLogger(__name__)


def _serialize_message(msg: MessageRecord) -> dict[str, Any]:
    try:
        content = json.loads(msg.content_json)
    except json.JSONDecodeError:
        content = {"text": msg.content_text}
    if isinstance(content, dict) and "rounds" in content:
        content = {k: v for k, v in content.items() if k != "rounds"}
    tool_calls = None
    if msg.tool_calls_json:
        try:
            tool_calls = json.loads(msg.tool_calls_json)
        except json.JSONDecodeError:
            tool_calls = None
    return {
        "id": msg.id,
        "session_id": msg.session_id,
        "workspace_id": msg.workspace_id,
        "seq": msg.seq,
        "role": msg.role,
        "actor_user_id": msg.actor_user_id,
        "content": content,
        "content_text": msg.content_text,
        "tool_calls": tool_calls,
        "created_at": msg.created_at,
    }


@dataclass(eq=False)
class _Connection:
    websocket: WebSocket
    user_id: str
    username: str
    display_name: str
    role: str
    workspace_id: str
    session_id: str


class RoomHub:
    """Tracks live WebSocket connections per (workspace_id, session_id) for presence and streaming."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._rooms: dict[tuple[str, str], set[_Connection]] = {}
        self._interrupts: dict[str, threading.Event] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def _register(self, conn: _Connection) -> list[dict[str, str]]:
        key = (conn.workspace_id, conn.session_id)
        with self._lock:
            self._rooms.setdefault(key, set()).add(conn)
            return self._presence_locked(key)

    def _unregister(self, conn: _Connection) -> list[dict[str, str]]:
        key = (conn.workspace_id, conn.session_id)
        with self._lock:
            peers = self._rooms.get(key)
            if peers is not None:
                peers.discard(conn)
                if not peers:
                    self._rooms.pop(key, None)
                    return []
                return self._presence_locked(key)
            return []

    def _presence_locked(self, key: tuple[str, str]) -> list[dict[str, str]]:
        seen: dict[str, dict[str, str]] = {}
        for c in self._rooms.get(key, ()):
            seen[c.user_id] = {
                "user_id": c.user_id,
                "username": c.username,
                "display_name": c.display_name,
                "role": c.role,
            }
        return sorted(seen.values(), key=lambda x: x["username"])

    async def broadcast(self, workspace_id: str, session_id: str, payload: dict[str, Any]) -> None:
        key = (workspace_id, session_id)
        with self._lock:
            targets = list(self._rooms.get(key, ()))
        dead: list[_Connection] = []
        for conn in targets:
            try:
                await conn.websocket.send_json(payload)
            except Exception:
                dead.append(conn)
        for conn in dead:
            self._unregister(conn)

    async def broadcast_workspace(self, workspace_id: str, payload: dict[str, Any]) -> None:
        with self._lock:
            targets = [c for (ws_id, _), conns in self._rooms.items() if ws_id == workspace_id for c in conns]
        for conn in targets:
            try:
                await conn.websocket.send_json(payload)
            except Exception:
                self._unregister(conn)

    def request_interrupt(self, session_id: str) -> None:
        with self._lock:
            ev = self._interrupts.get(session_id)
            if ev is not None:
                ev.set()

    def disconnect_workspace_sync(self, workspace_id: str) -> None:
        """Workspace wipe cleanup hook: close every live WS bound to the wiped workspace."""
        with self._lock:
            conns = [c for (ws_id, _), group in list(self._rooms.items()) if ws_id == workspace_id for c in group]
            for key in [k for k in self._rooms if k[0] == workspace_id]:
                self._rooms.pop(key, None)
            loop = self._loop
        if not conns or loop is None or loop.is_closed():
            return
        for conn in conns:
            try:
                asyncio.run_coroutine_threadsafe(conn.websocket.close(code=4000), loop)
            except Exception:
                pass


router = APIRouter(tags=["websocket"])


class WSTicketRequest(BaseModel):
    workspace_id: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=128)


@router.post("/api/ws/ticket")
def create_ws_ticket(
    body: WSTicketRequest,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, body.workspace_id, "read_session")
    with state.db_lock:
        session = state.sessions.get_session(
            body.session_id,
            workspace_id=body.workspace_id,
            actor_user_id=user.id,
        )
    if session is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    ticket, expires_at = state.auth_service.mint_ws_ticket(
        user_id=user.id,
        workspace_id=body.workspace_id,
        session_id=body.session_id,
    )
    return {
        "ticket": ticket,
        "expires_at": expires_at,
        "ttl_sec": state.config.ws_ticket_ttl_sec,
    }


def _runner_accepts_kwarg(runner: Any, name: str) -> bool:
    try:
        sig = inspect.signature(runner)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == name:
            return True
    return False


def _monthly_budget_exceeded(state, user_id: str) -> bool:
    with state.db_lock:
        user = state.users.get_user(user_id)
        if user is None or (user.token_budget_monthly is None and user.usd_budget_monthly is None):
            return False
        month_start = datetime.now(timezone.utc).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        # shortcut: no price table yet, so cost is recorded as 0 and the USD budget only bites once adapters report cost.
        result = state.usage.check_budget(
            user_id,
            user.token_budget_monthly,
            user.usd_budget_monthly,
            caller_user_id=user_id,
            since=month_start.timestamp(),
        )
    return result["tokens_exceeded"] or result["cost_exceeded"]


async def _handle_message_send(
    websocket: WebSocket,
    state,
    hub: RoomHub,
    conn: _Connection,
    payload: dict[str, Any],
) -> None:
    text = str(payload.get("content") or "").strip()
    if not text:
        await websocket.send_json({"type": "error", "code": 400, "error": "Empty message"})
        return
    if len(text.encode("utf-8")) > 64 * 1024:
        await websocket.send_json({"type": "error", "code": 413, "error": "Message too large"})
        return

    with state.db_lock:
        allowed = authorize_workspace_action(state.conn, conn.user_id, conn.workspace_id, "write_message")
        session: SessionRecord | None = (
            state.sessions.get_session(conn.session_id, workspace_id=conn.workspace_id, actor_user_id=conn.user_id)
            if allowed
            else None
        )
    if not allowed:
        await websocket.send_json({"type": "error", "code": 403, "error": "Forbidden"})
        return
    if session is None:
        await websocket.send_json({"type": "error", "code": 404, "error": "Session not found"})
        return

    should_trigger_agent = session.trigger_mode == "always" or bool(_MENTION_RE.search(text))
    if should_trigger_agent and _monthly_budget_exceeded(state, conn.user_id):
        await websocket.send_json({"type": "error", "code": 402, "error": "Monthly usage budget exceeded"})
        return
    lock_id = uuid.uuid4().hex if should_trigger_agent else None

    if lock_id is not None:
        with state.db_lock:
            acquired = state.sessions.acquire_turn_lock(
                conn.session_id,
                lock_id,
                workspace_id=conn.workspace_id,
                actor_user_id=conn.user_id,
            )
        if not acquired:
            await websocket.send_json({"type": "error", "code": 409, "error": "Turn already in progress"})
            return

    interrupt = threading.Event()
    if lock_id is not None:
        with hub._lock:
            hub._interrupts[conn.session_id] = interrupt

    try:
        with state.db_lock:
            user_msg = state.sessions.add_message(
                session_id=conn.session_id,
                workspace_id=conn.workspace_id,
                role="user",
                actor_user_id=conn.user_id,
                content_json=json.dumps({"text": text}),
                content_text=text,
                lock_id=lock_id,
            )
        await hub.broadcast(
            conn.workspace_id,
            conn.session_id,
            {"type": "message.committed", "message": _serialize_message(user_msg)},
        )

        if not should_trigger_agent:
            return

        with state.db_lock:
            history = state.sessions.list_session_messages(
                conn.session_id,
                workspace_id=conn.workspace_id,
                limit=100,
                trusted_system=True,
                newest=True,
            )

        loop = asyncio.get_running_loop()
        streamed_live = False

        def _emit_delta(chunk: str) -> None:
            nonlocal streamed_live
            if not chunk or loop.is_closed():
                return
            streamed_live = True
            fut = asyncio.run_coroutine_threadsafe(
                hub.broadcast(
                    conn.workspace_id,
                    conn.session_id,
                    {"type": "turn.delta", "session_id": conn.session_id, "delta": chunk},
                ),
                loop,
            )
            try:
                fut.result(timeout=5.0)
            except Exception:
                pass

        def _emit_event(ev_payload: dict[str, Any]) -> None:
            if not ev_payload or loop.is_closed():
                return
            coro = (
                hub.broadcast_workspace(conn.workspace_id, ev_payload)
                if ev_payload.get("type") == "approval.requested"
                else hub.broadcast(conn.workspace_id, conn.session_id, ev_payload)
            )
            fut = asyncio.run_coroutine_threadsafe(coro, loop)
            try:
                fut.result(timeout=5.0)
            except Exception:
                pass

        runner = state.agent_runner if state.agent_runner is not None else run_workspace_agent_turn
        runner_kwargs: dict[str, Any] = {
            "workspace_id": conn.workspace_id,
            "session_id": conn.session_id,
            "user_id": conn.user_id,
            "history": history,
            "interrupt": interrupt,
        }
        if _runner_accepts_kwarg(runner, "on_delta"):
            runner_kwargs["on_delta"] = _emit_delta
        if _runner_accepts_kwarg(runner, "on_event"):
            runner_kwargs["on_event"] = _emit_event

        reply_text, usage_meta = await asyncio.to_thread(runner, state, **runner_kwargs)

        if reply_text and not streamed_live:
            await hub.broadcast(
                conn.workspace_id,
                conn.session_id,
                {"type": "turn.delta", "session_id": conn.session_id, "delta": reply_text},
            )

        usage_dict = dict(usage_meta or {})
        tool_calls_list = usage_dict.pop("tool_calls", None)
        turn_rounds = usage_dict.pop("rounds", None)
        content_payload: dict[str, Any] = {"text": reply_text}
        if turn_rounds:
            content_payload["rounds"] = turn_rounds

        with state.db_lock:
            assistant_msg = state.sessions.add_message(
                session_id=conn.session_id,
                workspace_id=conn.workspace_id,
                role="assistant",
                actor_user_id=None,
                content_json=json.dumps(content_payload),
                content_text=reply_text,
                tool_calls_json=json.dumps(tool_calls_list) if tool_calls_list else None,
                lock_id=lock_id,
                trusted_system=True,
            )
            if usage_dict and usage_dict.get("provider_id") not in (None, "none"):
                state.usage.record_usage(
                    workspace_id=conn.workspace_id,
                    provider_id=str(usage_dict.get("provider_id", "main")),
                    model=str(usage_dict.get("model", "unknown")),
                    wire_style=str(usage_dict.get("wire_style", "four_wire")),
                    input_tokens=int(usage_dict.get("input_tokens", 0)),
                    output_tokens=int(usage_dict.get("output_tokens", 0)),
                    cache_read_tokens=int(usage_dict.get("cache_read_tokens", 0)),
                    cache_write_tokens=int(usage_dict.get("cache_write_tokens", 0)),
                    reasoning_tokens=int(usage_dict.get("reasoning_tokens", 0)),
                    estimated_cost_usd=float(usage_dict.get("estimated_cost_usd", 0.0)),
                    session_id=conn.session_id,
                    actor_user_id=conn.user_id,
                )
        await hub.broadcast(
            conn.workspace_id,
            conn.session_id,
            {"type": "message.committed", "message": _serialize_message(assistant_msg)},
        )
    except PermissionError:
        await websocket.send_json({"type": "error", "code": 403, "error": "Forbidden"})
    except Exception:
        await websocket.send_json({"type": "error", "code": 500, "error": "Turn execution failed"})
    finally:
        if lock_id is not None:
            with hub._lock:
                hub._interrupts.pop(conn.session_id, None)
            with state.db_lock:
                # Not release_turn_lock: that needs the user's current rights, which may be gone mid-turn.
                state.sessions.clear_turn_locks(conn.session_id, lock_id)


@router.websocket("/api/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    state = websocket.app.state.server
    hub: RoomHub = state.ws_hub
    hub._loop = asyncio.get_running_loop()

    # 1. Strict Origin check on WS upgrade BEFORE accepting
    origin = websocket.headers.get("origin")
    if origin is None:
        await websocket.close(code=4403)
        return
    try:
        normalized_origin = normalize_origin(origin)
    except ValueError:
        await websocket.close(code=4403)
        return
    if normalized_origin not in state.config.allowed_origins:
        await websocket.close(code=4403)
        return

    # 2. Consume single-use <= 30s ticket atomically BEFORE accepting
    ticket = websocket.query_params.get("ticket")
    entry = state.auth_service.consume_ws_ticket(ticket)
    if entry is None:
        await websocket.close(code=4401)
        return

    # 3. DB-authoritative re-check of active user + workspace access + session existence
    with state.db_lock:
        user = state.users.get_user(entry.user_id)
        allowed = (
            user is not None
            and user.disabled_at is None
            and authorize_workspace_action(state.conn, user.id, entry.workspace_id, "read_session")
        )
        session = (
            state.sessions.get_session(entry.session_id, workspace_id=entry.workspace_id, actor_user_id=user.id)
            if allowed and user is not None
            else None
        )
    if not allowed or user is None or session is None:
        await websocket.close(code=4403)
        return

    await websocket.accept()
    conn = _Connection(
        websocket=websocket,
        user_id=user.id,
        username=user.username,
        display_name=user.display_name,
        role=user.role,
        workspace_id=entry.workspace_id,
        session_id=entry.session_id,
    )
    turn_tasks: set[asyncio.Task] = set()

    def _finish_turn_task(task: asyncio.Task) -> None:
        turn_tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:
            _log.debug("Turn task ended with %r (client likely gone)", task.exception())

    presence = hub._register(conn)
    await hub.broadcast(
        conn.workspace_id,
        conn.session_id,
        {"type": "presence.update", "session_id": conn.session_id, "members": presence},
    )

    try:
        while True:
            raw = await websocket.receive_text()
            if len(raw.encode("utf-8")) > _MAX_WS_FRAME_BYTES:
                await websocket.send_json({"type": "error", "code": 413, "error": "Frame too large"})
                continue
            try:
                frame = json.loads(raw)
            except json.JSONDecodeError:
                await websocket.send_json({"type": "error", "code": 400, "error": "Invalid JSON"})
                continue
            if not isinstance(frame, dict):
                await websocket.send_json({"type": "error", "code": 400, "error": "Expected JSON object"})
                continue

            event_type = frame.get("type")
            if event_type == "presence.ping":
                await websocket.send_json({"type": "presence.pong"})
            elif event_type == "room.typing":
                await hub.broadcast(
                    conn.workspace_id,
                    conn.session_id,
                    {
                        "type": "room.typing",
                        "session_id": conn.session_id,
                        "user_id": conn.user_id,
                        "display_name": conn.display_name,
                        "typing": bool(frame.get("typing", True)),
                    },
                )
            elif event_type == "turn.interrupt":
                with state.db_lock:
                    can_write = authorize_workspace_action(
                        state.conn, conn.user_id, conn.workspace_id, "write_message"
                    )
                if not can_write:
                    await websocket.send_json({"type": "error", "code": 403, "error": "Forbidden"})
                else:
                    hub.request_interrupt(conn.session_id)
            elif event_type == "message.send":
                # Run in the background so this loop keeps reading frames such as turn.interrupt.
                task = asyncio.create_task(_handle_message_send(websocket, state, hub, conn, frame))
                turn_tasks.add(task)
                task.add_done_callback(_finish_turn_task)
            else:
                await websocket.send_json({"type": "error", "code": 400, "error": "Unknown event type"})
    except WebSocketDisconnect:
        pass
    finally:
        remaining = hub._unregister(conn)
        if remaining:
            await hub.broadcast(
                conn.workspace_id,
                conn.session_id,
                {"type": "presence.update", "session_id": conn.session_id, "members": remaining},
            )
