"""Workspace-scoped multi-round LLM & tool execution engine for Deified Hermes Core.

Zero external dependencies outside `core.*`. Exposes five canonical plugin hooks:
  1. `turn.before_prompt` (waterfall): customize or enrich the system prompt
  2. `turn.before_llm`    (waterfall): dynamically route model group, tools, or messages
  3. `turn.before_tool`   (bail):      policy/guardrail gate before tool execution
  4. `turn.after_tool`    (waterfall): sanitize/transform tool output before context append
  5. `turn.after_turn`    (emit):      post-turn notification for channels, memory, telemetry
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import threading
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from core.llm.types import Json, NormalizedRequest, NormalizedResponse, UsageMetrics
from core.storage.models import MessageRecord, UserRecord, WorkspaceRecord
from core.tools.builtin import CORE_TOOL_SCHEMAS, _write_bytes_jailed, execute_core_tool, terminal_sandbox_available
from core.vps_client import _ALLOWLISTED, _PRIVILEGED, _READ

_log = logging.getLogger(__name__)

_MAX_TOOL_ROUNDS = 12
_OFFLOAD_TOOL_OUTPUT_CHARS = 12_288
_INLINE_PREVIEW_CHARS = 4_096
_MAX_TOOL_OUTPUT_CHARS = 65_536
_MAX_MEMORY_BYTES = 65_536
_CORE_TOOL_NAMES = frozenset(t["name"] for t in CORE_TOOL_SCHEMAS)
_SAFE_CALL_ID_RE = re.compile(r"[^A-Za-z0-9_-]")

_CACHE_EPHEMERAL: Json = {"type": "ephemeral"}


def _workspace_memory_path(ws: WorkspaceRecord) -> Path:
    return Path(ws.root_path) / "MEMORY.md"


def _read_workspace_memory(ws: WorkspaceRecord) -> str:
    mem_path = _workspace_memory_path(ws)
    if not mem_path.exists():
        return ""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(mem_path, flags)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (hasattr(st, "st_nlink") and st.st_nlink > 1):
            os.close(fd)
            return ""
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(_MAX_MEMORY_BYTES)
        return raw.decode("utf-8", errors="replace")
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return ""


def _write_workspace_memory(ws: WorkspaceRecord, content: str, *, append: bool = False) -> dict[str, Any]:
    mem_path = _workspace_memory_path(ws)
    existing = _read_workspace_memory(ws) if append else ""
    combined = (f"{existing.rstrip()}\n{content}".lstrip("\n") if existing else content) if append else content
    encoded = combined.encode("utf-8")
    if len(encoded) > _MAX_MEMORY_BYTES:
        return {"success": False, "error": "Workspace memory exceeds 64 KiB cap."}
    tmp_path = Path(ws.root_path) / f".MEMORY.md.tmp.{os.getpid()}.{threading.get_ident()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
        os.replace(tmp_path, mem_path)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return {"success": True, "bytes": len(encoded)}


def _build_system_prompt(ws: WorkspaceRecord, user: UserRecord) -> str:
    # Ordered stable -> context -> volatile to preserve longest-prefix provider KV caches.
    lines = [
        "You are Deified Hermes, a minimal, security-hardened AI agent foundation.",
        "All relative file paths and terminal commands execute strictly inside the active workspace's isolated files directory.",
        f"Active workspace: {ws.name} (slug={ws.slug}, profile={ws.kind}).",
        f"Authenticated user: {user.display_name} (role={user.role}).",
    ]
    mem = _read_workspace_memory(ws).strip()
    if mem:
        lines.append("\n## Workspace Memory\n" + mem)
    return "\n".join(lines)


def _tenant_tool_schemas(state: Any, user: UserRecord) -> list[Json]:
    schemas: list[Json] = []
    seen: set[str] = set()

    for fn in CORE_TOOL_SCHEMAS:
        if user.role == "viewer" and fn["name"] in ("write_file", "patch", "terminal"):
            continue
        if fn["name"] == "terminal" and user.role != "owner" and not terminal_sandbox_available():
            continue
        seen.add(fn["name"])
        schemas.append({"type": "function", "function": dict(fn)})

    builtin_tenant_tools: list[dict[str, Any]] = [
        {
            "name": "memory",
            "description": "Read, write, append, or clear persistent notes scoped strictly to the active workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["read", "write", "append", "clear"]},
                    "content": {"type": "string"},
                },
                "required": ["action"],
                "additionalProperties": False,
            },
        },
        {
            "name": "session_search",
            "description": "Search message history inside the active workspace using SQLite FTS5.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        },
    ]

    if state.vps_client is not None and user.role in ("owner", "member"):
        builtin_tenant_tools.append({
            "name": "vps_control",
            "description": "Invoke a Tier 0/1/2 operation on the host Go Broker over the Unix control socket.",
            "parameters": {
                "type": "object",
                "properties": {
                    "method": {"type": "string"},
                    "params": {"type": "object"},
                    "approval_id": {"type": "string"},
                },
                "required": ["method"],
                "additionalProperties": False,
            },
        })

    if state.creator is not None and user.role in ("owner", "member"):
        builtin_tenant_tools.extend([
            {
                "name": "plugin_create_stage",
                "description": "Stage isolated plugin source files under .staging/<plugin_id>/<rev>/.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "plugin_id": {"type": "string"},
                        "rev": {"type": "string"},
                        "files": {"type": "object", "additionalProperties": {"type": "string"}},
                    },
                    "required": ["plugin_id", "rev", "files"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "plugin_test_stage",
                "description": "Run the throwaway 256 MiB / 15s test sandbox verifier on a staged plugin.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "plugin_id": {"type": "string"},
                        "rev": {"type": "string"},
                    },
                    "required": ["plugin_id", "rev"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "plugin_submit_for_approval",
                "description": "Submit a sandbox-verified staged plugin for Owner approval.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "plugin_id": {"type": "string"},
                        "rev": {"type": "string"},
                    },
                    "required": ["plugin_id", "rev"],
                    "additionalProperties": False,
                },
            },
        ])

    for fn in builtin_tenant_tools:
        if fn["name"] not in seen:
            seen.add(fn["name"])
            schemas.append({"type": "function", "function": fn})

    for tool_name, (_plugin_id, spec) in sorted(state.plugin_kernel._tools.items()):
        if tool_name in seen:
            continue
        seen.add(tool_name)
        params = (
            spec.parameters
            if isinstance(spec.parameters, dict) and spec.parameters
            else {"type": "object", "properties": {}}
        )
        schemas.append({
            "type": "function",
            "function": {
                "name": spec.name,
                "description": spec.description or f"Plugin tool {spec.name}",
                "parameters": params,
            },
        })

    return schemas


def _decode_tool_args(raw_arguments: Any) -> tuple[dict[str, Any] | None, str | None]:
    if isinstance(raw_arguments, str):
        raw_str = raw_arguments.strip()
        if not raw_str:
            return {}, None
        try:
            parsed = json.loads(raw_str)
        except json.JSONDecodeError as exc:
            return None, f"Invalid JSON tool arguments: {exc}"
        if not isinstance(parsed, dict):
            return None, "Tool arguments must decode to a JSON object."
        return parsed, None
    if isinstance(raw_arguments, dict):
        return dict(raw_arguments), None
    return None, "Unsupported tool arguments format."


def _execute_single_tool(
    state: Any,
    *,
    ws: WorkspaceRecord,
    ws_files_dir: Path,
    user: UserRecord,
    session_id: str,
    tool_name: str,
    args: dict[str, Any],
    on_event: Callable[[dict[str, Any]], None] | None,
) -> str:
    if tool_name == "memory":
        action = str(args.get("action") or "").strip()
        if action == "read":
            return json.dumps({"success": True, "content": _read_workspace_memory(ws)})
        if user.role == "viewer":
            return json.dumps({"success": False, "error": "Viewer role cannot modify workspace memory."})
        if action in ("write", "append"):
            return json.dumps(
                _write_workspace_memory(ws, str(args.get("content") or ""), append=(action == "append"))
            )
        if action == "clear":
            return json.dumps(_write_workspace_memory(ws, "", append=False))
        return json.dumps({"success": False, "error": f"Unknown memory action: {action!r}"})

    if tool_name == "session_search":
        query = str(args.get("query") or "").strip()
        limit = max(1, min(int(args.get("limit") or 10), 50))
        with state.db_lock:
            hits = state.sessions.search_messages(
                workspace_id=ws.id,
                query=query,
                limit=limit,
                actor_user_id=user.id,
            )
        return json.dumps({
            "success": True,
            "matches": [
                {
                    "session_id": m.session_id,
                    "role": m.role,
                    "content_text": m.content_text[:500],
                    "created_at": m.created_at,
                }
                for m in hits
            ],
        })

    if tool_name == "vps_control":
        if state.vps_client is None:
            return json.dumps({"success": False, "error": "Host broker is not connected."})
        method = str(args.get("method") or "").strip()
        params = args.get("params") or {}
        approval_id = args.get("approval_id")
        if method not in (_READ | _ALLOWLISTED | _PRIVILEGED) or not isinstance(params, dict):
            return json.dumps({"success": False, "error": "Invalid VPS broker method or params."})
        if params.keys() & {"actor_user_id", "actor_role", "workspace_id", "principal_token", "approval_id"}:
            return json.dumps({"success": False, "error": "Identity and approval fields are server-managed."})
        if method not in _READ and user.role != "owner":
            with state.db_lock:
                state.audit.log_event(
                    category="vps",
                    action=method,
                    decision="deny",
                    actor_user_id=user.id,
                    workspace_id=ws.id,
                    target=method,
                    metadata={"reason": "owner_required", "source": "agent_turn"},
                )
            return json.dumps({"status": "denied", "error": "Owner role required for Tier 1/2 VPS actions."})
        try:
            result = state.vps_client.invoke(
                method,
                dict(params),
                actor_user_id=user.id,
                actor_role=user.role,
                workspace_id=ws.id,
                approval_id=str(approval_id) if approval_id else None,
            )
        except Exception:
            return json.dumps({"status": "error", "error": "Host broker communication failed."})

        if result.get("status") == "approval_required":
            aid = str(result["approval_id"])
            result["approval_url"] = f"{state.config.broker_approval_origin}/broker-auth/challenge/{aid}"
            if on_event is not None:
                on_event({
                    "type": "approval.requested",
                    "workspace_id": ws.id,
                    "method": method,
                    "approval_id": aid,
                    "action_hash": result.get("action_hash"),
                    "expires_at": result.get("expires_at"),
                    "summary": result.get("summary"),
                    "approval_url": result["approval_url"],
                })
        with state.db_lock:
            state.audit.log_event(
                category="vps",
                action=method,
                decision="deny" if result.get("status") == "denied" else "allow",
                actor_user_id=user.id,
                workspace_id=ws.id,
                target=method,
                metadata={"status": result.get("status", "ok"), "source": "agent_turn"},
            )
        return json.dumps(result)

    if tool_name in ("plugin_create_stage", "plugin_test_stage", "plugin_submit_for_approval"):
        if state.creator is None or user.role == "viewer":
            return json.dumps({"success": False, "error": "Creator Mode unavailable for this user."})
        try:
            if tool_name == "plugin_create_stage":
                rec = state.creator.stage_plugin(str(args["plugin_id"]), str(args["rev"]), dict(args["files"]))
            elif tool_name == "plugin_test_stage":
                rec = state.creator.test_stage(str(args["plugin_id"]), str(args["rev"]))
            else:
                rec = state.creator.submit_for_approval(
                    str(args["plugin_id"]),
                    str(args["rev"]),
                    auto_approve_authorized_by_owner=False,
                    actor_role=user.role,
                )
            with state.db_lock:
                state.audit.log_event(
                    category="plugin",
                    action=tool_name,
                    decision="allow",
                    actor_user_id=user.id,
                    workspace_id=ws.id,
                    target=f"{rec.plugin_id}@{rec.rev}",
                )
            return json.dumps(rec.to_dict())
        except Exception as exc:
            return json.dumps({"success": False, "error": str(exc)})

    plugin_tool = state.plugin_kernel.get_tool(tool_name)
    if plugin_tool is not None:
        try:
            out = plugin_tool.handler(args)
            return out if isinstance(out, str) else json.dumps(out)
        except PermissionError as exc:
            return json.dumps({"success": False, "error": str(exc)})
        except Exception:
            _log.exception("Plugin tool %s failed in workspace %s", tool_name, ws.id)
            return json.dumps({"success": False, "error": f"Plugin tool {tool_name!r} failed."})

    if tool_name in _CORE_TOOL_NAMES:
        try:
            res = execute_core_tool(
                tool_name,
                args,
                files_root=ws_files_dir,
                allow_write=(user.role != "viewer"),
                allow_unsandboxed_terminal=(user.role == "owner"),
            )
            return json.dumps(res)
        except FileNotFoundError:
            return json.dumps({"success": False, "error": f"File not found: {args.get('path')!r}"})
        except PermissionError as exc:
            return json.dumps({"success": False, "error": str(exc)})
        except Exception as exc:
            return json.dumps({"success": False, "error": str(exc)})

    return json.dumps({"success": False, "error": f"Unknown or unauthorized tool: {tool_name!r}"})


def _offload_large_output(ws_files_dir: Path, call_id: str, raw_output: str) -> str:
    """Offload oversized tool results to workspace `.scratch/` so context windows stay lean."""
    if len(raw_output) <= _OFFLOAD_TOOL_OUTPUT_CHARS:
        return raw_output
    safe_id = _SAFE_CALL_ID_RE.sub("_", call_id)[:48] or "call"
    rel_scratch = f".scratch/tool_{safe_id}.txt"
    try:
        _write_bytes_jailed(ws_files_dir, rel_scratch, raw_output[:_MAX_TOOL_OUTPUT_CHARS * 4].encode("utf-8"))
        preview = raw_output[:_INLINE_PREVIEW_CHARS]
        return (
            f"{preview}\n\n"
            f"[Tool output ({len(raw_output)} chars) offloaded to workspace file '{rel_scratch}'. "
            f"Use read_file or search_files on '{rel_scratch}' to inspect specific lines.]"
        )
    except Exception:
        return raw_output[:_MAX_TOOL_OUTPUT_CHARS] + "\n...[truncated]..."


def _history_to_wire_messages(system_prompt: str, history: list[MessageRecord]) -> list[Json]:
    messages: list[Json] = [{"role": "system", "content": system_prompt}]
    for item in history[-40:]:
        if item.role == "assistant":
            try:
                parsed = json.loads(item.content_json)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict) and isinstance(parsed.get("rounds"), list) and parsed["rounds"]:
                for round_msg in parsed["rounds"]:
                    if isinstance(round_msg, dict) and round_msg.get("role") in ("assistant", "tool"):
                        messages.append(round_msg)
                continue
        role = item.role if item.role in ("user", "assistant", "system") else "user"
        messages.append({"role": role, "content": item.content_text})
    return messages


def _plan_request_for_wire(base_req: NormalizedRequest, wire_style: str) -> NormalizedRequest:
    if wire_style != "anthropic":
        return base_req
    msgs = list(base_req.messages)
    if msgs and msgs[0].get("role") == "system" and isinstance(msgs[0].get("content"), str):
        msgs[0] = {
            "role": "system",
            "content": [{"type": "text", "text": msgs[0]["content"], "cache_control": _CACHE_EPHEMERAL}],
        }
    tools = list(base_req.tools)
    if tools:
        tools[-1] = {**tools[-1], "cache_control": _CACHE_EPHEMERAL}
    return replace(base_req, messages=msgs, tools=tools)


def run_workspace_agent_turn(
    state: Any,
    *,
    workspace_id: str,
    session_id: str,
    user_id: str,
    history: list[MessageRecord],
    interrupt: threading.Event,
    on_delta: Callable[[str], None] | None = None,
    on_event: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Execute a workspace-jailed multi-round LLM & tool turn with full plugin hook lifecycle."""
    with state.db_lock:
        ws = state.workspaces.get_workspace(workspace_id, actor_user_id=user_id)
        user = state.users.get_user(user_id)
    if ws is None or user is None or user.disabled_at is not None:
        raise PermissionError("Workspace or actor unavailable")

    ws_files_dir = Path(ws.root_path) / "files"
    ws_files_dir.mkdir(parents=True, mode=0o700, exist_ok=True)

    kernel = state.plugin_kernel
    total_input = 0
    total_output = 0
    total_cached = 0
    total_cache_write = 0
    total_reasoning = 0
    last_model = "unknown"
    active_group_id = ws.default_model_group or "main"
    active_task = "main"
    executed_tool_calls: list[dict[str, Any]] = []
    turn_rounds: list[Json] = []
    accumulated_text_parts: list[str] = []

    with ExitStack() as stack:
        if hasattr(state, "bind_plugin_execution_context"):
            stack.enter_context(state.bind_plugin_execution_context(ws=ws, user=user))

        # Hook 1: `turn.before_prompt` (waterfall) — enrich/adjust system prompt without editing Core
        base_prompt = _build_system_prompt(ws, user)
        effective_prompt = str(
            kernel.waterfall(
                "turn.before_prompt",
                base_prompt,
                workspace_id=ws.id,
                workspace_slug=ws.slug,
                workspace_kind=ws.kind,
                session_id=session_id,
                user_id=user.id,
                user_role=user.role,
            )
            or base_prompt
        )

        messages = _history_to_wire_messages(effective_prompt, history)
        tools = _tenant_tool_schemas(state, user)

        for round_idx in range(_MAX_TOOL_ROUNDS):
            if interrupt.is_set():
                break

            # Hook 2: `turn.before_llm` (waterfall) — smart routing / tool filtering / context compaction
            llm_plan = kernel.waterfall(
                "turn.before_llm",
                {
                    "group_id": active_group_id,
                    "task": active_task,
                    "messages": list(messages),
                    "tools": list(tools),
                },
                workspace_id=ws.id,
                workspace_kind=ws.kind,
                session_id=session_id,
                round_index=round_idx,
                user_role=user.role,
            )
            if isinstance(llm_plan, dict):
                active_group_id = str(llm_plan.get("group_id") or active_group_id)
                active_task = str(llm_plan.get("task") or active_task)
                if isinstance(llm_plan.get("messages"), list):
                    messages = list(llm_plan["messages"])
                if isinstance(llm_plan.get("tools"), list):
                    tools = list(llm_plan["tools"])

            try:
                state.llm_store.get_group(active_group_id)
            except KeyError:
                notice = (
                    f"No LLM provider failover group '{active_group_id}' is configured yet. "
                    "Open Settings -> Providers to add an endpoint and failover group."
                )
                if on_delta is not None:
                    on_delta(notice)
                return notice, {"provider_id": "none", "model": "unconfigured", "wire_style": "none"}

            base_req = NormalizedRequest(messages=list(messages), tools=tools)
            round_chunks: list[str] = []
            final_resp: NormalizedResponse | None = None

            for event in state.llm_router.stream(
                active_group_id,
                lambda wire_style, _base_url, _model, _req=base_req: _plan_request_for_wire(_req, wire_style),
            ):
                if interrupt.is_set():
                    break
                if event.type == "text" and event.text:
                    if not round_chunks and accumulated_text_parts:
                        sep = "\n\n"
                        round_chunks.append(sep)
                        if on_delta is not None:
                            on_delta(sep)
                    round_chunks.append(event.text)
                    if on_delta is not None:
                        on_delta(event.text)
                elif event.type == "done" and event.response is not None:
                    final_resp = event.response

            round_text = (
                final_resp.content
                if (final_resp and final_resp.content and not round_chunks)
                else "".join(round_chunks)
            )
            if final_resp and final_resp.content and not round_chunks and on_delta is not None:
                if accumulated_text_parts:
                    on_delta("\n\n")
                    round_text = "\n\n" + final_resp.content
                else:
                    on_delta(final_resp.content)

            if round_text:
                accumulated_text_parts.append(round_text)

            if final_resp is not None:
                if final_resp.model:
                    last_model = final_resp.model
                u: UsageMetrics = final_resp.usage
                total_input += u.input_tokens
                total_output += u.output_tokens
                total_cached += u.cached_tokens
                total_cache_write += u.cache_write_tokens
                total_reasoning += u.reasoning_tokens

            if interrupt.is_set() or final_resp is None or not final_resp.tool_calls:
                if final_resp is not None and turn_rounds:
                    turn_rounds.append({
                        "role": "assistant",
                        "content": final_resp.content or round_text.lstrip("\n"),
                        **(final_resp.replay or {}),
                    })
                break

            assistant_wire: Json = {
                "role": "assistant",
                "content": final_resp.content or "",
                "tool_calls": list(final_resp.tool_calls),
                **(final_resp.replay or {}),
            }
            messages.append(assistant_wire)
            turn_rounds.append(assistant_wire)

            for call in final_resp.tool_calls:
                if interrupt.is_set():
                    break
                call_id = str(call.get("id") or f"call_{len(executed_tool_calls) + 1}")
                fn_block = call.get("function") or {}
                tool_name = str(fn_block.get("name") or "")
                raw_args = fn_block.get("arguments", "{}")

                if on_event is not None:
                    on_event({
                        "type": "turn.tool",
                        "session_id": session_id,
                        "call_id": call_id,
                        "tool": tool_name,
                        "status": "running",
                    })

                decoded_args, arg_err = _decode_tool_args(raw_args)
                offered = {t.get("function", {}).get("name") for t in tools if isinstance(t, dict)}
                if tool_name not in offered:
                    raw_output = json.dumps({"success": False, "error": f"Tool {tool_name!r} is not available this turn."})
                elif arg_err is not None or decoded_args is None:
                    raw_output = json.dumps({"success": False, "error": arg_err or "Invalid arguments"})
                else:
                    # Hook 3: `turn.before_tool` (bail) — policy/guardrail/budget gate
                    gate = kernel.bail(
                        "turn.before_tool",
                        tool_name=tool_name,
                        arguments=decoded_args,
                        workspace_id=ws.id,
                        workspace_kind=ws.kind,
                        session_id=session_id,
                        user_id=user.id,
                        user_role=user.role,
                    )
                    if gate is not None:
                        if isinstance(gate, str):
                            raw_output = json.dumps({"success": False, "blocked": True, "reason": gate})
                        elif isinstance(gate, dict):
                            raw_output = json.dumps({"blocked": True, **gate})
                        else:
                            raw_output = json.dumps({"success": False, "blocked": True})
                    else:
                        raw_output = _execute_single_tool(
                            state,
                            ws=ws,
                            ws_files_dir=ws_files_dir,
                            user=user,
                            session_id=session_id,
                            tool_name=tool_name,
                            args=decoded_args,
                            on_event=on_event,
                        )

                # Hook 4: `turn.after_tool` (waterfall) — sanitize/redact tool output, then offload if huge
                transformed_output = str(
                    kernel.waterfall(
                        "turn.after_tool",
                        raw_output,
                        tool_name=tool_name,
                        workspace_id=ws.id,
                        session_id=session_id,
                    )
                    or raw_output
                )
                final_tool_output = _offload_large_output(ws_files_dir, call_id, transformed_output)

                if on_event is not None:
                    on_event({
                        "type": "turn.tool",
                        "session_id": session_id,
                        "call_id": call_id,
                        "tool": tool_name,
                        "status": "done",
                    })

                executed_tool_calls.append({
                    "id": call_id,
                    "name": tool_name,
                    "arguments": raw_args if isinstance(raw_args, str) else json.dumps(raw_args),
                })
                tool_wire: Json = {
                    "role": "tool",
                    "tool_call_id": call_id,
                    "name": tool_name,
                    "content": final_tool_output,
                }
                messages.append(tool_wire)
                turn_rounds.append(tool_wire)

        full_text = "".join(accumulated_text_parts)
        usage_meta: dict[str, Any] = {
            "provider_id": active_group_id,
            "model": last_model,
            "wire_style": "four_wire",
            "task": active_task,
            "input_tokens": total_input,
            "output_tokens": total_output,
            "cache_read_tokens": total_cached,
            "cache_write_tokens": total_cache_write,
            "reasoning_tokens": total_reasoning,
        }
        if executed_tool_calls:
            usage_meta["tool_calls"] = executed_tool_calls
        if turn_rounds:
            usage_meta["rounds"] = turn_rounds

        # Hook 5: `turn.after_turn` (emit) — notify channel/telemetry/memory plugins
        kernel.emit(
            "turn.after_turn",
            workspace_id=ws.id,
            workspace_slug=ws.slug,
            session_id=session_id,
            user_id=user.id,
            response_text=full_text,
            usage=usage_meta,
        )

    return full_text, usage_meta
