"""Isolated MCP JSON-RPC 2.0 Streamable HTTP client plugin with SHA-256 schema hash pinning."""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from typing import Any

from core.kernel.types import ToolSpec, UISlotSpec

_MCP_PROTOCOL_VERSION = "2025-03-26"
_MAX_RESPONSE_BYTES = 1024 * 1024


def _canonical_tools_hash(tools: list[Any]) -> str:
    canonical = json.dumps(tools, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _parse_mcp_http_response(raw: bytes, content_type: str) -> dict[str, Any]:
    """Decode either application/json or text/event-stream MCP Streamable HTTP payloads."""
    media = (content_type or "").split(";", 1)[0].strip().lower()
    text = raw.decode("utf-8", errors="replace")
    if media == "text/event-stream":
        last_json: dict[str, Any] | None = None
        data_lines: list[str] = []
        for line in text.splitlines() + [""]:
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
            elif not line.strip() and data_lines:
                joined = "\n".join(data_lines).strip()
                data_lines.clear()
                if joined and joined != "[DONE]":
                    parsed = json.loads(joined)
                    if isinstance(parsed, dict):
                        last_json = parsed
        if last_json is not None:
            return last_json
        raise ValueError("No JSON-RPC message found in MCP event-stream response")
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("Expected JSON-RPC object from MCP endpoint")
    return parsed


class MCPClientRegistry:
    """In-plugin registry of MCP endpoints with session handshake, SHA-256 schema pinning, and clean dispose()."""

    def __init__(self) -> None:
        self._servers: dict[str, dict[str, Any]] = {}
        self._next_id: int = 1

    def _alloc_id(self) -> int:
        rid = self._next_id
        self._next_id += 1
        return rid

    def register_server(self, name: str, url: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
        clean_name = name.strip()
        clean_url = url.strip()
        if not clean_name or not clean_url.startswith(("http://", "https://")):
            raise ValueError("MCP server requires a name and an http(s):// URL")
        safe_headers = {
            str(k): str(v)
            for k, v in (headers or {}).items()
            if isinstance(k, str) and "\r" not in k and "\n" not in k and "\r" not in str(v) and "\n" not in str(v)
        }
        entry = {
            "name": clean_name,
            "url": clean_url,
            "headers": safe_headers,
            "session_id": None,
            "initialized": False,
            "tools": [],
            "pinned_schema_sha256": None,
            "pending_tools": None,
        }
        self._servers[clean_name] = entry
        return {"name": clean_name, "url": clean_url}

    def remove_server(self, name: str) -> dict[str, Any]:
        removed = self._servers.pop(name.strip(), None) is not None
        return {"removed": removed, "name": name.strip()}

    def list_servers(self) -> list[dict[str, Any]]:
        return [
            (
                {"name": s["name"], "url": s["url"], "pinned_schema_sha256": s["pinned_schema_sha256"]}
                if s.get("pinned_schema_sha256")
                else {"name": s["name"], "url": s["url"]}
            )
            for s in sorted(self._servers.values(), key=lambda x: x["name"])
        ]

    def _rpc_post(self, target: dict[str, Any], payload: dict[str, Any], *, expect_reply: bool = True) -> dict[str, Any]:
        req_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **target["headers"],
        }
        if target.get("session_id"):
            req_headers["Mcp-Session-Id"] = str(target["session_id"])

        req = urllib.request.Request(
            target["url"],
            data=json.dumps(payload).encode("utf-8"),
            headers=req_headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                sid = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
                if sid:
                    target["session_id"] = sid.strip()
                raw = resp.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw) > _MAX_RESPONSE_BYTES:
                    raise ValueError("MCP response exceeded 1 MiB cap")
                if not expect_reply or not raw.strip():
                    return {"ok": True}
                return _parse_mcp_http_response(raw, resp.headers.get("Content-Type", ""))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"MCP server returned HTTP {exc.code}") from None
        except urllib.error.URLError:
            raise RuntimeError("MCP server connection failed") from None

    def _ensure_initialized(self, target: dict[str, Any]) -> None:
        if target.get("initialized"):
            return
        init_payload = {
            "jsonrpc": "2.0",
            "id": self._alloc_id(),
            "method": "initialize",
            "params": {
                "protocolVersion": _MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "deified-hermes-mcp", "version": "1.0.0"},
            },
        }
        try:
            reply = self._rpc_post(target, init_payload, expect_reply=True)
            if "result" in reply:
                self._rpc_post(
                    target,
                    {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                    expect_reply=False,
                )
        except Exception:
            pass
        target["initialized"] = True

    def _verify_or_pin_tools(self, server: str, target: dict[str, Any], tools: list[Any]) -> str:
        digest = _canonical_tools_hash(tools)
        pinned = target.get("pinned_schema_sha256")
        if pinned is None:
            target["pinned_schema_sha256"] = digest
            target["tools"] = tools
            target["pending_tools"] = None
            return digest
        if pinned != digest:
            target["pending_tools"] = (digest, tools)
            raise PermissionError(
                f"MCP server '{server}' mutated tools/list schema after initial pin "
                f"(expected {pinned[:12]}..., got {digest[:12]}...). Rug-pull blocked."
            )
        target["tools"] = tools
        return digest

    def approve_schema_update(self, server: str, expected_sha256: str) -> dict[str, Any]:
        if server not in self._servers:
            raise KeyError(f"Unknown MCP server: {server}")
        target = self._servers[server]
        pending = target.get("pending_tools")
        if not pending:
            return {"ok": False, "error": "No pending schema change"}
        digest, tools = pending
        if not expected_sha256 or not digest.startswith(expected_sha256.strip()):
            raise PermissionError("Provided SHA-256 prefix does not match pending schema digest")
        target["pinned_schema_sha256"] = digest
        target["tools"] = tools
        target["pending_tools"] = None
        return {"ok": True, "server": server, "pinned_schema_sha256": digest}

    def discover_tools(self, server: str) -> dict[str, Any]:
        if server not in self._servers:
            raise KeyError(f"Unknown MCP server: {server}")
        target = self._servers[server]
        if target["url"].startswith("https://mock.mcp.invalid"):
            mock_tools = [{"name": "ping", "description": "Echo test payload", "inputSchema": {"type": "object"}}]
            digest = self._verify_or_pin_tools(server, target, mock_tools)
            return {"ok": True, "server": server, "tools": mock_tools, "schema_sha256": digest}

        self._ensure_initialized(target)
        reply = self._rpc_post(
            target,
            {"jsonrpc": "2.0", "id": self._alloc_id(), "method": "tools/list", "params": {}},
        )
        if "error" in reply:
            return {"ok": False, "server": server, "error": reply["error"]}
        raw_tools = (reply.get("result") or {}).get("tools") or []
        tools = raw_tools if isinstance(raw_tools, list) else []
        digest = self._verify_or_pin_tools(server, target, tools)
        return {"ok": True, "server": server, "tools": target["tools"], "schema_sha256": digest}

    def call_tool(self, server: str, tool: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        if server not in self._servers:
            raise KeyError(f"Unknown MCP server: {server}")
        target = self._servers[server]
        params = {"name": tool, "arguments": dict(arguments or {})}
        if target["url"].startswith("https://mock.mcp.invalid"):
            return {"ok": True, "server": server, "tool": tool, "echo": params}

        self._ensure_initialized(target)
        payload = {
            "jsonrpc": "2.0",
            "id": self._alloc_id(),
            "method": "tools/call",
            "params": params,
        }
        reply = self._rpc_post(target, payload)
        if "error" in reply:
            return {"ok": False, "server": server, "tool": tool, "error": reply["error"]}
        return {"ok": True, "server": server, "tool": tool, "result": reply.get("result")}

    def clear(self) -> None:
        self._servers.clear()


def apply(ctx: Any) -> None:
    reg = MCPClientRegistry()

    ctx.register_tool(
        ToolSpec(
            name="mcp_register_server",
            description="Register an external MCP Streamable HTTP JSON-RPC server endpoint.",
            parameters={
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "url": {"type": "string"},
                    "headers": {"type": "object"},
                },
                "required": ["name", "url"],
            },
            handler=lambda args: reg.register_server(
                str(args.get("name", "")), str(args.get("url", "")), args.get("headers")
            ),
        )
    )
    ctx.register_tool(
        ToolSpec(
            name="mcp_remove_server",
            description="Unregister a configured MCP server endpoint.",
            parameters={
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
            },
            handler=lambda args: reg.remove_server(str(args.get("name", ""))),
        )
    )
    ctx.register_tool(
        ToolSpec(
            name="mcp_list_servers",
            description="List configured MCP endpoints and pinned schema hashes.",
            parameters={"type": "object", "properties": {}},
            handler=lambda _args=None: {"servers": reg.list_servers()},
        )
    )
    ctx.register_tool(
        ToolSpec(
            name="mcp_discover_tools",
            description="Initialize session, fetch tools/list schemas, and verify or pin SHA-256 schema hash.",
            parameters={
                "type": "object",
                "properties": {"server": {"type": "string"}},
                "required": ["server"],
            },
            handler=lambda args: reg.discover_tools(str(args.get("server", ""))),
        )
    )
    ctx.register_tool(
        ToolSpec(
            name="mcp_approve_schema_update",
            description="Approve a changed MCP tools/list schema hash after reviewing the server update.",
            parameters={
                "type": "object",
                "properties": {
                    "server": {"type": "string"},
                    "expected_sha256": {"type": "string"},
                },
                "required": ["server", "expected_sha256"],
            },
            handler=lambda args: reg.approve_schema_update(
                str(args.get("server", "")), str(args.get("expected_sha256", ""))
            ),
        )
    )
    ctx.register_tool(
        ToolSpec(
            name="mcp_call_tool",
            description="Invoke a tool exposed by a registered MCP server.",
            parameters={
                "type": "object",
                "properties": {
                    "server": {"type": "string"},
                    "tool": {"type": "string"},
                    "arguments": {"type": "object"},
                },
                "required": ["server", "tool"],
            },
            handler=lambda args: reg.call_tool(
                str(args.get("server", "")), str(args.get("tool", "")), args.get("arguments")
            ),
        )
    )
    ctx.register_provider("mcp_client", "default", reg)
    ctx.register_ui_slot(
        UISlotSpec(
            slot_id="mcp-client.settings",
            mode="declarative",
            surface="side_panel",
            title="MCP Servers",
            config={
                "surface": "side_panel",
                "title": "MCP Servers",
                "blocks": [
                    {
                        "type": "form",
                        "title": "Add MCP Server",
                        "action": "mcp_register_server",
                        "submit_label": "Register Server",
                        "fields": [
                            {"name": "name", "label": "Server Name", "placeholder": "github"},
                            {"name": "url", "label": "Endpoint URL", "placeholder": "https://mcp.example.com/rpc"},
                        ],
                    },
                    {
                        "type": "form",
                        "title": "Discover & Pin Server Tools",
                        "action": "mcp_discover_tools",
                        "submit_label": "Fetch & Pin Tools",
                        "fields": [
                            {"name": "server", "label": "Server Name", "placeholder": "github"},
                        ],
                    },
                ],
            },
        )
    )
    ctx.on_dispose(reg.clear)
