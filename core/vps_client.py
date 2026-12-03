"""Unix-socket transport for the optional host Go Broker."""

from __future__ import annotations

import json
import os
import socket
import time
import uuid
from collections.abc import Callable
from typing import Any

_READ = frozenset({
    "host.metrics",
    "systemd.status",
    "systemd.logs",
    "container.list",
    "container.logs",
    "audit.tail",
})
_ALLOWLISTED = frozenset({
    "systemd.restart",
    "container.start",
    "container.stop",
    "container.restart",
    "container.deploy",
    "proxy.reload",
    "script.run",
})
_PRIVILEGED = frozenset({
    "host.exec",
    "host.file_patch",
    "firewall.apply",
    "systemd.unit_write",
})
_RESERVED = {"actor_role", "actor_user_id", "workspace_id", "principal_token", "approval_id"}
_MAX_FRAME = 1 << 20

PrincipalIssuer = Callable[[str, str, dict[str, Any]], str]


class SystemControlClient:
    def __init__(
        self,
        socket_path: str = "/run/agent-broker/broker.sock",
        *,
        principal_issuer: PrincipalIssuer | None = None,
    ):
        self.socket_path = socket_path
        self.principal_issuer = principal_issuer

    def invoke(
        self,
        method: str,
        params: dict[str, Any],
        *,
        actor_user_id: str,
        actor_role: str,
        workspace_id: str,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        if method not in _READ | _ALLOWLISTED | _PRIVILEGED:
            return {"status": "error", "code": -32601, "error": "Method not found"}
        if (
            not actor_user_id
            or not workspace_id
            or actor_role not in {"owner", "member"}
            or (actor_role != "owner" and method not in _READ)
            or params.keys() & _RESERVED
        ):
            return {"status": "denied", "code": -32001, "error": "POLICY_DENIED"}
        if not hasattr(socket, "AF_UNIX"):
            return {"status": "error", "code": -32000, "error": "AF_UNIX unsupported on this platform"}

        request_id = uuid.uuid4().hex
        wire = dict(params, actor_user_id=actor_user_id, actor_role=actor_role, workspace_id=workspace_id)
        if approval_id is not None:
            wire["approval_id"] = approval_id
        if method not in _PRIVILEGED:
            if self.principal_issuer is None:
                return {"status": "denied", "code": -32001, "error": "Host principal required"}
            wire["principal_token"] = self.principal_issuer(request_id, method, wire.copy())
        frame = json.dumps(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": wire},
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode()
        if len(frame) > _MAX_FRAME:
            raise ValueError("Broker request exceeds frame limit")
        deadline = time.monotonic() + 30
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(30)
            sock.connect(self.socket_path)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Broker connection timed out")
            sock.settimeout(remaining)
            sock.sendall(frame + b"\n")
            response = bytearray()
            while not response.endswith(b"\n"):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Broker response timed out")
                sock.settimeout(remaining)
                chunk = sock.recv(min(65536, _MAX_FRAME + 1 - len(response)))
                if not chunk:
                    raise ValueError("Incomplete or oversized broker response")
                response.extend(chunk)
        reply = json.loads(response)
        if not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0":
            raise ValueError("Invalid broker response")
        error = reply.get("error")
        if reply.get("id") != request_id and not (
            reply.get("id") is None and isinstance(error, dict) and error.get("code") in {-32001, -32004}
        ):
            raise ValueError("Unexpected broker response ID")
        if error is None:
            result = reply["result"]
            return result if isinstance(result, dict) else {"result": result}
        code = error["code"]
        if code == -32002 and isinstance(error.get("data"), dict):
            return {
                "status": "approval_required",
                **{k: error["data"][k] for k in ("approval_id", "action_hash", "expires_at", "summary")},
            }
        return {
            "status": "denied" if code in {-32001, -32003} else "error",
            "code": code,
            "error": error["message"],
        }


def install_from_env(
    *, principal_issuer: PrincipalIssuer | None = None, force: bool = False
) -> SystemControlClient | None:
    """Instantiate SystemControlClient during server startup when the host broker socket is present."""
    socket_path = os.environ.get("AGENT_BROKER_SOCKET", "/run/agent-broker/broker.sock")
    if not force and not os.path.exists(socket_path):
        return None
    return SystemControlClient(socket_path, principal_issuer=principal_issuer)
