"""Isolated Remote SSH plugin for managing external servers (evicted from core tools/environments/ssh.py)."""

from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any

from core.kernel.types import ToolSpec, UISlotSpec

_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,63}$")
_SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,240}$")
_MAX_SSH_OUTPUT_CHARS = 65_536


class RemoteSSHProvider:
    """Provides explicit-argv SSH execution against external remote nodes (never local VPS broker)."""

    def __init__(self) -> None:
        self._targets: dict[str, dict[str, Any]] = {}
        raw = os.environ.get("PLUGIN_SSH_TARGETS", "").strip()
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    for alias, spec in parsed.items():
                        if isinstance(spec, dict):
                            self.register_target(
                                alias,
                                str(spec.get("host", "")),
                                str(spec.get("user", "")),
                                int(spec.get("port", 22)),
                                known_hosts_file=spec.get("known_hosts_file"),
                                strict_host_key_checking=spec.get("strict_host_key_checking"),
                            )
            except ValueError:
                pass

    def register_target(
        self,
        alias: str,
        host: str,
        user: str,
        port: int = 22,
        *,
        known_hosts_file: str | None = None,
        strict_host_key_checking: str | None = None,
    ) -> dict[str, Any]:
        clean_alias = alias.strip()
        if (
            not clean_alias
            or clean_alias.startswith("-")
            or not _HOST_RE.match(host)
            or not _USER_RE.match(user)
            or not (1 <= int(port) <= 65535)
        ):
            raise ValueError("Invalid SSH target specification")
        entry: dict[str, Any] = {
            "alias": clean_alias,
            "host": host,
            "user": user,
            "port": int(port),
        }
        if known_hosts_file is not None:
            kh = str(known_hosts_file).strip()
            if not _SAFE_PATH_RE.match(kh) or ".." in kh.split("/"):
                raise ValueError("Invalid known_hosts_file path")
            entry["known_hosts_file"] = kh
        if strict_host_key_checking is not None:
            mode = str(strict_host_key_checking).strip()
            if mode not in ("yes", "accept-new"):
                raise ValueError("strict_host_key_checking must be 'yes' or 'accept-new'")
            entry["strict_host_key_checking"] = mode
        self._targets[clean_alias] = entry
        return dict(entry)

    def remove_target(self, alias: str) -> dict[str, Any]:
        clean_alias = alias.strip()
        removed = self._targets.pop(clean_alias, None) is not None
        return {"removed": removed, "alias": clean_alias}

    def list_targets(self) -> list[dict[str, Any]]:
        return [dict(v) for v in sorted(self._targets.values(), key=lambda x: x["alias"])]

    def build_command(self, alias: str, remote_command: str) -> list[str]:
        if alias not in self._targets:
            raise KeyError(f"Unknown SSH target: {alias}")
        if not remote_command or "\x00" in remote_command:
            raise ValueError("Invalid remote command")
        t = self._targets[alias]
        argv = [
            "/usr/bin/ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
        ]
        if "strict_host_key_checking" in t:
            argv.extend(["-o", f"StrictHostKeyChecking={t['strict_host_key_checking']}"])
        if "known_hosts_file" in t:
            argv.extend(["-o", f"UserKnownHostsFile={t['known_hosts_file']}"])
        argv.extend([
            "-p", str(t["port"]),
            f"{t['user']}@{t['host']}",
            "--",
            remote_command,
        ])
        return argv

    def execute(
        self,
        alias: str,
        remote_command: str,
        *,
        dry_run: bool = False,
        timeout_sec: int = 30,
    ) -> dict[str, Any]:
        argv = self.build_command(alias, remote_command)
        bounded_timeout = max(1, min(int(timeout_sec), 120))
        if dry_run or self._targets[alias]["host"].endswith(".invalid"):
            return {"ok": True, "dry_run": True, "argv": argv}
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=bounded_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"SSH command timed out after {bounded_timeout}s", "argv": argv}
        except OSError as exc:
            return {
                "ok": False,
                "error": f"SSH subprocess unavailable in isolated sandbox: {exc}",
                "argv": argv,
            }
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout[:_MAX_SSH_OUTPUT_CHARS],
            "stderr": proc.stderr[:_MAX_SSH_OUTPUT_CHARS],
        }

    def clear(self) -> None:
        self._targets.clear()


def apply(ctx: Any) -> None:
    provider = RemoteSSHProvider()

    ctx.register_provider("terminal_env", "ssh", provider)
    ctx.register_tool(
        ToolSpec(
            name="remote_ssh_register_target",
            description="Register or update a remote SSH node target.",
            parameters={
                "type": "object",
                "properties": {
                    "alias": {"type": "string"},
                    "host": {"type": "string"},
                    "user": {"type": "string"},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "strict_host_key_checking": {"type": "string", "enum": ["yes", "accept-new"]},
                },
                "required": ["alias", "host", "user"],
            },
            handler=lambda args: provider.register_target(
                str(args["alias"]),
                str(args["host"]),
                str(args["user"]),
                int(args.get("port", 22)),
                strict_host_key_checking=args.get("strict_host_key_checking"),
            ),
        )
    )
    ctx.register_tool(
        ToolSpec(
            name="remote_ssh_remove_target",
            description="Remove a registered remote SSH target.",
            parameters={
                "type": "object",
                "properties": {"alias": {"type": "string"}},
                "required": ["alias"],
            },
            handler=lambda args: provider.remove_target(str(args["alias"])),
        )
    )
    ctx.register_tool(
        ToolSpec(
            name="remote_ssh_list_targets",
            description="List configured remote SSH targets.",
            parameters={"type": "object", "properties": {}},
            handler=lambda _args=None: {"targets": provider.list_targets()},
        )
    )
    ctx.register_tool(
        ToolSpec(
            name="remote_ssh_exec",
            description="Execute a command on a configured remote SSH target.",
            parameters={
                "type": "object",
                "properties": {
                    "alias": {"type": "string"},
                    "command": {"type": "string"},
                    "dry_run": {"type": "boolean"},
                    "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 120},
                },
                "required": ["alias", "command"],
            },
            handler=lambda args: provider.execute(
                str(args["alias"]),
                str(args["command"]),
                dry_run=bool(args.get("dry_run", False)),
                timeout_sec=int(args.get("timeout_sec", 30)),
            ),
        )
    )
    ctx.register_ui_slot(
        UISlotSpec(
            slot_id="remote-ssh.targets",
            mode="declarative",
            config={
                "blocks": [
                    {
                        "type": "markdown",
                        "text": "Remote SSH targets execute strictly against external nodes (separate from the local VPS Host Broker).",
                    },
                    {
                        "type": "form",
                        "title": "Register Remote SSH Target",
                        "action": "remote_ssh_register_target",
                        "submit_label": "Add Target",
                        "fields": [
                            {"name": "alias", "label": "Alias", "placeholder": "prod-db"},
                            {"name": "host", "label": "Hostname / IP", "placeholder": "10.10.0.15"},
                            {"name": "user", "label": "SSH User", "placeholder": "ops"},
                        ],
                    },
                ]
            },
        )
    )
    ctx.on_dispose(provider.clear)
