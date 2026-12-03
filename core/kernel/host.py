"""Parent authority for one isolated plugin and its successive process generations."""

import base64
from collections import deque
from concurrent.futures import Future
from dataclasses import asdict
import errno
import json
import logging
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import sysconfig
import threading
import time

import yaml

from core.kernel.bus import PluginContext, PluginScope
from core.kernel.host_wire import Channel, PluginHostUnavailable
from core.kernel.types import RouteSpec, ToolSpec, UISlotSpec
from core.platform_compat import (
    IS_POSIX,
    ensure_rel_parent_dirs,
    locate_binary,
    resolve_sandbox_mode,
    validate_rel_segments,
)

_log = logging.getLogger(__name__)

_BROKER = {
    "host.metrics": (0, ()),
    "systemd.status": (0, ("unit",)),
    "systemd.logs": (0, ("unit", "max_lines")),
    "audit.tail": (0, ("max_lines",)),
    "container.list": (0, ()),
    "container.logs": (0, ("id", "max_lines")),
    "systemd.restart": (1, ("unit",)),
    "container.start": (1, ("id",)),
    "container.stop": (1, ("id",)),
    "container.restart": (1, ("id",)),
    "proxy.reload": (1, ()),
    "script.run": (1, ("preset_name", "args")),
    "container.deploy": (1, ("stack",)),
}

_FIELDS = {
    "register_tool": {"handle": int, "name": str, "description": str, "parameters": dict},
    "register_route": {"handle": int, "path": str, "method": str},
    "register_ui_slot": {"handle": int, "slot_id": str, "mode": str, "config": dict},
    "register_provider": {"handle": int, "kind": str, "name": str},
    "on": {"handle": int, "event": str},
    "read_workspace_file": {"path": str},
    "write_workspace_file": {"path": str, "data_b64": str},
    "vps_broker_call": {"method": str, "params": dict},
    "dispose": {"handle": int},
}


class _Provider:
    def __init__(self, invoke):
        self._invoke = invoke

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return lambda *args, **kw: self._invoke(args, kw, name)


_VALID_SANDBOX_MODES = frozenset({"auto", "bwrap", "container_subprocess", "portable_subprocess"})


def bwrap_argv(*, share_net: bool, mounts: list[str], chdir: str, command: list[str], sdk: bool = True) -> list[str]:
    """Bubblewrap argv: read-only system libs, Python at /runtime/bin/python, optional core SDK at /sdk."""
    launcher = locate_binary("bwrap", search_path=os.defpath)
    if not launcher:
        raise PluginHostUnavailable("Linux Bubblewrap is required for isolated execution")
    args = [
        *launcher,
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
    ]
    if share_net:
        args.append("--share-net")
        for path in ("/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/ssl/certs"):
            if Path(path).exists():
                args.extend(("--ro-bind", path, path))

    executable = Path(sys.executable).resolve()
    for path in ("/usr/lib", "/usr/lib64", "/lib", "/lib64"):
        if Path(path).is_dir():
            args.extend(("--ro-bind", path, path))
    stdlib = Path(sysconfig.get_path("stdlib"))
    py_lib = executable.parent.parent / "lib"
    args.extend(("--ro-bind", str(executable), "/runtime/bin/python"))
    if py_lib.is_dir() and stdlib.is_relative_to(py_lib):
        args.extend(("--ro-bind", str(py_lib), "/runtime/lib"))
    else:
        args.extend(("--ro-bind", str(stdlib), f"/runtime/lib/{stdlib.name}"))
    if sdk:
        kernel = Path(__file__).parent
        args.extend(
            (
                "--ro-bind",
                str(kernel),
                "/sdk/core/kernel",
                "--ro-bind",
                str(kernel.parent / "platform_compat.py"),
                "/sdk/core/platform_compat.py",
                "--ro-bind",
                str(Path(yaml.__file__).parent),
                "/sdk/yaml",
            )
        )
    args.extend(mounts)
    args.extend(
        (
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--size",
            str(16 << 20),
            "--tmpfs",
            "/tmp",
            "--chdir",
            chdir,
            "--remount-ro",
            "/",
            "--",
            *command,
        )
    )
    return args


def _resolve_verified_plugin_dir(directory_fd: int, plugin_path: Path | None) -> Path:
    """Verify plugin directory identity via samestat (no Linux-only /proc dependency)."""
    if plugin_path is not None:
        resolved = plugin_path.resolve(strict=True)
    elif directory_fd >= 0 and os.path.exists(f"/proc/self/fd/{directory_fd}"):
        resolved = Path(os.readlink(f"/proc/self/fd/{directory_fd}")).resolve(strict=True)
    else:
        raise PermissionError("plugin directory path unavailable")

    if directory_fd >= 0:
        if not os.path.samestat(os.fstat(directory_fd), os.stat(resolved)):
            raise PermissionError("plugin directory changed before launch")
    return resolved


def _launch(directory_fd, token, network, child, *, sandbox_mode="bwrap", plugin_path: Path | None = None):
    if sandbox_mode not in _VALID_SANDBOX_MODES:
        raise ValueError(f"unsupported sandbox_mode: {sandbox_mode!r}")
    effective_mode = resolve_sandbox_mode(sandbox_mode) if sandbox_mode == "auto" else sandbox_mode
    if network not in ((), ("none",), ("*",)):
        raise PermissionError("domain-scoped egress needs a filtering network service")

    env = {"PATH": os.defpath, "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    if os.name == "nt":  # pragma: no cover - Windows portability
        for k in ("SYSTEMROOT", "COMSPEC", "PATHEXT", "TEMP", "TMP"):
            if v := os.environ.get(k):
                env[k] = v

    if effective_mode in ("container_subprocess", "portable_subprocess"):
        plugin_root = _resolve_verified_plugin_dir(directory_fd, plugin_path)
        repo_root = str(Path(__file__).resolve().parents[2])
        args = [
            sys.executable,
            "-I",
            "-B",
            "-u",
            "-c",
            "import sys;sys.path.insert(0,sys.argv[1]);from core.kernel.host_child import main;main()",
            repo_root,
            token,
            str(plugin_root),
        ]
        return subprocess.Popen(
            args,
            stdin=child,
            stdout=child,
            stderr=subprocess.DEVNULL,
            env=env,
            cwd=str(plugin_root),
            close_fds=IS_POSIX,
            start_new_session=IS_POSIX,
        )

    env["DEIFY_STRICT_SECCOMP"] = "1"
    args = bwrap_argv(
        share_net=network == ("*",),
        mounts=["--ro-bind-fd", str(directory_fd), "/plugin"],
        chdir="/plugin",
        command=[
            "/runtime/bin/python",
            "-I",
            "-B",
            "-u",
            "-c",
            "import sys;sys.path.insert(0,'/sdk');from core.kernel.host_child import main;main()",
            "/sdk",
            token,
            "/plugin",
        ],
    )
    return subprocess.Popen(
        args,
        stdin=child,
        stdout=child,
        stderr=subprocess.DEVNULL,
        env=env,
        cwd="/",
        pass_fds=(directory_fd,),
        start_new_session=True,
    )


class _Generation:
    def __init__(self, host):
        self.host = host
        self.token = secrets.token_hex(16)
        self.scope = PluginScope(host.manifest.id)
        self.ctx = PluginContext(host.manifest.id, host.manifest, self.scope, host.kernel)
        self.disposers = {}
        self.count = 0
        self.last_handle = 0
        self.metadata_bytes = 0
        self.proc = None
        parent, self.child = socket.socketpair()
        self.channel = Channel(parent, self.token, self.dispatch)

    def start(self):
        started = Future()

        def supervise():
            try:
                with self.child:
                    proc = _launch(
                        self.host.directory_fd,
                        self.token,
                        self.host.manifest.permissions.network_egress,
                        self.child,
                        sandbox_mode=self.host.sandbox_mode,
                        plugin_path=self.host.plugin_path,
                    )
                started.set_result(proc)
            except Exception as exc:
                started.set_exception(exc)
                return
            proc.wait()
            self.host.lost(self)

        threading.Thread(target=supervise, name=f"plugin-{self.ctx.plugin_id}", daemon=True).start()
        self.proc = started.result()
        self.channel.call(
            "load",
            {"manifest": asdict(self.host.manifest), "secrets": self.host.secrets},
            time.monotonic() + self.host.timeout,
        )

    def stop(self, graceful):
        with self.host.registration_lock:
            self.scope.dispose()
            self.disposers.clear()
        try:
            if self.proc and graceful and self.proc.poll() is None:
                self.channel.call("shutdown", {}, time.monotonic() + min(self.host.timeout, 1))
        except Exception:
            _log.debug("plugin shutdown RPC failed", exc_info=True)
        finally:
            self.channel.stream.close()
            if self.proc:
                self.proc.kill()
                self.proc.wait()

    def _broker(self, method, params):
        tier, fields = _BROKER.get(method, (2, ()))
        grant = self.ctx.manifest.permissions.external_control
        if (
            tier > {"none": -1, "tier0": 0, "tier1": 1}[grant]
            or (tier == 1 and self.host.owner_granted_tier1 is not True)
            or not isinstance(params, dict)
            or params.keys() - set(fields)
            or not self.host.broker_call
        ):
            raise PermissionError("broker operation denied")
        return self.host.broker_call(method, params)

    def _resolve_workspace_binding(self, path: str, *, require_write: bool):
        grant = self.ctx.manifest.permissions.workspace_fs
        allowed_grants = ("rw",) if require_write else ("ro", "rw")
        if (
            grant not in allowed_grants
            or not self.host.workspace
            or not isinstance(path, str)
            or "\\" in path
            or "\x00" in path
            or any(part in ("", ".", "..") for part in path.split("/"))
        ):
            raise PermissionError("workspace access denied")
        binding = self.host.workspace()
        if binding is None:
            raise PermissionError("no authenticated workspace")
        return binding

    def _read(self, path):
        repo, workspace, actor = self._resolve_workspace_binding(path, require_write=False)
        try:
            fd = repo.open_workspace_file_fd(workspace, path, actor_user_id=actor)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise PermissionError("workspace path refused") from exc
            raise
        with os.fdopen(fd, "rb") as stream:
            data = stream.read(512 * 1024 + 1)
        if len(data) > 512 * 1024:
            raise ValueError("workspace file exceeds plugin RPC limit")
        return base64.b64encode(data).decode("ascii")

    def _write(self, path: str, data_b64: str):
        repo, workspace, actor = self._resolve_workspace_binding(path, require_write=True)
        try:
            raw = base64.b64decode(data_b64, validate=True)
        except Exception as exc:
            raise ValueError("invalid base64 payload") from exc
        if len(raw) > 512 * 1024:
            raise ValueError("workspace file exceeds plugin RPC limit")
        parts = validate_rel_segments(path)
        files_root = Path(workspace.root_path) / "files"
        ensure_rel_parent_dirs(files_root, parts)
        try:
            repo.write_workspace_file(workspace, path, raw, actor_user_id=actor)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise PermissionError("workspace path refused") from exc
            raise
        return {"written": len(raw), "path": path}

    def dispatch(self, method, params):
        try:
            fields = _FIELDS.get(method)
            if (
                fields is None
                or type(params) is not dict
                or params.keys() != fields.keys()
                or any(type(params[k]) is not t for k, t in fields.items())
            ):
                raise PermissionError("invalid plugin RPC")
            if self.host.current is not self:
                raise PermissionError("generation revoked")
            if method == "read_workspace_file":
                return self._read(**params)
            if method == "write_workspace_file":
                return self._write(**params)
            if method == "vps_broker_call":
                return self._broker(**params)
            with self.host.registration_lock:
                if method == "dispose":
                    dispose = self.disposers.pop(params["handle"], None)
                    if dispose:
                        dispose()
                else:
                    self._register(method, params)
        except PermissionError:
            self.host.denied(method)
            raise

    def _register(self, operation, p):
        handle = p.get("handle")
        if handle <= self.last_handle or self.count >= 1024:
            raise PermissionError("invalid or exhausted registration handle")

        size = len(json.dumps(p))
        if self.metadata_bytes + size > 4 << 20:
            raise PermissionError("plugin registration metadata limit exhausted")

        def invoke(args, kwargs, member=None):
            return self.host.invoke(self, handle, args, kwargs, member)

        def callback(*args, **kwargs):
            return invoke(args, kwargs)

        if operation == "register_tool":
            dispose = self.ctx.register_tool(ToolSpec(p["name"], p["description"], p["parameters"], callback))
        elif operation == "on":
            dispose = self.ctx.on(p["event"], callback)
        elif operation == "register_provider":
            dispose = self.ctx.register_provider(p["kind"], p["name"], _Provider(invoke))
        elif operation == "register_route":
            path = p["path"]
            if (
                not re.fullmatch(r"/[a-zA-Z0-9_./~:{}-]+", path)
                or any(part in ("", ".", "..") for part in path[1:].rstrip("/").split("/"))
                or p["method"] not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
            ):
                raise PermissionError("invalid plugin route")
            dispose = self.ctx.register_route(RouteSpec(path, p["method"], callback))
        elif operation == "register_ui_slot":
            if p["mode"] not in ("declarative", "sandboxed_iframe"):
                raise PermissionError("invalid widget mode")
            cfg = dict(p["config"])
            surface = str(cfg.get("surface") or "side_panel")
            title = str(cfg.get("title") or p["slot_id"])
            dispose = self.ctx.register_ui_slot(
                UISlotSpec(p["slot_id"], p["mode"], cfg, surface=surface, title=title)
            )
        else:
            raise PermissionError("unknown plugin capability")
        self.disposers[handle] = dispose
        self.count += 1
        self.last_handle = handle
        self.metadata_bytes += size


class PluginHost:
    """One approved directory per sandbox. Only the loader owns the directory descriptor."""

    def __init__(
        self,
        kernel,
        manifest,
        directory_fd,
        *,
        plugin_path: Path | None = None,
        secret_values,
        owner_granted_tier1,
        workspace,
        broker_call,
        audit,
        timeout,
        deaths,
        registration_lock,
        sandbox_mode="bwrap",
    ):
        if manifest.tier != "isolated":
            raise PermissionError("external plugins require tier: isolated")
        if sandbox_mode not in _VALID_SANDBOX_MODES:
            raise ValueError(f"unsupported sandbox_mode: {sandbox_mode!r}")
        self.kernel, self.manifest, self.directory_fd = kernel, manifest, directory_fd
        self.plugin_path = plugin_path
        self.secrets = secret_values
        self.owner_granted_tier1 = owner_granted_tier1
        self.workspace, self.broker_call, self.audit = workspace, broker_call, audit
        self.timeout = timeout
        self.deaths: deque = deaths
        self.registration_lock = registration_lock
        self.sandbox_mode = sandbox_mode
        self.lock = threading.RLock()
        self.current = None
        self.closed = False

    def denied(self, method):
        action = (
            method
            if method
            in {
                "register_route",
                "register_ui_slot",
                "vps_broker_call",
                "read_workspace_file",
                "write_workspace_file",
            }
            else "plugin_rpc"
        )
        _log.warning("plugin capability denied plugin=%s action=%s", self.manifest.id, action)
        if self.audit:
            self.audit(category="plugin", action=action, decision="deny", target=self.manifest.id)

    def _can_start(self):
        now = time.monotonic()
        while self.deaths and self.deaths[0] <= now - 600:
            self.deaths.popleft()
        return len(self.deaths) < 3

    def _start(self):
        if not self._can_start():
            raise PluginHostUnavailable("plugin restart budget exhausted")
        gen = self.current = _Generation(self)
        try:
            gen.start()
        except BaseException as exc:
            self.current = None
            gen.stop(False)
            if isinstance(exc, (PluginHostUnavailable, OSError)) and not isinstance(exc, PermissionError):
                self.deaths.append(time.monotonic())
                raise PluginHostUnavailable("plugin failed to start") from exc
            raise

    def apply(self, ctx):
        with self.lock:
            ctx.on_dispose(self.close)
            self._start()

    def lost(self, gen):
        with self.lock:
            if gen is not self.current:
                return
            self.current = None
            gen.stop(False)
            self.deaths.append(time.monotonic())
            while self._can_start():
                try:
                    self._start()
                    return
                except PluginHostUnavailable:
                    continue
                except Exception:
                    _log.exception("plugin recovery failed for %s", self.manifest.id)
                    return

    def invoke(self, gen, handle, args, kwargs, member):
        with self.lock:
            if gen is not self.current or handle not in gen.disposers:
                raise PluginHostUnavailable("plugin registration has expired")
            try:
                return gen.channel.call(
                    "invoke",
                    {"handle": handle, "args": args, "kwargs": kwargs, "member": member},
                    time.monotonic() + self.timeout,
                )
            except (PermissionError, FileNotFoundError):
                raise
            except (PluginHostUnavailable, OSError) as exc:
                self.lost(gen)
                raise PluginHostUnavailable("plugin host unavailable") from exc

    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
            gen, self.current = self.current, None
            try:
                if gen:
                    gen.stop(True)
            finally:
                if self.directory_fd >= 0:
                    os.close(self.directory_fd)
