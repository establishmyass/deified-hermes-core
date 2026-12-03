"""Ephemeral throwaway subprocess test sandbox for Gated Creator Mode (Contract B.5 / G-PLG-2).

Never imports staged plugin code inside the parent process. Every staged revision is
verified inside a fresh resource-capped child process with empty scrubbed env,
disabled networking, zero secrets, zero broker access, and strict teardown checks.
"""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import inspect
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import types
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.kernel.bus import ServiceKernel
from core.kernel.manifest import parse_manifest
from core.platform_compat import IS_POSIX, apply_process_limits

_DEFAULT_TIMEOUT_SEC = 15.0
_DEFAULT_MEMORY_MB = 256
_MAX_OUTPUT_BYTES = 64 * 1024


@dataclass(frozen=True)
class SandboxReport:
    """Structured result of running a staged plugin inside the ephemeral test sandbox."""

    passed: bool
    duration_ms: int
    manifest_id: str = ""
    tools_registered: tuple[str, ...] = ()
    ui_slots: tuple[dict[str, Any], ...] = ()
    routes_registered: tuple[str, ...] = ()
    test_output: str = ""
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "duration_ms": self.duration_ms,
            "manifest_id": self.manifest_id,
            "tools_registered": list(self.tools_registered),
            "ui_slots": list(self.ui_slots),
            "routes_registered": list(self.routes_registered),
            "test_output": self.test_output,
            "errors": list(self.errors),
        }


def _block_sandbox_network() -> None:
    """Fail-closed network guard inside the throwaway sandbox process."""

    class _BlockedSocket(socket.socket):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise PermissionError("Network egress is disabled inside the Creator Mode test sandbox")

    def _blocked_create_connection(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError("Network egress is disabled inside the Creator Mode test sandbox")

    socket.socket = _BlockedSocket  # type: ignore[misc]
    socket.create_connection = _blocked_create_connection  # type: ignore[assignment]


def _load_staged_package(staged_root: Path) -> types.ModuleType:
    init_file = staged_root / "__init__.py"
    if init_file.is_file():
        spec = importlib.util.spec_from_file_location(
            "staged_plugin", init_file, submodule_search_locations=[str(staged_root)]
        )
        if spec is None or spec.loader is None:
            raise ImportError("Unable to load staged plugin package")
        pkg = importlib.util.module_from_spec(spec)
        sys.modules["staged_plugin"] = pkg
        spec.loader.exec_module(pkg)
        return pkg
    pkg = types.ModuleType("staged_plugin")
    pkg.__path__ = [str(staged_root)]
    pkg.__package__ = "staged_plugin"
    sys.modules["staged_plugin"] = pkg
    return pkg


def _child_main() -> None:
    """Entry point executed ONLY inside the throwaway sandbox subprocess."""
    staged_root = Path(sys.argv[2]).resolve(strict=True)
    memory_mb = max(32, min(int(sys.argv[3]), 512))
    cpu_sec = max(1, min(int(sys.argv[4]), 30))
    started = time.monotonic()
    errors: list[str] = []
    tools_reg: list[str] = []
    ui_slots: list[dict[str, Any]] = []
    routes_reg: list[str] = []
    test_output_parts: list[str] = []
    manifest_id = ""

    try:
        apply_process_limits(memory_mb=memory_mb, cpu_sec=cpu_sec, block_fork=False)
        _block_sandbox_network()

        from core.kernel.loader import read_plugin_metadata

        raw_meta = read_plugin_metadata(staged_root)
        if raw_meta.get("tier") != "isolated":
            raise PermissionError("Creator Mode plugins MUST declare tier: isolated")

        manifest_file = staged_root / ("plugin.yaml" if (staged_root / "plugin.yaml").is_file() else "plugin.yml")
        manifest = parse_manifest(manifest_file.read_text(encoding="utf-8"))
        manifest_id = manifest.id
        if manifest.tier != "isolated":
            raise PermissionError("Creator Mode plugins MUST declare tier: isolated")

        module_name, sep, func_name = manifest.entry.partition(":")
        if not sep or not module_name or not func_name:
            raise ValueError(f"Invalid manifest entry: {manifest.entry!r}")

        rel_mod = Path(*module_name.split("."))
        candidates = (staged_root / rel_mod / "__init__.py", (staged_root / rel_mod).with_suffix(".py"))
        entry_file = next((c for c in candidates if c.is_file()), None)
        if entry_file is None or not entry_file.resolve().is_relative_to(staged_root):
            raise PermissionError("Plugin entry must resolve strictly inside the staged directory")

        threads_before = {t.ident for t in threading.enumerate()}
        package = _load_staged_package(staged_root)
        sys.path.insert(0, str(staged_root))
        mod = package if module_name == "__init__" else importlib.import_module(f"staged_plugin.{module_name}")
        apply_fn = getattr(mod, func_name, None)
        if not callable(apply_fn):
            raise ValueError(f"Entry symbol {manifest.entry!r} is not callable")

        kernel = ServiceKernel()

        def _invoke_apply(ctx: Any) -> None:
            res = apply_fn(ctx)
            if inspect.isawaitable(res):
                asyncio.run(res)

        kernel.mount(manifest, _invoke_apply, allow_kernel_tier=False)

        for spec in kernel.list_tools():
            if not isinstance(spec.parameters, dict):
                errors.append(f"Tool {spec.name!r} parameters must be a JSON schema object")
            if not callable(spec.handler):
                errors.append(f"Tool {spec.name!r} handler must be callable")
            tools_reg.append(spec.name)

        for route in kernel.list_routes():
            routes_reg.append(f"{route.method} {route.path}")

        for slot in kernel.list_ui_slots():
            if slot.mode not in ("declarative", "sandboxed_iframe"):
                errors.append(f"Invalid UI slot mode: {slot.mode!r}")
            if not isinstance(slot.config, dict):
                errors.append(f"UI slot {slot.slot_id!r} config must be a dict")
            ui_slots.append({"slot_id": slot.slot_id, "mode": slot.mode})

        if any(staged_root.glob("test_*.py")):
            import io

            stream = io.StringIO()
            loader = unittest.TestLoader()
            suite = loader.discover(start_dir=str(staged_root), pattern="test_*.py", top_level_dir=str(staged_root))
            runner = unittest.TextTestRunner(stream=stream, verbosity=1)
            result = runner.run(suite)
            test_output_parts.append(stream.getvalue())
            if not result.wasSuccessful():
                errors.append(
                    f"Plugin smoke tests failed ({len(result.failures)} failures, {len(result.errors)} errors)"
                )

        kernel.unmount(manifest.id)
        if kernel.list_tools():
            errors.append(f"Leaked tools after dispose: {sorted(kernel.list_tools())}")
        if kernel.list_routes():
            errors.append(f"Leaked routes after dispose: {len(kernel.list_routes())}")
        if kernel.list_ui_slots():
            errors.append(f"Leaked UI slots after dispose: {len(kernel.list_ui_slots())}")

        leaked_threads = [
            t.name for t in threading.enumerate() if t.ident not in threads_before and t.is_alive() and not t.daemon
        ]
        if leaked_threads:
            errors.append(f"Leaked non-daemon threads after dispose: {leaked_threads}")
    except BaseException as exc:
        errors.append(f"{type(exc).__name__}: {exc}")

    duration_ms = int((time.monotonic() - started) * 1000)
    report = SandboxReport(
        passed=len(errors) == 0,
        duration_ms=duration_ms,
        manifest_id=manifest_id,
        tools_registered=tuple(sorted(tools_reg)),
        ui_slots=tuple(ui_slots),
        routes_registered=tuple(sorted(routes_reg)),
        test_output="\n".join(test_output_parts)[:8192],
        errors=tuple(errors),
    )
    sys.stdout.write(json.dumps(report.to_dict()))
    sys.stdout.flush()
    sys.exit(0 if report.passed else 1)


def run_staged_sandbox(
    staged_dir: str | Path,
    *,
    timeout_sec: float = _DEFAULT_TIMEOUT_SEC,
    memory_limit_mb: int = _DEFAULT_MEMORY_MB,
) -> SandboxReport:
    """Verify a staged plugin directory inside a separate throwaway sandboxed subprocess."""
    if not (0.5 <= timeout_sec <= 30.0):
        raise ValueError("timeout_sec must be between 0.5 and 30.0 seconds")
    if not (32 <= memory_limit_mb <= 512):
        raise ValueError("memory_limit_mb must be between 32 and 512 MiB")

    target = Path(staged_dir)
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError("Staged plugin path must be a real directory")

    from core.kernel.host import bwrap_argv
    from core.kernel.host_wire import PluginHostUnavailable

    env = {"PATH": os.defpath, "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    # Staged code is untrusted: without Bubblewrap it would run as the server user with full data access.
    # The JSON verdict is printed by the same process that runs plugin code, so it is advisory only;
    # the real guard is that promoted plugins also run under Bubblewrap with their manifest permissions.
    try:
        cmd = bwrap_argv(
            share_net=False,
            mounts=["--ro-bind", str(target.resolve(strict=True)), "/plugin"],
            chdir="/plugin",
            command=[
                "/runtime/bin/python",
                "-I",
                "-B",
                "-u",
                "-c",
                "import sys; sys.path.insert(0, sys.argv[1]); from core.kernel.sandbox_runner import _child_main; _child_main()",
                "/sdk",
                "/plugin",
                str(int(memory_limit_mb)),
                str(max(1, int(timeout_sec))),
            ],
        )
    except PluginHostUnavailable:
        raise PermissionError("Creator Mode testing requires Bubblewrap on this host") from None

    started = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=str(target.resolve(strict=True)),
        close_fds=IS_POSIX,
        start_new_session=IS_POSIX,
    )
    try:
        stdout_raw, stderr_raw = proc.communicate(timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        if IS_POSIX and hasattr(os, "killpg"):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:  # pragma: no cover
            proc.kill()
        proc.communicate()
        duration_ms = int((time.monotonic() - started) * 1000)
        return SandboxReport(
            passed=False,
            duration_ms=duration_ms,
            errors=(f"Sandbox timed out after {timeout_sec:.1f}s (process group terminated)",),
        )

    duration_ms = int((time.monotonic() - started) * 1000)
    stdout_text = stdout_raw[:_MAX_OUTPUT_BYTES].decode("utf-8", errors="replace").strip()
    stderr_text = stderr_raw[:_MAX_OUTPUT_BYTES].decode("utf-8", errors="replace").strip()

    if stdout_text:
        try:
            data = json.loads(stdout_text.splitlines()[-1])
            return SandboxReport(
                passed=bool(data.get("passed")) and proc.returncode == 0,
                duration_ms=int(data.get("duration_ms", duration_ms)),
                manifest_id=str(data.get("manifest_id", "")),
                tools_registered=tuple(data.get("tools_registered") or ()),
                ui_slots=tuple(data.get("ui_slots") or ()),
                routes_registered=tuple(data.get("routes_registered") or ()),
                test_output=str(data.get("test_output", "")),
                errors=tuple(data.get("errors") or ()),
            )
        except (ValueError, KeyError, TypeError):
            pass

    err_msg = stderr_text or f"Sandbox child terminated abnormally (exit code {proc.returncode})"
    return SandboxReport(
        passed=False,
        duration_ms=duration_ms,
        errors=(err_msg[:2048],),
    )
