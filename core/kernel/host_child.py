"""Isolated interpreter entry point. Only plain data and local callback IDs cross stdio."""

import asyncio
import base64
import importlib
import importlib.util
import inspect
import itertools
import os
from pathlib import Path
import socket
import sys
import threading
import types

from core.kernel.host_wire import Channel
from core.kernel.legacy_adapter import adapt
from core.kernel.manifest import PluginManifest
from core.kernel.types import PermissionSet
from core.platform_compat import apply_process_limits


class ChildContext:
    def __init__(self, channel, manifest):
        self._channel = channel
        self.manifest = manifest
        self.plugin_id = manifest.id
        self.handlers = {}
        self.cleanup = []
        self._ids = itertools.count(1)

    def _rpc(self, operation, **params):
        if threading.current_thread() is not threading.main_thread() or self._channel.origin is None:
            raise PermissionError("ctx RPC requires an active plugin callback")
        return self._channel.call(operation, params)

    def _register(self, operation, handler=None, **params):
        handle = next(self._ids)
        self._rpc(operation, handle=handle, **params)
        if handler is not None:
            self.handlers[handle] = handler

        def dispose():
            self._rpc("dispose", handle=handle)
            self.handlers.pop(handle, None)

        return dispose

    def register_tool(self, spec):
        return self._register(
            "register_tool",
            spec.handler,
            name=spec.name,
            description=spec.description,
            parameters=spec.parameters,
        )

    def register_route(self, spec):
        return self._register("register_route", spec.handler, path=spec.path, method=spec.method)

    def register_ui_slot(self, spec):
        cfg = dict(spec.config or {})
        if getattr(spec, "surface", "") and "surface" not in cfg:
            cfg["surface"] = spec.surface
        if getattr(spec, "title", "") and "title" not in cfg:
            cfg["title"] = spec.title
        return self._register("register_ui_slot", slot_id=spec.slot_id, mode=spec.mode, config=cfg)

    def register_provider(self, kind, name, provider):
        return self._register("register_provider", provider, kind=kind, name=name)

    def on(self, event_name, handler):
        def invoke(*args, **kwargs):
            sig = inspect.signature(handler)
            params = list(sig.parameters.values())
            has_var_pos = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
            has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
            if args:
                pos_capable = [
                    p
                    for p in params
                    if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
                ]
                if has_var_pos or pos_capable:
                    used_first = pos_capable[0].name if pos_capable else None
                    filtered_kw = (
                        {k: v for k, v in kwargs.items() if k != used_first}
                        if has_var_kw
                        else {
                            p.name: kwargs[p.name]
                            for p in params
                            if p.name != used_first and p.name in kwargs
                        }
                    )
                    return handler(*args, **filtered_kw)
            if has_var_kw:
                return handler(**kwargs)
            filtered = {p.name: kwargs[p.name] for p in params if p.name in kwargs}
            return handler(**filtered)

        return self._register("on", invoke, event=event_name)

    def on_dispose(self, fn):
        self.cleanup.append(fn)
        return lambda: self.cleanup.remove(fn)

    def read_workspace_file(self, path):
        return base64.b64decode(self._rpc("read_workspace_file", path=path), validate=True)

    def write_workspace_file(self, path, data):
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        encoded = base64.b64encode(raw).decode("ascii")
        return self._rpc("write_workspace_file", path=path, data_b64=encoded)

    def vps_broker_call(self, method, params):
        return self._rpc("vps_broker_call", method=method, params=params)


def main():
    os.environ.pop("PWD", None)
    os.environ.pop("LC_CTYPE", None)
    strict_seccomp = os.environ.pop("DEIFY_STRICT_SECCOMP", "0") == "1"
    stream = socket.socket(fileno=os.dup(0))
    with open(os.devnull, "r+b") as sink:
        os.dup2(sink.fileno(), 0)
        os.dup2(2, 1)

    apply_process_limits(memory_mb=512, block_fork=True, require_seccomp=strict_seccomp)
    loop = asyncio.new_event_loop()
    ctx = None
    running = True

    def finish(result):
        return loop.run_until_complete(result) if inspect.isawaitable(result) else result

    token = sys.argv[2] if len(sys.argv) >= 4 else sys.argv[1]
    plugin_root = Path(sys.argv[3]).resolve() if len(sys.argv) >= 4 else Path("/plugin")

    def _load_plugin_package(root: Path):
        init_file = root / "__init__.py"
        if init_file.is_file():
            spec = importlib.util.spec_from_file_location(
                "plugin", init_file, submodule_search_locations=[str(root)]
            )
            if spec is None or spec.loader is None:
                raise ImportError("unable to create plugin package spec")
            pkg = importlib.util.module_from_spec(spec)
            sys.modules["plugin"] = pkg
            spec.loader.exec_module(pkg)
            return pkg
        pkg = types.ModuleType("plugin")
        pkg.__path__ = [str(root)]
        pkg.__package__ = "plugin"
        sys.modules["plugin"] = pkg
        return pkg

    def dispatch(method, params):
        nonlocal ctx, running
        if method == "load" and ctx is None:
            data = params["manifest"]
            data["permissions"] = PermissionSet(**data["permissions"])
            ctx = ChildContext(channel, PluginManifest(**data))
            os.environ.update(params["secrets"])
            module, _, entry = ctx.manifest.entry.partition(":")
            root = plugin_root
            relative = Path(*module.split("."))
            candidates = (root / relative / "__init__.py", (root / relative).with_suffix(".py"))
            entry_file = next((f for f in candidates if f.is_file()), None)
            if entry_file is None or not entry_file.resolve().is_relative_to(root):
                raise PermissionError("entry must be a Python module inside the plugin checkout")
            package = _load_plugin_package(root)
            sys.path.append(str(root))
            mod = package if module == "__init__" else importlib.import_module("plugin." + module)
            apply = getattr(mod, entry)
            finish((adapt(apply) if params["legacy"] else apply)(ctx))
        elif method == "invoke":
            handler = ctx.handlers[params["handle"]]
            if member := params.get("member"):
                handler = getattr(handler, member)
            return finish(handler(*params["args"], **params["kwargs"]))
        elif method == "shutdown":
            running = False
            if ctx:
                for fn in reversed(ctx.cleanup):
                    finish(fn())
        else:
            raise ValueError("unknown plugin host request")

    channel = Channel(stream, token, dispatch)
    try:
        while running:
            channel.serve(channel.receive(None), None)
    finally:
        loop.close()
        stream.close()


if __name__ == "__main__":
    main()
