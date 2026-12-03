"""G-PLG-1 contracts exercised through real child interpreters."""

from dataclasses import replace
import json
import os
from pathlib import Path
from textwrap import dedent

import pytest
import yaml

from core.kernel import ServiceKernel
from core.kernel.host import PluginHostUnavailable
from core.kernel.loader import NO_PERMISSIONS, PluginLoader
from core.storage import initialize_database, UserRepository, WorkspaceRepository


def plugin(path, source, permissions=None, **manifest):
    path.mkdir(exist_ok=True)
    data = {"id": "demo.plugin", "name": "Demo", "version": "1", "tier": "isolated",
            "entry": "plugin:apply", "permissions": permissions or {}, **manifest}
    (path / "plugin.yaml").write_text(yaml.safe_dump(data))
    (path / "plugin.py").write_text(dedent(source))
    return path


def test_mount_reload_unmount_and_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-parent-secret")
    monkeypatch.setenv("PLUGIN_ALLOWED_KEY", "ok-123")
    route = "/api/plugins/demo.plugin/state"
    grant = replace(NO_PERMISSIONS, secrets=("PLUGIN_ALLOWED_KEY",), routes=(route,),
                    ui_widget="declarative")
    path = plugin(tmp_path / "checkout", """
        import os
        from core.kernel import RouteSpec, ToolSpec, UISlotSpec

        async def apply(ctx):
            state = []
            ctx.on("ping", lambda value: state.append(value))
            ctx.register_tool(ToolSpec("echo", "", {}, lambda: [os.getpid(), state, dict(os.environ)]))
            ctx.register_route(RouteSpec("/api/plugins/demo.plugin/state", "GET", lambda: state))
            ctx.register_ui_slot(UISlotSpec("sidebar", "declarative", {}))
        """, {"secrets": ["PLUGIN_ALLOWED_KEY"], "routes": [route], "ui_widget": "declarative"})
    kernel = ServiceKernel()
    loader = PluginLoader(kernel)
    try:
        host, = loader.mount_repo(tmp_path, approvals={path.name: {"approved_permissions": grant}})
        kernel.emit("ping", value="first", unrelated=True)
        old = kernel.get_tool("echo").handler
        pid, state, env = old()
        assert pid != os.getpid() and state == ["first"]
        assert env["PLUGIN_ALLOWED_KEY"] == "ok-123" and "OPENAI_API_KEY" not in env
        assert env.keys() <= {"PATH", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE", "PLUGIN_ALLOWED_KEY"}
        assert kernel.list_routes()[0].handler() == ["first"]
        first_process = host.current.proc
        loader.reload("demo.plugin", path, approved_permissions=grant)
        assert first_process.poll() is not None
        assert kernel.get_tool("echo").handler()[1] == []
        with pytest.raises(PluginHostUnavailable):
            old()
    finally:
        loader.unmount("demo.plugin")
    assert not kernel.list_tools() and not kernel.list_routes() and not kernel._ui_slots
    assert not any(kernel._hooks.values())


def test_parent_checks_raw_requests_and_audits(tmp_path):
    # Use the wire directly, so SDK validation cannot make this test pass.
    path = plugin(tmp_path, """
        from core.kernel import ToolSpec
        def apply(ctx):
            def probe(operation, payload):
                return ctx._channel.call(operation, payload)
            ctx.register_tool(ToolSpec("probe", "", {}, probe))
        """)
    audit = []
    kernel = ServiceKernel()
    loader = PluginLoader(kernel, audit=lambda **event: audit.append(event),
                          broker_call=lambda *args: pytest.fail("unexpected broker dispatch"),
                          workspace=lambda: pytest.fail("unexpected workspace read"))
    try:
        loader.mount(path)
        probe = kernel.get_tool("probe").handler
        for operation, payload in [
            ("register_route", {"handle": 22, "path": "/api/plugins/demo.plugin/private", "method": "GET"}),
            ("register_ui_slot", {"handle": 23, "slot_id": "sidebar", "mode": "sandboxed_iframe", "config": {}}),
            ("read_workspace_file", {"path": "notes.txt"}),
            ("vps_broker_call", {"method": "host.metrics", "params": {}}),
        ]:
            with pytest.raises(PermissionError):
                probe(operation, payload)
            assert audit[-1] == dict(category="plugin", action=operation, decision="deny", target="demo.plugin")
        assert len(audit) == 4 and not kernel.list_routes() and not kernel._ui_slots
        hook = {"handle": 25, "event": "ping"}
        probe("on", hook)
        probe("dispose", {"handle": 25})
        with pytest.raises(PermissionError):
            probe("on", hook)
        assert not any(kernel._hooks.values())
    finally:
        loader.unmount("demo.plugin")


def test_owner_grant_and_scoped_services(tmp_path):
    calls = []
    kernel = ServiceKernel()
    grant = replace(NO_PERMISSIONS, workspace_fs="ro", external_control="tier1")
    db = initialize_database(tmp_path / "workspace.db")
    actor = UserRepository(db).create_user("pat", "Pat", "owner")
    repo = WorkspaceRepository(db, tmp_path / "data")
    ws = repo.create_workspace("demo", "Demo", "personal", actor.id)
    repo.write_workspace_file(ws, "notes.txt", b"notes", actor_user_id=actor.id)
    (Path(ws.root_path) / "files" / "link").symlink_to(tmp_path / "workspace.db")
    loader = PluginLoader(kernel, workspace=lambda: (repo, ws, actor.id),
                          broker_call=lambda op, args: calls.append((op, args)) or "accepted")
    path = plugin(tmp_path / "checkout", """
        from core.kernel import ToolSpec
        def apply(ctx):
            ctx.register_tool(ToolSpec("read", "", {}, lambda p: ctx.read_workspace_file(p).decode()))
            ctx.register_tool(ToolSpec("control", "", {}, ctx.vps_broker_call))
        """, {"workspace_fs": "ro", "vps_broker": "tier1"})
    with pytest.raises(PermissionError):
        loader.mount(path, approved_permissions=grant)
    try:
        loader.mount(path, approved_permissions=grant, owner_granted_tier1=True)
        assert kernel.get_tool("read").handler("notes.txt") == "notes"
        repo.write_workspace_file(ws, "large", b"x" * (512 * 1024 + 1), actor_user_id=actor.id)
        with pytest.raises(ValueError, match="limit"):
            kernel.get_tool("read").handler("large")
        with pytest.raises(PermissionError):
            kernel.get_tool("read").handler("link")
        control = kernel.get_tool("control").handler
        assert control("systemd.restart", {"unit": "example.service"}) == "accepted"
        with pytest.raises(PermissionError):
            control("host.exec", {})
        with pytest.raises(PermissionError):
            control("host.metrics", {"actor_role": "owner"})
        assert len(calls) == 1
    finally:
        loader.unmount("demo.plugin")
        db.close()


def test_crash_timeout_and_restart_budget(tmp_path):
    kernel = ServiceKernel()
    loader = PluginLoader(kernel, timeout=2)
    path = plugin(tmp_path, """
        import os
        from core.kernel import ToolSpec
        def apply(ctx):
            def crash(hang):
                if hang:
                    while True:
                        pass
                os._exit(137)
            ctx.register_tool(ToolSpec("crash", "", {}, crash))
        """)
    try:
        host = loader.mount(path)
        for hang in (False, True, False):
            old = kernel.get_tool("crash").handler
            with pytest.raises(PluginHostUnavailable):
                old(hang)
            with pytest.raises(PluginHostUnavailable):
                old(False)
        assert host.current is None and kernel.get_tool("crash") is None
        with pytest.raises(PluginHostUnavailable, match="budget"):
            loader.reload("demo.plugin", path)
    finally:
        loader.unmount("demo.plugin")


def test_legacy_approval_and_provider(tmp_path):
    path = tmp_path / "old-plugin"
    path.mkdir()
    (path / "plugin.yaml").write_text("name: frozen\nversion: '1.0'\n")
    (path / "__init__.py").write_text(dedent("""
        import os
        from .helpers import Provider
        def register(ctx):
            ctx.register_tool("old", "legacy", {"parameters": {}}, lambda args: [args["v"], os.getpid()])
            ctx.register_web_search_provider(Provider())
        """))
    (path / "helpers.py").write_text("class Provider:\n    name = 'old'\n    def search(self, q): return [q]\n")
    kernel = ServiceKernel()
    loader = PluginLoader(kernel)
    with pytest.raises(PermissionError, match="approval"):
        loader.mount(path)
    try:
        host = loader.mount(path, approved_permissions=NO_PERMISSIONS)
        value, pid = kernel.get_tool("old").handler({"v": 9})
        assert value == 9 and pid != os.getpid() and host.manifest.tier == "isolated"
        provider = kernel._providers["web_search", "old"][1]
        assert provider.search("books") == ["books"]
    finally:
        loader.unmount("old-plugin")
    assert not kernel._providers
    with pytest.raises(PluginHostUnavailable):
        provider.search("books")


def test_tier_rejection_and_partial_load_rollback(tmp_path):
    kernel = ServiceKernel()
    loader = PluginLoader(kernel)
    path = plugin(tmp_path, "raise AssertionError('must not import')", tier="kernel")
    with pytest.raises(PermissionError):
        loader.mount(path, approved_permissions=NO_PERMISSIONS)
    plugin(path, """
        from core.kernel import ToolSpec
        def apply(ctx):
            ctx.register_tool(ToolSpec("partial", "", {}, lambda: 1))
            raise ValueError("apply failed")
        """)
    with pytest.raises(ValueError, match="apply failed"):
        loader.mount(path)
    assert not kernel.list_tools()


def test_process_limit_and_memory_failure(tmp_path):
    path = plugin(tmp_path, """
        import os
        import threading
        from core.kernel import ToolSpec

        def apply(ctx):
            def limits():
                thread = threading.Thread(target=lambda: None)
                thread.start()
                thread.join()
                try:
                    pid = os.fork()
                except PermissionError:
                    return "thread only"
                if not pid:
                    os._exit(0)
                os.waitpid(pid, 0)
                return "fork permitted"

            def exhaust():
                raise MemoryError()

            ctx.register_tool(ToolSpec("limits", "", {}, limits))
            ctx.register_tool(ToolSpec("oom", "", {}, exhaust))
        """)
    kernel = ServiceKernel()
    loader = PluginLoader(kernel)
    try:
        host = loader.mount(path)
        assert kernel.get_tool("limits").handler() == "thread only"
        old = kernel.get_tool("oom").handler
        with pytest.raises(PluginHostUnavailable):
            old()
        assert len(host.deaths) == 1
        with pytest.raises(PluginHostUnavailable):
            old()
        assert kernel.get_tool("limits").handler() == "thread only"
        retained = kernel.get_tool("limits").handler
        proc = host.current.proc
        proc.kill()
        proc.wait(timeout=5)
        with pytest.raises(PluginHostUnavailable):
            retained()
        assert kernel.get_tool("limits").handler() == "thread only"
    finally:
        loader.unmount("demo.plugin")




def test_manifest_metadata_is_bounded_before_import(tmp_path):
    from core.kernel.loader import read_plugin_metadata

    root = tmp_path / "candidate"
    root.mkdir()
    manifest = root / "plugin.yaml"
    os.mkfifo(manifest)
    with pytest.raises(ValueError, match="regular"):
        read_plugin_metadata(root)
    manifest.unlink()
    manifest.write_bytes(b" " * 65537)
    with pytest.raises(ValueError, match="64 KiB"):
        read_plugin_metadata(root)
    manifest.write_text("name: &label demo\nid: *label\n")
    with pytest.raises(ValueError, match="YAML structure"):
        read_plugin_metadata(root)
    alias = tmp_path / "alias"
    alias.symlink_to(root, target_is_directory=True)
    with pytest.raises(PermissionError):
        read_plugin_metadata(alias)



def test_container_subprocess_mode_scrubs_env_and_enforces_capabilities(tmp_path, monkeypatch):
    from core.kernel.types import PermissionSet

    monkeypatch.setenv("OPENAI_API_KEY", "sk-parent-secret-must-not-leak")
    monkeypatch.setenv("PLUGIN_ALLOWED_KEY", "ok-container-123")
    kernel = ServiceKernel()
    denied = []
    loader = PluginLoader(
        kernel,
        sandbox_mode="container_subprocess",
        audit=lambda **ev: denied.append(ev),
    )
    root = plugin(
        tmp_path / "csub",
        """
        import os
        from core.kernel import ToolSpec, UISlotSpec
        def apply(ctx):
            ctx.register_tool(ToolSpec("env_check", "check", {}, lambda args: {
                "pid": os.getpid(),
                "openai": os.environ.get("OPENAI_API_KEY"),
                "allowed": os.environ.get("PLUGIN_ALLOWED_KEY"),
            }))
            try:
                ctx.register_ui_slot(UISlotSpec("evil", "sandboxed_iframe", {}))
            except PermissionError:
                pass
        """,
        permissions={"secrets": ["PLUGIN_ALLOWED_KEY"]},
    )
    grant = PermissionSet(("PLUGIN_ALLOWED_KEY",), ("none",), "none", "none", "none", ())
    try:
        loader.mount(root, approved_permissions=grant)
        res = kernel.get_tool("env_check").handler({})
        assert res["pid"] != os.getpid()
        assert res["openai"] is None
        assert res["allowed"] == "ok-container-123"
        assert any(ev["action"] == "register_ui_slot" and ev["decision"] == "deny" for ev in denied)
    finally:
        loader.unmount("demo.plugin")
    assert kernel.get_tool("env_check") is None


def test_bwrap_mode_never_auto_downgrades_when_missing(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from core.kernel.host_wire import PluginHostUnavailable

    monkeypatch.setattr("core.kernel.host.locate_binary", lambda *a, **k: None)
    kernel = ServiceKernel()
    loader = PluginLoader(kernel, sandbox_mode="bwrap")
    root = plugin(tmp_path / "nobwrap", "def apply(ctx): pass\n")
    with pytest.raises(PluginHostUnavailable):
        loader.mount(root, approved_permissions=NO_PERMISSIONS)
