"""WP-12 Reference Plugins & Core Extraction Verification.

Verifies:
1. Core SSH backend (tools/environments/ssh.py) and core MCP client (tools/mcp_*.py)
   have been evicted from core.
2. All 3 reference plugins (plugins/mcp-client, plugins/remote-ssh, plugins/channel-telegram)
   run cleanly inside real isolated PluginHost processes (both bwrap and container_subprocess),
   with minimal permissions, scoped secrets, declarative UI slots, reload(), and leak-free unmount().
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from core.kernel import ServiceKernel
from core.kernel.loader import NO_PERMISSIONS, PluginLoader, read_plugin_metadata

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGINS_ROOT = REPO_ROOT / "plugins"


def test_core_ssh_and_mcp_evicted():
    """Core SSH and MCP modules are completely absent from standalone Core."""
    assert not (REPO_ROOT / "tools").exists()
    assert list((REPO_ROOT / "core").rglob("*mcp*")) == []
    assert list((REPO_ROOT / "core").rglob("*ssh*")) == []


@pytest.mark.parametrize(
    "dirname,expected_id",
    [
        ("mcp-client", "deify.mcp-client"),
        ("remote-ssh", "deify.remote-ssh"),
        ("channel-telegram", "deify.channel-telegram"),
    ],
)
def test_reference_plugin_manifests_minimal_permissions(dirname: str, expected_id: str):
    """Every reference plugin declares tier: isolated and minimal non-escalated permissions."""
    plugin_dir = PLUGINS_ROOT / dirname
    meta = read_plugin_metadata(plugin_dir)
    assert meta["id"] == expected_id
    assert meta["tier"] == "isolated"
    perms = meta["permissions"]
    assert perms["external_control"] == "none"
    assert perms["workspace_fs"] == "none"
    assert perms["ui_widget"] == "declarative"


@pytest.mark.parametrize("sandbox_mode", ["bwrap", "container_subprocess"])
def test_mcp_client_plugin_isolated_lifecycle(sandbox_mode: str):
    """deify.mcp-client mounts isolated, serves tools/provider/UI slot, reloads, and unmounts cleanly."""
    kernel = ServiceKernel()
    loader = PluginLoader(kernel, sandbox_mode=sandbox_mode)
    grant = replace(NO_PERMISSIONS, network_egress=("*",), ui_widget="declarative")
    plugin_dir = PLUGINS_ROOT / "mcp-client"

    try:
        loader.mount(plugin_dir, approved_permissions=grant, expected_id="deify.mcp-client")

        reg_tool = kernel.get_tool("mcp_register_server")
        list_tool = kernel.get_tool("mcp_list_servers")
        call_tool = kernel.get_tool("mcp_call_tool")
        assert reg_tool is not None and list_tool is not None and call_tool is not None

        res = reg_tool.handler({"name": "mock", "url": "https://mock.mcp.invalid/rpc"})
        assert res == {"name": "mock", "url": "https://mock.mcp.invalid/rpc"}

        listed = list_tool.handler({})
        assert listed == {"servers": [{"name": "mock", "url": "https://mock.mcp.invalid/rpc"}]}

        call_res = call_tool.handler({"server": "mock", "tool": "ping", "arguments": {"x": 42}})
        assert call_res["ok"] is True
        assert call_res["server"] == "mock"
        assert call_res["echo"] == {"name": "ping", "arguments": {"x": 42}}

        provider = kernel.get_provider("mcp_client", "default")
        assert provider is not None
        assert provider.list_servers() == [{"name": "mock", "url": "https://mock.mcp.invalid/rpc"}]

        slots = [s for s in kernel.list_ui_slots() if s.slot_id == "mcp-client.settings"]
        assert len(slots) == 1 and slots[0].mode == "declarative"

        # Hot reload resets in-memory plugin state cleanly
        loader.reload("deify.mcp-client", plugin_dir, approved_permissions=grant)
        assert kernel.get_tool("mcp_list_servers").handler({}) == {"servers": []}
    finally:
        loader.unmount("deify.mcp-client")

    assert kernel.get_tool("mcp_register_server") is None
    assert kernel.get_tool("mcp_list_servers") is None
    assert kernel.get_tool("mcp_call_tool") is None
    assert kernel.get_provider("mcp_client", "default") is None
    assert kernel.list_ui_slots() == []


@pytest.mark.parametrize("sandbox_mode", ["bwrap", "container_subprocess"])
def test_remote_ssh_plugin_isolated_lifecycle(sandbox_mode: str):
    """deify.remote-ssh receives scoped PLUGIN_SSH_TARGETS and builds safe explicit-argv commands."""
    kernel = ServiceKernel()
    loader = PluginLoader(kernel, sandbox_mode=sandbox_mode)
    grant = replace(
        NO_PERMISSIONS,
        secrets=("PLUGIN_SSH_TARGETS",),
        network_egress=("*",),
        ui_widget="declarative",
    )
    targets_json = json.dumps(
        {"lab": {"host": "node1.lab.invalid", "user": "ops", "port": 2222}}
    )
    plugin_dir = PLUGINS_ROOT / "remote-ssh"

    try:
        loader.mount(
            plugin_dir,
            approved_permissions=grant,
            expected_id="deify.remote-ssh",
            secret_source=lambda name: targets_json if name == "PLUGIN_SSH_TARGETS" else None,
        )

        list_tool = kernel.get_tool("remote_ssh_list_targets")
        exec_tool = kernel.get_tool("remote_ssh_exec")
        assert list_tool is not None and exec_tool is not None

        targets = list_tool.handler({})["targets"]
        assert targets == [{"alias": "lab", "host": "node1.lab.invalid", "user": "ops", "port": 2222}]

        out = exec_tool.handler({"alias": "lab", "command": "uname -a", "dry_run": True})
        assert out["ok"] is True
        assert out["dry_run"] is True
        assert out["argv"] == [
            "/usr/bin/ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-p",
            "2222",
            "ops@node1.lab.invalid",
            "--",
            "uname -a",
        ]

        provider = kernel.get_provider("terminal_env", "ssh")
        assert provider is not None
        assert len(provider.list_targets()) == 1

        slots = [s for s in kernel.list_ui_slots() if s.slot_id == "remote-ssh.targets"]
        assert len(slots) == 1 and slots[0].mode == "declarative"
    finally:
        loader.unmount("deify.remote-ssh")

    assert kernel.get_tool("remote_ssh_list_targets") is None
    assert kernel.get_tool("remote_ssh_exec") is None
    assert kernel.get_provider("terminal_env", "ssh") is None
    assert kernel.list_ui_slots() == []


@pytest.mark.parametrize("sandbox_mode", ["bwrap", "container_subprocess"])
def test_channel_telegram_plugin_isolated_lifecycle(sandbox_mode: str):
    """deify.channel-telegram registers webhook route, outbound hook, tool, and declarative UI."""
    kernel = ServiceKernel()
    loader = PluginLoader(kernel, sandbox_mode=sandbox_mode)
    webhook_path = "/api/plugins/deify.channel-telegram/webhook"
    grant = replace(
        NO_PERMISSIONS,
        secrets=("PLUGIN_TELEGRAM_BOT_TOKEN",),
        network_egress=("*",),
        ui_widget="declarative",
        routes=(webhook_path,),
    )
    plugin_dir = PLUGINS_ROOT / "channel-telegram"

    try:
        loader.mount(
            plugin_dir,
            approved_permissions=grant,
            expected_id="deify.channel-telegram",
            secret_source=lambda name: "123456:TEST_TOKEN" if name == "PLUGIN_TELEGRAM_BOT_TOKEN" else None,
        )

        send_tool = kernel.get_tool("telegram_send_message")
        assert send_tool is not None
        sent = send_tool.handler({"chat_id": "999", "text": "hello"})
        assert sent["ok"] is True
        assert sent["queued"]["chat_id"] == "999"
        assert sent["queued"]["token_configured"] is True

        routes = [r for r in kernel.list_routes() if r.path == webhook_path]
        assert len(routes) == 1 and routes[0].method == "POST"
        hook_res = routes[0].handler(
            {"message": {"chat": {"id": 42}, "text": "ping", "from": {"username": "alice"}}}
        )
        assert hook_res == {"ok": True, "received": {"chat_id": "42", "text": "ping", "from": "alice"}}

        # Event bus hook executes cleanly without raising
        kernel.emit("channel.outbound", channel="telegram", chat_id="42", text="pong")

        slots = [s for s in kernel.list_ui_slots() if s.slot_id == "channel-telegram.settings"]
        assert len(slots) == 1 and slots[0].mode == "declarative"
    finally:
        loader.unmount("deify.channel-telegram")

    assert kernel.get_tool("telegram_send_message") is None
    assert kernel.list_routes() == []
    assert kernel.list_ui_slots() == []
