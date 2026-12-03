"""
Comprehensive test suite for WP-09 Cordis-inspired plugin service bus.
Tests manifest validation, reversible lifecycle, service DI, permission enforcement, and hot-reload.
"""

import unittest

from core.kernel import (
    PluginContext,
    PluginManifest,
    RouteSpec,
    ServiceKernel,
    ToolSpec,
    UISlotSpec,
    parse_manifest,
)


class TestManifestValidation(unittest.TestCase):
    """Test manifest parsing and validation rules."""

    def test_valid_manifest_parses_cleanly(self):
        """Valid YAML should parse without errors."""
        yaml_content = """
id: "example.weather"
version: "1.0.0"
name: "Weather Plugin"
tier: "isolated"
entry: "plugin:apply"
inject: ["storage"]
provides: ["service.weather"]
permissions:
  secrets: []
  network_egress: ["api.weather.com"]
  workspace_fs: "ro"
  external_control: "none"
  ui_widget: "declarative"
  routes:
    - "/api/plugins/example.weather/forecast"
"""
        manifest = parse_manifest(yaml_content)
        self.assertEqual(manifest.id, "example.weather")
        self.assertEqual(manifest.version, "1.0.0")
        self.assertEqual(manifest.tier, "isolated")
        self.assertEqual(manifest.inject, ("storage",))
        self.assertEqual(manifest.provides, ("service.weather",))
        self.assertEqual(manifest.permissions.workspace_fs, "ro")
        self.assertEqual(manifest.permissions.ui_widget, "declarative")

    def test_invalid_plugin_id_rejected(self):
        """Plugin ID with invalid characters should raise ValueError."""
        yaml_content = """
id: "Invalid/Path"
version: "1.0.0"
name: "Bad Plugin"
tier: "isolated"
entry: "plugin:apply"
"""
        with self.assertRaises(ValueError) as ctx:
            parse_manifest(yaml_content)
        self.assertIn("Invalid plugin id", str(ctx.exception))

    def test_uppercase_plugin_id_rejected(self):
        """Plugin ID with uppercase should be rejected."""
        yaml_content = """
id: "Example.Weather"
version: "1.0.0"
name: "Weather"
tier: "isolated"
entry: "plugin:apply"
"""
        with self.assertRaises(ValueError) as ctx:
            parse_manifest(yaml_content)
        self.assertIn("Invalid plugin id", str(ctx.exception))

    def test_unauthorized_route_prefix_rejected(self):
        """Routes not matching /api/plugins/<id>/ should be rejected."""
        yaml_content = """
id: "example.weather"
version: "1.0.0"
name: "Weather Plugin"
tier: "isolated"
entry: "plugin:apply"
permissions:
  routes:
    - "/api/admin/backdoor"
"""
        with self.assertRaises(ValueError) as ctx:
            parse_manifest(yaml_content)
        self.assertIn("must start with", str(ctx.exception))
        self.assertIn("route hijacking", str(ctx.exception))

    def test_unknown_tier_rejected(self):
        """Unknown tier value should raise ValueError."""
        yaml_content = """
id: "example.test"
version: "1.0.0"
name: "Test"
tier: "unknown_tier"
entry: "plugin:apply"
"""
        with self.assertRaises(ValueError) as ctx:
            parse_manifest(yaml_content)
        self.assertIn("Invalid tier", str(ctx.exception))

    def test_unknown_permission_enum_rejected(self):
        """Unknown permission enum should raise ValueError."""
        yaml_content = """
id: "example.test"
version: "1.0.0"
name: "Test"
tier: "isolated"
entry: "plugin:apply"
permissions:
  workspace_fs: "super_admin"
"""
        with self.assertRaises(ValueError) as ctx:
            parse_manifest(yaml_content)
        self.assertIn("Invalid permissions.workspace_fs", str(ctx.exception))

    def test_missing_required_field_rejected(self):
        """Missing required field should raise ValueError."""
        yaml_content = """
name: "Test"
tier: "isolated"
entry: "plugin:apply"
"""
        with self.assertRaises(ValueError) as ctx:
            parse_manifest(yaml_content)
        self.assertIn("Missing required field: id", str(ctx.exception))


class TestKernelTierEnforcement(unittest.TestCase):
    """Test kernel tier policy enforcement."""

    def test_kernel_tier_rejected_by_default(self):
        """mount() should reject tier=kernel when allow_kernel_tier=False."""
        yaml_content = """
id: "core.system"
version: "1.0.0"
name: "System Core"
tier: "kernel"
entry: "plugin:apply"
"""
        manifest = parse_manifest(yaml_content)
        kernel = ServiceKernel()

        def apply_fn(ctx: PluginContext):
            pass

        with self.assertRaises(PermissionError) as ctx:
            kernel.mount(manifest, apply_fn, allow_kernel_tier=False)
        self.assertIn("tier='kernel'", str(ctx.exception))

    def test_kernel_tier_allowed_with_flag(self):
        """mount() should accept tier=kernel when allow_kernel_tier=True."""
        yaml_content = """
id: "core.system"
version: "1.0.0"
name: "System Core"
tier: "kernel"
entry: "plugin:apply"
"""
        manifest = parse_manifest(yaml_content)
        kernel = ServiceKernel()

        def apply_fn(ctx: PluginContext):
            ctx.provide("system", {"status": "ok"})

        scope = kernel.mount(manifest, apply_fn, allow_kernel_tier=True)
        self.assertIsNotNone(scope)
        self.assertEqual(kernel.get_service("system")["status"], "ok")


class TestReversibleLifecycle(unittest.TestCase):
    """Test reversible lifecycle with atomic rollback."""

    def test_unmount_clears_all_registrations(self):
        """Unmounting should dispose all tools, hooks, providers, routes, UI slots."""
        yaml_content = """
id: "example.test"
version: "1.0.0"
name: "Test Plugin"
tier: "isolated"
entry: "plugin:apply"
permissions:
  ui_widget: "declarative"
  routes:
    - "/api/plugins/example.test/endpoint"
"""
        manifest = parse_manifest(yaml_content)
        kernel = ServiceKernel()

        def apply_fn(ctx: PluginContext):
            # Register 3 tools
            ctx.register_tool(
                ToolSpec("tool1", "Tool 1", {}, lambda: None)
            )
            ctx.register_tool(
                ToolSpec("tool2", "Tool 2", {}, lambda: None)
            )
            ctx.register_tool(
                ToolSpec("tool3", "Tool 3", {}, lambda: None)
            )
            # Register 2 hooks
            ctx.on("event1", lambda: None)
            ctx.on("event2", lambda: None)
            # Register 1 UI slot
            ctx.register_ui_slot(
                UISlotSpec("slot1", "declarative", {})
            )
            # Register 1 route
            ctx.register_route(
                RouteSpec("/api/plugins/example.test/endpoint", "GET", lambda: None)
            )

        kernel.mount(manifest, apply_fn)

        # Verify registrations exist
        self.assertEqual(len(kernel.list_tools()), 3)
        self.assertEqual(len(kernel.list_routes()), 1)

        # Unmount
        kernel.unmount("example.test")

        # Verify everything is cleared
        self.assertEqual(len(kernel.list_tools()), 0)
        self.assertEqual(len(kernel.list_routes()), 0)
        self.assertIsNone(kernel.get_tool("tool1"))
        self.assertIsNone(kernel.get_tool("tool2"))
        self.assertIsNone(kernel.get_tool("tool3"))

    def test_failing_apply_rolls_back_cleanly(self):
        """If apply() raises mid-way, all prior registrations should be rolled back."""
        yaml_content = """
id: "example.failing"
version: "1.0.0"
name: "Failing Plugin"
tier: "isolated"
entry: "plugin:apply"
"""
        manifest = parse_manifest(yaml_content)
        kernel = ServiceKernel()

        disposer_calls = []

        def apply_fn(ctx: PluginContext):
            # Register tool 1
            ctx.register_tool(
                ToolSpec("tool_before_fail", "Tool", {}, lambda: None)
            )
            # Register a service with custom on_dispose
            ctx.on_dispose(lambda: disposer_calls.append("service_cleanup"))
            # Fail mid-apply
            raise RuntimeError("Intentional failure")

        with self.assertRaises(RuntimeError):
            kernel.mount(manifest, apply_fn)

        # Verify rollback: no tools registered, plugin not mounted
        self.assertEqual(len(kernel.list_tools()), 0)
        self.assertIsNone(kernel.get_tool("tool_before_fail"))
        self.assertNotIn("example.failing", kernel._scopes)
        # Verify disposer was called during rollback
        self.assertIn("service_cleanup", disposer_calls)


class TestServiceDI(unittest.TestCase):
    """Test reactive service injection with provide/inject."""

    def test_inject_activates_when_service_available(self):
        """Plugin B injects service before Plugin A provides it, callback fires when available."""
        yaml_a = """
id: "plugin.a"
version: "1.0.0"
name: "Plugin A"
tier: "isolated"
entry: "plugin:apply"
provides: ["storage"]
"""
        yaml_b = """
id: "plugin.b"
version: "1.0.0"
name: "Plugin B"
tier: "isolated"
entry: "plugin:apply"
inject: ["storage"]
"""
        manifest_a = parse_manifest(yaml_a)
        manifest_b = parse_manifest(yaml_b)
        kernel = ServiceKernel()

        injection_fired = []

        def apply_b(ctx: PluginContext):
            def on_storage_available(inner_ctx: PluginContext):
                storage = kernel.get_service("storage")
                injection_fired.append(storage)

            ctx.inject(["storage"], on_storage_available)

        def apply_a(ctx: PluginContext):
            ctx.provide("storage", {"type": "sqlite"})

        # Mount B first (storage not yet available)
        kernel.mount(manifest_b, apply_b)
        self.assertEqual(len(injection_fired), 0)

        # Mount A (provides storage)
        kernel.mount(manifest_a, apply_a)

        # Verify injection callback was fired
        self.assertEqual(len(injection_fired), 1)
        self.assertEqual(injection_fired[0]["type"], "sqlite")

    def test_inject_disposes_when_service_removed(self):
        """When required service is disposed, injected child scope auto-disposes."""
        yaml_a = """
id: "plugin.a"
version: "1.0.0"
name: "Plugin A"
tier: "isolated"
entry: "plugin:apply"
provides: ["storage"]
"""
        yaml_b = """
id: "plugin.b"
version: "1.0.0"
name: "Plugin B"
tier: "isolated"
entry: "plugin:apply"
inject: ["storage"]
"""
        manifest_a = parse_manifest(yaml_a)
        manifest_b = parse_manifest(yaml_b)
        kernel = ServiceKernel()

        injection_disposed = []

        def apply_a(ctx: PluginContext):
            ctx.provide("storage", {"type": "sqlite"})

        def apply_b(ctx: PluginContext):
            def on_storage_available(inner_ctx: PluginContext):
                # Register a resource that should be cleaned up
                inner_ctx.on_dispose(lambda: injection_disposed.append("cleaned"))

            ctx.inject(["storage"], on_storage_available)

        # Mount both
        kernel.mount(manifest_a, apply_a)
        kernel.mount(manifest_b, apply_b)

        # Unmount A (removes storage service)
        kernel.unmount("plugin.a")

        # Verify injection child scope was disposed
        self.assertIn("cleaned", injection_disposed)

    def test_inject_reactivates_when_service_returns(self):
        """When service is re-provided, injection callback re-fires."""
        yaml_a = """
id: "plugin.a"
version: "1.0.0"
name: "Plugin A"
tier: "isolated"
entry: "plugin:apply"
provides: ["storage"]
"""
        yaml_b = """
id: "plugin.b"
version: "1.0.0"
name: "Plugin B"
tier: "isolated"
entry: "plugin:apply"
inject: ["storage"]
"""
        manifest_a = parse_manifest(yaml_a)
        manifest_b = parse_manifest(yaml_b)
        kernel = ServiceKernel()

        activation_count = []

        def apply_a(ctx: PluginContext):
            ctx.provide("storage", {"type": "sqlite"})

        def apply_b(ctx: PluginContext):
            def on_storage_available(inner_ctx: PluginContext):
                activation_count.append(1)

            ctx.inject(["storage"], on_storage_available)

        # Mount both
        kernel.mount(manifest_a, apply_a)
        kernel.mount(manifest_b, apply_b)
        self.assertEqual(len(activation_count), 1)

        # Unmount A, remount A
        kernel.unmount("plugin.a")
        kernel.mount(manifest_a, apply_a)

        # Verify callback fired again
        self.assertEqual(len(activation_count), 2)


class TestPermissionEnforcement(unittest.TestCase):
    """Test permission enforcement for routes and UI widgets."""

    def test_ui_widget_none_rejects_registration(self):
        """Plugin with ui_widget: none should fail to register UI slots."""
        yaml_content = """
id: "example.restricted"
version: "1.0.0"
name: "Restricted Plugin"
tier: "isolated"
entry: "plugin:apply"
permissions:
  ui_widget: "none"
"""
        manifest = parse_manifest(yaml_content)
        kernel = ServiceKernel()

        def apply_fn(ctx: PluginContext):
            ctx.register_ui_slot(
                UISlotSpec("forbidden_slot", "declarative", {})
            )

        with self.assertRaises(PermissionError) as ctx:
            kernel.mount(manifest, apply_fn)
        self.assertIn("not allowed", str(ctx.exception))

    def test_undeclared_route_rejected(self):
        """Plugin cannot register routes not declared in manifest."""
        yaml_content = """
id: "example.restricted"
version: "1.0.0"
name: "Restricted Plugin"
tier: "isolated"
entry: "plugin:apply"
permissions:
  routes:
    - "/api/plugins/example.restricted/allowed"
"""
        manifest = parse_manifest(yaml_content)
        kernel = ServiceKernel()

        def apply_fn(ctx: PluginContext):
            ctx.register_route(
                RouteSpec("/api/plugins/example.restricted/forbidden", "GET", lambda: None)
            )

        with self.assertRaises(PermissionError) as ctx:
            kernel.mount(manifest, apply_fn)
        self.assertIn("not declared in manifest", str(ctx.exception))

    def test_declared_route_accepted(self):
        """Plugin can register routes that are declared in manifest."""
        yaml_content = """
id: "example.allowed"
version: "1.0.0"
name: "Allowed Plugin"
tier: "isolated"
entry: "plugin:apply"
permissions:
  routes:
    - "/api/plugins/example.allowed/endpoint"
"""
        manifest = parse_manifest(yaml_content)
        kernel = ServiceKernel()

        def apply_fn(ctx: PluginContext):
            ctx.register_route(
                RouteSpec("/api/plugins/example.allowed/endpoint", "POST", lambda: "ok")
            )

        scope = kernel.mount(manifest, apply_fn)
        self.assertIsNotNone(scope)
        routes = kernel.list_routes()
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].path, "/api/plugins/example.allowed/endpoint")


class TestHotReload(unittest.TestCase):
    """Test hot-reload capability with zero leaked resources."""

    def test_reload_swaps_tool_handler_cleanly(self):
        """reload() should atomically replace v1 tool with v2."""
        yaml_v1 = """
id: "example.tool"
version: "1.0.0"
name: "Tool Plugin V1"
tier: "isolated"
entry: "plugin:apply"
"""
        yaml_v2 = """
id: "example.tool"
version: "2.0.0"
name: "Tool Plugin V2"
tier: "isolated"
entry: "plugin:apply"
"""
        manifest_v1 = parse_manifest(yaml_v1)
        manifest_v2 = parse_manifest(yaml_v2)
        kernel = ServiceKernel()

        v1_calls = []
        v2_calls = []

        def apply_v1(ctx: PluginContext):
            def handler_v1():
                v1_calls.append(1)
                return "v1"

            ctx.register_tool(
                ToolSpec("my_tool", "My Tool V1", {}, handler_v1)
            )

        def apply_v2(ctx: PluginContext):
            def handler_v2():
                v2_calls.append(1)
                return "v2"

            ctx.register_tool(
                ToolSpec("my_tool", "My Tool V2", {}, handler_v2)
            )

        # Mount v1
        kernel.mount(manifest_v1, apply_v1)
        tool_v1 = kernel.get_tool("my_tool")
        self.assertIsNotNone(tool_v1)
        result_v1 = tool_v1.handler()
        self.assertEqual(result_v1, "v1")
        self.assertEqual(len(v1_calls), 1)

        # Reload to v2
        kernel.reload("example.tool", manifest_v2, apply_v2)
        tool_v2 = kernel.get_tool("my_tool")
        self.assertIsNotNone(tool_v2)
        result_v2 = tool_v2.handler()
        self.assertEqual(result_v2, "v2")
        self.assertEqual(len(v2_calls), 1)

        # Verify v1 handler not called again
        self.assertEqual(len(v1_calls), 1)

    def test_reload_does_not_leak_hooks(self):
        """reload() should cleanly dispose old hooks before mounting new version."""
        yaml_content = """
id: "example.hook"
version: "1.0.0"
name: "Hook Plugin"
tier: "isolated"
entry: "plugin:apply"
"""
        manifest = parse_manifest(yaml_content)
        kernel = ServiceKernel()

        v1_hook_calls = []
        v2_hook_calls = []

        def apply_v1(ctx: PluginContext):
            ctx.on("test_event", lambda: v1_hook_calls.append(1))

        def apply_v2(ctx: PluginContext):
            ctx.on("test_event", lambda: v2_hook_calls.append(1))

        # Mount v1
        kernel.mount(manifest, apply_v1)
        kernel.emit("test_event")
        self.assertEqual(len(v1_hook_calls), 1)
        self.assertEqual(len(v2_hook_calls), 0)

        # Reload to v2
        kernel.reload("example.hook", manifest, apply_v2)
        kernel.emit("test_event")

        # Only v2 hook should fire
        self.assertEqual(len(v1_hook_calls), 1)  # unchanged
        self.assertEqual(len(v2_hook_calls), 1)


class TestEventEmission(unittest.TestCase):
    """Test event emission with signature inspection."""

    def test_handler_receives_only_matching_kwargs(self):
        """Handlers should only receive kwargs they accept."""
        yaml_content = """
id: "example.events"
version: "1.0.0"
name: "Event Plugin"
tier: "isolated"
entry: "plugin:apply"
"""
        manifest = parse_manifest(yaml_content)
        kernel = ServiceKernel()

        received_args = {}

        def apply_fn(ctx: PluginContext):
            def handler_all(foo, bar, baz):
                received_args["all"] = {"foo": foo, "bar": bar, "baz": baz}

            def handler_partial(foo, baz):
                received_args["partial"] = {"foo": foo, "baz": baz}

            def handler_single(bar):
                received_args["single"] = {"bar": bar}

            ctx.on("test_event", handler_all)
            ctx.on("test_event", handler_partial)
            ctx.on("test_event", handler_single)

        kernel.mount(manifest, apply_fn)
        kernel.emit("test_event", foo=1, bar=2, baz=3)

        # Verify each handler got only its declared parameters
        self.assertEqual(received_args["all"], {"foo": 1, "bar": 2, "baz": 3})
        self.assertEqual(received_args["partial"], {"foo": 1, "baz": 3})
        self.assertEqual(received_args["single"], {"bar": 2})


class TestDuplicateRegistrations(unittest.TestCase):
    """Test that duplicate registrations are properly rejected."""

    def test_duplicate_tool_name_rejected(self):
        """Registering a tool with the same name should raise ValueError."""
        yaml_a = """
id: "plugin.a"
version: "1.0.0"
name: "Plugin A"
tier: "isolated"
entry: "plugin:apply"
"""
        yaml_b = """
id: "plugin.b"
version: "1.0.0"
name: "Plugin B"
tier: "isolated"
entry: "plugin:apply"
"""
        manifest_a = parse_manifest(yaml_a)
        manifest_b = parse_manifest(yaml_b)
        kernel = ServiceKernel()

        def apply_a(ctx: PluginContext):
            ctx.register_tool(
                ToolSpec("shared_tool", "Tool", {}, lambda: "a")
            )

        def apply_b(ctx: PluginContext):
            ctx.register_tool(
                ToolSpec("shared_tool", "Tool", {}, lambda: "b")
            )

        kernel.mount(manifest_a, apply_a)

        with self.assertRaises(ValueError) as ctx:
            kernel.mount(manifest_b, apply_b)
        self.assertIn("already registered", str(ctx.exception))

    def test_duplicate_service_rejected(self):
        """Providing a service with the same name should raise ValueError."""
        yaml_a = """
id: "plugin.a"
version: "1.0.0"
name: "Plugin A"
tier: "isolated"
entry: "plugin:apply"
provides: ["storage"]
"""
        yaml_b = """
id: "plugin.b"
version: "1.0.0"
name: "Plugin B"
tier: "isolated"
entry: "plugin:apply"
provides: ["storage"]
"""
        manifest_a = parse_manifest(yaml_a)
        manifest_b = parse_manifest(yaml_b)
        kernel = ServiceKernel()

        def apply_a(ctx: PluginContext):
            ctx.provide("storage", {"version": "a"})

        def apply_b(ctx: PluginContext):
            ctx.provide("storage", {"version": "b"})

        kernel.mount(manifest_a, apply_a)

        with self.assertRaises(ValueError) as ctx:
            kernel.mount(manifest_b, apply_b)
        self.assertIn("already provided", str(ctx.exception))

    def test_reload_cannot_escalate_to_kernel_tier(self):
        """Hot-reload must not implicitly grant tier='kernel'."""
        yaml_v1 = """
id: "plugin.reload_guard"
version: "1.0.0"
name: "Reload Guard"
tier: "isolated"
entry: "plugin:apply"
"""
        yaml_v2_kernel = """
id: "plugin.reload_guard"
version: "2.0.0"
name: "Reload Guard"
tier: "kernel"
entry: "plugin:apply"
"""
        kernel = ServiceKernel()
        kernel.mount(parse_manifest(yaml_v1), lambda ctx: None)
        with self.assertRaises(PermissionError):
            kernel.reload("plugin.reload_guard", parse_manifest(yaml_v2_kernel), lambda ctx: None)

    def test_emit_forwards_all_kwargs_to_var_keyword_handler(self):
        """Event handlers declaring **kwargs must receive full event payload."""
        yaml_p = """
id: "plugin.kw"
version: "1.0.0"
name: "KW"
tier: "isolated"
entry: "plugin:apply"
"""
        received = {}
        kernel = ServiceKernel()

        def apply_fn(ctx: PluginContext):
            def handler(**kwargs):
                received.update(kwargs)
            ctx.on("audit.event", handler)

        kernel.mount(parse_manifest(yaml_p), apply_fn)
        kernel.emit("audit.event", user="alice", action="deploy", count=3)
        self.assertEqual(received, {"user": "alice", "action": "deploy", "count": 3})

    def test_wildcard_route_prefix_and_traversal_block(self):
        """Manifest routes ending with /* allow sub-paths but block '..' traversal."""
        yaml_p = """
id: "plugin.wild"
version: "1.0.0"
name: "Wildcard"
tier: "isolated"
entry: "plugin:apply"
permissions:
  routes:
    - "/api/plugins/plugin.wild/*"
"""
        kernel = ServiceKernel()

        def apply_ok(ctx: PluginContext):
            ctx.register_route(RouteSpec("/api/plugins/plugin.wild/status", "GET", lambda: "ok"))

        kernel.mount(parse_manifest(yaml_p), apply_ok)
        self.assertEqual(len(kernel.list_routes()), 1)
        kernel.unmount("plugin.wild")

        def apply_traversal(ctx: PluginContext):
            ctx.register_route(RouteSpec("/api/plugins/plugin.wild/../admin", "GET", lambda: "bad"))

        with self.assertRaises(PermissionError):
            kernel.mount(parse_manifest(yaml_p), apply_traversal)

    def test_async_apply_works_on_python314(self):
        """Async apply(ctx) mounts cleanly when no event loop is running."""
        yaml_p = """
id: "plugin.async_ok"
version: "1.0.0"
name: "Async"
tier: "isolated"
entry: "plugin:apply"
"""
        kernel = ServiceKernel()

        async def apply_async(ctx: PluginContext):
            ctx.register_tool(ToolSpec("async_tool", "Async", {}, lambda: "ok"))

        kernel.mount(parse_manifest(yaml_p), apply_async)
        self.assertIsNotNone(kernel.get_tool("async_tool"))


if __name__ == "__main__":
    unittest.main()
