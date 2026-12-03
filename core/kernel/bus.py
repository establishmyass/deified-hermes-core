"""
Reversible service bus & plugin lifecycle manager.
Implements Cordis-inspired apply(ctx) with atomic disposers, reactive service DI,
hot-reload, and three event dispatch modes: emit(), bail(), and waterfall().
"""

import inspect
import logging
from collections import defaultdict
from typing import Any, Callable, Sequence

from core.kernel.manifest import PluginManifest
from core.kernel.types import Disposer, ProviderSpec, RouteSpec, ToolSpec, UISlotSpec

logger = logging.getLogger(__name__)


class PluginScope:
    """
    Tracks all disposers for a single plugin instance.
    Guarantees LIFO teardown with exception collection.
    """

    def __init__(self, plugin_id: str):
        self.plugin_id = plugin_id
        self._disposers: list[Disposer] = []
        self._is_disposed = False

    def register_disposer(self, disposer: Disposer) -> None:
        if self._is_disposed:
            raise RuntimeError(f"Cannot register disposer on disposed scope: {self.plugin_id}")
        self._disposers.append(disposer)

    def dispose(self) -> list[Exception]:
        if self._is_disposed:
            return []
        self._is_disposed = True

        exceptions: list[Exception] = []
        for disposer in reversed(self._disposers):
            try:
                disposer()
            except Exception as e:
                logger.exception(f"Error in disposer for plugin {self.plugin_id}: {e}")
                exceptions.append(e)

        self._disposers.clear()
        return exceptions


class PluginContext:
    """
    Per-plugin API surface exposed to apply(ctx) functions.
    Every registration returns a Disposer and auto-registers it on the scope.
    """

    def __init__(
        self,
        plugin_id: str,
        manifest: PluginManifest,
        scope: PluginScope,
        kernel: "ServiceKernel",
    ):
        self._plugin_id = plugin_id
        self._manifest = manifest
        self._scope = scope
        self._kernel = kernel

    @property
    def plugin_id(self) -> str:
        return self._plugin_id

    @property
    def manifest(self) -> PluginManifest:
        return self._manifest

    def provide(self, service_name: str, instance: Any) -> Disposer:
        disposer = self._kernel._register_service(self._plugin_id, service_name, instance)
        self._scope.register_disposer(disposer)
        return disposer

    def inject(
        self,
        service_names: Sequence[str],
        callback: Callable[["PluginContext"], None],
    ) -> Disposer:
        disposer = self._kernel._register_injection(self._plugin_id, service_names, callback)
        self._scope.register_disposer(disposer)
        return disposer

    def register_tool(self, spec: ToolSpec) -> Disposer:
        disposer = self._kernel._register_tool(self._plugin_id, spec)
        self._scope.register_disposer(disposer)
        return disposer

    def on(self, event_name: str, handler: Callable[..., Any]) -> Disposer:
        """Register an event listener supporting emit, bail, and waterfall dispatch."""
        disposer = self._kernel._register_hook(self._plugin_id, event_name, handler)
        self._scope.register_disposer(disposer)
        return disposer

    def register_provider(self, kind: str, name: str, provider: Any) -> Disposer:
        spec = ProviderSpec(kind=kind, name=name, instance=provider)
        disposer = self._kernel._register_provider(self._plugin_id, spec)
        self._scope.register_disposer(disposer)
        return disposer

    def register_route(self, spec: RouteSpec) -> Disposer:
        if ".." in spec.path.split("/"):
            raise PermissionError(
                f"Route '{spec.path}' contains forbidden traversal segment for plugin {self._plugin_id}"
            )
        allowed = False
        for pattern in self._manifest.permissions.routes:
            if pattern.endswith("/*"):
                prefix = pattern[:-1]
                if spec.path.startswith(prefix):
                    allowed = True
                    break
            elif spec.path == pattern:
                allowed = True
                break
        if not allowed:
            raise PermissionError(
                f"Route '{spec.path}' not declared in manifest permissions.routes for plugin {self._plugin_id}"
            )
        disposer = self._kernel._register_route(self._plugin_id, spec)
        self._scope.register_disposer(disposer)
        return disposer

    def register_ui_slot(self, spec: UISlotSpec) -> Disposer:
        if self._manifest.permissions.ui_widget == "none":
            raise PermissionError(
                f"UI widget registration not allowed for plugin {self._plugin_id} (ui_widget: none)"
            )
        if self._manifest.permissions.ui_widget == "declarative" and spec.mode != "declarative":
            raise PermissionError(
                f"Only declarative UI widgets allowed for plugin {self._plugin_id}"
            )
        disposer = self._kernel._register_ui_slot(self._plugin_id, spec)
        self._scope.register_disposer(disposer)
        return disposer

    def on_dispose(self, fn: Callable[[], Any]) -> Disposer:
        def disposer():
            fn()

        self._scope.register_disposer(disposer)
        return disposer


def _call_hook_handler(handler: Callable[..., Any], positional: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
    """Invoke a hook handler passing accepted kwargs and optional leading value."""
    sig = inspect.signature(handler)
    params = list(sig.parameters.values())
    has_var_pos = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)

    if positional:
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
            return handler(*positional, **filtered_kw)

    if has_var_kw:
        return handler(**kwargs)
    filtered_kwargs = {p.name: kwargs[p.name] for p in params if p.name in kwargs}
    return handler(**filtered_kwargs)


class ServiceKernel:
    """
    Central plugin lifecycle & service registry.
    Manages mount/unmount/reload with atomic rollback, reactive DI, and Cordis hook modes.
    """

    def __init__(self):
        self._scopes: dict[str, PluginScope] = {}
        self._manifests: dict[str, PluginManifest] = {}
        self._services: dict[str, tuple[str, Any]] = {}
        self._injections: dict[str, list["_InjectionWatcher"]] = defaultdict(list)
        self._tools: dict[str, tuple[str, ToolSpec]] = {}
        self._hooks: dict[str, list[tuple[str, Callable]]] = defaultdict(list)
        self._providers: dict[tuple[str, str], tuple[str, Any]] = {}
        self._routes: dict[str, tuple[str, RouteSpec]] = {}
        self._ui_slots: dict[str, tuple[str, UISlotSpec]] = {}

    def mount(
        self,
        manifest: PluginManifest,
        apply_fn: Callable[[PluginContext], Any],
        *,
        allow_kernel_tier: bool = False,
    ) -> PluginScope:
        plugin_id = manifest.id
        if manifest.tier == "kernel" and not allow_kernel_tier:
            raise PermissionError(
                f"Plugin {plugin_id} requires tier='kernel' but allow_kernel_tier=False"
            )
        if plugin_id in self._scopes:
            raise RuntimeError(f"Plugin {plugin_id} is already mounted")

        scope = PluginScope(plugin_id)
        ctx = PluginContext(plugin_id, manifest, scope, self)

        self._scopes[plugin_id] = scope
        self._manifests[plugin_id] = manifest

        try:
            if inspect.iscoroutinefunction(apply_fn):
                import asyncio

                try:
                    asyncio.get_running_loop()
                except RuntimeError:
                    asyncio.run(apply_fn(ctx))
                else:
                    raise RuntimeError("Async apply functions not supported in running event loop context")
            else:
                apply_fn(ctx)

            logger.info(f"Plugin {plugin_id} mounted successfully")
            return scope
        except Exception:
            logger.error(f"Plugin {plugin_id} apply() failed, rolling back")
            exceptions = scope.dispose()
            if exceptions:
                logger.error(f"Rollback for {plugin_id} encountered {len(exceptions)} disposer errors")
            del self._scopes[plugin_id]
            del self._manifests[plugin_id]
            raise

    def unmount(self, plugin_id: str) -> None:
        scope = self._scopes.get(plugin_id)
        if not scope:
            logger.warning(f"Plugin {plugin_id} is not mounted")
            return

        logger.info(f"Unmounting plugin {plugin_id}")
        exceptions = scope.dispose()
        if exceptions:
            logger.error(f"Unmount of {plugin_id} encountered {len(exceptions)} disposer errors")

        del self._scopes[plugin_id]
        del self._manifests[plugin_id]

    def reload(
        self,
        plugin_id: str,
        new_manifest: PluginManifest,
        new_apply_fn: Callable[[PluginContext], Any],
        *,
        allow_kernel_tier: bool = False,
    ) -> PluginScope:
        if new_manifest.id != plugin_id:
            raise ValueError(f"Reload manifest id '{new_manifest.id}' does not match plugin_id '{plugin_id}'")
        if new_manifest.tier == "kernel" and not allow_kernel_tier:
            raise PermissionError(
                f"Plugin {plugin_id} reload requires tier='kernel' but allow_kernel_tier=False"
            )
        logger.info(f"Reloading plugin {plugin_id}")
        self.unmount(plugin_id)
        return self.mount(new_manifest, new_apply_fn, allow_kernel_tier=allow_kernel_tier)

    def emit(self, event_name: str, **kwargs: Any) -> None:
        """Broadcast an event to all listeners, isolating individual handler errors."""
        for plugin_id, handler in list(self._hooks.get(event_name, ())):
            try:
                _call_hook_handler(handler, (), kwargs)
            except Exception:
                logger.exception(f"Error in event handler for {event_name} in plugin {plugin_id}")

    def bail(self, event_name: str, **kwargs: Any) -> Any:
        """Cordis bail dispatch: return the first non-None result from registered handlers."""
        for plugin_id, handler in list(self._hooks.get(event_name, ())):
            try:
                res = _call_hook_handler(handler, (), kwargs)
                if res is not None:
                    return res
            except Exception:
                logger.exception(f"Error in bail handler for {event_name} in plugin {plugin_id}")
        return None

    def waterfall(self, event_name: str, value: Any, **kwargs: Any) -> Any:
        """Cordis waterfall dispatch: thread `value` serially through registered handlers."""
        current = value
        for plugin_id, handler in list(self._hooks.get(event_name, ())):
            try:
                call_kw = {"value": current, **kwargs}
                res = _call_hook_handler(handler, (current,), call_kw)
                if res is not None:
                    current = res
            except Exception:
                logger.exception(f"Error in waterfall handler for {event_name} in plugin {plugin_id}")
        return current

    def _register_service(self, plugin_id: str, service_name: str, instance: Any) -> Disposer:
        if service_name in self._services:
            existing_plugin, _ = self._services[service_name]
            raise ValueError(f"Service '{service_name}' already provided by plugin {existing_plugin}")

        self._services[service_name] = (plugin_id, instance)
        self._check_injections()

        def disposer():
            if self._services.get(service_name, (None, None))[0] == plugin_id:
                del self._services[service_name]
                self._dispose_dependent_injections(service_name)

        return disposer

    def _register_injection(
        self,
        plugin_id: str,
        service_names: Sequence[str],
        callback: Callable[[PluginContext], None],
    ) -> Disposer:
        watcher = _InjectionWatcher(
            plugin_id=plugin_id,
            service_names=tuple(service_names),
            callback=callback,
            kernel=self,
        )
        self._injections[plugin_id].append(watcher)
        watcher.check_and_activate(self._services)

        def disposer():
            if watcher in self._injections[plugin_id]:
                watcher.dispose()
                self._injections[plugin_id].remove(watcher)

        return disposer

    def _check_injections(self) -> None:
        for watchers in self._injections.values():
            for watcher in watchers:
                watcher.check_and_activate(self._services)

    def _dispose_dependent_injections(self, service_name: str) -> None:
        for watchers in self._injections.values():
            for watcher in watchers:
                if service_name in watcher.service_names:
                    watcher.dispose()

    def _register_tool(self, plugin_id: str, spec: ToolSpec) -> Disposer:
        if spec.name in self._tools:
            existing_plugin, _ = self._tools[spec.name]
            raise ValueError(f"Tool '{spec.name}' already registered by plugin {existing_plugin}")
        self._tools[spec.name] = (plugin_id, spec)

        def disposer():
            if self._tools.get(spec.name, (None, None))[0] == plugin_id:
                del self._tools[spec.name]

        return disposer

    def _register_hook(self, plugin_id: str, event_name: str, handler: Callable[..., Any]) -> Disposer:
        entry = (plugin_id, handler)
        self._hooks[event_name].append(entry)

        def disposer():
            if entry in self._hooks[event_name]:
                self._hooks[event_name].remove(entry)

        return disposer

    def _register_provider(self, plugin_id: str, spec: ProviderSpec) -> Disposer:
        key = (spec.kind, spec.name)
        if key in self._providers:
            existing_plugin, _ = self._providers[key]
            raise ValueError(f"Provider {spec.kind}/{spec.name} already registered by plugin {existing_plugin}")
        self._providers[key] = (plugin_id, spec.instance)

        def disposer():
            if self._providers.get(key, (None, None))[0] == plugin_id:
                del self._providers[key]

        return disposer

    def _register_route(self, plugin_id: str, spec: RouteSpec) -> Disposer:
        if spec.path in self._routes:
            existing_plugin, _ = self._routes[spec.path]
            raise ValueError(f"Route '{spec.path}' already registered by plugin {existing_plugin}")
        self._routes[spec.path] = (plugin_id, spec)

        def disposer():
            if self._routes.get(spec.path, (None, None))[0] == plugin_id:
                del self._routes[spec.path]

        return disposer

    def _register_ui_slot(self, plugin_id: str, spec: UISlotSpec) -> Disposer:
        if spec.slot_id in self._ui_slots:
            existing_plugin, _ = self._ui_slots[spec.slot_id]
            raise ValueError(f"UI slot '{spec.slot_id}' already registered by plugin {existing_plugin}")
        self._ui_slots[spec.slot_id] = (plugin_id, spec)

        def disposer():
            if self._ui_slots.get(spec.slot_id, (None, None))[0] == plugin_id:
                del self._ui_slots[spec.slot_id]

        return disposer

    def get_service(self, service_name: str) -> Any | None:
        entry = self._services.get(service_name)
        return entry[1] if entry else None

    def get_tool(self, tool_name: str) -> ToolSpec | None:
        entry = self._tools.get(tool_name)
        return entry[1] if entry else None

    def get_tool_owner(self, tool_name: str) -> str | None:
        entry = self._tools.get(tool_name)
        return entry[0] if entry else None

    def get_provider(self, kind: str, name: str) -> Any | None:
        entry = self._providers.get((kind, name))
        return entry[1] if entry else None

    def list_tools(self) -> list[ToolSpec]:
        return [spec for _, spec in self._tools.values()]

    def list_routes(self) -> list[RouteSpec]:
        return [spec for _, spec in self._routes.values()]

    def list_ui_slots(self) -> list[UISlotSpec]:
        return [spec for _, spec in self._ui_slots.values()]


class _InjectionWatcher:
    def __init__(
        self,
        plugin_id: str,
        service_names: tuple[str, ...],
        callback: Callable[[PluginContext], None],
        kernel: ServiceKernel,
    ):
        self.plugin_id = plugin_id
        self.service_names = service_names
        self.callback = callback
        self.kernel = kernel
        self._child_scope: PluginScope | None = None
        self._is_active = False

    def check_and_activate(self, services: dict[str, tuple[str, Any]]) -> None:
        if self._is_active or not all(name in services for name in self.service_names):
            return
        self._is_active = True
        self._child_scope = PluginScope(f"{self.plugin_id}:injection")
        manifest = self.kernel._manifests[self.plugin_id]
        ctx = PluginContext(self.plugin_id, manifest, self._child_scope, self.kernel)
        try:
            self.callback(ctx)
        except Exception:
            logger.exception(f"Error in injection callback for plugin {self.plugin_id}")
            self.dispose()

    def dispose(self) -> None:
        if not self._is_active:
            return
        self._is_active = False
        if self._child_scope:
            self._child_scope.dispose()
            self._child_scope = None
