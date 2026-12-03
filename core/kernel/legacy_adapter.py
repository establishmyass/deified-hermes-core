"""Translate Hermes tool and provider registrations inside the isolated child."""

import os

from core.kernel.types import ToolSpec


class LegacyContext:
    def __init__(self, ctx):
        self._ctx = ctx
        self.plugin_id = ctx.plugin_id
        self.manifest = ctx.manifest

    def register_tool(self, name, toolset, schema, handler, check_fn=None, requires_env=None,
                      is_async=False, description="", emoji="", override=False):
        if override:
            raise PermissionError("isolated tools cannot override an existing tool")
        if (check_fn and not check_fn()) or any(not os.environ.get(key) for key in requires_env or ()):
            return None
        return self._ctx.register_tool(ToolSpec(name, description or schema.get("description", ""),
                                                schema.get("parameters", {}), handler))

    def register_provider(self, kind, name, provider):
        return self._ctx.register_provider(kind, name, provider)

    def __getattr__(self, name):
        if name.startswith("register_") and name.endswith("_provider"):
            kind = name[len("register_"):-len("_provider")]
            return lambda provider: self.register_provider(kind, provider.name, provider)
        raise AttributeError(name)


def adapt(register):
    def apply(ctx):
        return register(LegacyContext(ctx))
    return apply
