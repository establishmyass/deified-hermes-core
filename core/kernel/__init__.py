"""
Core kernel package for reversible plugin system.
Exports primary API surface for plugin manifest parsing and service bus management.
"""

from core.kernel.bus import PluginContext, PluginScope, ServiceKernel
from core.kernel.manifest import PluginManifest, parse_manifest
from core.kernel.types import (
    Disposer,
    PermissionSet,
    ProviderSpec,
    RouteSpec,
    ToolSpec,
    UISlotSpec,
)

__all__ = [
    # Manifest parsing
    "PluginManifest",
    "parse_manifest",
    # Service bus & lifecycle
    "ServiceKernel",
    "PluginScope",
    "PluginContext",
    # Type definitions
    "Disposer",
    "PermissionSet",
    "ToolSpec",
    "ProviderSpec",
    "RouteSpec",
    "UISlotSpec",
]
