"""
Core type definitions for the Cordis-inspired plugin kernel.
Defines capability specs, permission sets, and disposer protocol.
"""

from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Protocol, Sequence


class Disposer(Protocol):
    """A callable that undoes a registration when invoked."""

    def __call__(self) -> None:
        """Dispose of the resource, hook, or service registration."""
        ...


@dataclass(frozen=True)
class PermissionSet:
    """Frozen permission set from plugin.yaml manifest."""

    secrets: Sequence[str]
    network_egress: Sequence[str]
    workspace_fs: Literal["none", "ro", "rw"]
    external_control: Literal["none", "tier0", "tier1"]
    ui_widget: Literal["none", "declarative", "sandboxed_iframe"]
    routes: Sequence[str]


@dataclass(frozen=True)
class ToolSpec:
    """Tool registration specification."""

    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[..., Any]


@dataclass(frozen=True)
class ProviderSpec:
    """Provider registration specification."""

    kind: str
    name: str
    instance: Any


@dataclass(frozen=True)
class RouteSpec:
    """HTTP route registration specification."""

    path: str
    method: str
    handler: Callable[..., Any]


@dataclass(frozen=True)
class UISlotSpec:
    """UI slot/widget registration specification.

    `surface` inside `config` (or explicit `surface` field) controls where the
    minimal frontend shell mounts the slot:
      - 'workspace_tab': adds a dynamic top-level tab inside WorkspaceView
      - 'side_panel': renders in the collapsible Workspace addon drawer
      - 'inline_widget' / 'panel': renders in plugin cards / inspector
    """

    slot_id: str
    mode: Literal["declarative", "sandboxed_iframe"]
    config: dict[str, Any] = field(default_factory=dict)
    surface: str = "side_panel"
    title: str = ""
