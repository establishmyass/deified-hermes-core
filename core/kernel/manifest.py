"""
Plugin manifest parser and validator for plugin.yaml.
Enforces strict schema validation with security-critical permission checks.
"""

import re
from dataclasses import dataclass
from typing import Any, Literal, Sequence

import yaml

from core.kernel.types import PermissionSet


@dataclass(frozen=True)
class PluginManifest:
    """Frozen, validated plugin manifest from plugin.yaml."""
    id: str
    version: str
    name: str
    tier: Literal["kernel", "isolated"]
    entry: str  # "module:callable"
    inject: Sequence[str]  # service dependencies
    provides: Sequence[str]  # service names this plugin provides
    permissions: PermissionSet


# --- Validation Rules ---

_PLUGIN_ID_REGEX = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")


def _validate_plugin_id(plugin_id: str) -> None:
    """Validate plugin ID format."""
    if not _PLUGIN_ID_REGEX.match(plugin_id):
        raise ValueError(
            f"Invalid plugin id '{plugin_id}': must match ^[a-z0-9][a-z0-9._-]{{1,63}}$"
        )


def _validate_routes(plugin_id: str, routes: Sequence[str]) -> None:
    """Validate that all routes start with the plugin-specific prefix."""
    expected_prefix = f"/api/plugins/{plugin_id}/"
    for route in routes:
        if not route.startswith(expected_prefix):
            raise ValueError(
                f"Route '{route}' must start with '{expected_prefix}' "
                f"to prevent route hijacking"
            )


def _validate_enum(value: str, field_name: str, allowed: set[str]) -> None:
    """Validate enum field against allowed values."""
    if value not in allowed:
        raise ValueError(
            f"Invalid {field_name} '{value}': must be one of {sorted(allowed)}"
        )


def parse_manifest(yaml_content: str) -> PluginManifest:
    """
    Parse and strictly validate plugin.yaml content.

    Raises:
        ValueError: If validation fails (bad id, unauthorized route, unknown enum, etc.)
        yaml.YAMLError: If YAML parsing fails
    """
    data = yaml.safe_load(yaml_content)
    if not isinstance(data, dict):
        raise ValueError("Plugin manifest must be a YAML dictionary")

    # Required fields
    plugin_id = data.get("id", "")
    if not plugin_id:
        raise ValueError("Missing required field: id")
    _validate_plugin_id(plugin_id)

    version = data.get("version", "")
    if not version or not isinstance(version, str):
        raise ValueError("Missing or invalid required field: version")

    name = data.get("name", "")
    if not name or not isinstance(name, str):
        raise ValueError("Missing or invalid required field: name")

    tier = data.get("tier", "")
    _validate_enum(tier, "tier", {"kernel", "isolated"})

    entry = data.get("entry", "")
    if not entry or not isinstance(entry, str) or ":" not in entry:
        raise ValueError("Invalid entry: must be 'module:callable' format")

    # Optional fields
    inject = data.get("inject", [])
    if not isinstance(inject, list):
        raise ValueError("Field 'inject' must be a list")
    inject = tuple(inject)  # immutable

    provides = data.get("provides", [])
    if not isinstance(provides, list):
        raise ValueError("Field 'provides' must be a list")
    provides = tuple(provides)  # immutable

    # Permissions
    perms_data = data.get("permissions", {})
    if not isinstance(perms_data, dict):
        raise ValueError("Field 'permissions' must be a dictionary")

    secrets = perms_data.get("secrets", [])
    if not isinstance(secrets, list):
        raise ValueError("permissions.secrets must be a list")
    secrets = tuple(secrets)

    network_egress = perms_data.get("network_egress", ["none"])
    if not isinstance(network_egress, list):
        raise ValueError("permissions.network_egress must be a list")
    network_egress = tuple(network_egress)

    workspace_fs = perms_data.get("workspace_fs", "none")
    _validate_enum(workspace_fs, "permissions.workspace_fs", {"none", "ro", "rw"})

    external_control = perms_data.get("external_control", "none")
    _validate_enum(
        external_control, "permissions.external_control", {"none", "tier0", "tier1"}
    )

    ui_widget = perms_data.get("ui_widget", "none")
    _validate_enum(
        ui_widget, "permissions.ui_widget", {"none", "declarative", "sandboxed_iframe"}
    )

    routes = perms_data.get("routes", [])
    if not isinstance(routes, list):
        raise ValueError("permissions.routes must be a list")
    routes = tuple(routes)
    _validate_routes(plugin_id, routes)

    permissions = PermissionSet(
        secrets=secrets,
        network_egress=network_egress,
        workspace_fs=workspace_fs,
        external_control=external_control,
        ui_widget=ui_widget,
        routes=routes,
    )

    return PluginManifest(
        id=plugin_id,
        version=version,
        name=name,
        tier=tier,
        entry=entry,
        inject=inject,
        provides=provides,
        permissions=permissions,
    )
