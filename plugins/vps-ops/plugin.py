"""Optional VPS & Host Operations addon pack (extracted out of Core App.tsx).

When installed, mounts a dynamic `VPS Ops` workspace tab (`surface: workspace_tab`)
and exposes read-only Tier 0 host telemetry via the Go Host Broker.
"""

from __future__ import annotations

from typing import Any

from core.kernel.types import ToolSpec, UISlotSpec


def apply(ctx: Any) -> None:
    def inspect_host(params: dict[str, Any] | None = None) -> dict[str, Any]:
        req = dict(params or {})
        op = str(req.get("operation") or "host.metrics").strip()
        if op not in ("host.metrics", "container.list", "systemd.status", "audit.tail"):
            raise PermissionError(f"Unsupported Tier 0 read operation: {op}")
        call_params: dict[str, Any] = {}
        if op == "systemd.status" and req.get("unit"):
            call_params["unit"] = str(req["unit"])
        if op == "audit.tail":
            call_params["max_lines"] = int(req.get("max_lines") or 20)
        return ctx.vps_broker_call(op, call_params)

    ctx.register_tool(
        ToolSpec(
            name="vps_ops_inspect",
            description="Inspect host metrics, containers, systemd units, or broker audit tail via Tier 0 broker RPC.",
            parameters={
                "type": "object",
                "properties": {
                    "operation": {
                        "type": "string",
                        "enum": ["host.metrics", "container.list", "systemd.status", "audit.tail"],
                    },
                    "unit": {"type": "string"},
                    "max_lines": {"type": "integer", "minimum": 1, "maximum": 100},
                },
                "additionalProperties": False,
            },
            handler=inspect_host,
        )
    )

    ctx.register_ui_slot(
        UISlotSpec(
            slot_id="deify.vps-ops.tab",
            mode="declarative",
            surface="workspace_tab",
            title="VPS Ops",
            config={
                "surface": "workspace_tab",
                "title": "VPS Ops",
                "vps_console": True,
                "blocks": [
                    {
                        "type": "metric_card",
                        "label": "Host Operations Addon",
                        "value": "Tier 0 / 1 / 2 Broker Gate",
                        "subtitle": "Hardware-gated host operations mounted dynamically as an addon.",
                    },
                    {
                        "type": "action_button",
                        "label": "Refresh Host Metrics",
                        "action": "vps_ops_inspect",
                        "params": {"operation": "host.metrics"},
                    },
                ],
            },
        )
    )
