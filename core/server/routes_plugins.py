"""Owner-gated plugin management, encrypted plugin secret vault, Creator Mode staging, RPC bridge, and dynamic HTTP routes."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from core.kernel.loader import read_plugin_metadata
from core.kernel.manifest import parse_manifest
from core.storage.models import UserRecord

from .auth import get_state, require_owner, require_user

router = APIRouter(prefix="/api/plugins", tags=["plugins"])

_BLOCKED_RPC_PREFIXES = ("auth.", "approval.", "broker.", "vps.tier2", "admin.", "system.")
_REPO_PLUGINS_ROOT = Path(__file__).resolve().parents[2] / "plugins"


class PluginStageReviewBody(BaseModel):
    rev: str = Field(min_length=1, max_length=64)
    owner_granted_tier1: bool = False


class PluginInstallBody(BaseModel):
    dirname: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
    owner_granted_tier1: bool = False


class PluginSecretBody(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    value: str = Field(min_length=1, max_length=8192)


class PluginRPCBody(BaseModel):
    action: str = Field(min_length=1, max_length=128)
    params: dict[str, Any] = Field(default_factory=dict)
    workspace_id: str | None = Field(default=None, max_length=128)


@router.get("")
def list_plugins(request: Request, user: UserRecord = Depends(require_user)) -> dict[str, Any]:
    state = get_state(request)
    kernel = state.plugin_kernel
    plugins: list[dict[str, Any]] = []
    for plugin_id, manifest in sorted(kernel._manifests.items()):
        perms = manifest.permissions
        plugins.append({
            "id": plugin_id,
            "name": manifest.name,
            "version": manifest.version,
            "tier": manifest.tier,
            "permissions": {
                "secrets": list(perms.secrets),
                "network_egress": list(perms.network_egress),
                "workspace_fs": perms.workspace_fs,
                "external_control": perms.external_control,
                "ui_widget": perms.ui_widget,
                "routes": list(perms.routes),
            },
            "ui_slots": [
                {
                    "slot_id": s.slot_id,
                    "mode": s.mode,
                    "surface": getattr(s, "surface", None) or str(s.config.get("surface") or "side_panel"),
                    "title": getattr(s, "title", None) or str(s.config.get("title") or s.slot_id),
                    "config": s.config,
                }
                for owner_pid, s in kernel._ui_slots.values()
                if owner_pid == plugin_id
            ],
        })
    return {"plugins": plugins}


@router.get("/bundled")
def list_bundled_plugins(request: Request, owner: UserRecord = Depends(require_owner)) -> dict[str, Any]:
    """Discover available addon packages inside plugins/ without hardcoding names in the UI."""
    state = get_state(request)
    items: list[dict[str, Any]] = []
    if _REPO_PLUGINS_ROOT.is_dir():
        for entry in sorted(_REPO_PLUGINS_ROOT.iterdir(), key=lambda p: p.name):
            if entry.name.startswith((".", "_")) or entry.is_symlink() or not entry.is_dir():
                continue
            if not ((entry / "plugin.yaml").is_file() or (entry / "plugin.yml").is_file()):
                continue
            try:
                raw = read_plugin_metadata(entry)
                pid = str(raw.get("id") or entry.name)
                perms = raw.get("permissions") or {}
                items.append({
                    "dirname": entry.name,
                    "id": pid,
                    "name": str(raw.get("name") or pid),
                    "version": str(raw.get("version") or "0.0.0"),
                    "mounted": pid in state.plugin_kernel._scopes,
                    "required_secrets": list(perms.get("secrets") or ()),
                    "requires_tier1": perms.get("external_control") == "tier1",
                })
            except Exception:
                continue
    return {"bundled": items}


@router.get("/secrets")
def list_plugin_secrets(request: Request, owner: UserRecord = Depends(require_owner)) -> dict[str, Any]:
    state = get_state(request)
    with state.db_lock:
        return {"secrets": state.plugin_secrets.list_secrets()}


@router.post("/secrets", status_code=status.HTTP_201_CREATED)
def upsert_plugin_secret(
    body: PluginSecretBody,
    request: Request,
    owner: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    try:
        with state.db_lock:
            meta = state.plugin_secrets.set_secret(body.name, body.value, actor_user_id=owner.id)
            state.audit.log_event(
                category="plugin",
                action="secret_set",
                decision="allow",
                actor_user_id=owner.id,
                target=meta["name"],
            )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    return {"secret": meta}


@router.delete("/secrets/{secret_name}")
def delete_plugin_secret(
    secret_name: str,
    request: Request,
    owner: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    try:
        with state.db_lock:
            deleted = state.plugin_secrets.delete_secret(secret_name)
            if deleted:
                state.audit.log_event(
                    category="plugin",
                    action="secret_delete",
                    decision="allow",
                    actor_user_id=owner.id,
                    target=secret_name,
                )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    if not deleted:
        raise HTTPException(status_code=404, detail="Plugin secret not found")
    return {"deleted": True, "name": secret_name}


@router.post("/install")
def install_bundled_plugin(
    body: PluginInstallBody,
    request: Request,
    owner: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    """Mount and persist an isolated plugin from plugins/<dirname> with Owner approval."""
    state = get_state(request)
    target = (_REPO_PLUGINS_ROOT / body.dirname).resolve()
    if not target.is_relative_to(_REPO_PLUGINS_ROOT) or not target.is_dir():
        raise HTTPException(status_code=404, detail="Plugin directory not found")
    try:
        read_plugin_metadata(target)
        mfile = target / ("plugin.yaml" if (target / "plugin.yaml").is_file() else "plugin.yml")
        manifest = parse_manifest(mfile.read_text(encoding="utf-8"))
        if manifest.tier != "isolated":
            raise PermissionError("Only tier: isolated plugins can be dynamically installed")
        if manifest.id in state.plugin_loader._hosts:
            state.plugin_loader.reload(
                manifest.id,
                target,
                approved_permissions=manifest.permissions,
                owner_granted_tier1=body.owner_granted_tier1,
            )
        else:
            state.plugin_loader.mount(
                target,
                approved_permissions=manifest.permissions,
                owner_granted_tier1=body.owner_granted_tier1,
                expected_id=manifest.id,
            )
        state.creator.record_installed_plugin(
            manifest.id,
            target,
            manifest.permissions,
            owner_granted_tier1=body.owner_granted_tier1,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    with state.db_lock:
        state.audit.log_event(
            category="plugin",
            action="install",
            decision="allow",
            actor_user_id=owner.id,
            target=manifest.id,
        )
    return {"installed": True, "plugin_id": manifest.id, "version": manifest.version}


@router.get("/staging")
def list_staging(request: Request, owner: UserRecord = Depends(require_owner)) -> dict[str, Any]:
    state = get_state(request)
    return {"staged": state.creator.list_staged()}


@router.post("/staging/{plugin_id}/approve")
def approve_staged_plugin(
    plugin_id: str,
    body: PluginStageReviewBody,
    request: Request,
    owner: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    try:
        rec = state.creator.approve_stage(
            plugin_id,
            body.rev,
            actor_role=owner.role,
            owner_granted_tier1=body.owner_granted_tier1,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    with state.db_lock:
        state.audit.log_event(
            category="plugin",
            action="approve_stage",
            decision="allow",
            actor_user_id=owner.id,
            target=f"{plugin_id}@{body.rev}",
        )
    return {"staged": rec.to_dict()}


@router.post("/staging/{plugin_id}/reject")
def reject_staged_plugin(
    plugin_id: str,
    body: PluginStageReviewBody,
    request: Request,
    owner: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    try:
        rec = state.creator.reject_stage(plugin_id, body.rev, actor_role=owner.role)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    with state.db_lock:
        state.audit.log_event(
            category="plugin",
            action="reject_stage",
            decision="deny",
            actor_user_id=owner.id,
            target=f"{plugin_id}@{body.rev}",
        )
    return {"staged": rec.to_dict()}


@router.post("/{plugin_id}/remove")
def remove_plugin(
    plugin_id: str,
    request: Request,
    owner: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    if plugin_id not in state.plugin_kernel._scopes:
        raise HTTPException(status_code=404, detail="Plugin not mounted")
    if plugin_id in state.plugin_loader._hosts:
        state.plugin_loader.unmount(plugin_id)
    else:
        state.plugin_kernel.unmount(plugin_id)
    state.creator.remove_installed_plugin(plugin_id)
    with state.db_lock:
        state.audit.log_event(
            category="plugin",
            action="remove",
            decision="allow",
            actor_user_id=owner.id,
            target=plugin_id,
        )
    return {"removed": True, "plugin_id": plugin_id}


@router.post("/{plugin_id}/rpc")
def invoke_plugin_rpc(
    plugin_id: str,
    body: PluginRPCBody,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    """Narrow permission-checked RPC bridge endpoint for declarative / sandboxed iframe widgets."""
    state = get_state(request)
    if user.role == "viewer":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Viewer role cannot invoke plugin actions")
    action = body.action.strip()
    if any(action.lower().startswith(prefix) for prefix in _BLOCKED_RPC_PREFIXES):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Reserved RPC namespace blocked")
    scope = state.plugin_kernel._scopes.get(plugin_id)
    if scope is None:
        raise HTTPException(status_code=404, detail="Plugin not mounted")
    tool = state.plugin_kernel.get_tool(action)
    if tool is None or state.plugin_kernel.get_tool_owner(action) != plugin_id:
        raise HTTPException(status_code=403, detail="Action not declared by this plugin")

    ws_record = None
    if body.workspace_id:
        with state.db_lock:
            ws_record = state.workspaces.get_workspace(body.workspace_id, actor_user_id=user.id)

    try:
        if ws_record is not None:
            with state.bind_plugin_execution_context(ws=ws_record, user=user):
                output = tool.handler(body.params)
        else:
            output = tool.handler(body.params)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except Exception:
        raise HTTPException(status_code=500, detail="Plugin RPC execution failed") from None
    return {"ok": True, "result": output}


def _verify_webhook_secret(request: Request, state: Any) -> bool:
    expected = ""
    with state.db_lock:
        expected = (
            state.plugin_secrets.get_secret("PLUGIN_WEBHOOK_SECRET")
            or state.plugin_secrets.get_secret("PLUGIN_TELEGRAM_WEBHOOK_SECRET")
            or ""
        ).strip()
    if not expected:
        expected = (
            os.environ.get("PLUGIN_WEBHOOK_SECRET", "").strip()
            or os.environ.get("PLUGIN_TELEGRAM_WEBHOOK_SECRET", "").strip()
        )
    if not expected:
        return False
    supplied = (
        request.headers.get("x-plugin-webhook-secret")
        or request.headers.get("x-telegram-bot-api-secret-token")
        or ""
    ).strip()
    return bool(supplied) and hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))


@router.api_route("/{plugin_id}/{subpath:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def dispatch_plugin_http_route(plugin_id: str, subpath: str, request: Request) -> Any:
    """Dispatch manifest-declared HTTP routes registered on ServiceKernel by mounted plugins."""
    state = get_state(request)
    is_webhook = subpath == "webhook" or subpath.startswith("webhook/")
    cookie_token = request.cookies.get(state.config.session_cookie_name)

    actor: UserRecord | None = None
    if cookie_token:
        actor = require_user(request)
        if request.method not in ("GET", "HEAD", "OPTIONS") and actor.role == "viewer":
            raise HTTPException(status_code=403, detail="Viewer role cannot invoke mutating plugin routes")
    elif is_webhook and _verify_webhook_secret(request, state):
        actor = None
    else:
        raise HTTPException(status_code=401, detail="Authentication or valid webhook secret required")

    full_path = f"/api/plugins/{plugin_id}/{subpath}"
    entry = state.plugin_kernel._routes.get(full_path)
    if entry is None:
        raise HTTPException(status_code=404, detail="Plugin route not registered")
    owner_pid, spec = entry
    if owner_pid != plugin_id:
        raise HTTPException(status_code=403, detail="Route owner mismatch")
    if spec.method.upper() != request.method.upper():
        raise HTTPException(status_code=405, detail="Method not allowed on plugin route")

    payload: Any = {}
    if request.method in ("POST", "PUT", "PATCH"):
        raw = await request.body()
        if len(raw) > 1024 * 1024:
            raise HTTPException(status_code=413, detail="Plugin route payload exceeds 1 MiB")
        if raw:
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise HTTPException(status_code=400, detail="Expected JSON request body") from None

    try:
        # Plugin calls block on IPC for up to the host timeout; keep them off the event loop.
        args = (payload,) if request.method in ("POST", "PUT", "PATCH") else ()
        result = await asyncio.to_thread(spec.handler, *args)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except Exception:
        raise HTTPException(status_code=500, detail="Plugin route handler failed") from None

    if is_webhook and isinstance(result, dict) and isinstance(result.get("received"), dict):
        rec = result["received"]
        await asyncio.to_thread(
            state.plugin_kernel.emit,
            "channel.inbound",
            channel=plugin_id.removeprefix("deify.channel-"),
            chat_id=str(rec.get("chat_id", "")),
            text=str(rec.get("text", "")),
            sender=str(rec.get("from", "")),
        )
    return result if isinstance(result, dict) else {"result": result}
