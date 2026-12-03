"""RBAC-gated VPS Host Broker proxy routes and dedicated-origin Tier 2 approval handoff."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from core.storage.models import UserRecord
from core.vps_client import _ALLOWLISTED, _PRIVILEGED, _READ

from .auth import assert_workspace_permission, get_state, require_non_viewer

router = APIRouter(prefix="/api/vps", tags=["vps"])


class VPSActionBody(BaseModel):
    method: str = Field(min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    workspace_id: str = Field(min_length=1, max_length=128)
    approval_id: str | None = Field(default=None, max_length=128)


@router.get("/status")
def vps_status(
    request: Request,
    workspace_id: str | None = None,
    user: UserRecord = Depends(require_non_viewer),
) -> dict[str, Any]:
    state = get_state(request)
    if workspace_id:
        assert_workspace_permission(state, user, workspace_id, "read_session")
    broker_connected = state.vps_client is not None
    metrics: dict[str, Any] | None = None
    if broker_connected and workspace_id:
        try:
            metrics = state.vps_client.invoke(
                "host.metrics",
                {},
                actor_user_id=user.id,
                actor_role=user.role,
                workspace_id=workspace_id,
            )
        except Exception:
            metrics = {"status": "error", "error": "Broker unavailable"}
    return {
        "connected": broker_connected,
        "broker_approval_origin": state.config.broker_approval_origin,
        "can_mutate": user.role == "owner",
        "metrics": metrics,
    }


@router.post("/action")
async def vps_action(
    body: VPSActionBody,
    request: Request,
    user: UserRecord = Depends(require_non_viewer),
) -> dict[str, Any]:
    state = get_state(request)
    method = body.method.strip()
    if method not in (_READ | _ALLOWLISTED | _PRIVILEGED):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unknown VPS broker method")
    assert_workspace_permission(state, user, body.workspace_id, "read_session")
    if method not in _READ and user.role != "owner":
        with state.db_lock:
            state.audit.log_event(
                category="vps",
                action=method,
                decision="deny",
                actor_user_id=user.id,
                workspace_id=body.workspace_id,
                target=method,
                metadata={"reason": "owner_required"},
            )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Owner role required for Tier 1/2 VPS actions")

    if state.vps_client is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Host broker not connected")

    try:
        result = state.vps_client.invoke(
            method,
            dict(body.params),
            actor_user_id=user.id,
            actor_role=user.role,
            workspace_id=body.workspace_id,
            approval_id=body.approval_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except Exception:
        raise HTTPException(status_code=502, detail="Host broker communication failed") from None

    if result.get("status") == "approval_required":
        approval_id = str(result["approval_id"])
        # Dedicated broker-exclusive HTTPS approval origin (never served by container!)
        result["approval_url"] = f"{state.config.broker_approval_origin}/broker-auth/challenge/{approval_id}"
        if state.ws_hub is not None:
            await state.ws_hub.broadcast_workspace(
                body.workspace_id,
                {
                    "type": "approval.requested",
                    "workspace_id": body.workspace_id,
                    "method": method,
                    "approval_id": approval_id,
                    "action_hash": result.get("action_hash"),
                    "expires_at": result.get("expires_at"),
                    "summary": result.get("summary"),
                    "approval_url": result["approval_url"],
                },
            )
    with state.db_lock:
        state.audit.log_event(
            category="vps",
            action=method,
            decision="deny" if result.get("status") == "denied" else "allow",
            actor_user_id=user.id,
            workspace_id=body.workspace_id,
            target=method,
            metadata={"status": result.get("status", "ok")},
        )
    return {"result": result}
