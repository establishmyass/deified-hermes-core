"""RBAC-scoped usage ledger summaries, immutable audit queries, and Owner user administration."""

from __future__ import annotations

import base64
import json
import secrets
import sqlite3
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from core.storage.models import AuditEventRecord, Role, UserRecord

from .auth import (
    assert_workspace_permission,
    encrypt_totp_secret,
    get_state,
    require_owner,
    require_user,
    serialize_user,
)

router = APIRouter(tags=["usage_audit_users"])


def _serialize_audit(ev: AuditEventRecord) -> dict[str, Any]:
    try:
        metadata = json.loads(ev.metadata_json or "{}")
    except json.JSONDecodeError:
        metadata = {}
    return {
        "id": ev.id,
        "actor_user_id": ev.actor_user_id,
        "workspace_id": ev.workspace_id,
        "category": ev.category,
        "action": ev.action,
        "target": ev.target,
        "decision": ev.decision,
        "metadata": metadata,
        "created_at": ev.created_at,
    }


@router.get("/api/usage/summary")
def usage_summary(
    request: Request,
    group_by: Literal["user", "workspace", "session", "model"] = Query(default="workspace"),
    workspace_id: str | None = Query(default=None),
    user_id: str | None = Query(default=None),
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    if workspace_id:
        assert_workspace_permission(state, user, workspace_id, "read_session")
    elif group_by != "user" and user.role != "owner":
        # Non-owners without a workspace filter see only their own authorized workspaces.
        with state.db_lock:
            ws_ids = [w.id for w in state.workspaces.list_user_workspaces(user.id)]
    else:
        ws_ids = None

    with state.db_lock:
        if group_by == "user":
            target_uid = user_id or user.id
            if target_uid != user.id and user.role != "owner":
                raise HTTPException(status_code=403, detail="Forbidden")
            if user.role == "owner" and user_id is None:
                rows = state.conn.execute(
                    """SELECT u.id AS key, u.username AS label,
                              COALESCE(SUM(l.input_tokens + l.output_tokens + l.reasoning_tokens), 0) AS total_tokens,
                              COALESCE(SUM(l.cache_read_tokens), 0) AS cache_read_tokens,
                              COALESCE(SUM(l.estimated_cost_usd), 0.0) AS total_cost_usd
                       FROM users u LEFT JOIN usage_ledger l ON l.actor_user_id = u.id
                       GROUP BY u.id ORDER BY total_cost_usd DESC"""
                ).fetchall()
                items = [dict(r) for r in rows]
            else:
                summary = state.usage.get_usage_summary_by_user(target_uid, caller_user_id=user.id)
                items = [{"key": target_uid, "label": target_uid, **summary}]
        elif group_by == "workspace":
            if workspace_id:
                summary = state.usage.get_usage_summary_by_workspace(workspace_id, actor_user_id=user.id)
                items = [{"key": workspace_id, "label": workspace_id, **summary}]
            elif user.role == "owner":
                rows = state.conn.execute(
                    """SELECT w.id AS key, w.name AS label,
                              COALESCE(SUM(l.input_tokens + l.output_tokens + l.reasoning_tokens), 0) AS total_tokens,
                              COALESCE(SUM(l.cache_read_tokens), 0) AS cache_read_tokens,
                              COALESCE(SUM(l.estimated_cost_usd), 0.0) AS total_cost_usd
                       FROM workspaces w LEFT JOIN usage_ledger l ON l.workspace_id = w.id
                       WHERE w.status = 'active'
                       GROUP BY w.id ORDER BY total_cost_usd DESC"""
                ).fetchall()
                items = [dict(r) for r in rows]
            else:
                items = []
                for wid in ws_ids or []:
                    s = state.usage.get_usage_summary_by_workspace(wid, actor_user_id=user.id)
                    items.append({"key": wid, "label": wid, **s})
        elif group_by == "session":
            if not workspace_id:
                raise HTTPException(status_code=400, detail="workspace_id is required when group_by=session")
            rows = state.conn.execute(
                """SELECT s.id AS key, s.title AS label,
                          COALESCE(SUM(l.input_tokens + l.output_tokens + l.reasoning_tokens), 0) AS total_tokens,
                          COALESCE(SUM(l.cache_read_tokens), 0) AS cache_read_tokens,
                          COALESCE(SUM(l.estimated_cost_usd), 0.0) AS total_cost_usd
                   FROM sessions s LEFT JOIN usage_ledger l ON l.session_id = s.id AND l.workspace_id = s.workspace_id
                   WHERE s.workspace_id = ?
                   GROUP BY s.id ORDER BY total_cost_usd DESC""",
                (workspace_id,),
            ).fetchall()
            items = [dict(r) for r in rows]
        else:  # model
            if workspace_id:
                rows = state.conn.execute(
                    """SELECT model AS key, model AS label,
                              COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total_tokens,
                              COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
                              COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost_usd
                       FROM usage_ledger WHERE workspace_id = ?
                       GROUP BY model ORDER BY total_cost_usd DESC""",
                    (workspace_id,),
                ).fetchall()
                items = [dict(r) for r in rows]
            elif user.role == "owner":
                rows = state.conn.execute(
                    """SELECT model AS key, model AS label,
                              COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total_tokens,
                              COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
                              COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost_usd
                       FROM usage_ledger GROUP BY model ORDER BY total_cost_usd DESC"""
                ).fetchall()
                items = [dict(r) for r in rows]
            else:
                raise HTTPException(status_code=403, detail="Global model aggregates require Owner role")
    return {"group_by": group_by, "items": items}


@router.get("/api/audit")
def list_audit_events(
    request: Request,
    workspace_id: str | None = Query(default=None),
    category: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    if workspace_id:
        assert_workspace_permission(state, user, workspace_id, "read_session")
        with state.db_lock:
            events = state.audit.list_events(
                workspace_id=workspace_id, category=category, limit=limit, offset=offset
            )
    elif user.role == "owner":
        with state.db_lock:
            events = state.audit.list_events(category=category, limit=limit, offset=offset)
    else:
        raise HTTPException(status_code=403, detail="Global audit log requires Owner role; pass workspace_id")
    return {"events": [_serialize_audit(e) for e in events]}


class CreateUserBody(BaseModel):
    username: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$")
    display_name: str = Field(min_length=1, max_length=120)
    role: Role = "member"
    token_budget_monthly: int | None = Field(default=None, ge=0)
    usd_budget_monthly: float | None = Field(default=None, ge=0.0)


class UpdateUserBody(BaseModel):
    role: Role | None = None
    disabled: bool | None = None


@router.get("/api/users")
def list_users(request: Request, user: UserRecord = Depends(require_owner)) -> dict[str, Any]:
    state = get_state(request)
    with state.db_lock:
        users = state.users.list_users()
    return {"users": [serialize_user(u) for u in users]}


@router.post("/api/users", status_code=status.HTTP_201_CREATED)
def create_user(
    body: CreateUserBody,
    request: Request,
    owner: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    totp_b32 = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    totp_enc = encrypt_totp_secret(state.config.master_key, totp_b32)
    try:
        with state.db_lock:
            created = state.users.create_user(
                username=body.username.strip(),
                display_name=body.display_name.strip(),
                role=body.role,
                totp_secret_enc=totp_enc,
                token_budget_monthly=body.token_budget_monthly,
                usd_budget_monthly=body.usd_budget_monthly,
            )
            state.audit.log_event(
                category="user",
                action="create",
                decision="allow",
                actor_user_id=owner.id,
                target=created.id,
                metadata={"role": created.role},
            )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username already exists") from None
    return {"user": serialize_user(created), "enrollment_totp_secret": totp_b32}


@router.patch("/api/users/{target_user_id}")
def update_user(
    target_user_id: str,
    body: UpdateUserBody,
    request: Request,
    owner: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    with state.db_lock:
        target = state.users.get_user(target_user_id)
        if target is None:
            raise HTTPException(status_code=404, detail="User not found")
        if body.role is not None:
            target = state.users.update_user_role(target_user_id, body.role, actor_user_id=owner.id)
        if body.disabled is True:
            target = state.users.disable_user(target_user_id, actor_user_id=owner.id)
            state.auth_service.revoke_user_sessions(target_user_id)
        state.audit.log_event(
            category="user",
            action="update",
            decision="allow",
            actor_user_id=owner.id,
            target=target_user_id,
        )
    return {"user": serialize_user(target)}
