"""Workspace CRUD, open profile metadata, RBAC members, sessions, portable FD-anchored files, exports, and atomic wipe."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from starlette.background import BackgroundTask

from core.platform_compat import ensure_rel_parent_dirs, list_files_no_follow, validate_rel_segments
from core.storage.models import (
    SessionMode,
    SessionRecord,
    TriggerMode,
    UserRecord,
    WorkspaceRecord,
    WorkspaceRole,
)

from .auth import assert_workspace_permission, get_state, require_user
from .ws import _serialize_message

router = APIRouter(prefix="/api/workspaces", tags=["workspaces"])

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,62}$")
_KIND_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


def _serialize_workspace(ws: WorkspaceRecord) -> dict[str, Any]:
    try:
        meta = json.loads(ws.metadata_json or "{}")
    except json.JSONDecodeError:
        meta = {}
    return {
        "id": ws.id,
        "slug": ws.slug,
        "name": ws.name,
        "kind": ws.kind,
        "owner_user_id": ws.owner_user_id,
        "default_model_group": ws.default_model_group,
        "metadata": meta if isinstance(meta, dict) else {},
        "status": ws.status,
        "created_at": ws.created_at,
    }


def _serialize_session(s: SessionRecord) -> dict[str, Any]:
    return {
        "id": s.id,
        "workspace_id": s.workspace_id,
        "title": s.title,
        "mode": s.mode,
        "trigger_mode": s.trigger_mode,
        "created_by_user_id": s.created_by_user_id,
        "has_active_turn_lock": s.has_active_turn_lock,
        "created_at": s.created_at,
        "updated_at": s.updated_at,
    }


def _safe_filename(rel_path: str) -> str:
    name = Path(rel_path).name
    return re.sub(r"[^A-Za-z0-9._-]", "_", name) or "download.bin"


class CreateWorkspaceBody(BaseModel):
    slug: str = Field(min_length=2, max_length=63)
    name: str = Field(min_length=1, max_length=120)
    kind: str = Field(default="personal", min_length=1, max_length=63)
    default_model_group: str = Field(default="main", min_length=1, max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)


class UpdateWorkspaceBody(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    default_model_group: str | None = Field(default=None, min_length=1, max_length=64)
    metadata: dict[str, Any] | None = None


class AddMemberBody(BaseModel):
    user_id: str = Field(min_length=1, max_length=128)
    workspace_role: WorkspaceRole = "editor"


class CreateSessionBody(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    mode: SessionMode = "solo"
    trigger_mode: TriggerMode = "always"


class PostMessageBody(BaseModel):
    content: str = Field(min_length=1, max_length=65536)


class DownloadTicketBody(BaseModel):
    path: str = Field(min_length=1, max_length=512)


@router.get("")
def list_workspaces(request: Request, user: UserRecord = Depends(require_user)) -> dict[str, Any]:
    state = get_state(request)
    with state.db_lock:
        if user.role == "owner":
            rows = state.conn.execute(
                "SELECT * FROM workspaces WHERE status = 'active' ORDER BY created_at DESC"
            ).fetchall()
            workspaces = [
                WorkspaceRecord(
                    id=r["id"],
                    slug=r["slug"],
                    name=r["name"],
                    kind=r["kind"],
                    owner_user_id=r["owner_user_id"],
                    root_path=r["root_path"],
                    browser_profile_path=r["browser_profile_path"],
                    memory_namespace=r["memory_namespace"],
                    default_model_group=r["default_model_group"],
                    status=r["status"],
                    created_at=r["created_at"],
                    metadata_json=r["metadata_json"] if "metadata_json" in r.keys() else "{}",
                )
                for r in rows
            ]
        else:
            workspaces = state.workspaces.list_user_workspaces(user.id)
    return {"workspaces": [_serialize_workspace(w) for w in workspaces]}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_workspace(
    body: CreateWorkspaceBody,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    slug = body.slug.strip().lower()
    kind = body.kind.strip().lower()
    if not _SLUG_RE.match(slug):
        raise HTTPException(status_code=400, detail="Invalid workspace slug")
    if not _KIND_RE.match(kind):
        raise HTTPException(status_code=400, detail="Invalid workspace profile identifier")
    try:
        with state.db_lock:
            ws = state.workspaces.create_workspace(
                slug=slug,
                name=body.name.strip(),
                kind=kind,
                owner_user_id=user.id,
                default_model_group=body.default_model_group.strip(),
                metadata=body.metadata,
            )
            state.audit.log_event(
                category="workspace",
                action="create",
                decision="allow",
                actor_user_id=user.id,
                workspace_id=ws.id,
                target=ws.slug,
            )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Workspace slug already exists") from None
    return {"workspace": _serialize_workspace(ws)}


@router.patch("/{workspace_id}")
def update_workspace(
    workspace_id: str,
    body: UpdateWorkspaceBody,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "manage_workspace")
    try:
        with state.db_lock:
            ws = state.workspaces.update_workspace(
                workspace_id,
                actor_user_id=user.id,
                name=body.name.strip() if body.name else None,
                default_model_group=body.default_model_group.strip() if body.default_model_group else None,
                metadata=body.metadata,
            )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    return {"workspace": _serialize_workspace(ws)}


@router.get("/{workspace_id}")
def get_workspace(
    workspace_id: str,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "read_session")
    with state.db_lock:
        ws = state.workspaces.get_workspace(workspace_id, actor_user_id=user.id)
    if ws is None:
        raise HTTPException(status_code=404, detail="Workspace not found")
    return {"workspace": _serialize_workspace(ws)}


@router.delete("/{workspace_id}")
def delete_workspace(
    workspace_id: str,
    request: Request,
    wipe: bool = Query(default=False),
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    if not wipe:
        raise HTTPException(status_code=400, detail="Pass ?wipe=true to confirm workspace secure wipe")
    assert_workspace_permission(state, user, workspace_id, "wipe_workspace")
    cleanup = state.ws_hub.disconnect_workspace_sync if state.ws_hub is not None else None
    try:
        with state.db_lock:
            state.workspaces.wipe_workspace(workspace_id, actor_user_id=user.id, cleanup_hook=cleanup)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    return {"wiped": True, "workspace_id": workspace_id}


@router.get("/{workspace_id}/members")
def list_members(
    workspace_id: str,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "list_members")
    with state.db_lock:
        rows = state.conn.execute(
            """SELECT wm.user_id, wm.workspace_role, wm.added_at, u.username, u.display_name, u.role
               FROM workspace_members wm JOIN users u ON u.id = wm.user_id
               WHERE wm.workspace_id = ? ORDER BY wm.added_at ASC""",
            (workspace_id,),
        ).fetchall()
    return {
        "members": [
            {
                "user_id": r["user_id"],
                "username": r["username"],
                "display_name": r["display_name"],
                "global_role": r["role"],
                "workspace_role": r["workspace_role"],
                "added_at": r["added_at"],
            }
            for r in rows
        ]
    }


@router.post("/{workspace_id}/members", status_code=status.HTTP_201_CREATED)
def add_member(
    workspace_id: str,
    body: AddMemberBody,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "manage_members")
    try:
        with state.db_lock:
            member = state.workspaces.add_workspace_member(
                workspace_id, body.user_id, body.workspace_role, actor_user_id=user.id
            )
            state.audit.log_event(
                category="workspace",
                action="add_member",
                decision="allow",
                actor_user_id=user.id,
                workspace_id=workspace_id,
                target=body.user_id,
                metadata={"workspace_role": body.workspace_role},
            )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Member already exists") from None
    return {
        "member": {
            "workspace_id": member.workspace_id,
            "user_id": member.user_id,
            "workspace_role": member.workspace_role,
            "added_at": member.added_at,
        }
    }


@router.get("/{workspace_id}/sessions")
def list_sessions(
    workspace_id: str,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "read_session")
    with state.db_lock:
        sessions = state.sessions.list_sessions(workspace_id, actor_user_id=user.id)
    return {"sessions": [_serialize_session(s) for s in sessions]}


@router.post("/{workspace_id}/sessions", status_code=status.HTTP_201_CREATED)
def create_session(
    workspace_id: str,
    body: CreateSessionBody,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "write_message")
    try:
        with state.db_lock:
            session = state.sessions.create_session(
                workspace_id=workspace_id,
                title=body.title.strip(),
                mode=body.mode,
                trigger_mode=body.trigger_mode,
                created_by_user_id=user.id,
            )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    return {"session": _serialize_session(session)}


@router.get("/{workspace_id}/sessions/{session_id}/messages")
def list_messages(
    workspace_id: str,
    session_id: str,
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    newest: bool = Query(default=False),
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "read_session")
    with state.db_lock:
        session = state.sessions.get_session(session_id, workspace_id=workspace_id, actor_user_id=user.id)
        if session is None:
            raise HTTPException(status_code=404, detail="Session not found")
        msgs = state.sessions.list_session_messages(
            session_id, workspace_id=workspace_id, limit=limit, offset=offset, actor_user_id=user.id, newest=newest
        )
    return {"messages": [_serialize_message(m) for m in msgs]}


@router.post("/{workspace_id}/sessions/{session_id}/messages", status_code=status.HTTP_201_CREATED)
def post_message(
    workspace_id: str,
    session_id: str,
    body: PostMessageBody,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "write_message")
    text = body.content.strip()
    if not text:
        raise HTTPException(status_code=400, detail="Empty message")
    try:
        with state.db_lock:
            msg = state.sessions.add_message(
                session_id=session_id,
                workspace_id=workspace_id,
                role="user",
                actor_user_id=user.id,
                content_json=json.dumps({"text": text}),
                content_text=text,
            )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    return {"message": _serialize_message(msg)}


@router.get("/{workspace_id}/search")
def search_workspace_messages(
    workspace_id: str,
    request: Request,
    q: str = Query(min_length=1, max_length=256),
    session_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "read_session")
    with state.db_lock:
        hits = state.sessions.search_messages(
            workspace_id, q, session_id=session_id, limit=limit, actor_user_id=user.id
        )
    return {"results": [_serialize_message(m) for m in hits]}


@router.get("/{workspace_id}/files")
def list_workspace_files(
    workspace_id: str,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "read_files")
    with state.db_lock:
        ws = state.workspaces.get_workspace(workspace_id, actor_user_id=user.id)
    if ws is None:
        raise HTTPException(status_code=404, detail="Workspace not found")
    files = list_files_no_follow(Path(ws.root_path) / "files")
    return {"files": files}


@router.post("/{workspace_id}/files", status_code=status.HTTP_201_CREATED)
async def upload_workspace_file(
    workspace_id: str,
    request: Request,
    path: str = Query(min_length=1, max_length=512),
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "upload_file")
    with state.db_lock:
        ws = state.workspaces.get_workspace(workspace_id, actor_user_id=user.id)
    if ws is None:
        raise HTTPException(status_code=404, detail="Workspace not found")

    limit = state.config.max_upload_bytes
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > limit:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="File exceeds upload size limit")
    buf = bytearray()
    async for chunk in request.stream():
        if len(buf) + len(chunk) > limit:
            raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="File exceeds upload size limit")
        buf.extend(chunk)

    try:
        parts = validate_rel_segments(path)
        with state.db_lock:
            ensure_rel_parent_dirs(Path(ws.root_path) / "files", parts)
            state.workspaces.write_workspace_file(ws, path, bytes(buf), actor_user_id=user.id)
            state.audit.log_event(
                category="file",
                action="upload",
                decision="allow",
                actor_user_id=user.id,
                workspace_id=workspace_id,
                target=path,
                metadata={"size": len(buf)},
            )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except OSError:
        raise HTTPException(status_code=400, detail="Invalid workspace file path") from None
    return {"path": path, "size": len(buf)}


@router.post("/{workspace_id}/files/download-ticket")
def create_download_ticket(
    workspace_id: str,
    body: DownloadTicketBody,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> dict[str, Any]:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "read_files")
    with state.db_lock:
        ws = state.workspaces.get_workspace(workspace_id, actor_user_id=user.id)
        if ws is None:
            raise HTTPException(status_code=404, detail="Workspace not found")
        try:
            fd = state.workspaces.open_workspace_file_fd(ws, body.path, actor_user_id=user.id)
            os.close(fd)
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail="File not found") from None
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except OSError:
            raise HTTPException(status_code=400, detail="Invalid file path") from None
    ticket, expires_at = state.auth_service.mint_download_ticket(
        user_id=user.id,
        workspace_id=workspace_id,
        rel_path=body.path,
    )
    return {
        "ticket": ticket,
        "expires_at": expires_at,
        "download_url": f"/api/workspaces/{workspace_id}/files/download?ticket={ticket}",
    }


@router.get("/{workspace_id}/files/download")
def download_workspace_file(
    workspace_id: str,
    request: Request,
    ticket: str = Query(min_length=32, max_length=256),
    user: UserRecord = Depends(require_user),
) -> Response:
    state = get_state(request)
    entry = state.auth_service.consume_download_ticket(ticket)
    if entry is None or entry.workspace_id != workspace_id or entry.user_id != user.id:
        raise HTTPException(status_code=403, detail="Invalid or expired download ticket")
    assert_workspace_permission(state, user, workspace_id, "read_files")
    try:
        with state.db_lock:
            ws = state.workspaces.get_workspace(workspace_id, actor_user_id=user.id)
            if ws is None:
                raise HTTPException(status_code=404, detail="Workspace not found")
            data = state.workspaces.read_workspace_file(ws, entry.rel_path, actor_user_id=user.id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="File not found") from None
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    safe_name = _safe_filename(entry.rel_path)
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.post("/{workspace_id}/export")
def export_workspace(
    workspace_id: str,
    request: Request,
    user: UserRecord = Depends(require_user),
) -> FileResponse:
    state = get_state(request)
    assert_workspace_permission(state, user, workspace_id, "export_workspace")
    tmp_dir = state.config.data_root / "tmp"
    tmp_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=f"export-{workspace_id[:8]}-", suffix=".tar.gz", dir=tmp_dir)
    os.close(fd)
    try:
        with state.db_lock:
            ws = state.workspaces.get_workspace(workspace_id, actor_user_id=user.id)
            if ws is None:
                raise HTTPException(status_code=404, detail="Workspace not found")
            state.workspaces.export_workspace(
                workspace_id, tmp_path, state.config.master_key, actor_user_id=user.id
            )
            state.audit.log_event(
                category="workspace",
                action="export",
                decision="allow",
                actor_user_id=user.id,
                workspace_id=workspace_id,
                target=ws.slug,
            )
            filename = f"{_safe_filename(ws.slug)}-export.tar.gz"
    except HTTPException:
        os.unlink(tmp_path)
        raise
    except PermissionError as exc:
        os.unlink(tmp_path)
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except Exception:
        os.unlink(tmp_path)
        raise HTTPException(status_code=500, detail="Workspace export failed") from None

    return FileResponse(
        path=tmp_path,
        media_type="application/gzip",
        filename=filename,
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
        background=BackgroundTask(lambda p: os.path.exists(p) and os.unlink(p), tmp_path),
    )
