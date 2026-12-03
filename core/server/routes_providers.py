"""Owner-only CC-Switch LLM provider endpoint and failover group management routes."""

from __future__ import annotations

import sqlite3
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from core.llm.types import FailoverGroup, ProviderEndpoint, WireStyle
from core.storage.models import UserRecord

from .auth import get_state, require_owner

router = APIRouter(tags=["providers"])


class CreateProviderBody(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    wire_style: WireStyle
    base_url: str = Field(min_length=8, max_length=512)
    default_model: str = Field(min_length=1, max_length=160)
    models: list[str] = Field(default_factory=list)
    auth_mode: Literal["api_key", "bearer"] = "api_key"
    api_key: str | None = Field(default=None, max_length=4096)
    extra_headers: dict[str, str] = Field(default_factory=dict)
    timeout_sec: int = Field(default=60, ge=1, le=600)
    enabled: bool = True


class UpdateProviderBody(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    wire_style: WireStyle | None = None
    base_url: str | None = Field(default=None, min_length=8, max_length=512)
    default_model: str | None = Field(default=None, min_length=1, max_length=160)
    models: list[str] | None = None
    auth_mode: Literal["api_key", "bearer"] | None = None
    api_key: str | None = Field(default=None, max_length=4096)
    extra_headers: dict[str, str] | None = None
    timeout_sec: int | None = Field(default=None, ge=1, le=600)
    enabled: bool | None = None


class TestProviderBody(BaseModel):
    model: str | None = Field(default=None, max_length=160)


class PutFailoverGroupBody(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    ordered_targets: list[tuple[str, str]] = Field(default_factory=list)
    cooldown_seconds: int = Field(default=60, ge=0, le=3600)


def _serialize_group(group: FailoverGroup) -> dict[str, Any]:
    return {
        "id": group.id,
        "ordered_targets": [[ep, model] for ep, model in group.ordered_targets],
        "cooldown_seconds": group.cooldown_seconds,
    }


@router.get("/api/providers")
def list_providers(request: Request, user: UserRecord = Depends(require_owner)) -> dict[str, Any]:
    state = get_state(request)
    return {"providers": state.llm_store.list_endpoints()}


@router.post("/api/providers", status_code=status.HTTP_201_CREATED)
def create_provider(
    body: CreateProviderBody,
    request: Request,
    user: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    try:
        ep = ProviderEndpoint(
            id=body.id.strip(),
            name=body.name.strip(),
            wire_style=body.wire_style,
            base_url=body.base_url.strip(),
            default_model=body.default_model.strip(),
            models=list(body.models) or [body.default_model.strip()],
            timeout_sec=body.timeout_sec,
            enabled=body.enabled,
            auth_mode=body.auth_mode,
            extra_headers=dict(body.extra_headers),
        )
        state.llm_store.put_endpoint(ep, api_key=body.api_key)
        saved = state.llm_store.get_endpoint(ep.id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    with state.db_lock:
        state.audit.log_event(
            category="provider",
            action="upsert",
            decision="allow",
            actor_user_id=user.id,
            target=ep.id,
            metadata={"wire_style": ep.wire_style},
        )
    return {"provider": saved}


@router.patch("/api/providers/{provider_id}")
def update_provider(
    provider_id: str,
    body: UpdateProviderBody,
    request: Request,
    user: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    try:
        current = state.llm_store.get_endpoint(provider_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="Provider not found") from None

    try:
        updated = ProviderEndpoint(
            id=provider_id,
            name=(body.name.strip() if body.name is not None else current["name"]),
            wire_style=(body.wire_style if body.wire_style is not None else current["wire_style"]),
            base_url=(body.base_url.strip() if body.base_url is not None else current["base_url"]),
            default_model=(
                body.default_model.strip() if body.default_model is not None else current["default_model"]
            ),
            models=(list(body.models) if body.models is not None else list(current["models"])),
            timeout_sec=(body.timeout_sec if body.timeout_sec is not None else current["timeout_sec"]),
            enabled=(body.enabled if body.enabled is not None else current["enabled"]),
            auth_mode=(body.auth_mode if body.auth_mode is not None else current["auth_mode"]),
            extra_headers=(
                dict(body.extra_headers) if body.extra_headers is not None else dict(current["extra_headers"])
            ),
        )
        state.llm_store.put_endpoint(updated, api_key=body.api_key)
        saved = state.llm_store.get_endpoint(provider_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    with state.db_lock:
        state.audit.log_event(
            category="provider",
            action="update",
            decision="allow",
            actor_user_id=user.id,
            target=provider_id,
        )
    return {"provider": saved}


@router.delete("/api/providers/{provider_id}")
def delete_provider(
    provider_id: str,
    request: Request,
    user: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    try:
        state.llm_store.get_endpoint(provider_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="Provider not found") from None
    try:
        state.llm_store.delete_endpoint(provider_id)
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=409, detail="Provider is referenced by a failover group; remove it from groups first"
        ) from None
    with state.db_lock:
        state.audit.log_event(
            category="provider",
            action="delete",
            decision="allow",
            actor_user_id=user.id,
            target=provider_id,
        )
    return {"deleted": True, "id": provider_id}


@router.post("/api/providers/{provider_id}/test")
def test_provider(
    provider_id: str,
    request: Request,
    body: TestProviderBody | None = None,
    user: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    try:
        state.llm_store.get_endpoint(provider_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="Provider not found") from None
    result = state.llm_router.test_endpoint(provider_id, model=body.model if body else None)
    return {"result": result}


@router.get("/api/provider-groups")
def list_provider_groups(request: Request, user: UserRecord = Depends(require_owner)) -> dict[str, Any]:
    state = get_state(request)
    return {"groups": [_serialize_group(g) for g in state.llm_store.list_groups()]}


@router.put("/api/provider-groups")
def put_provider_group(
    body: PutFailoverGroupBody,
    request: Request,
    user: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    try:
        group = FailoverGroup(
            id=body.id.strip(),
            ordered_targets=[(ep, model) for ep, model in body.ordered_targets],
            cooldown_seconds=body.cooldown_seconds,
        )
        state.llm_store.put_group(group)
        saved = state.llm_store.get_group(group.id)
    except (ValueError, sqlite3.IntegrityError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    with state.db_lock:
        state.audit.log_event(
            category="provider_group",
            action="upsert",
            decision="allow",
            actor_user_id=user.id,
            target=group.id,
        )
    return {"group": _serialize_group(saved)}


@router.delete("/api/provider-groups/{group_id}")
def delete_provider_group(
    group_id: str,
    request: Request,
    user: UserRecord = Depends(require_owner),
) -> dict[str, Any]:
    state = get_state(request)
    state.llm_store.delete_group(group_id)
    return {"deleted": True, "id": group_id}
