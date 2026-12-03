"""Hardened FastAPI application factory with strict security headers, CSRF guard, and SPA serving."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any, Callable

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from core.vps_client import SystemControlClient

from .auth import router as auth_router, validate_csrf_origin
from .config import ServerConfig
from .routes_audio import router as audio_router
from .routes_plugins import router as plugins_router
from .routes_providers import router as providers_router
from .routes_usage import router as usage_router
from .routes_vps import router as vps_router
from .routes_workspaces import router as workspaces_router
from .state import ServerState
from .ws import RoomHub, router as ws_router

_log = logging.getLogger(__name__)

_STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "media-src 'self' blob:; "
    "connect-src 'self' ws: wss:; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def _is_cookie_free_server_webhook(request: Request, config: ServerConfig) -> bool:
    """Allow non-browser webhook deliveries carrying an explicit webhook secret header to reach route auth."""
    path = request.url.path
    if not path.startswith("/api/plugins/"):
        return False
    parts = path.strip("/").split("/")
    # /api/plugins/<plugin_id>/webhook[/...]
    if len(parts) < 4 or parts[3] != "webhook":
        return False
    if request.cookies.get(config.session_cookie_name):
        return False
    if request.headers.get("origin") or request.headers.get("referer") or request.headers.get("sec-fetch-site"):
        return False
    return bool(
        request.headers.get("x-telegram-bot-api-secret-token")
        or request.headers.get("x-plugin-webhook-secret")
    )


def create_app(
    config: ServerConfig,
    *,
    vps_client: SystemControlClient | None = None,
    asr_provider: Any = None,
    tts_provider: Any = None,
    agent_runner: Callable[..., Any] | None = None,
    clock: Callable[[], float] | None = None,
) -> FastAPI:
    """Create the hardened single-surface FastAPI server implementing Contract D.1."""
    state_kwargs: dict[str, Any] = {
        "vps_client": vps_client,
        "asr_provider": asr_provider,
        "tts_provider": tts_provider,
        "agent_runner": agent_runner,
    }
    if clock is not None:
        state_kwargs["clock"] = clock
    state = ServerState(config, **state_kwargs)
    state.ws_hub = RoomHub()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            state.close()

    app = FastAPI(
        title="Deified Hermes Server",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.server = state

    @app.middleware("http")
    async def security_and_csrf_middleware(request: Request, call_next):
        if request.url.path.startswith("/api/") and not _is_cookie_free_server_webhook(request, config):
            try:
                validate_csrf_origin(request, config)
            except HTTPException as exc:
                resp = JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
                _apply_security_headers(resp, request.url.path, config.secure_cookies)
                return resp
        try:
            response: Response = await call_next(request)
        except Exception:
            _log.exception("Unhandled server exception on %s %s", request.method, request.url.path)
            response = JSONResponse({"detail": "Internal server error"}, status_code=500)
        _apply_security_headers(response, request.url.path, config.secure_cookies)
        return response

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": "0.1.0"}

    app.include_router(auth_router)
    app.include_router(ws_router)
    app.include_router(workspaces_router)
    app.include_router(providers_router)
    app.include_router(plugins_router)
    app.include_router(vps_router)
    app.include_router(audio_router)
    app.include_router(usage_router)

    if config.static_dir and config.static_dir.is_dir():
        assets_dir = config.static_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")
        index_html = config.static_dir / "index.html"

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str) -> Response:
            if full_path.startswith("api/") or full_path == "api":
                return JSONResponse({"detail": "Not found"}, status_code=404)
            candidate = (config.static_dir / full_path).resolve()
            if (
                full_path
                and candidate.is_relative_to(config.static_dir)
                and candidate.is_file()
            ):
                return FileResponse(candidate)
            if index_html.is_file():
                return FileResponse(index_html)
            return JSONResponse({"detail": "Frontend bundle not found"}, status_code=404)

    return app


def _apply_security_headers(response: Response, path: str, secure_cookies: bool) -> None:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Content-Security-Policy", _STRICT_CSP)
    if secure_cookies:
        response.headers.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
    if path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
