"""Hardened FastAPI server package for Deified Hermes.

Modules:
- config.py: Immutable ServerConfig and origin/security validation.
- auth.py: WebAuthn ES256 + RFC 6238 TOTP auth, HttpOnly cookies, CSRF guard, RBAC deps.
- state.py: Shared ServerState container (SQLite repos, LLM store/router, VPS client, WS hub).
- ws.py: Single-use 30s WebSocket tickets and multi-user team room hub.
- routes_workspaces.py: Workspaces, members, sessions, FD-anchored files, export, secure wipe.
- routes_providers.py: Owner-only CC-Switch LLM provider & failover group management.
- routes_vps.py: RBAC-gated VPS Host Broker proxy and Tier 2 approval handoff.
- routes_audio.py: Streaming server-side ASR/TTS relay (keys never leave server).
- routes_usage.py: RBAC-scoped usage ledger, audit log, and Owner user administration.
- app.py: FastAPI application factory, security headers, error sanitization, SPA mount.
"""

from __future__ import annotations

from .app import create_app
from .config import ServerConfig
from .state import ServerState

__all__ = ["ServerConfig", "ServerState", "create_app"]
