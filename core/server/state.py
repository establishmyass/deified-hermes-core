"""Shared ServerState wiring SQLite storage, encrypted secrets, LLM router, plugins, and WS hub."""

from __future__ import annotations

import logging
import os
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Callable

import httpx

from core.audio import HttpOpenAICompatibleASRProvider, HttpOpenAICompatibleTTSProvider
from core.kernel.bus import ServiceKernel
from core.kernel.creator import CreatorManager
from core.kernel.loader import PluginLoader, read_plugin_metadata
from core.kernel.manifest import parse_manifest
from core.llm.router import FailoverRouter
from core.llm.store import EndpointStore
from core.platform_compat import resolve_sandbox_mode
from core.storage import (
    AuditRepository,
    PluginSecretRepository,
    SessionRepository,
    UsageRepository,
    UserRepository,
    WorkspaceRepository,
    initialize_database,
)
from core.storage.models import UserRecord, WorkspaceRecord
from core.vps_client import SystemControlClient

from .auth import AuthService
from .config import ServerConfig

_log = logging.getLogger(__name__)

_plugin_exec_ctx: ContextVar[tuple[WorkspaceRecord, UserRecord] | None] = ContextVar(
    "deify_plugin_exec_ctx", default=None
)

_REPO_PLUGINS_ROOT = Path(__file__).resolve().parents[2] / "plugins"


def _build_env_audio_providers(config: ServerConfig) -> tuple[Any, Any]:
    """Instantiate server-side OpenAI-compatible HTTP ASR/TTS providers when configured via env."""
    asr = None
    tts = None
    asr_url = (os.environ.get("DEIFY_ASR_BASE_URL") or os.environ.get("ASR_API_BASE") or "").strip()
    if asr_url:
        asr_model = os.environ.get("DEIFY_ASR_MODEL", "Systran/faster-whisper-small").strip() or "whisper-1"
        asr_key = os.environ.get("DEIFY_ASR_API_KEY", "").strip() or None
        asr = HttpOpenAICompatibleASRProvider(
            base_url=asr_url,
            model=asr_model,
            api_key=asr_key,
            max_bytes=config.max_audio_bytes,
        )

    tts_url = (os.environ.get("DEIFY_TTS_BASE_URL") or os.environ.get("TTS_API_BASE") or "").strip()
    if tts_url:
        tts_model = os.environ.get("DEIFY_TTS_MODEL", "kokoro").strip() or "tts-1"
        tts_key = os.environ.get("DEIFY_TTS_API_KEY", "").strip() or None
        tts = HttpOpenAICompatibleTTSProvider(
            base_url=tts_url,
            model=tts_model,
            api_key=tts_key,
            max_bytes=config.max_audio_bytes,
        )
    return asr, tts


class ServerState:
    """Owns all live backend services for a single Deified Hermes Core server instance."""

    def __init__(
        self,
        config: ServerConfig,
        *,
        vps_client: SystemControlClient | None = None,
        asr_provider: Any = None,
        tts_provider: Any = None,
        agent_runner: Callable[..., Any] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self.config.data_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.db_lock = threading.RLock()
        self.db_path = self.config.data_root / "deify.db"
        self.conn = initialize_database(self.db_path, check_same_thread=False)

        self.users = UserRepository(self.conn)
        self.workspaces = WorkspaceRepository(self.conn, self.config.data_root)
        self.sessions = SessionRepository(self.conn)
        # Turns never survive a restart, so any lock still set belongs to a dead turn.
        self.sessions.clear_turn_locks()
        self.usage = UsageRepository(self.conn)
        self.audit = AuditRepository(self.conn)
        self.plugin_secrets = PluginSecretRepository(self.conn, master_key=self.config.master_key)

        self.llm_store = EndpointStore(self.config.data_root / "llm_endpoints.db", key=self.config.master_key)
        # One pooled client so each LLM round reuses the TLS connection instead of a new handshake.
        self.http_client = httpx.Client()
        self.llm_router = FailoverRouter(self.llm_store, self.http_client)

        env_asr, env_tts = _build_env_audio_providers(config)
        self.vps_client = vps_client
        self.asr_provider = asr_provider if asr_provider is not None else env_asr
        self.tts_provider = tts_provider if tts_provider is not None else env_tts
        self.agent_runner = agent_runner
        self.auth_service = AuthService(config, clock=clock)
        self.ws_hub: Any = None

        sandbox_mode = resolve_sandbox_mode(os.environ.get("DEIFY_PLUGIN_SANDBOX_MODE", "auto"))
        self.sandbox_mode = sandbox_mode
        self.plugin_kernel = ServiceKernel()
        self.plugin_loader = PluginLoader(
            self.plugin_kernel,
            workspace=self._resolve_plugin_workspace,
            broker_call=self._plugin_broker_call,
            audit=self._plugin_audit_log,
            default_secret_source=self._lookup_plugin_secret,
            sandbox_mode=sandbox_mode,
        )
        self.creator = CreatorManager(self.config.data_root, loader=self.plugin_loader)

        self.creator.mount_persisted_plugins()
        self._mount_auto_plugins_from_env()

        self.plugin_kernel._register_hook("core.server", "channel.inbound", self._on_channel_inbound)

    def _lookup_plugin_secret(self, name: str) -> str | None:
        with self.db_lock:
            return self.plugin_secrets.get_secret(name)

    @contextmanager
    def bind_plugin_execution_context(self, *, ws: WorkspaceRecord, user: UserRecord):
        token = _plugin_exec_ctx.set((ws, user))
        try:
            yield
        finally:
            _plugin_exec_ctx.reset(token)

    def _resolve_plugin_workspace(self) -> tuple[WorkspaceRepository, WorkspaceRecord, str]:
        bound = _plugin_exec_ctx.get()
        if bound is None:
            raise PermissionError("Plugin workspace access requires an active authenticated workspace turn")
        ws, user = bound
        return self.workspaces, ws, user.id

    def _plugin_broker_call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if self.vps_client is None:
            raise PermissionError("VPS Host Broker is not connected")
        bound = _plugin_exec_ctx.get()
        if bound is None:
            raise PermissionError("Plugin broker calls require an active authenticated workspace context")
        ws, user = bound
        return self.vps_client.invoke(
            method,
            dict(params or {}),
            actor_user_id=user.id,
            actor_role=user.role,
            workspace_id=ws.id,
        )

    def _plugin_audit_log(self, **kwargs: Any) -> None:
        bound = _plugin_exec_ctx.get()
        actor_id = kwargs.pop("actor_user_id", bound[1].id if bound else None)
        ws_id = kwargs.pop("workspace_id", bound[0].id if bound else None)
        try:
            with self.db_lock:
                self.audit.log_event(
                    category=str(kwargs.get("category", "plugin")),
                    action=str(kwargs.get("action", "plugin_rpc")),
                    decision=str(kwargs.get("decision", "log")),  # type: ignore[arg-type]
                    actor_user_id=actor_id,
                    workspace_id=ws_id,
                    target=kwargs.get("target"),
                    metadata=kwargs.get("metadata"),
                )
        except Exception:
            _log.debug("Failed to record plugin audit event", exc_info=True)

    def _mount_auto_plugins_from_env(self) -> None:
        raw = os.environ.get("DEIFY_AUTO_PLUGINS", "").strip()
        if not raw:
            return
        for item in (part.strip() for part in raw.split(",") if part.strip()):
            if "/" in item or ".." in item or item.startswith("."):
                _log.warning("Ignoring invalid DEIFY_AUTO_PLUGINS entry: %r", item)
                continue
            candidate = (_REPO_PLUGINS_ROOT / item).resolve()
            if not candidate.is_relative_to(_REPO_PLUGINS_ROOT) or not candidate.is_dir():
                _log.warning("Auto-plugin directory not found: %s", candidate)
                continue
            try:
                raw_meta = read_plugin_metadata(candidate)
                mfile = candidate / ("plugin.yaml" if (candidate / "plugin.yaml").is_file() else "plugin.yml")
                manifest = parse_manifest(mfile.read_text(encoding="utf-8"))
                if manifest.id in self.plugin_loader._hosts:
                    continue
                if raw_meta.get("tier") != "isolated" or manifest.permissions.external_control != "none":
                    _log.warning("Skipping auto-plugin %s: requires explicit Owner approval", manifest.id)
                    continue
                self.plugin_loader.mount(
                    candidate,
                    approved_permissions=manifest.permissions,
                    owner_granted_tier1=False,
                    expected_id=manifest.id,
                )
            except Exception as exc:
                _log.warning("Auto-plugin %s skipped at startup: %s", item, exc)

    def _on_channel_inbound(self, channel: str = "", chat_id: str = "", text: str = "", sender: str = "") -> None:
        if not channel or not chat_id:
            return
        try:
            with self.db_lock:
                self.audit.log_event(
                    category="plugin",
                    action="channel.inbound",
                    decision="allow",
                    target=f"{channel}:{chat_id}",
                    metadata={"sender": sender, "preview": text[:120]},
                )
        except Exception:
            pass

    def close(self) -> None:
        for pid in list(self.plugin_loader._hosts):
            try:
                self.plugin_loader.unmount(pid)
            except Exception:
                pass
        with self.db_lock:
            self.conn.close()
        self.llm_store.close()
        self.http_client.close()
