"""Immutable server configuration and strict origin validation."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet


def normalize_origin(raw: str) -> str:
    """Validate and normalize an explicit scheme://host[:port] origin without path/query/userinfo."""
    raw = raw.strip().rstrip("/")
    parsed = urlsplit(raw)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(f"Invalid origin: {raw!r}")
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    port = parsed.port
    default_port = 443 if parsed.scheme == "https" else 80
    if port is not None and port != default_port:
        return f"{parsed.scheme}://{host}:{port}"
    return f"{parsed.scheme}://{host}"


def origin_hostname(origin: str) -> str:
    return (urlsplit(origin).hostname or "").lower()


@dataclass(frozen=True)
class ServerConfig:
    """Validated runtime settings for the hardened Deified Hermes FastAPI server."""

    data_root: Path
    allowed_origins: tuple[str, ...] = ("https://agent.example.invalid",)
    broker_approval_origin: str = "https://approve.example.invalid"
    rp_id: str = "agent.example.invalid"
    master_key: bytes = field(default_factory=Fernet.generate_key)
    secure_cookies: bool = True
    session_ttl_sec: int = 86400 * 7
    ws_ticket_ttl_sec: int = 30
    download_ticket_ttl_sec: int = 60
    max_audio_bytes: int = 25 * 1024 * 1024
    max_upload_bytes: int = 50 * 1024 * 1024
    static_dir: Path | None = None

    def __post_init__(self) -> None:
        normalized_origins = tuple(dict.fromkeys(normalize_origin(o) for o in self.allowed_origins))
        if not normalized_origins:
            raise ValueError("allowed_origins must contain at least one explicit origin")
        object.__setattr__(self, "allowed_origins", normalized_origins)
        object.__setattr__(self, "data_root", Path(self.data_root).resolve())
        if self.static_dir is not None:
            object.__setattr__(self, "static_dir", Path(self.static_dir).resolve())

        approval = normalize_origin(self.broker_approval_origin)
        if self.secure_cookies and not approval.startswith("https://"):
            raise ValueError("broker_approval_origin must use HTTPS when secure_cookies=True")
        if approval in normalized_origins or origin_hostname(approval) in {
            origin_hostname(o) for o in normalized_origins
        }:
            raise ValueError(
                "broker_approval_origin must use a dedicated origin and hostname distinct from PWA allowed_origins"
            )
        object.__setattr__(self, "broker_approval_origin", approval)

        # Validate Fernet master key format early (fail closed on bad key).
        Fernet(self.master_key)
        if not (1 <= self.ws_ticket_ttl_sec <= 30):
            raise ValueError("ws_ticket_ttl_sec must be between 1 and 30 seconds")
        if not (1 <= self.max_audio_bytes <= 25 * 1024 * 1024):
            raise ValueError("max_audio_bytes must be between 1 byte and 25 MiB")
        if not self.rp_id or any(ch in self.rp_id for ch in " /\r\n\x00*"):
            raise ValueError(f"Invalid rp_id: {self.rp_id!r}")

    @property
    def session_cookie_name(self) -> str:
        return "__Host-deify-session" if self.secure_cookies else "deify-session"

    @classmethod
    def from_env(cls, *, dev_http: bool = False) -> ServerConfig:
        data_root = Path(os.environ.get("DEIFY_DATA_ROOT", "/data"))
        raw_origins = os.environ.get(
            "DEIFY_ALLOWED_ORIGINS",
            "http://127.0.0.1:8000,http://localhost:5173" if dev_http else "https://agent.example.invalid",
        )
        origins = tuple(o.strip() for o in raw_origins.split(",") if o.strip())
        approval_origin = os.environ.get(
            "DEIFY_BROKER_APPROVAL_ORIGIN",
            "http://approve.localhost:9443" if dev_http else "https://approve.example.invalid",
        )
        rp_id = os.environ.get("DEIFY_RP_ID") or origin_hostname(origins[0])
        key_file = os.environ.get("DEIFY_MASTER_KEY_FILE")
        if key_file:
            from core.llm.store import load_master_key_file

            master_key = load_master_key_file(key_file, workspace_roots=[data_root / "workspaces"])
        else:
            key_path = data_root / "secrets" / "master.key"
            key_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            if key_path.exists():
                from core.llm.store import load_master_key_file

                master_key = load_master_key_file(key_path, workspace_roots=[data_root / "workspaces"])
            else:
                master_key = Fernet.generate_key()
                fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(master_key)
        static_env = os.environ.get("DEIFY_STATIC_DIR")
        static_dir = Path(static_env) if static_env else None
        return cls(
            data_root=data_root,
            allowed_origins=origins,
            broker_approval_origin=approval_origin,
            rp_id=rp_id,
            master_key=master_key,
            secure_cookies=not dev_http,
            static_dir=static_dir,
        )
