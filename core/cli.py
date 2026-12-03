"""Minimal standalone CLI (`deify` / `python -m core`) replacing 291K lines of legacy hermes_cli."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
from pathlib import Path
from typing import Sequence

from cryptography.fernet import Fernet

from core.kernel.loader import read_plugin_metadata
from core.kernel.manifest import parse_manifest
from core.platform_compat import IS_LINUX, SUPPORTS_DIR_FD, probe_bwrap_usable, resolve_sandbox_mode
from core.server.auth import encrypt_totp_secret
from core.server.config import ServerConfig
from core.server.state import ServerState, _REPO_PLUGINS_ROOT
from core.vps_client import install_from_env


def _ensure_dev_or_configured_env(data_root: Path, *, dev_http: bool = False) -> ServerConfig:
    """Load ServerConfig from env, or bootstrap local dev keys under data_root/.keys/ when unset."""
    data_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    keys_dir = data_root / ".keys"
    keys_dir.mkdir(parents=True, mode=0o700, exist_ok=True)

    master_key_env = os.environ.get("DEIFY_MASTER_KEY") or os.environ.get("DEIFY_MASTER_KEY_FILE")
    if not master_key_env:
        mk_file = keys_dir / "master.key"
        if not mk_file.exists():
            fd = os.open(mk_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(Fernet.generate_key() + b"\n")
        os.environ["DEIFY_MASTER_KEY_FILE"] = str(mk_file)

    if not os.environ.get("DEIFY_SESSION_SECRET"):
        sess_file = keys_dir / "session.secret"
        if not sess_file.exists():
            fd = os.open(sess_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(secrets.token_urlsafe(48))
        os.environ["DEIFY_SESSION_SECRET"] = sess_file.read_text(encoding="utf-8").strip()

    os.environ.setdefault("DEIFY_DATA_ROOT", str(data_root))
    static_default = Path(__file__).resolve().parents[1] / "frontend" / "dist"
    if static_default.is_dir():
        os.environ.setdefault("DEIFY_STATIC_DIR", str(static_default))
    return ServerConfig.from_env(dev_http=dev_http)


def _make_principal_issuer() -> object | None:
    raw_hmac = os.environ.get("TIER1_HMAC_KEY", "").strip()
    if not raw_hmac:
        return None
    key = raw_hmac.encode("utf-8")

    def _issue(request_id: str, method: str, wire: dict) -> str:
        canonical = json.dumps(
            {"id": request_id, "method": method, "params": wire},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(key, canonical, hashlib.sha256).hexdigest()

    return _issue


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="deify",
        description="Deified Hermes Core — Minimal, portable, security-hardened agent foundation.",
    )
    parser.add_argument("--dev-http", action="store_true", help="Allow HTTP origins in local development.")
    parser.add_argument(
        "--data-root",
        default=os.environ.get("DEIFY_DATA_ROOT", str(Path.home() / ".deify-core")),
        help="State directory for SQLite databases, workspaces, and staged plugins.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="Run the HTTP/WebSocket Core server.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)

    sub.add_parser("doctor", help="Inspect OS portability, SQLite FTS5, and sandbox readiness.")

    p_user = sub.add_parser("user", help="Bootstrap or list Core users.")
    u_sub = p_user.add_subparsers(dest="user_cmd", required=True)
    u_create = u_sub.add_parser("create", help="Create a user and print a TOTP secret.")
    u_create.add_argument("--username", required=True)
    u_create.add_argument("--display-name", default="")
    u_create.add_argument("--role", choices=("owner", "member", "viewer"), default="owner")
    u_sub.add_parser("list", help="List registered users.")

    p_secret = sub.add_parser("secret", help="Manage encrypted plugin secrets.")
    s_sub = p_secret.add_subparsers(dest="secret_cmd", required=True)
    s_set = s_sub.add_parser("set", help="Encrypt and store a plugin secret.")
    s_set.add_argument("name")
    s_set.add_argument("value")
    s_sub.add_parser("list", help="List stored plugin secret names and hints.")
    s_del = s_sub.add_parser("delete", help="Remove a plugin secret.")
    s_del.add_argument("name")

    p_plugin = sub.add_parser("plugin", help="List, install, or remove isolated plugins.")
    pl_sub = p_plugin.add_subparsers(dest="plugin_cmd", required=True)
    pl_sub.add_parser("list", help="List mounted and bundled plugins.")
    pl_inst = pl_sub.add_parser("install", help="Install a plugin directory under plugins/<name>.")
    pl_inst.add_argument("dirname")
    pl_inst.add_argument("--grant-tier1", action="store_true")
    pl_rem = pl_sub.add_parser("remove", help="Unmount and remove an installed plugin.")
    pl_rem.add_argument("plugin_id")

    p_backup = sub.add_parser("backup", help="Export a signed workspace .tar.gz archive.")
    p_backup.add_argument("--workspace-id", required=True)
    p_backup.add_argument("--output", required=True)
    p_backup.add_argument("--actor-id", required=True)

    args = parser.parse_args(argv)
    data_root = Path(args.data_root).expanduser().resolve()

    if args.cmd == "doctor":
        info = {
            "platform": sys.platform,
            "python": sys.version.split()[0],
            "sqlite": sqlite3.sqlite_version,
            "sqlite_secure_fts5": sqlite3.sqlite_version_info >= (3, 42, 0),
            "supports_dir_fd_nofollow": SUPPORTS_DIR_FD,
            "linux_bwrap_usable": probe_bwrap_usable() if IS_LINUX else False,
            "effective_sandbox_mode": resolve_sandbox_mode(),
            "data_root": str(data_root),
        }
        print(json.dumps(info, indent=2))
        return 0

    config = _ensure_dev_or_configured_env(data_root, dev_http=bool(args.dev_http))

    if args.cmd == "serve":
        import uvicorn

        from core.server.agent_runner import run_workspace_agent_turn
        from core.server.app import create_app

        issuer = _make_principal_issuer()
        vps_client = install_from_env(principal_issuer=issuer)  # type: ignore[arg-type]
        app = create_app(config, vps_client=vps_client, agent_runner=run_workspace_agent_turn)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    state = ServerState(config)
    try:
        if args.cmd == "user":
            if args.user_cmd == "create":
                totp_raw = base64.b32encode(os.urandom(20)).decode("ascii")
                enc = encrypt_totp_secret(config.master_key, totp_raw)
                user = state.users.create_user(
                    username=args.username,
                    display_name=args.display_name or args.username,
                    role=args.role,
                    totp_secret_enc=enc,
                )
                print(
                    json.dumps(
                        {
                            "id": user.id,
                            "username": user.username,
                            "role": user.role,
                            "totp_secret_base32": totp_raw,
                            "otpauth_uri": f"otpauth://totp/DeifiedHermes:{user.username}?secret={totp_raw}&issuer=DeifiedHermes",
                        },
                        indent=2,
                    )
                )
                return 0
            rows = state.conn.execute(
                "SELECT id, username, display_name, role, disabled_at FROM users ORDER BY created_at ASC"
            ).fetchall()
            print(json.dumps([dict(r) for r in rows], indent=2))
            return 0

        if args.cmd == "secret":
            if args.secret_cmd == "set":
                print(json.dumps(state.plugin_secrets.set_secret(args.name, args.value), indent=2))
                return 0
            if args.secret_cmd == "list":
                print(json.dumps(state.plugin_secrets.list_secrets(), indent=2))
                return 0
            removed = state.plugin_secrets.delete_secret(args.name)
            print(json.dumps({"deleted": removed, "name": args.name}, indent=2))
            return 0 if removed else 1

        if args.cmd == "plugin":
            if args.plugin_cmd == "list":
                mounted = list(state.plugin_kernel._manifests.keys())
                bundled = (
                    sorted(p.name for p in _REPO_PLUGINS_ROOT.iterdir() if (p / "plugin.yaml").is_file())
                    if _REPO_PLUGINS_ROOT.is_dir()
                    else []
                )
                print(json.dumps({"mounted": mounted, "bundled": bundled}, indent=2))
                return 0
            if args.plugin_cmd == "install":
                target = (_REPO_PLUGINS_ROOT / args.dirname).resolve()
                read_plugin_metadata(target)
                mfile = target / ("plugin.yaml" if (target / "plugin.yaml").is_file() else "plugin.yml")
                manifest = parse_manifest(mfile.read_text(encoding="utf-8"))
                state.plugin_loader.mount(
                    target,
                    approved_permissions=manifest.permissions,
                    owner_granted_tier1=bool(args.grant_tier1),
                    expected_id=manifest.id,
                )
                state.creator.record_installed_plugin(
                    manifest.id,
                    target,
                    manifest.permissions,
                    owner_granted_tier1=bool(args.grant_tier1),
                )
                print(json.dumps({"installed": manifest.id, "version": manifest.version}, indent=2))
                return 0
            if args.plugin_id in state.plugin_loader._hosts:
                state.plugin_loader.unmount(args.plugin_id)
            else:
                state.plugin_kernel.unmount(args.plugin_id)
            state.creator.remove_installed_plugin(args.plugin_id)
            print(json.dumps({"removed": args.plugin_id}, indent=2))
            return 0

        if args.cmd == "backup":
            state.workspaces.export_workspace(
                args.workspace_id,
                args.output,
                config.master_key,
                actor_user_id=args.actor_id,
            )
            print(json.dumps({"exported": args.output, "workspace_id": args.workspace_id}, indent=2))
            return 0
    finally:
        state.close()
    return 0
