"""Fernet-encrypted plugin secret vault stored in SQLite.

Allows isolated addons (e.g., Shopify, Stripe, Slack, Telegram, custom APIs) to
declare arbitrary non-reserved secret names in `plugin.yaml` and receive them
without polluting the host OS process environment or touching Core code.
"""

from __future__ import annotations

import re
import sqlite3
import time
from typing import Any

from core.llm.store import FernetCipher, SecretCipher

from .schema import immediate_transaction

_SECRET_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")
_RESERVED_SECRET_PREFIXES = (
    "LLM_",
    "AUTH_",
    "BROKER_",
    "DB_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "SESSION_",
    "JWT_",
    "PYTHON",
    "LD_",
)
_RESERVED_SECRET_EXACT = frozenset({"DEIFY_MASTER_KEY", "TIER1_HMAC_KEY", "PATH"})


def validate_plugin_secret_name(name: str) -> str:
    """Validate that a plugin secret name is uppercase ASCII and not a reserved Core key."""
    clean = (name or "").strip()
    if (
        not _SECRET_NAME_RE.fullmatch(clean)
        or clean.startswith(_RESERVED_SECRET_PREFIXES)
        or clean in _RESERVED_SECRET_EXACT
    ):
        raise PermissionError(f"Reserved or invalid plugin secret name: {name!r}")
    return clean


class PluginSecretRepository:
    """Encrypted key-value store for plugin-scoped secrets backed by `plugin_secrets`."""

    def __init__(self, conn: sqlite3.Connection, *, master_key: bytes | None = None, cipher: SecretCipher | None = None):
        if cipher is None:
            if master_key is None:
                raise ValueError("Supply either master_key or cipher for PluginSecretRepository")
            cipher = FernetCipher(master_key)
        self.conn = conn
        self._cipher = cipher

    def set_secret(self, name: str, plaintext: str, *, actor_user_id: str | None = None) -> dict[str, Any]:
        clean = validate_plugin_secret_name(name)
        if not isinstance(plaintext, str) or not plaintext:
            raise ValueError("Secret value must be a non-empty string")
        ciphertext = self._cipher.encrypt(plaintext)
        hint = plaintext[-4:] if len(plaintext) >= 4 else "****"
        now = time.time()
        with immediate_transaction(self.conn):
            self.conn.execute(
                """
                INSERT INTO plugin_secrets (name, ciphertext, hint, updated_by_user_id, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    ciphertext = excluded.ciphertext,
                    hint = excluded.hint,
                    updated_by_user_id = excluded.updated_by_user_id,
                    updated_at = excluded.updated_at
                """,
                (clean, ciphertext, hint, actor_user_id, now),
            )
        return {"name": clean, "hint": hint, "updated_at": now}

    def get_secret(self, name: str) -> str | None:
        clean = validate_plugin_secret_name(name)
        row = self.conn.execute(
            "SELECT ciphertext FROM plugin_secrets WHERE name = ?", (clean,)
        ).fetchone()
        if row is None:
            return None
        return self._cipher.decrypt(row["ciphertext"])

    def delete_secret(self, name: str) -> bool:
        clean = validate_plugin_secret_name(name)
        with immediate_transaction(self.conn):
            cur = self.conn.execute("DELETE FROM plugin_secrets WHERE name = ?", (clean,))
        return cur.rowcount > 0

    def list_secrets(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT name, hint, updated_by_user_id, updated_at FROM plugin_secrets ORDER BY name ASC"
        ).fetchall()
        return [
            {
                "name": r["name"],
                "hint": r["hint"],
                "updated_by_user_id": r["updated_by_user_id"],
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]
