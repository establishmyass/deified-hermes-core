"""Session and message management with strict workspace scoping, serialized turn locks, and real FTS5 search."""

from __future__ import annotations

import sqlite3
import time
import uuid
from typing import Optional

from .models import (
    MessageRecord,
    MessageRole,
    SessionMode,
    SessionRecord,
    TriggerMode,
)
from .schema import immediate_transaction
from .workspaces import require_active_workspace, require_workspace_action, workspace_read


def _quote_fts5_phrase(query: str) -> str:
    """Safely wrap an arbitrary plain-text query as an FTS5 quoted phrase."""
    escaped = query.replace('"', '""')
    return f'"{escaped}"'


def _require_workspace_id(workspace_id: Optional[str]) -> str:
    if not workspace_id or not isinstance(workspace_id, str):
        raise ValueError("workspace_id is required for tenant-scoped session operations")
    return workspace_id


class SessionRepository:
    """Manage sessions with workspace-scoped queries, serialized turn locks, and FTS5 search."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def create_session(
        self,
        workspace_id: str,
        title: str,
        mode: SessionMode,
        trigger_mode: TriggerMode,
        created_by_user_id: str,
    ) -> SessionRecord:
        with immediate_transaction(self.conn):
            require_workspace_action(self.conn, created_by_user_id, workspace_id, "write_message")
            cursor = self.conn.cursor()
            session_id = str(uuid.uuid4())
            now = time.time()
            cursor.execute(
                """
                INSERT INTO sessions (
                    id, workspace_id, title, mode, trigger_mode,
                    created_by_user_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (session_id, workspace_id, title, mode, trigger_mode, created_by_user_id, now, now),
            )
        return SessionRecord(
            id=session_id,
            workspace_id=workspace_id,
            title=title,
            mode=mode,
            trigger_mode=trigger_mode,
            created_by_user_id=created_by_user_id,
            created_at=now,
            updated_at=now,
        )

    def get_session(
        self, session_id: str, *, workspace_id: str, actor_user_id: str | None = None, trusted_system: bool = False
    ) -> Optional[SessionRecord]:
        ws_id = _require_workspace_id(workspace_id)
        with workspace_read(self.conn, ws_id, actor_user_id, trusted_system=trusted_system):
            row = self.conn.execute(
                "SELECT * FROM sessions WHERE id = ? AND workspace_id = ?", (session_id, ws_id)
            ).fetchone()
            return self._row_to_session(row) if row else None

    def list_sessions(
        self, workspace_id: str, *, actor_user_id: str | None = None, trusted_system: bool = False
    ) -> list[SessionRecord]:
        ws_id = _require_workspace_id(workspace_id)
        with workspace_read(self.conn, ws_id, actor_user_id, trusted_system=trusted_system):
            rows = self.conn.execute("SELECT * FROM sessions WHERE workspace_id = ? ORDER BY created_at DESC", (ws_id,))
            return [self._row_to_session(row) for row in rows]

    @staticmethod
    def _row_to_session(row: sqlite3.Row) -> SessionRecord:
        return SessionRecord(
            id=row["id"],
            workspace_id=row["workspace_id"],
            title=row["title"],
            mode=row["mode"],
            trigger_mode=row["trigger_mode"],
            created_by_user_id=row["created_by_user_id"],
            has_active_turn_lock=row["active_turn_lock_id"] is not None,
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def acquire_turn_lock(
        self, session_id: str, lock_id: str, *, workspace_id: str, actor_user_id: str
    ) -> bool:
        ws_id = _require_workspace_id(workspace_id)
        if not lock_id:
            raise ValueError("lock_id must be non-empty")
        with immediate_transaction(self.conn):
            require_workspace_action(self.conn, actor_user_id, ws_id, "write_message")
            cursor = self.conn.execute(
                """UPDATE sessions SET active_turn_lock_id = ?, active_turn_lock_owner_id = ?
                   WHERE id = ? AND workspace_id = ? AND active_turn_lock_id IS NULL""",
                (lock_id, actor_user_id, session_id, ws_id),
            )
            return cursor.rowcount == 1

    def release_turn_lock(
        self, session_id: str, lock_id: str, *, workspace_id: str, actor_user_id: str
    ) -> bool:
        ws_id = _require_workspace_id(workspace_id)
        with immediate_transaction(self.conn):
            require_workspace_action(self.conn, actor_user_id, ws_id, "write_message")
            cursor = self.conn.execute(
                """UPDATE sessions SET active_turn_lock_id = NULL, active_turn_lock_owner_id = NULL
                   WHERE id = ? AND workspace_id = ? AND active_turn_lock_id = ?
                     AND (active_turn_lock_owner_id = ? OR EXISTS (
                         SELECT 1 FROM users WHERE id = ? AND role = 'owner' AND disabled_at IS NULL))""",
                (session_id, ws_id, lock_id, actor_user_id, actor_user_id),
            )
            return cursor.rowcount == 1

    def clear_turn_locks(self, session_id: str | None = None, lock_id: str | None = None) -> int:
        """Server-side release: the server's own lock when its turn ends, or every lock at startup."""
        if (session_id is None) != (lock_id is None):
            raise ValueError("pass both session_id and lock_id, or neither")
        with immediate_transaction(self.conn):
            sql = "UPDATE sessions SET active_turn_lock_id = NULL, active_turn_lock_owner_id = NULL"
            if session_id is None:
                return self.conn.execute(sql + " WHERE active_turn_lock_id IS NOT NULL").rowcount
            return self.conn.execute(
                sql + " WHERE id = ? AND active_turn_lock_id = ?", (session_id, lock_id)
            ).rowcount

    def add_message(
        self,
        session_id: str,
        workspace_id: str,
        role: MessageRole,
        actor_user_id: Optional[str],
        content_json: str,
        content_text: str = "",
        tool_calls_json: Optional[str] = None,
        lock_id: Optional[str] = None,
        *,
        trusted_system: bool = False,
    ) -> MessageRecord:
        ws_id = _require_workspace_id(workspace_id)
        message_id = str(uuid.uuid4())
        now = time.time()
        cursor = self.conn.cursor()

        with immediate_transaction(self.conn):
            if role != "user" and (trusted_system is not True or role not in ("assistant", "system")):
                raise PermissionError("Only trusted services can write assistant or system messages")
            if actor_user_id is None:
                if role == "user":
                    raise PermissionError("An authenticated message actor is required")
                require_active_workspace(self.conn, ws_id)
            else:
                require_workspace_action(self.conn, actor_user_id, ws_id, "write_message")

            cursor.execute(
                "SELECT active_turn_lock_id, active_turn_lock_owner_id FROM sessions WHERE id = ? AND workspace_id = ?",
                (session_id, ws_id),
            )
            session_row = cursor.fetchone()
            if session_row is None:
                raise PermissionError("Session unavailable in this workspace")

            active_lock = session_row["active_turn_lock_id"]
            if active_lock is not None:
                if lock_id != active_lock or (
                    actor_user_id is not None and session_row["active_turn_lock_owner_id"] != actor_user_id
                ):
                    raise PermissionError(f"Session {session_id} is locked by another turn")
            elif lock_id is not None:
                raise PermissionError(f"No active turn lock on session {session_id}")

            cursor.execute(
                "SELECT COALESCE(MAX(seq), 0) + 1 AS next_seq FROM messages WHERE session_id = ? AND workspace_id = ?",
                (session_id, ws_id),
            )
            next_seq = cursor.fetchone()["next_seq"]

            cursor.execute(
                """
                INSERT INTO messages (
                    id, session_id, workspace_id, seq, role, actor_user_id,
                    content_json, content_text, tool_calls_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message_id,
                    session_id,
                    ws_id,
                    next_seq,
                    role,
                    actor_user_id,
                    content_json,
                    content_text,
                    tool_calls_json,
                    now,
                ),
            )

        return MessageRecord(
            id=message_id,
            session_id=session_id,
            workspace_id=ws_id,
            seq=next_seq,
            role=role,
            actor_user_id=actor_user_id,
            content_json=content_json,
            content_text=content_text,
            tool_calls_json=tool_calls_json,
            created_at=now,
        )

    def get_message(
        self,
        message_id: str,
        *,
        workspace_id: str,
        actor_user_id: str | None = None,
        trusted_system: bool = False,
    ) -> Optional[MessageRecord]:
        ws_id = _require_workspace_id(workspace_id)
        with workspace_read(self.conn, ws_id, actor_user_id, trusted_system=trusted_system):
            cursor = self.conn.cursor()
            cursor.execute(
                "SELECT * FROM messages WHERE id = ? AND workspace_id = ?",
                (message_id, ws_id),
            )
            row = cursor.fetchone()
            if row is None:
                return None
            return self._row_to_message(row)

    def list_session_messages(
        self,
        session_id: str,
        *,
        workspace_id: str,
        limit: int = 100,
        offset: int = 0,
        actor_user_id: str | None = None,
        trusted_system: bool = False,
        newest: bool = False,
    ) -> list[MessageRecord]:
        """Messages oldest-first; with newest=True, the last `limit` messages (offset counts back from the end)."""
        ws_id = _require_workspace_id(workspace_id)
        with workspace_read(self.conn, ws_id, actor_user_id, trusted_system=trusted_system):
            cursor = self.conn.cursor()
            cursor.execute(
                f"""
                SELECT * FROM (
                    SELECT * FROM messages
                    WHERE session_id = ? AND workspace_id = ?
                    ORDER BY seq {"DESC" if newest else "ASC"}
                    LIMIT ? OFFSET ?
                ) ORDER BY seq ASC
                """,
                (session_id, ws_id, limit, offset),
            )
            return [self._row_to_message(row) for row in cursor.fetchall()]

    def search_messages(
        self,
        workspace_id: str,
        query: str,
        session_id: Optional[str] = None,
        limit: int = 50,
        *,
        actor_user_id: str | None = None,
        trusted_system: bool = False,
    ) -> list[MessageRecord]:
        """Workspace-scoped search using real FTS5 MATCH first, with escaped-LIKE fallback for literal punctuation."""
        ws_id = _require_workspace_id(workspace_id)
        with workspace_read(self.conn, ws_id, actor_user_id, trusted_system=trusted_system):
            return self._search_messages(ws_id, query, session_id, limit)

    def _search_messages(
        self, ws_id: str, query: str, session_id: str | None, limit: int
    ) -> list[MessageRecord]:
        if not query:
            return []
        cursor = self.conn.cursor()
        fts_phrase = _quote_fts5_phrase(query)

        # Primary path: real FTS5 index query (table name `messages_fts MATCH ?`)
        try:
            if session_id:
                cursor.execute(
                    """
                    SELECT m.* FROM messages_fts
                    INNER JOIN messages m ON m.rowid = messages_fts.rowid
                    WHERE messages_fts MATCH ? AND m.workspace_id = ? AND m.session_id = ?
                    ORDER BY m.created_at DESC
                    LIMIT ?
                    """,
                    (fts_phrase, ws_id, session_id, limit),
                )
            else:
                cursor.execute(
                    """
                    SELECT m.* FROM messages_fts
                    INNER JOIN messages m ON m.rowid = messages_fts.rowid
                    WHERE messages_fts MATCH ? AND m.workspace_id = ?
                    ORDER BY m.created_at DESC
                    LIMIT ?
                    """,
                    (fts_phrase, ws_id, limit),
                )
            rows = cursor.fetchall()
            if rows:
                return [self._row_to_message(row) for row in rows]
        except sqlite3.OperationalError:
            pass

        # Fallback only for literal substring / punctuation queries (e.g. "50%_discount")
        escaped_like = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like_term = f"%{escaped_like}%"
        if session_id:
            cursor.execute(
                """
                SELECT m.* FROM messages m
                WHERE m.workspace_id = ? AND m.session_id = ? AND m.content_text LIKE ? ESCAPE '\\'
                ORDER BY m.created_at DESC
                LIMIT ?
                """,
                (ws_id, session_id, like_term, limit),
            )
        else:
            cursor.execute(
                """
                SELECT m.* FROM messages m
                WHERE m.workspace_id = ? AND m.content_text LIKE ? ESCAPE '\\'
                ORDER BY m.created_at DESC
                LIMIT ?
                """,
                (ws_id, like_term, limit),
            )
        return [self._row_to_message(row) for row in cursor.fetchall()]

    @staticmethod
    def _row_to_message(row: sqlite3.Row) -> MessageRecord:
        return MessageRecord(
            id=row["id"],
            session_id=row["session_id"],
            workspace_id=row["workspace_id"],
            seq=row["seq"],
            role=row["role"],  # type: ignore
            actor_user_id=row["actor_user_id"],
            content_json=row["content_json"],
            content_text=row["content_text"],
            tool_calls_json=row["tool_calls_json"],
            created_at=row["created_at"],
        )
