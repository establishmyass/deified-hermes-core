"""Usage metering and budget tracking with strict workspace & owner scoping."""

from __future__ import annotations

import sqlite3
import time
import uuid
from typing import Optional

from .models import UsageEntry
from .schema import immediate_transaction
from .workspaces import require_active_workspace, require_workspace_action, workspace_read


def _require_workspace_id(workspace_id: Optional[str]) -> str:
    if not workspace_id or not isinstance(workspace_id, str):
        raise ValueError("workspace_id is required for tenant-scoped usage queries")
    return workspace_id


class UsageRepository:
    """Manage usage ledger and budget tracking."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def record_usage(
        self,
        workspace_id: str,
        provider_id: str,
        model: str,
        wire_style: str,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
        reasoning_tokens: int = 0,
        estimated_cost_usd: float = 0.0,
        session_id: Optional[str] = None,
        actor_user_id: Optional[str] = None,
        task: str = "main",
        *,
        trusted_system: bool = False,
    ) -> UsageEntry:
        ws_id = _require_workspace_id(workspace_id)
        cursor = self.conn.cursor()

        with immediate_transaction(self.conn):
            if actor_user_id is None:
                if trusted_system is not True:
                    raise PermissionError("An authenticated usage actor is required")
                require_active_workspace(self.conn, ws_id)
            else:
                require_workspace_action(self.conn, actor_user_id, ws_id, "write_message")
            if session_id is not None and not cursor.execute(
                "SELECT id FROM sessions WHERE id = ? AND workspace_id = ?", (session_id, ws_id)
            ).fetchone():
                raise PermissionError("Session unavailable in this workspace")

            entry_id = str(uuid.uuid4())
            now = time.time()
            cursor.execute(
                """
                INSERT INTO usage_ledger (
                    id, session_id, workspace_id, actor_user_id, provider_id,
                    model, wire_style, task, input_tokens, output_tokens,
                    cache_read_tokens, cache_write_tokens, reasoning_tokens,
                    estimated_cost_usd, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    session_id,
                    ws_id,
                    actor_user_id,
                    provider_id,
                    model,
                    wire_style,
                    task,
                    input_tokens,
                    output_tokens,
                    cache_read_tokens,
                    cache_write_tokens,
                    reasoning_tokens,
                    estimated_cost_usd,
                    now,
                ),
            )
        return UsageEntry(
            id=entry_id,
            session_id=session_id,
            workspace_id=ws_id,
            actor_user_id=actor_user_id,
            provider_id=provider_id,
            model=model,
            wire_style=wire_style,
            task=task,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cache_read_tokens=cache_read_tokens,
            cache_write_tokens=cache_write_tokens,
            reasoning_tokens=reasoning_tokens,
            estimated_cost_usd=estimated_cost_usd,
            created_at=now,
        )

    def get_total_tokens_by_user(self, user_id: str, *, caller_user_id: str) -> int:
        return self._user_usage(user_id, caller_user_id)["total_tokens"]

    def get_total_cost_by_user(self, user_id: str, *, caller_user_id: str) -> float:
        return self._user_usage(user_id, caller_user_id)["total_cost_usd"]

    def get_total_tokens_by_workspace(
        self, workspace_id: str, *, actor_user_id: str | None = None, trusted_system: bool = False
    ) -> int:
        ws_id = _require_workspace_id(workspace_id)
        with workspace_read(self.conn, ws_id, actor_user_id, trusted_system=trusted_system):
            cursor = self.conn.cursor()
            cursor.execute(
                """
                SELECT COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total
                FROM usage_ledger
                WHERE workspace_id = ?
                """,
                (ws_id,),
            )
            row = cursor.fetchone()
            return row["total"] if row else 0

    def get_total_cost_by_workspace(
        self, workspace_id: str, *, actor_user_id: str | None = None, trusted_system: bool = False
    ) -> float:
        ws_id = _require_workspace_id(workspace_id)
        with workspace_read(self.conn, ws_id, actor_user_id, trusted_system=trusted_system):
            cursor = self.conn.cursor()
            cursor.execute(
                "SELECT COALESCE(SUM(estimated_cost_usd), 0.0) AS total FROM usage_ledger WHERE workspace_id = ?",
                (ws_id,),
            )
            row = cursor.fetchone()
            return row["total"] if row else 0.0

    def get_session_usage(
        self,
        session_id: str,
        workspace_id: str,
        *,
        actor_user_id: str | None = None,
        trusted_system: bool = False,
    ) -> dict[str, int | float]:
        ws_id = _require_workspace_id(workspace_id)
        with workspace_read(self.conn, ws_id, actor_user_id, trusted_system=trusted_system):
            cursor = self.conn.cursor()
            cursor.execute(
                """
                SELECT
                    COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total_tokens,
                    COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost
                FROM usage_ledger
                WHERE session_id = ? AND workspace_id = ?
                """,
                (session_id, ws_id),
            )
            row = cursor.fetchone()
            return {
                "total_tokens": row["total_tokens"] if row else 0,
                "total_cost_usd": row["total_cost"] if row else 0.0,
            }

    def get_model_usage(
        self,
        model: str,
        workspace_id: str,
        *,
        actor_user_id: str | None = None,
        trusted_system: bool = False,
    ) -> dict[str, int | float]:
        ws_id = _require_workspace_id(workspace_id)
        with workspace_read(self.conn, ws_id, actor_user_id, trusted_system=trusted_system):
            cursor = self.conn.cursor()
            cursor.execute(
                """
                SELECT
                    COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total_tokens,
                    COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost
                FROM usage_ledger
                WHERE model = ? AND workspace_id = ?
                """,
                (model, ws_id),
            )
            row = cursor.fetchone()
            return {
                "total_tokens": row["total_tokens"] if row else 0,
                "total_cost_usd": row["total_cost"] if row else 0.0,
            }

    def get_global_model_usage(
        self,
        model: str,
        *,
        actor_user_id: str,
    ) -> dict[str, int | float]:
        """Global cross-workspace aggregate strictly reserved for active owners."""
        cursor = self.conn.cursor()
        cursor.execute("SELECT role, disabled_at FROM users WHERE id = ?", (actor_user_id,))
        u_row = cursor.fetchone()
        if u_row is None or u_row["disabled_at"] is not None or u_row["role"] != "owner":
            raise PermissionError("Global usage aggregates require an active owner")
        cursor.execute(
            """
            SELECT
                COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total_tokens,
                COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost
            FROM usage_ledger
            WHERE model = ?
            """,
            (model,),
        )
        row = cursor.fetchone()
        return {
            "total_tokens": row["total_tokens"] if row else 0,
            "total_cost_usd": row["total_cost"] if row else 0.0,
        }

    def _user_usage(self, user_id: str, caller_user_id: str, since: float = 0.0) -> sqlite3.Row:
        if not isinstance(caller_user_id, str) or not caller_user_id.strip():
            raise PermissionError("An authenticated caller is required")
        row = self.conn.execute(
            """SELECT COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total_tokens,
                      COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost_usd
               FROM users u LEFT JOIN usage_ledger l ON l.actor_user_id = ? AND l.created_at >= ?
               WHERE u.id = ? AND u.disabled_at IS NULL AND (u.id = ? OR u.role = 'owner')
               GROUP BY u.id""",
            (user_id, since, caller_user_id, user_id),
        ).fetchone()
        if row is None:
            raise PermissionError("User usage requires self or an active owner")
        return row

    def get_usage_summary_by_user(self, user_id: str, *, caller_user_id: str) -> dict[str, int | float]:
        return dict(self._user_usage(user_id, caller_user_id))

    def get_usage_summary_by_workspace(
        self, workspace_id: str, *, actor_user_id: str | None = None, trusted_system: bool = False
    ) -> dict[str, int | float]:
        ws_id = _require_workspace_id(workspace_id)
        with workspace_read(self.conn, ws_id, actor_user_id, trusted_system=trusted_system):
            row = self.conn.execute(
                """SELECT COALESCE(SUM(input_tokens + output_tokens + reasoning_tokens), 0) AS total_tokens,
                          COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost_usd
                   FROM usage_ledger WHERE workspace_id = ?""",
                (ws_id,),
            ).fetchone()
            return dict(row)

    def check_budget(
        self,
        user_id: str,
        token_budget: Optional[int] = None,
        usd_budget: Optional[float] = None,
        *,
        caller_user_id: str,
        since: float = 0.0,
    ) -> dict[str, bool]:
        """Compare usage recorded at or after `since` (epoch seconds) with the given budgets."""
        summary = dict(self._user_usage(user_id, caller_user_id, since))
        return {
            "tokens_exceeded": token_budget is not None and summary["total_tokens"] > token_budget,
            "cost_exceeded": usd_budget is not None and summary["total_cost_usd"] > usd_budget,
        }
