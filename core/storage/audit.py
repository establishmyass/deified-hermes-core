"""Audit event logging for security and compliance.

Append-only audit trail with filterable queries.
"""

from __future__ import annotations

import sqlite3
import time
import uuid
import json
from typing import Optional, Any

from .models import AuditEventRecord, AuditDecision


class AuditRepository:
    """Manage append-only audit event log."""

    def __init__(self, conn: sqlite3.Connection):
        """
        Initialize audit repository.

        Args:
            conn: sqlite3 connection with foreign keys enabled.
        """
        self.conn = conn

    def log_event(
        self,
        category: str,
        action: str,
        decision: AuditDecision,
        actor_user_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        target: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> AuditEventRecord:
        """
        Log an audit event (append-only).

        Args:
            category: Event category (e.g., 'workspace', 'user', 'message').
            action: Action performed (e.g., 'create', 'delete', 'export').
            decision: Decision (allow, deny, log).
            actor_user_id: User ID performing action.
            workspace_id: Workspace ID if applicable.
            target: Target resource identifier.
            metadata: Additional metadata as dict.

        Returns:
            Created AuditEventRecord.
        """
        event_id = str(uuid.uuid4())
        now = time.time()
        metadata_json = json.dumps(metadata or {})

        cursor = self.conn.cursor()
        cursor.execute("""
        INSERT INTO audit_events (
            id, actor_user_id, workspace_id, category, action,
            target, decision, metadata_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event_id,
            actor_user_id,
            workspace_id,
            category,
            action,
            target,
            decision,
            metadata_json,
            now,
        ))
        self.conn.commit()

        return AuditEventRecord(
            id=event_id,
            actor_user_id=actor_user_id,
            workspace_id=workspace_id,
            category=category,
            action=action,
            target=target,
            decision=decision,
            metadata_json=metadata_json,
            created_at=now,
        )

    def list_events(
        self,
        actor_user_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        category: Optional[str] = None,
        action: Optional[str] = None,
        decision: Optional[AuditDecision] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditEventRecord]:
        """
        Query audit events with optional filtering.

        Args:
            actor_user_id: Filter by actor user ID.
            workspace_id: Filter by workspace ID.
            category: Filter by category.
            action: Filter by action.
            decision: Filter by decision.
            limit: Maximum events to return.
            offset: Offset for pagination.

        Returns:
            List of matching AuditEventRecord objects.
        """
        query = "SELECT * FROM audit_events WHERE 1=1"
        params: list[Any] = []

        if actor_user_id is not None:
            query += " AND actor_user_id = ?"
            params.append(actor_user_id)

        if workspace_id is not None:
            query += " AND workspace_id = ?"
            params.append(workspace_id)

        if category is not None:
            query += " AND category = ?"
            params.append(category)

        if action is not None:
            query += " AND action = ?"
            params.append(action)

        if decision is not None:
            query += " AND decision = ?"
            params.append(decision)

        query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        cursor = self.conn.cursor()
        cursor.execute(query, params)
        rows = cursor.fetchall()

        return [
            AuditEventRecord(
                id=row["id"],
                actor_user_id=row["actor_user_id"],
                workspace_id=row["workspace_id"],
                category=row["category"],
                action=row["action"],
                target=row["target"],
                decision=row["decision"],  # type: ignore
                metadata_json=row["metadata_json"],
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def list_events_by_workspace(
        self,
        workspace_id: str,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditEventRecord]:
        """
        Query audit events for a workspace.

        Args:
            workspace_id: Workspace ID.
            limit: Maximum events to return.
            offset: Offset for pagination.

        Returns:
            List of AuditEventRecord objects.
        """
        return self.list_events(workspace_id=workspace_id, limit=limit, offset=offset)

    def list_events_by_actor(
        self,
        actor_user_id: str,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditEventRecord]:
        """
        Query audit events by actor user.

        Args:
            actor_user_id: User ID.
            limit: Maximum events to return.
            offset: Offset for pagination.

        Returns:
            List of AuditEventRecord objects.
        """
        return self.list_events(actor_user_id=actor_user_id, limit=limit, offset=offset)
