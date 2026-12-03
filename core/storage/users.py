"""User management for multi-user RBAC storage.

Handles user CRUD, role checks, and monthly budget tracking.
"""

from __future__ import annotations

import sqlite3
import time
import uuid
from typing import Optional

from .models import Role, UserRecord
from .schema import immediate_transaction


class UserRepository:
    """Manage user records with RBAC and budget tracking."""

    def __init__(self, conn: sqlite3.Connection):
        """
        Initialize user repository with database connection.

        Args:
            conn: sqlite3 connection with foreign keys enabled.
        """
        self.conn = conn

    def create_user(
        self,
        username: str,
        display_name: str,
        role: Role,
        auth_credentials_json: str = "{}",
        totp_secret_enc: Optional[str] = None,
        token_budget_monthly: Optional[int] = None,
        usd_budget_monthly: Optional[float] = None,
    ) -> UserRecord:
        """
        Create a new user record.

        Args:
            username: Unique username.
            display_name: Human-readable display name.
            role: Global role (owner, member, viewer).
            auth_credentials_json: JSON-encoded auth credentials.
            totp_secret_enc: Encrypted TOTP secret.
            token_budget_monthly: Monthly token budget.
            usd_budget_monthly: Monthly USD budget.

        Returns:
            Created UserRecord.

        Raises:
            sqlite3.IntegrityError: If username already exists.
        """
        user_id = str(uuid.uuid4())
        created_at = time.time()

        cursor = self.conn.cursor()
        cursor.execute("""
        INSERT INTO users (
            id, username, display_name, role, auth_credentials_json,
            totp_secret_enc, token_budget_monthly, usd_budget_monthly, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            user_id,
            username,
            display_name,
            role,
            auth_credentials_json,
            totp_secret_enc,
            token_budget_monthly,
            usd_budget_monthly,
            created_at,
        ))
        self.conn.commit()

        return UserRecord(
            id=user_id,
            username=username,
            display_name=display_name,
            role=role,
            auth_credentials_json=auth_credentials_json,
            totp_secret_enc=totp_secret_enc,
            token_budget_monthly=token_budget_monthly,
            usd_budget_monthly=usd_budget_monthly,
            created_at=created_at,
        )

    def get_user(self, user_id: str) -> Optional[UserRecord]:
        """
        Retrieve a user by ID.

        Args:
            user_id: User ID.

        Returns:
            UserRecord if found, None otherwise.
        """
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        row = cursor.fetchone()

        if row is None:
            return None

        return UserRecord(
            id=row["id"],
            username=row["username"],
            display_name=row["display_name"],
            role=row["role"],  # type: ignore
            auth_credentials_json=row["auth_credentials_json"],
            totp_secret_enc=row["totp_secret_enc"],
            token_budget_monthly=row["token_budget_monthly"],
            usd_budget_monthly=row["usd_budget_monthly"],
            disabled_at=row["disabled_at"],
            created_at=row["created_at"],
        )

    def get_user_by_username(self, username: str) -> Optional[UserRecord]:
        """
        Retrieve a user by username.

        Args:
            username: Username.

        Returns:
            UserRecord if found, None otherwise.
        """
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()

        if row is None:
            return None

        return UserRecord(
            id=row["id"],
            username=row["username"],
            display_name=row["display_name"],
            role=row["role"],  # type: ignore
            auth_credentials_json=row["auth_credentials_json"],
            totp_secret_enc=row["totp_secret_enc"],
            token_budget_monthly=row["token_budget_monthly"],
            usd_budget_monthly=row["usd_budget_monthly"],
            disabled_at=row["disabled_at"],
            created_at=row["created_at"],
        )

    def list_users(self) -> list[UserRecord]:
        """
        List all non-disabled users.

        Returns:
            List of UserRecord objects.
        """
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM users WHERE disabled_at IS NULL ORDER BY created_at")
        rows = cursor.fetchall()

        return [
            UserRecord(
                id=row["id"],
                username=row["username"],
                display_name=row["display_name"],
                role=row["role"],  # type: ignore
                auth_credentials_json=row["auth_credentials_json"],
                totp_secret_enc=row["totp_secret_enc"],
                token_budget_monthly=row["token_budget_monthly"],
                usd_budget_monthly=row["usd_budget_monthly"],
                disabled_at=row["disabled_at"],
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def _require_owner(self, actor_user_id: str) -> None:
        if not self.has_global_role(actor_user_id, "owner"):
            raise PermissionError("User administration requires an active global owner")

    def update_user_role(self, user_id: str, role: Role, *, actor_user_id: str) -> Optional[UserRecord]:
        with immediate_transaction(self.conn):
            self._require_owner(actor_user_id)
            self.conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
            return self.get_user(user_id)

    def disable_user(self, user_id: str, *, actor_user_id: str) -> Optional[UserRecord]:
        with immediate_transaction(self.conn):
            self._require_owner(actor_user_id)
            self.conn.execute("UPDATE users SET disabled_at = ? WHERE id = ?", (time.time(), user_id))
            return self.get_user(user_id)

    def has_global_role(self, user_id: str, required_role: Role) -> bool:
        """
        Check if a user has the required global role.

        Args:
            user_id: User ID.
            required_role: Required role (owner/member/viewer).

        Returns:
            True if user is active and has required role or higher.
        """
        user = self.get_user(user_id)
        if user is None or user.disabled_at is not None:
            return False

        # Role hierarchy: owner > member > viewer
        role_order = {"owner": 2, "member": 1, "viewer": 0}
        if required_role not in role_order or user.role not in role_order:
            return False
        return role_order[user.role] >= role_order[required_role]
