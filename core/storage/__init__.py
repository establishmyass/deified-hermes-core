"""Multi-user RBAC workspace storage layer."""

from __future__ import annotations

from .audit import AuditRepository
from .models import (
    AuditDecision,
    AuditEventRecord,
    MessageRecord,
    MessageRole,
    Role,
    SessionMode,
    SessionRecord,
    TriggerMode,
    UsageEntry,
    UserRecord,
    WorkspaceKind,
    WorkspaceMemberRecord,
    WorkspaceMemoryEntry,
    WorkspaceRecord,
    WorkspaceRole,
)
from .plugin_secrets import PluginSecretRepository, validate_plugin_secret_name
from .schema import (
    create_indexes,
    create_tables,
    initialize_database,
    setup_connection,
)
from .sessions import SessionRepository
from .usage import UsageRepository
from .users import UserRepository
from .workspaces import WorkspaceRepository

__all__ = [
    "Role",
    "WorkspaceKind",
    "WorkspaceRole",
    "SessionMode",
    "TriggerMode",
    "MessageRole",
    "AuditDecision",
    "UserRecord",
    "WorkspaceRecord",
    "WorkspaceMemberRecord",
    "SessionRecord",
    "MessageRecord",
    "WorkspaceMemoryEntry",
    "UsageEntry",
    "AuditEventRecord",
    "setup_connection",
    "create_tables",
    "create_indexes",
    "initialize_database",
    "UserRepository",
    "WorkspaceRepository",
    "SessionRepository",
    "UsageRepository",
    "AuditRepository",
    "PluginSecretRepository",
    "validate_plugin_secret_name",
]
