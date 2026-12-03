"""Data models for multi-user RBAC workspace storage.

Frozen dataclasses and type literals for users, workspaces, sessions, messages,
usage ledger, and audit events.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Role = Literal["owner", "member", "viewer"]
# Open workspace profile identifier (e.g. 'personal', 'team', 'engagement', 'ecommerce', 'cyber', 'legal')
WorkspaceKind = str
WorkspaceRole = Literal["admin", "editor", "viewer"]
SessionMode = Literal["solo", "team_room"]
TriggerMode = Literal["always", "mention"]
MessageRole = Literal["user", "assistant", "system"]
AuditDecision = Literal["allow", "deny", "log"]


@dataclass(frozen=True)
class UserRecord:
    """Immutable user record."""
    id: str
    username: str
    display_name: str
    role: Role
    auth_credentials_json: str = "{}"
    totp_secret_enc: str | None = None
    token_budget_monthly: int | None = None
    usd_budget_monthly: float | None = None
    disabled_at: float | None = None
    created_at: float = 0.0


@dataclass(frozen=True)
class WorkspaceRecord:
    """Immutable workspace record."""
    id: str
    slug: str
    name: str
    kind: WorkspaceKind
    owner_user_id: str
    root_path: str
    browser_profile_path: str
    memory_namespace: str
    default_model_group: str = "main"
    status: Literal["active", "archived", "wiping", "wiped"] = "active"
    created_at: float = 0.0
    metadata_json: str = "{}"


@dataclass(frozen=True)
class WorkspaceMemberRecord:
    """Immutable workspace membership record."""
    workspace_id: str
    user_id: str
    workspace_role: WorkspaceRole
    added_at: float = 0.0


@dataclass(frozen=True)
class SessionRecord:
    """Immutable session record."""
    id: str
    workspace_id: str
    title: str
    mode: SessionMode
    trigger_mode: TriggerMode
    created_by_user_id: str
    has_active_turn_lock: bool = False
    created_at: float = 0.0
    updated_at: float = 0.0


@dataclass(frozen=True)
class MessageRecord:
    """Immutable message record."""
    id: str
    session_id: str
    workspace_id: str
    seq: int
    role: MessageRole
    actor_user_id: str | None
    content_json: str
    content_text: str = ""
    tool_calls_json: str | None = None
    created_at: float = 0.0


@dataclass(frozen=True)
class WorkspaceMemoryEntry:
    """Immutable workspace memory entry."""
    id: str
    workspace_id: str
    key: str
    content: str
    updated_by_user_id: str | None = None
    updated_at: float = 0.0


@dataclass(frozen=True)
class UsageEntry:
    """Immutable usage ledger entry."""
    id: str
    session_id: str | None
    workspace_id: str
    actor_user_id: str | None
    provider_id: str
    model: str
    wire_style: str
    task: str = "main"
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    reasoning_tokens: int = 0
    estimated_cost_usd: float = 0.0
    created_at: float = 0.0


@dataclass(frozen=True)
class AuditEventRecord:
    """Immutable audit event record."""
    id: str
    actor_user_id: str | None
    workspace_id: str | None
    category: str
    action: str
    target: str | None
    decision: AuditDecision
    metadata_json: str = "{}"
    created_at: float = 0.0
