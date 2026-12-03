"""Comprehensive tests for WP-07 SQLite Multi-User RBAC Workspaces.

Tests cover all 8 security fixes:
1. Active-user DB lookup and workspace status checks in authorization
2. Strict ownership rules for export/wipe (personal workspace only for non-owners)
3. Strict workspace scoping on sessions, messages & usage
4. Descriptor-anchored path containment and TOCTOU-safe export
5. Real FTS5 triggers, auto_vacuum=INCREMENTAL, and safe search
6. Atomic wipe transaction, immutable audit_events, post-wipe write lock
7. Race-free lock acquisition & atomic message sequence allocation
8. Complete, integrity-signed workspace export with checksums
"""

from __future__ import annotations

import errno
import os
import sqlite3
import tempfile
import tarfile
import json
import pytest
import hmac
import hashlib
import shutil
from contextlib import closing
from functools import partial
from pathlib import Path
from unittest.mock import MagicMock, patch

from core.storage import (
    initialize_database,
    setup_connection,
    UserRepository,
    WorkspaceRepository,
    SessionRepository,
    UsageRepository,
    AuditRepository,
)
from core.storage.models import Role


@pytest.fixture
def temp_db():
    """Create a temporary SQLite database."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test.db"
        conn = initialize_database(db_path)
        yield conn
        conn.close()


@pytest.fixture
def temp_data_root():
    """Create a temporary data root directory."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def users_repo(temp_db):
    """Create a UserRepository instance."""
    return UserRepository(temp_db)


@pytest.fixture
def workspaces_repo(temp_db, temp_data_root):
    """Create a WorkspaceRepository instance."""
    return WorkspaceRepository(temp_db, temp_data_root)


@pytest.fixture
def sessions_repo(temp_db):
    """Create a SessionRepository instance."""
    return SessionRepository(temp_db)


@pytest.fixture
def usage_repo(temp_db):
    """Create a UsageRepository instance."""
    return UsageRepository(temp_db)


@pytest.fixture
def audit_repo(temp_db):
    """Create an AuditRepository instance."""
    return AuditRepository(temp_db)


# ============================================================================
# FIX 1: Active-user DB lookup and workspace status checks
# ============================================================================

class TestFix1UserDBLookupAndWorkspaceStatus:
    """Test FIX 1: Real DB lookups, disabled user rejection, non-active workspace rejection."""

    def test_authorize_rejects_disabled_user(self, users_repo, workspaces_repo, temp_db):
        """Disabled users are rejected immediately by authorize_workspace_action."""
        owner = users_repo.create_user("owner", "Owner", "owner")
        disabled_user = users_repo.create_user("disabled", "Disabled", "member")

        ws = workspaces_repo.create_workspace(
            slug="test-ws",
            name="Test",
            kind="team",
            owner_user_id=owner.id,
        )
        workspaces_repo.add_workspace_member(ws.id, disabled_user.id, "editor", actor_user_id=owner.id)
        users_repo.disable_user(disabled_user.id, actor_user_id=owner.id)

        # Disabled user should be rejected and hidden from workspace listing
        assert not workspaces_repo.authorize_workspace_action(
            disabled_user.id, "member", ws.id, "read_session"
        )
        assert workspaces_repo.list_user_workspaces(disabled_user.id) == []

    def test_authorize_rejects_nonexistent_user(self, users_repo, workspaces_repo):
        """Non-existent users are rejected."""
        owner = users_repo.create_user("owner", "Owner", "owner")
        ws = workspaces_repo.create_workspace(
            slug="test-ws",
            name="Test",
            kind="team",
            owner_user_id=owner.id,
        )

        # Non-existent user should be rejected
        assert not workspaces_repo.authorize_workspace_action(
            "nonexistent-user-id", "member", ws.id, "read_session"
        )

    def test_authorize_rejects_nonactive_workspace(self, users_repo, workspaces_repo, temp_db):
        """Non-active workspaces are rejected."""
        owner = users_repo.create_user("owner", "Owner", "owner")
        ws = workspaces_repo.create_workspace(
            slug="test-ws",
            name="Test",
            kind="team",
            owner_user_id=owner.id,
        )

        # Mark workspace as archived
        cursor = temp_db.cursor()
        cursor.execute("UPDATE workspaces SET status = 'archived' WHERE id = ?", (ws.id,))
        temp_db.commit()

        # Authorization should fail for non-active workspace
        assert not workspaces_repo.authorize_workspace_action(
            owner.id, "owner", ws.id, "read_session"
        )

    def test_authorize_global_viewer_hardcap(self, users_repo, workspaces_repo):
        """Global viewer role is hard-capped to read-only."""
        viewer_user = users_repo.create_user("viewer", "Viewer", "viewer")
        owner = users_repo.create_user("owner", "Owner", "owner")

        ws = workspaces_repo.create_workspace(
            slug="test-ws",
            name="Test",
            kind="team",
            owner_user_id=owner.id,
        )
        workspaces_repo.add_workspace_member(ws.id, viewer_user.id, "admin", actor_user_id=owner.id)

        # Viewer can read even with admin role
        assert workspaces_repo.authorize_workspace_action(
            viewer_user.id, "viewer", ws.id, "read_session"
        )

        # Viewer cannot write even with admin role
        assert not workspaces_repo.authorize_workspace_action(
            viewer_user.id, "viewer", ws.id, "write_message"
        )
        assert not workspaces_repo.authorize_workspace_action(
            viewer_user.id, "viewer", ws.id, "manage_workspace"
        )

    def test_authorize_looks_up_user_role_from_db(self, users_repo, workspaces_repo, temp_db):
        """Global role is looked up from DB if not provided."""
        user = users_repo.create_user("user", "User", "member")
        owner = users_repo.create_user("owner", "Owner", "owner")

        ws = workspaces_repo.create_workspace(
            slug="test-ws",
            name="Test",
            kind="team",
            owner_user_id=owner.id,
        )
        workspaces_repo.add_workspace_member(ws.id, user.id, "editor", actor_user_id=owner.id)

        # Call with global_role=None; should look up from DB
        assert workspaces_repo.authorize_workspace_action(
            user.id, global_role=None, workspace_id=ws.id, action="write_message"
        )


# ============================================================================
# FIX 2: Strict ownership rules for export/wipe
# ============================================================================

class TestFix2StrictOwnershipRules:
    """Test FIX 2: Only personal workspace owners (non-owner) can export/wipe their own."""

    def test_global_owner_can_export_any_workspace(self, users_repo, workspaces_repo):
        """Global owner can export any workspace."""
        owner = users_repo.create_user("owner", "Owner", "owner")
        other_user = users_repo.create_user("other", "Other", "member")

        ws = workspaces_repo.create_workspace(
            slug="other-personal",
            name="Other",
            kind="personal",
            owner_user_id=other_user.id,
        )

        # Global owner can export
        assert workspaces_repo.can_export_or_wipe_workspace(owner.id, ws.id, "owner")

    def test_non_owner_can_export_only_personal_workspace(self, users_repo, workspaces_repo):
        """Non-owner can export/wipe only personal workspaces they own."""
        member = users_repo.create_user("member", "Member", "member")
        owner = users_repo.create_user("owner", "Owner", "owner")

        # Personal workspace
        personal_ws = workspaces_repo.create_workspace(
            slug="personal-ws",
            name="Personal",
            kind="personal",
            owner_user_id=member.id,
        )

        # Team workspace
        team_ws = workspaces_repo.create_workspace(
            slug="team-ws",
            name="Team",
            kind="team",
            owner_user_id=owner.id,
        )
        workspaces_repo.add_workspace_member(team_ws.id, member.id, "admin", actor_user_id=owner.id)

        # Member can export personal
        assert workspaces_repo.can_export_or_wipe_workspace(
            member.id, personal_ws.id, "member"
        )

        # Member cannot export team (even as admin)
        assert not workspaces_repo.can_export_or_wipe_workspace(
            member.id, team_ws.id, "member"
        )

    def test_non_owner_cannot_wipe_team_as_admin(self, users_repo, workspaces_repo):
        """Non-owner admin cannot wipe team workspace."""
        admin = users_repo.create_user("admin", "Admin", "member")
        owner = users_repo.create_user("owner", "Owner", "owner")

        team_ws = workspaces_repo.create_workspace(
            slug="team-ws",
            name="Team",
            kind="team",
            owner_user_id=owner.id,
        )
        workspaces_repo.add_workspace_member(team_ws.id, admin.id, "admin", actor_user_id=owner.id)

        # Admin cannot wipe team workspace
        assert not workspaces_repo.can_export_or_wipe_workspace(
            admin.id, team_ws.id, "member"
        )


# ============================================================================
# FIX 3: Strict workspace scoping on sessions, messages & usage
# ============================================================================

class TestFix3WorkspaceScopingAndCrossTenantIsolation:
    """Test FIX 3: Workspace_id scoping on all tenant-facing reads."""

    def test_get_session_with_workspace_scoping(self, users_repo, workspaces_repo, sessions_repo):
        """get_session rejects cross-workspace lookups when workspace_id is provided."""
        user = users_repo.create_user("user", "User", "owner")
        ws1 = workspaces_repo.create_workspace(
            slug="ws1", name="WS1", kind="personal", owner_user_id=user.id
        )
        ws2 = workspaces_repo.create_workspace(
            slug="ws2", name="WS2", kind="personal", owner_user_id=user.id
        )

        session1 = sessions_repo.create_session(
            workspace_id=ws1.id,
            title="Session1",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        # Cross-workspace lookup should fail
        result = sessions_repo.get_session(session1.id, workspace_id=ws2.id, actor_user_id=user.id)
        assert result is None

        # Same-workspace lookup should succeed
        result = sessions_repo.get_session(session1.id, workspace_id=ws1.id, actor_user_id=user.id)
        assert result is not None

    def test_get_message_with_workspace_scoping(self, users_repo, workspaces_repo, sessions_repo):
        """get_message rejects cross-workspace lookups when workspace_id is provided."""
        user = users_repo.create_user("user", "User", "owner")
        ws1 = workspaces_repo.create_workspace(
            slug="ws1", name="WS1", kind="personal", owner_user_id=user.id
        )
        ws2 = workspaces_repo.create_workspace(
            slug="ws2", name="WS2", kind="personal", owner_user_id=user.id
        )

        session1 = sessions_repo.create_session(
            workspace_id=ws1.id,
            title="Session1",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        message = sessions_repo.add_message(
            session_id=session1.id,
            workspace_id=ws1.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"hello"}',
            content_text="hello",
        )

        # Cross-workspace lookup should fail
        result = sessions_repo.get_message(message.id, workspace_id=ws2.id, actor_user_id=user.id)
        assert result is None

        # Same-workspace lookup should succeed
        result = sessions_repo.get_message(message.id, workspace_id=ws1.id, actor_user_id=user.id)
        assert result is not None

    def test_list_session_messages_with_workspace_scoping(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """list_session_messages rejects cross-workspace queries when workspace_id is provided."""
        user = users_repo.create_user("user", "User", "owner")
        ws1 = workspaces_repo.create_workspace(
            slug="ws1", name="WS1", kind="personal", owner_user_id=user.id
        )
        ws2 = workspaces_repo.create_workspace(
            slug="ws2", name="WS2", kind="personal", owner_user_id=user.id
        )

        session1 = sessions_repo.create_session(
            workspace_id=ws1.id,
            title="Session1",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session1.id,
            workspace_id=ws1.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"hello"}',
            content_text="hello",
        )

        # Cross-workspace query should return empty
        result = sessions_repo.list_session_messages(session1.id, workspace_id=ws2.id, actor_user_id=user.id)
        assert len(result) == 0

        # Same-workspace query should succeed
        result = sessions_repo.list_session_messages(session1.id, workspace_id=ws1.id, actor_user_id=user.id)
        assert len(result) == 1

    def test_acquire_turn_lock_with_workspace_scoping(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """acquire_turn_lock enforces workspace_id scoping."""
        user = users_repo.create_user("user", "User", "owner")
        ws1 = workspaces_repo.create_workspace(
            slug="ws1", name="WS1", kind="personal", owner_user_id=user.id
        )
        ws2 = workspaces_repo.create_workspace(
            slug="ws2", name="WS2", kind="personal", owner_user_id=user.id
        )

        session1 = sessions_repo.create_session(
            workspace_id=ws1.id,
            title="Session1",
            mode="team_room",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        # Cross-workspace lock must return False without touching session1
        assert not sessions_repo.acquire_turn_lock(session1.id, "lock1", workspace_id=ws2.id, actor_user_id=user.id)

        # Same-workspace lock should succeed
        assert sessions_repo.acquire_turn_lock(session1.id, "lock1", workspace_id=ws1.id, actor_user_id=user.id)

    def test_usage_summary_with_workspace_scoping(self, users_repo, workspaces_repo, sessions_repo, usage_repo):
        """Usage summaries support workspace_id scoping."""
        user = users_repo.create_user("user", "User", "owner")
        ws1 = workspaces_repo.create_workspace(
            slug="ws1", name="WS1", kind="personal", owner_user_id=user.id
        )
        ws2 = workspaces_repo.create_workspace(
            slug="ws2", name="WS2", kind="personal", owner_user_id=user.id
        )

        session1 = sessions_repo.create_session(
            workspace_id=ws1.id,
            title="Session1",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        # Record usage in ws1
        usage_repo.record_usage(
            workspace_id=ws1.id,
            provider_id="anthropic",
            model="claude-3-sonnet",
            wire_style="messages",
            input_tokens=100,
            output_tokens=50,
            estimated_cost_usd=0.001,
            session_id=session1.id,
            actor_user_id=user.id,
        )

        # Get session usage should return data for ws1
        ws1_usage = usage_repo.get_session_usage(session1.id, workspace_id=ws1.id, actor_user_id=user.id)
        assert ws1_usage["total_tokens"] == 150

        # Get session usage for different workspace should return 0
        ws2_usage = usage_repo.get_session_usage(session1.id, workspace_id=ws2.id, actor_user_id=user.id)
        assert ws2_usage["total_tokens"] == 0


# ============================================================================
# FIX 4: Path traversal protection and secure export
# ============================================================================

class TestFix4PathSafetyAndSecureExport:
    """Test FIX 4: NUL rejection, symlink detection, and FD-based export."""

    def test_resolve_path_rejects_nul_bytes(self, users_repo, workspaces_repo):
        """resolve_workspace_path rejects paths with NUL bytes."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="nul-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        with pytest.raises(ValueError, match="NUL"):
            workspaces_repo.resolve_workspace_path(ws, "file\x00name")

    def test_resolve_path_rejects_symlink_root(self, users_repo, workspaces_repo):
        """resolve_workspace_path rejects if workspace root_path is a symlink."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="symlink-root-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        # Create symlink target
        target_dir = Path(ws.root_path).parent / "real-dir"
        target_dir.mkdir()

        # Replace root_path with symlink
        root_path = Path(ws.root_path)
        shutil.move(str(root_path / "files"), str(target_dir / "files"))
        shutil.move(str(root_path / "browser"), str(target_dir / "browser"))
        shutil.rmtree(root_path)
        root_path_parent = root_path.parent
        root_path_parent.joinpath(root_path.name).symlink_to(target_dir)

        # Should reject symlinked root
        with pytest.raises(PermissionError, match="symlink"):
            workspaces_repo.resolve_workspace_path(ws, "file.txt")

    def test_export_includes_checksums_and_signature(
        self, users_repo, workspaces_repo, sessions_repo, temp_db
    ):
        """Export includes checksums.json and optional signature.json."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="export-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"hello"}',
            content_text="hello",
        )

        # Export with signing key
        export_path = Path(ws.root_path).parent / "export.tar.gz"
        signing_key = b"test-key-12345"
        workspaces_repo.export_workspace(ws.id, export_path, signing_key=signing_key, actor_user_id=user.id)

        # Verify archive contains checksums.json and signature.json
        with tarfile.open(export_path, "r:gz") as tar:
            members = tar.getmembers()
            member_names = [m.name for m in members]
            assert "checksums.json" in member_names
            assert "signature.json" in member_names

        # Verify export
        assert workspaces_repo.verify_workspace_export(export_path, signing_key=signing_key)


# ============================================================================
# FIX 5: Real FTS5 triggers and auto_vacuum=INCREMENTAL
# ============================================================================

class TestFix5FTS5AndAutoVacuum:
    """Test FIX 5: FTS5 triggers maintained, auto_vacuum=2, escaped search."""

    def test_auto_vacuum_pragma_is_incremental(self, temp_db):
        """PRAGMA auto_vacuum returns INCREMENTAL (2)."""
        cursor = temp_db.cursor()
        cursor.execute("PRAGMA auto_vacuum")
        result = cursor.fetchone()
        assert result[0] == 2  # INCREMENTAL

    def test_fts5_populated_on_message_insert(
        self, users_repo, workspaces_repo, sessions_repo, temp_db
    ):
        """FTS5 trigger inserts message into messages_fts on INSERT."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="fts-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"searchable"}',
            content_text="searchable content",
        )

        # Verify FTS5 has the message
        cursor = temp_db.cursor()
        cursor.execute(
            "SELECT count(*) as cnt FROM messages_fts WHERE content_text MATCH 'searchable'"
        )
        result = cursor.fetchone()
        assert result["cnt"] > 0

    def test_search_messages_uses_fts5(self, users_repo, workspaces_repo, sessions_repo):
        """search_messages uses FTS5 for full-text search."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="search-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"unique search term"}',
            content_text="unique search term xyzabc",
        )

        # Search should find it
        results = sessions_repo.search_messages(ws.id, "unique", actor_user_id=user.id)
        assert len(results) > 0
        assert results[0].content_text == "unique search term xyzabc"

    def test_search_escapes_like_special_chars(self, users_repo, workspaces_repo, sessions_repo):
        """search_messages with LIKE fallback escapes %, _, \\."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="escape-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"50% off"}',
            content_text="50% off",
        )

        # Search with % should work
        results = sessions_repo.search_messages(ws.id, "50%", actor_user_id=user.id)
        assert len(results) > 0


# ============================================================================
# FIX 6: Atomic wipe transaction and immutable audit_events
# ============================================================================

class TestFix6AtomicWipeAndImmutableAudit:
    """Test FIX 6: Atomic wipe inside transaction, immutable audit_events."""

    def test_audit_events_immutable_rejects_update(self, users_repo, workspaces_repo, temp_db):
        """audit_events table rejects UPDATE."""
        audit_repo = AuditRepository(temp_db)
        audit_repo.log_event(
            actor_user_id="user1",
            workspace_id="ws1",
            category="test",
            action="test_action",
            decision="allow",
            metadata={},
        )

        # Try to update audit event
        cursor = temp_db.cursor()
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            cursor.execute(
                "UPDATE audit_events SET action = 'modified' WHERE category = 'test'"
            )
            temp_db.commit()

    def test_audit_events_immutable_rejects_delete(self, users_repo, workspaces_repo, temp_db):
        """audit_events table rejects DELETE."""
        audit_repo = AuditRepository(temp_db)
        audit_repo.log_event(
            actor_user_id="user1",
            workspace_id="ws1",
            category="test",
            action="test_action",
            decision="allow",
            metadata={},
        )

        # Try to delete audit event
        cursor = temp_db.cursor()
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            cursor.execute("DELETE FROM audit_events WHERE category = 'test'")
            temp_db.commit()

    def test_wipe_workspace_is_atomic(self, users_repo, workspaces_repo, sessions_repo, temp_db):
        """wipe_workspace executes all DB operations atomically."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="wipe-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"test"}',
            content_text="test",
        )

        # Wipe workspace
        workspaces_repo.wipe_workspace(ws.id, actor_user_id=user.id)

        # Verify workspace is marked wiped
        assert temp_db.execute("SELECT status FROM workspaces WHERE id = ?", (ws.id,)).fetchone()[0] == "wiped"

        # Verify messages deleted
        assert temp_db.execute("SELECT count(*) FROM messages WHERE session_id = ?", (session.id,)).fetchone()[0] == 0

        # Verify FTS5 cleared
        cursor = temp_db.cursor()
        cursor.execute(
            "SELECT count(*) as cnt FROM messages_fts WHERE session_id = ?",
            (session.id,),
        )
        result = cursor.fetchone()
        assert result["cnt"] == 0

    def test_wipe_workspace_post_wipe_rejects_operations(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """Operations fail on wiped workspace."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="wipe-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        workspaces_repo.wipe_workspace(ws.id, actor_user_id=user.id)

        # create_session should fail
        with pytest.raises(PermissionError):
            sessions_repo.create_session(
                workspace_id=ws.id,
                title="New Session",
                mode="solo",
                trigger_mode="always",
                created_by_user_id=user.id,
            )


# ============================================================================
# FIX 7: Race-free lock acquisition and atomic message sequence
# ============================================================================

class TestFix7RaceFreeLockAndAtomicSequence:
    """Test FIX 7: Lock returns immediately from rowcount, sequence is atomic."""

    def test_acquire_turn_lock_returns_immediately_from_rowcount(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """acquire_turn_lock returns directly from rowcount==1, not re-read."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="lock-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="team_room",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        lock_id = "lock1"
        # First caller acquires
        result1 = sessions_repo.acquire_turn_lock(session.id, lock_id, workspace_id=ws.id, actor_user_id=user.id)
        assert result1 is True

        # Second caller with same OR different lock_id must fail
        assert sessions_repo.acquire_turn_lock(session.id, lock_id, workspace_id=ws.id, actor_user_id=user.id) is False
        result2 = sessions_repo.acquire_turn_lock(session.id, "lock2", workspace_id=ws.id, actor_user_id=user.id)
        assert result2 is False

    def test_release_turn_lock_returns_from_rowcount(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """release_turn_lock returns True directly from rowcount==1."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="lock-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="team_room",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        lock_id = "lock1"
        sessions_repo.acquire_turn_lock(session.id, lock_id, workspace_id=ws.id, actor_user_id=user.id)

        # Release should succeed
        result = sessions_repo.release_turn_lock(session.id, lock_id, workspace_id=ws.id, actor_user_id=user.id)
        assert result is True

        # Second release should fail (lock already released)
        result = sessions_repo.release_turn_lock(session.id, lock_id, workspace_id=ws.id, actor_user_id=user.id)
        assert result is False

    def test_add_message_with_lock_enforces_lock_hold(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """add_message enforces that lock_id is held on session."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="msg-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="team_room",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        lock_id = "lock1"
        sessions_repo.acquire_turn_lock(session.id, lock_id, workspace_id=ws.id, actor_user_id=user.id)

        # add_message with omitted lock_id while locked must also fail
        with pytest.raises(PermissionError):
            sessions_repo.add_message(
                session_id=session.id,
                workspace_id=ws.id,
                role="user",
                actor_user_id=user.id,
                content_json='{"text":"bypass"}',
                content_text="bypass",
            )

        # add_message with wrong lock_id should fail
        with pytest.raises(PermissionError):
            sessions_repo.add_message(
                session_id=session.id,
                workspace_id=ws.id,
                role="user",
                actor_user_id=user.id,
                content_json='{"text":"test"}',
                content_text="test",
                lock_id="wrong-lock",
            )

        # add_message with correct lock_id should succeed
        msg = sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"test"}',
            content_text="test",
            lock_id=lock_id,
        )
        assert msg.id is not None

    def test_add_message_allocates_sequences_atomically(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """add_message allocates sequences atomically without races."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="seq-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        # Add multiple messages
        msg1 = sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"1"}',
            content_text="1",
        )
        msg2 = sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="assistant",
            actor_user_id=None,
            trusted_system=True,
            content_json='{"text":"2"}',
            content_text="2",
        )
        msg3 = sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"3"}',
            content_text="3",
        )

        # Sequences should be strictly increasing
        assert msg1.seq == 1
        assert msg2.seq == 2
        assert msg3.seq == 3


# ============================================================================
# FIX 8: Complete workspace export with checksums and signatures
# ============================================================================

class TestFix8CompleteExportWithSignatures:
    """Test FIX 8: Export includes full transcripts, checksums, signatures."""

    def test_export_includes_full_transcripts(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """Export includes full message transcripts in sessions.json."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="transcript-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        session = sessions_repo.create_session(
            workspace_id=ws.id,
            title="Session",
            mode="solo",
            trigger_mode="always",
            created_by_user_id=user.id,
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="user",
            actor_user_id=user.id,
            content_json='{"text":"hello"}',
            content_text="hello",
        )

        sessions_repo.add_message(
            session_id=session.id,
            workspace_id=ws.id,
            role="assistant",
            actor_user_id=None,
            trusted_system=True,
            content_json='{"text":"hi there"}',
            content_text="hi there",
        )

        export_path = Path(ws.root_path).parent / "export.tar.gz"
        signing_key = b"test-signing-key"
        workspaces_repo.export_workspace(ws.id, export_path, signing_key=signing_key, actor_user_id=user.id)

        # Verify sessions.json includes messages
        with tarfile.open(export_path, "r:gz") as tar:
            sessions_f = tar.extractfile("sessions.json")
            sessions_data = json.load(sessions_f)
            assert len(sessions_data) == 1
            assert len(sessions_data[0]["messages"]) == 2
            assert sessions_data[0]["messages"][0]["content_text"] == "hello"
            assert sessions_data[0]["messages"][1]["content_text"] == "hi there"

    def test_export_verification_validates_checksums(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """verify_workspace_export validates file checksums and full archive inventory."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="verify-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        export_path = Path(ws.root_path).parent / "export.tar.gz"
        signing_key = b"verify-signing-key"
        workspaces_repo.export_workspace(ws.id, export_path, signing_key=signing_key, actor_user_id=user.id)

        # Verify should pass
        assert workspaces_repo.verify_workspace_export(export_path, signing_key=signing_key)

        # Verify by reading checksums (they should exist)
        with tarfile.open(export_path, "r:gz") as tar:
            checksums_f = tar.extractfile("checksums.json")
            checksums = json.load(checksums_f)
            # Should have multiple entries
            assert len(checksums) > 0
            assert "manifest.json" in checksums
            assert "sessions.json" in checksums

    def test_export_signature_verification(
        self, users_repo, workspaces_repo, sessions_repo
    ):
        """verify_workspace_export verifies HMAC-SHA256 signature."""
        user = users_repo.create_user("user", "User", "owner")
        ws = workspaces_repo.create_workspace(
            slug="sig-test",
            name="Test",
            kind="personal",
            owner_user_id=user.id,
        )

        export_path = Path(ws.root_path).parent / "export.tar.gz"
        signing_key = b"secret-key-12345"
        workspaces_repo.export_workspace(ws.id, export_path, signing_key=signing_key, actor_user_id=user.id)

        # Verify with correct key
        assert workspaces_repo.verify_workspace_export(export_path, signing_key=signing_key)

        # Verify with wrong key should fail
        assert not workspaces_repo.verify_workspace_export(
            export_path, signing_key=b"wrong-key"
        )


class TestGRBAC1Round2AdversarialRegressions:
    """Dedicated regressions covering all 9 findings from G-RBAC-1 Round 2."""

    def test_nonmember_viewer_denied_private_workspace_and_stale_owner_role_ignored(
        self, users_repo, workspaces_repo, temp_db
    ):
        owner = users_repo.create_user("o1", "Owner", "owner")
        viewer = users_repo.create_user("v1", "Viewer", "viewer")
        demoted = users_repo.create_user("d1", "Demoted", "owner")
        ws = workspaces_repo.create_workspace("priv-ws", "Private", "personal", owner.id)

        # Non-member viewer MUST be denied read on private workspace
        assert not workspaces_repo.authorize_workspace_action(viewer.id, "viewer", ws.id, "read_session")

        # Demote user in DB from owner -> member; stale caller global_role="owner" MUST be ignored
        temp_db.execute("UPDATE users SET role = 'member' WHERE id = ?", (demoted.id,))
        temp_db.commit()
        assert not workspaces_repo.authorize_workspace_action(demoted.id, "owner", ws.id, "read_session")
        assert not workspaces_repo.can_export_or_wipe_workspace(demoted.id, ws.id, global_role="owner")

    def test_unified_export_wipe_rules_reject_team_admin_member(
        self, users_repo, workspaces_repo
    ):
        owner = users_repo.create_user("o2", "Owner", "owner")
        member = users_repo.create_user("m2", "Member", "member")

        team_ws = workspaces_repo.create_workspace("team-ws", "Team", "team", owner.id)
        workspaces_repo.add_workspace_member(team_ws.id, member.id, "admin", actor_user_id=owner.id)
        # Both helpers MUST agree: member admin cannot wipe/export a team workspace
        assert not workspaces_repo.authorize_workspace_action(member.id, None, team_ws.id, "wipe_workspace")
        assert not workspaces_repo.authorize_workspace_action(member.id, None, team_ws.id, "export_workspace")
        assert not workspaces_repo.can_export_or_wipe_workspace(member.id, team_ws.id)
        with pytest.raises(PermissionError):
            workspaces_repo.wipe_workspace(team_ws.id, actor_user_id=member.id)
        with pytest.raises(PermissionError):
            workspaces_repo.export_workspace(team_ws.id, Path(team_ws.root_path).parent / "x.tar.gz", b"k", actor_user_id=member.id)

    def test_viewer_cannot_create_personal_workspace(self, users_repo, workspaces_repo, temp_data_root):
        viewer = users_repo.create_user("viewer", "Viewer", "viewer")
        with pytest.raises(PermissionError):
            workspaces_repo.create_workspace("v-pers", "VPers", "personal", viewer.id)
        assert not (temp_data_root / "workspaces").exists()

    def test_demoted_personal_workspace_creator_loses_export_and_wipe(
        self, users_repo, workspaces_repo, temp_db, tmp_path
    ):
        creator = users_repo.create_user("creator", "Creator", "member")
        ws = workspaces_repo.create_workspace("own", "Own", "personal", creator.id)
        assert workspaces_repo.can_export_or_wipe_workspace(creator.id, ws.id)
        with temp_db:
            temp_db.execute("UPDATE users SET role = 'viewer' WHERE id = ?", (creator.id,))
        with pytest.raises(PermissionError):
            workspaces_repo.export_workspace(ws.id, tmp_path / "export.tgz", b"k", actor_user_id=creator.id)
        with pytest.raises(PermissionError):
            workspaces_repo.wipe_workspace(ws.id, actor_user_id=creator.id)

    def test_fts5_integrity_and_erasure_on_wipe_preserves_other_workspace(
        self, users_repo, workspaces_repo, sessions_repo, temp_db
    ):
        owner = users_repo.create_user("fts_owner", "Owner", "owner")
        ws1 = workspaces_repo.create_workspace("fts-1", "FTS 1", "engagement", owner.id)
        ws2 = workspaces_repo.create_workspace("fts-2", "FTS 2", "engagement", owner.id)

        s1 = sessions_repo.create_session(ws1.id, "S1", "solo", "always", owner.id)
        s2 = sessions_repo.create_session(ws2.id, "S2", "solo", "always", owner.id)

        sessions_repo.add_message(s1.id, ws1.id, "user", owner.id, "{}", "zephyr_unique_alpha")
        sessions_repo.add_message(s2.id, ws2.id, "user", owner.id, "{}", "quasar_unique_beta")

        # Direct FTS5 index query & integrity-check BEFORE wipe
        assert temp_db.execute("SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'zephyr_unique_alpha'").fetchone()[0] == 1
        temp_db.execute("INSERT INTO messages_fts(messages_fts) VALUES('integrity-check')")
        temp_db.commit()

        workspaces_repo.wipe_workspace(ws1.id, actor_user_id=owner.id)

        # Direct FTS5 index query & integrity-check AFTER wipe
        assert temp_db.execute("SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'zephyr_unique_alpha'").fetchone()[0] == 0
        assert temp_db.execute("SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'quasar_unique_beta'").fetchone()[0] == 1
        temp_db.execute("INSERT INTO messages_fts(messages_fts) VALUES('integrity-check')")
        temp_db.commit()

    def test_export_real_regular_files_and_reject_tampered_extra_members(
        self, users_repo, workspaces_repo, tmp_path
    ):
        import io

        owner = users_repo.create_user("exp_owner", "Owner", "owner")
        ws = workspaces_repo.create_workspace("exp-real", "Real Files", "engagement", owner.id)
        files_dir = Path(ws.root_path) / "files"
        nested = files_dir / "sub"
        nested.mkdir()
        (files_dir / "hello.txt").write_text("hello world", encoding="utf-8")
        (nested / "deep.txt").write_text("deep data", encoding="utf-8")

        outside = tmp_path / "secret.txt"
        outside.write_text("NO_LEAK", encoding="utf-8")
        (nested / "escape_link").symlink_to(outside)

        key = b"strong-export-key"
        tar_path = tmp_path / "real.tar.gz"
        workspaces_repo.export_workspace(ws.id, tar_path, signing_key=key, actor_user_id=owner.id)
        assert workspaces_repo.verify_workspace_export(tar_path, signing_key=key)

        with tarfile.open(tar_path, "r:gz") as tar:
            names = set(tar.getnames())
            assert "files/hello.txt" in names
            assert "files/sub/deep.txt" in names
            assert not any("escape_link" in n for n in names)

        # Inject an unauthenticated extra file into a forged archive -> verify MUST fail
        forged_path = tmp_path / "forged.tar.gz"
        with tarfile.open(tar_path, "r:gz") as src, tarfile.open(forged_path, "w:gz") as dst:
            for m in src.getmembers():
                dst.addfile(m, src.extractfile(m))
            extra = tarfile.TarInfo(name="files/injected.txt")
            payload = b"evil"
            extra.size = len(payload)
            dst.addfile(extra, io.BytesIO(payload))
        assert not workspaces_repo.verify_workspace_export(forged_path, signing_key=key)

    def test_wipe_retryable_on_hook_failure_and_blocks_post_wipe_memory_usage(
        self, users_repo, workspaces_repo, usage_repo, temp_db
    ):
        owner = users_repo.create_user("w_owner", "Owner", "owner")
        ws = workspaces_repo.create_workspace("retry-ws", "Retry", "engagement", owner.id)
        attempts = {"count": 0}

        def flaky_hook(ws_id: str) -> None:
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise RuntimeError("transient browser stop failure")

        with pytest.raises(RuntimeError):
            workspaces_repo.wipe_workspace(ws.id, actor_user_id=owner.id, cleanup_hook=flaky_hook)

        # Workspace stays in 'wiping' and rejects new writes while retryable
        assert temp_db.execute("SELECT status FROM workspaces WHERE id = ?", (ws.id,)).fetchone()[0] == "wiping"
        with pytest.raises(PermissionError):
            workspaces_repo.set_memory(ws.id, "k", "v", actor_user_id=owner.id)
        with pytest.raises(PermissionError):
            usage_repo.record_usage(ws.id, "p", "m", "openai_chat", input_tokens=10, trusted_system=True)

        # Retry succeeds and marks wiped
        workspaces_repo.wipe_workspace(ws.id, actor_user_id=owner.id, cleanup_hook=flaky_hook)
        assert temp_db.execute("SELECT status FROM workspaces WHERE id = ?", (ws.id,)).fetchone()[0] == "wiped"

    def test_audit_events_rejects_insert_or_replace_overwrite(
        self, users_repo, audit_repo, temp_db
    ):
        ev = audit_repo.log_event(category="test", action="create", decision="allow")
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            temp_db.execute(
                """
                INSERT OR REPLACE INTO audit_events (
                    id, actor_user_id, workspace_id, category, action, decision, metadata_json, created_at
                ) VALUES (?, NULL, NULL, 'tampered', 'tampered', 'deny', '{}', 0.0)
                """,
                (ev.id,),
            )

    def test_global_model_usage_reserved_for_owner(
        self, users_repo, workspaces_repo, usage_repo
    ):
        owner = users_repo.create_user("go1", "Owner", "owner")
        member = users_repo.create_user("gm1", "Member", "member")
        ws = workspaces_repo.create_workspace("g-ws", "GWS", "team", owner.id)
        usage_repo.record_usage(ws.id, "p", "gpt-5", "openai_responses", input_tokens=100, estimated_cost_usd=0.01, actor_user_id=owner.id)

        with pytest.raises(PermissionError):
            usage_repo.get_global_model_usage("gpt-5", actor_user_id=member.id)
        res = usage_repo.get_global_model_usage("gpt-5", actor_user_id=owner.id)
        assert res["total_tokens"] == 100


@pytest.fixture
def private_workspace(users_repo, workspaces_repo):
    owner = users_repo.create_user("owner", "Owner", "owner")
    ws = workspaces_repo.create_workspace("private", "Private", "personal", owner.id)
    return ws, owner.id


@pytest.mark.parametrize("kind", ["team", "engagement"])
def test_member_cannot_provision_shared_workspace(users_repo, workspaces_repo, temp_data_root, kind):
    member = users_repo.create_user("member", "Member", "member")
    with pytest.raises(PermissionError):
        workspaces_repo.create_workspace("shared", "Shared", kind, member.id)
    assert not (temp_data_root / "workspaces").exists()


def test_manage_members_requires_active_admin(private_workspace, users_repo, workspaces_repo):
    ws, owner = private_workspace
    admin = users_repo.create_user("admin", "Admin", "member").id
    editor = users_repo.create_user("editor", "Editor", "member").id
    target = users_repo.create_user("target", "Target", "member").id
    add = workspaces_repo.add_workspace_member
    add(ws.id, admin, "admin", actor_user_id=owner)
    add(ws.id, editor, "editor", actor_user_id=admin)
    with pytest.raises(TypeError):
        add(ws.id, target, "admin")
    for actor in (target, editor, None, ""):
        with pytest.raises(PermissionError):
            add(ws.id, target, "admin", actor_user_id=actor)
    users_repo.disable_user(admin, actor_user_id=owner)
    with pytest.raises(PermissionError):
        add(ws.id, target, "admin", actor_user_id=admin)
    assert workspaces_repo.get_workspace_role(ws.id, target) is None


def test_sensitive_operations_require_active_principal(private_workspace, workspaces_repo, users_repo, tmp_path):
    ws, owner = private_workspace
    member = users_repo.create_user("other", "Other", "member").id
    viewer = users_repo.create_user("viewer", "Viewer", "viewer").id
    repo = workspaces_repo
    repo.add_workspace_member(ws.id, viewer, "admin", actor_user_id=owner)
    repo.set_memory(ws.id, "key", "original", actor_user_id=owner)
    operations = (
        (repo.export_workspace, (ws.id, tmp_path / "export.tgz", b"k")),
        (repo.wipe_workspace, (ws.id,)),
        (repo.set_memory, (ws.id, "key", "changed")),
        (repo.delete_memory, (ws.id, "key")),
        (repo.get_memory, (ws.id, "key")),
        (repo.list_memory, (ws.id,)),
    )
    for operation, args in operations:
        with pytest.raises(TypeError):
            operation(*args)
        for actor in (None, "", member):
            with pytest.raises(PermissionError):
                operation(*args, actor_user_id=actor)
    for operation, args in operations[:4]:
        with pytest.raises(PermissionError):
            operation(*args, actor_user_id=viewer)
    assert repo.get_memory(ws.id, "key", actor_user_id=viewer).content == "original"
    assert repo.list_memory(ws.id, actor_user_id=viewer) == {"key": "original"}
    assert not (tmp_path / "export.tgz").exists()
    users_repo.disable_user(viewer, actor_user_id=owner)
    with pytest.raises(PermissionError):
        repo.list_memory(ws.id, actor_user_id=viewer)
    assert repo.delete_memory(ws.id, "key", actor_user_id=owner)


def test_message_principal_and_session_binding(
    private_workspace, workspaces_repo, sessions_repo, usage_repo, users_repo
):
    ws, owner = private_workspace
    session = sessions_repo.create_session(ws.id, "S", "solo", "always", owner)
    other = workspaces_repo.create_workspace("other", "Other", "personal", owner)
    viewer = users_repo.create_user("viewer", "Viewer", "viewer").id
    workspaces_repo.add_workspace_member(ws.id, viewer, "admin", actor_user_id=owner)
    add = sessions_repo.add_message
    editor = users_repo.create_user("editor", "Editor", "member").id
    workspaces_repo.add_workspace_member(ws.id, editor, "editor", actor_user_id=owner)
    for role in ("assistant", "system", "other"):
        with pytest.raises(PermissionError):
            add(session.id, ws.id, role, editor, "{}")
    with pytest.raises(TypeError):
        add(session.id, ws.id, "user", content_json="{}")
    for role in ("user", "system", "assistant"):
        for actor in ("", None):
            with pytest.raises(PermissionError):
                add(session.id, ws.id, role, actor, "{}")
        with pytest.raises(PermissionError):
            add(session.id, ws.id, role, viewer, "{}", trusted_system=True)
    with pytest.raises(PermissionError):
        add(session.id, ws.id, "user", None, "{}", trusted_system=True)
    for seq, role in enumerate(("system", "assistant"), start=1):
        assert add(session.id, ws.id, role, None, "{}", trusted_system=True).seq == seq

    with pytest.raises(PermissionError) as existing:
        add(session.id, ws.id, "user", viewer, "{}")
    with pytest.raises(PermissionError) as missing:
        add("missing", ws.id, "user", viewer, "{}")
    assert str(existing.value) == str(missing.value)

    for write in (
        lambda sid: add(sid, other.id, "user", owner, "{}"),
        lambda sid: usage_repo.record_usage(other.id, "p", "m", "w", session_id=sid, actor_user_id=owner),
    ):
        with pytest.raises(PermissionError) as foreign:
            write(session.id)
        with pytest.raises(PermissionError) as missing:
            write("missing")
        assert str(foreign.value) == str(missing.value)


def test_usage_requires_authorized_writer_and_self_or_owner(
    private_workspace, users_repo, workspaces_repo, usage_repo
):
    ws, owner = private_workspace
    member = users_repo.create_user("member", "Member", "member").id
    viewer = users_repo.create_user("viewer", "Viewer", "viewer").id
    workspaces_repo.add_workspace_member(ws.id, viewer, "editor", actor_user_id=owner)
    with pytest.raises(PermissionError):
        usage_repo.record_usage(ws.id, "p", "m", "w", input_tokens=100)
    service_entry = usage_repo.record_usage(ws.id, "p", "m", "w", input_tokens=4, trusted_system=True)
    assert service_entry.actor_user_id is None
    assert usage_repo.get_total_tokens_by_workspace(ws.id, actor_user_id=owner) == 4
    for actor in (member, viewer, ""):
        with pytest.raises(PermissionError):
            usage_repo.record_usage(ws.id, "p", "m", "w", actor_user_id=actor)
    workspaces_repo.add_workspace_member(ws.id, member, "editor", actor_user_id=owner)
    usage_repo.record_usage(ws.id, "p", "m", "w", input_tokens=12, estimated_cost_usd=1.5, actor_user_id=member)
    queries = (
        (usage_repo.get_total_tokens_by_user, 12),
        (usage_repo.get_total_cost_by_user, 1.5),
        (usage_repo.get_usage_summary_by_user, {"total_tokens": 12, "total_cost_usd": 1.5}),
        (lambda uid, **kw: usage_repo.check_budget(uid, 10, 1, **kw),
         {"tokens_exceeded": True, "cost_exceeded": True}),
    )
    for query, expected in queries:
        assert query(member, caller_user_id=owner) == query(member, caller_user_id=member) == expected
        with pytest.raises(TypeError):
            query(member)
        for actor in (viewer, None, ""):
            with pytest.raises(PermissionError):
                query(member, caller_user_id=actor)
    for actor in (member, owner):
        users_repo.disable_user(actor, actor_user_id=owner)
        with pytest.raises(PermissionError):
            usage_repo.record_usage(ws.id, "p", "m", "w", actor_user_id=actor)
        for query, _ in queries:
            with pytest.raises(PermissionError):
                query(member, caller_user_id=actor)


@pytest.mark.parametrize("operation", ["session", "set", "delete", "member", "usage", "unattributed_usage"])
def test_wipe_wins_before_writer_acquires_lock(
    private_workspace, users_repo, workspaces_repo, sessions_repo, usage_repo, temp_db, operation
):
    ws, owner = private_workspace
    target = users_repo.create_user("target", "Target", "member").id
    workspaces_repo.set_memory(ws.id, "key", "before", actor_user_id=owner)
    db_path = temp_db.execute("PRAGMA database_list").fetchone()["file"]
    with closing(setup_connection(db_path)) as second:
        wiper = WorkspaceRepository(second, workspaces_repo.data_root)
        completed = []

        def interleave(sql):
            if sql.startswith("BEGIN") and not completed:
                wiper.wipe_workspace(ws.id, actor_user_id=owner)
                completed.append(True)

        writes = {
            "session": lambda: sessions_repo.create_session(ws.id, "S", "solo", "always", owner),
            "set": lambda: workspaces_repo.set_memory(ws.id, "key", "after", actor_user_id=owner),
            "delete": lambda: workspaces_repo.delete_memory(ws.id, "key", actor_user_id=owner),
            "member": lambda: workspaces_repo.add_workspace_member(ws.id, target, "editor", actor_user_id=owner),
            "usage": lambda: usage_repo.record_usage(ws.id, "p", "m", "w", actor_user_id=owner),
            "unattributed_usage": lambda: usage_repo.record_usage(ws.id, "p", "m", "w", trusted_system=True),
        }
        temp_db.set_trace_callback(interleave)
        try:
            with pytest.raises(PermissionError):
                writes[operation]()
        finally:
            temp_db.set_trace_callback(None)
        assert completed == [True]
        for table in ("sessions", "workspace_memory", "workspace_members", "usage_ledger"):
            assert second.execute(f"SELECT count(*) FROM {table} WHERE workspace_id=?", (ws.id,)).fetchone()[0] == 0


def test_wipe_erases_term_from_database_and_wal(private_workspace, workspaces_repo, sessions_repo, temp_db):
    ws, owner = private_workspace
    control = workspaces_repo.create_workspace("control", "Control", "team", owner)
    erased, kept = "quartzsecretalpha", "zirconcontrolbeta"
    for workspace, term in ((ws, erased), (control, kept)):
        session = sessions_repo.create_session(workspace.id, "S", "solo", "always", owner)
        sessions_repo.add_message(session.id, workspace.id, "user", owner, "{}", term)

    db = Path(temp_db.execute("PRAGMA database_list").fetchone()["file"])
    wal = Path(str(db) + "-wal")
    temp_db.execute("PRAGMA wal_checkpoint(FULL)").fetchall()
    assert temp_db.execute("PRAGMA secure_delete").fetchone()[0] == 1
    assert temp_db.execute("SELECT v FROM messages_fts_config WHERE k='secure-delete'").fetchone()[0] == 1
    assert erased.encode() in db.read_bytes() and erased.encode() in wal.read_bytes()
    workspaces_repo.wipe_workspace(ws.id, actor_user_id=owner)
    assert erased.encode() not in db.read_bytes()
    assert not wal.exists() or erased.encode() not in wal.read_bytes()
    assert temp_db.execute(
        "SELECT workspace_id FROM messages_fts WHERE messages_fts MATCH ?", (kept,)
    ).fetchone()[0] == control.id


def test_busy_checkpoint_keeps_wipe_retryable(private_workspace, workspaces_repo, sessions_repo, temp_db):
    ws, owner = private_workspace
    sess = sessions_repo.create_session(ws.id, "S", "solo", "always", owner)
    sessions_repo.add_message(sess.id, ws.id, "user", owner, "{}", "old")
    db = temp_db.execute("PRAGMA database_list").fetchone()["file"]
    with closing(setup_connection(db)) as reader:
        reader.execute("BEGIN")
        assert reader.execute("SELECT content_text FROM messages").fetchone()[0] == "old"
        temp_db.execute("PRAGMA busy_timeout=0")
        with pytest.raises(sqlite3.OperationalError):
            workspaces_repo.wipe_workspace(ws.id, actor_user_id=owner)
        assert temp_db.execute("SELECT status FROM workspaces WHERE id = ?", (ws.id,)).fetchone()[0] == "wiping"
    workspaces_repo.wipe_workspace(ws.id, actor_user_id=owner)
    assert temp_db.execute("SELECT status FROM workspaces WHERE id = ?", (ws.id,)).fetchone()[0] == "wiped"
    actors = temp_db.execute("SELECT actor_user_id FROM audit_events WHERE action='wipe'")
    assert [row[0] for row in actors] == [owner]


def test_fd_file_helpers_enforce_roles_and_containment(
    private_workspace, users_repo, workspaces_repo, tmp_path
):
    ws, owner = private_workspace
    viewer = users_repo.create_user("reader", "Reader", "viewer").id
    repo = workspaces_repo
    repo.add_workspace_member(ws.id, viewer, "admin", actor_user_id=owner)
    files = Path(ws.root_path) / "files"
    sub = files / "sub"
    sub.mkdir()
    repo.write_workspace_file(ws, "sub/file", b"original", actor_user_id=owner)
    repo.write_workspace_file(ws, "sub/file", b"ok", actor_user_id=owner)
    assert repo.read_workspace_file(ws, "sub/file", actor_user_id=viewer) == b"ok"
    with pytest.raises(PermissionError):
        repo.write_workspace_file(ws, "sub/file", b"denied", actor_user_id=viewer)
    with pytest.raises(PermissionError):
        repo.read_workspace_file(ws, "sub/file", actor_user_id="")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file").write_bytes(b"outside")
    repo.resolve_workspace_path(ws, "sub/file")
    sub.rename(files / "original")
    sub.symlink_to(outside, target_is_directory=True)
    for path in ("sub/file", "../file", str(outside / "file")):
        with pytest.raises(OSError):
            repo.read_workspace_file(ws, path, actor_user_id=owner)
        with pytest.raises(OSError):
            repo.write_workspace_file(ws, path, b"replacement", actor_user_id=owner)
    assert (outside / "file").read_bytes() == b"outside"


def test_export_skips_unverifiable_file_and_directory_names(private_workspace, workspaces_repo, tmp_path):
    ws, owner = private_workspace
    files = Path(ws.root_path) / "files"
    (files / "safe").write_bytes(b"safe")
    (files / r"..\bad").write_bytes(b"omit")
    nested = files / r"bad\dir"
    nested.mkdir()
    (nested / "child").write_bytes(b"omit")
    archive = tmp_path / "files.tgz"
    workspaces_repo.export_workspace(ws.id, archive, b"key", actor_user_id=owner)
    with tarfile.open(archive) as tar:
        assert [n for n in tar.getnames() if n.startswith("files/")] == ["files/safe"]
    assert workspaces_repo.verify_workspace_export(archive, b"key")


@pytest.fixture
def legacy_database(tmp_path):
    db = tmp_path / "legacy.db"
    root = tmp_path / "workspaces" / "ws"
    (root / "files").mkdir(parents=True)
    (root / "files" / "note").write_bytes(b"legacy file")
    (root / "browser").mkdir()
    with closing(setup_connection(db)) as legacy:
        legacy.executescript("""
            CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT UNIQUE, display_name TEXT,
                role TEXT, auth_credentials_json TEXT DEFAULT '{}', totp_secret_enc TEXT,
                token_budget_monthly INTEGER, usd_budget_monthly REAL, disabled_at REAL, created_at REAL);
            CREATE TABLE workspaces (id TEXT PRIMARY KEY, slug TEXT UNIQUE, name TEXT, kind TEXT,
                owner_user_id TEXT REFERENCES users(id), root_path TEXT, browser_profile_path TEXT,
                memory_namespace TEXT, default_model_group TEXT DEFAULT 'main',
                status TEXT CHECK(status IN ('active','archived','wiped')), created_at REAL);
            CREATE TABLE workspace_members (workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
                user_id TEXT REFERENCES users(id), workspace_role TEXT, added_at REAL,
                PRIMARY KEY(workspace_id, user_id));
            CREATE TABLE sessions (id TEXT PRIMARY KEY, workspace_id TEXT REFERENCES workspaces(id),
                title TEXT, mode TEXT, trigger_mode TEXT, created_by_user_id TEXT, active_turn_lock_id TEXT,
                created_at REAL, updated_at REAL);
            CREATE TABLE messages (id TEXT PRIMARY KEY, session_id TEXT REFERENCES sessions(id) ON DELETE CASCADE,
                workspace_id TEXT, seq INTEGER, role TEXT, actor_user_id TEXT, content_json TEXT,
                content_text TEXT, tool_calls_json TEXT, created_at REAL, UNIQUE(session_id,seq));
            CREATE VIRTUAL TABLE messages_fts USING fts5(content_text, workspace_id UNINDEXED,
                session_id UNINDEXED, content='messages', content_rowid='rowid');
            CREATE TRIGGER messages_ai AFTER INSERT ON messages BEGIN
                INSERT INTO messages_fts(rowid,content_text,workspace_id,session_id)
                VALUES(new.rowid,new.content_text,new.workspace_id,new.session_id);
            END;
            CREATE TRIGGER messages_ad AFTER DELETE ON messages BEGIN
                DELETE FROM messages_fts WHERE rowid=old.rowid;
            END;
            CREATE TABLE usage_ledger (id TEXT PRIMARY KEY, session_id TEXT, workspace_id TEXT,
                actor_user_id TEXT, provider_id TEXT, model TEXT, wire_style TEXT, task TEXT,
                input_tokens INTEGER, output_tokens INTEGER, cache_read_tokens INTEGER,
                cache_write_tokens INTEGER, reasoning_tokens INTEGER, estimated_cost_usd REAL, created_at REAL);
            INSERT INTO users (id,username,display_name,role,created_at) VALUES ('u','u','User','member',0);
        """)
        legacy.execute("INSERT INTO workspaces VALUES ('ws','ws','Workspace','personal','u',?,?,'ns','main','active',0)",
                       (str(root), str(root / "browser")))
        legacy.executescript("""
            INSERT INTO workspace_members VALUES ('ws','u','admin',0);
            INSERT INTO sessions VALUES ('s','ws','Title','solo','always','u',NULL,0,0);
            INSERT INTO messages VALUES ('m','s','ws',1,'user','u','{}','legacyterm',NULL,0);
            INSERT INTO usage_ledger VALUES ('use','s','ws','u','p','m','w','main',4,0,0,0,0,1,0);
        """)
    return db, root


@pytest.mark.parametrize("version", [0, 1])
def test_upgrade_populated_legacy_database_and_wipe(legacy_database, tmp_path, version):
    db, root = legacy_database
    with closing(setup_connection(db)) as legacy:
        legacy.execute(f"PRAGMA user_version={version}")
    with closing(initialize_database(db)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'legacyterm'").fetchone()[0] == 1
        assert UsageRepository(conn).get_total_tokens_by_user("u", caller_user_id="u") == 4
        with pytest.raises(sqlite3.IntegrityError), conn:
            conn.execute("UPDATE messages SET workspace_id='missing' WHERE id='m'")
        with conn:
            conn.execute("UPDATE messages SET content_text='updatedterm' WHERE id='m'")
    with closing(initialize_database(db)) as conn:
        matches = "SELECT count(*) FROM messages_fts WHERE messages_fts MATCH ?"
        assert conn.execute(matches, ("legacyterm",)).fetchone()[0] == 0
        assert conn.execute(matches, ("updatedterm",)).fetchone()[0] == 1
        repo = WorkspaceRepository(conn, tmp_path)
        repo.wipe_workspace("ws", actor_user_id="u")
        assert not root.exists()
        assert conn.execute("SELECT status FROM workspaces WHERE id='ws'").fetchone()[0] == "wiped"
        assert conn.execute(matches, ("updatedterm",)).fetchone()[0] == 0
        assert conn.execute("SELECT actor_user_id FROM audit_events WHERE action='wipe'").fetchone()[0] == "u"


def test_failed_migration_preserves_original_database(legacy_database):
    db, _ = legacy_database
    with closing(setup_connection(db)) as legacy, legacy:
        legacy.execute("UPDATE usage_ledger SET session_id='absent'")
        legacy.execute("PRAGMA user_version=1")
    with pytest.raises(sqlite3.IntegrityError):
        initialize_database(db)
    with closing(setup_connection(db)) as legacy:
        assert legacy.execute("PRAGMA user_version").fetchone()[0] == 1
        assert legacy.execute("SELECT session_id FROM usage_ledger").fetchone()[0] == "absent"
        assert legacy.execute("SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'legacyterm'").fetchone()[0] == 1
        with pytest.raises(sqlite3.IntegrityError), legacy:
            legacy.execute("UPDATE workspaces SET status='wiping' WHERE id='ws'")


@pytest.mark.parametrize("operation", ["read", "write"])
def test_file_io_keeps_open_parent_when_directory_is_replaced(
    private_workspace, workspaces_repo, monkeypatch, operation
):
    ws, owner = private_workspace
    files = Path(ws.root_path) / "files"
    parent = files / "parent"
    saved = files / "saved"
    replacement = files / "replacement"
    for directory, content in ((parent, b"original"), (replacement, b"replacement")):
        directory.mkdir()
        (directory / "leaf").write_bytes(content)
    open_file = os.open

    def swap_before_leaf_open(path, flags, mode=0o777, *, dir_fd=None):
        if Path(path).name == "leaf":
            parent.rename(saved)
            replacement.rename(parent)
        return open_file(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", swap_before_leaf_open)
    if operation == "read":
        assert workspaces_repo.read_workspace_file(ws, "parent/leaf", actor_user_id=owner) == b"original"
    else:
        workspaces_repo.write_workspace_file(ws, "parent/leaf", b"changed", actor_user_id=owner)
        assert (saved / "leaf").read_bytes() == b"changed"
    assert (parent / "leaf").read_bytes() == b"replacement"


def test_private_workspace_reads_require_an_active_reader(
    private_workspace, users_repo, workspaces_repo, sessions_repo, usage_repo, temp_db
):
    ws, owner = private_workspace
    viewer = users_repo.create_user("reader", "Reader", "viewer").id
    outsider = users_repo.create_user("outsider", "Outsider", "member").id
    workspaces_repo.add_workspace_member(ws.id, viewer, "viewer", actor_user_id=owner)
    session = sessions_repo.create_session(ws.id, "Session", "solo", "always", owner)
    message = sessions_repo.add_message(session.id, ws.id, "user", owner, "{}", "hello")
    usage_repo.record_usage(ws.id, "p", "m", "w", session_id=session.id, actor_user_id=owner,
                            input_tokens=5, estimated_cost_usd=0.5)
    summary = {"total_tokens": 5, "total_cost_usd": 0.5}
    reads = (
        (partial(workspaces_repo.get_workspace, ws.id), ws),
        (partial(sessions_repo.get_session, session.id, workspace_id=ws.id), session),
        (partial(sessions_repo.list_sessions, ws.id), [session]),
        (partial(sessions_repo.get_message, message.id, workspace_id=ws.id), message),
        (partial(sessions_repo.list_session_messages, session.id, workspace_id=ws.id), [message]),
        (partial(sessions_repo.search_messages, ws.id, "hello"), [message]),
        (partial(usage_repo.get_total_tokens_by_workspace, ws.id), 5),
        (partial(usage_repo.get_total_cost_by_workspace, ws.id), 0.5),
        (partial(usage_repo.get_session_usage, session.id, ws.id), summary),
        (partial(usage_repo.get_model_usage, "m", ws.id), summary),
        (partial(usage_repo.get_usage_summary_by_workspace, ws.id), summary),
    )
    for read, expected in reads:
        assert read(actor_user_id=viewer) == read(trusted_system=True) == expected
        for credentials in ({}, {"actor_user_id": outsider}, {"actor_user_id": ""}):
            with pytest.raises(PermissionError):
                read(**credentials)
    users_repo.disable_user(viewer, actor_user_id=owner)
    for read, _ in reads:
        with pytest.raises(PermissionError):
            read(actor_user_id=viewer)
    with temp_db:
        temp_db.execute("UPDATE workspaces SET status='archived' WHERE id=?", (ws.id,))
    for read, _ in reads:
        for credentials in ({"actor_user_id": owner}, {"trusted_system": True}):
            with pytest.raises(PermissionError):
                read(**credentials)


def test_turn_lock_is_private_and_owned(private_workspace, users_repo, workspaces_repo, sessions_repo):
    ws, owner = private_workspace
    holder = users_repo.create_user("holder", "Holder", "member").id
    peer = users_repo.create_user("peer", "Peer", "member").id
    viewer = users_repo.create_user("viewer", "Viewer", "viewer").id
    for user, role in ((holder, "editor"), (peer, "editor"), (viewer, "viewer")):
        workspaces_repo.add_workspace_member(ws.id, user, role, actor_user_id=owner)
    session = sessions_repo.create_session(ws.id, "Room", "team_room", "always", holder)
    token = "private-turn-token"
    acquire = partial(sessions_repo.acquire_turn_lock, session.id, token, workspace_id=ws.id)
    release = partial(sessions_repo.release_turn_lock, session.id, workspace_id=ws.id)
    with pytest.raises(PermissionError):
        acquire(actor_user_id=viewer)
    assert acquire(actor_user_id=holder)
    listed = sessions_repo.list_sessions(ws.id, actor_user_id=viewer)
    fetched = sessions_repo.get_session(session.id, workspace_id=ws.id, actor_user_id=viewer)
    assert listed == [fetched]
    assert fetched.has_active_turn_lock and token not in vars(fetched).values()
    with pytest.raises(PermissionError):
        release(token, actor_user_id=viewer)
    assert not release(token, actor_user_id=peer)
    assert not release("different-token", actor_user_id=owner)
    with pytest.raises(PermissionError):
        sessions_repo.add_message(session.id, ws.id, "user", peer, "{}", lock_id=token)
    assert release(token, actor_user_id=holder)
    assert acquire(actor_user_id=holder)
    users_repo.disable_user(holder, actor_user_id=owner)
    with pytest.raises(PermissionError):
        release(token, actor_user_id=holder)
    assert release(token, actor_user_id=owner)
    assert not sessions_repo.get_session(session.id, workspace_id=ws.id, actor_user_id=viewer).has_active_turn_lock


def test_v2_lock_migration_preserves_live_locks(private_workspace, users_repo, workspaces_repo, sessions_repo, temp_db):
    ws, owner = private_workspace
    writer = users_repo.create_user("writer", "Writer", "member").id
    workspaces_repo.add_workspace_member(ws.id, writer, "editor", actor_user_id=owner)
    session = sessions_repo.create_session(ws.id, "Old session", "solo", "always", writer)
    db = temp_db.execute("PRAGMA database_list").fetchone()["file"]
    with temp_db:
        temp_db.execute("ALTER TABLE sessions DROP COLUMN active_turn_lock_owner_id")
        temp_db.execute("UPDATE sessions SET active_turn_lock_id='legacy' WHERE id=?", (session.id,))
        temp_db.execute("PRAGMA user_version=2")
    with closing(initialize_database(db)) as conn:
        repo = SessionRepository(conn)
        assert not repo.release_turn_lock(session.id, "legacy", workspace_id=ws.id, actor_user_id=writer)
        assert repo.release_turn_lock(session.id, "legacy", workspace_id=ws.id, actor_user_id=owner)
        assert repo.acquire_turn_lock(session.id, "new", workspace_id=ws.id, actor_user_id=writer)
    with closing(initialize_database(db)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
        assert SessionRepository(conn).release_turn_lock(session.id, "new", workspace_id=ws.id, actor_user_id=writer)


def test_user_administration_requires_active_global_owner(users_repo):
    owner = users_repo.create_user("owner", "Owner", "owner").id
    former = users_repo.create_user("former", "Former", "owner").id
    member = users_repo.create_user("member", "Member", "member").id
    users_repo.disable_user(former, actor_user_id=owner)
    assert not users_repo.has_global_role(owner, "unknown")
    for actor in (member, former, "missing"):
        with pytest.raises(PermissionError):
            users_repo.update_user_role(member, "owner", actor_user_id=actor)
        with pytest.raises(PermissionError):
            users_repo.disable_user(owner, actor_user_id=actor)
    assert users_repo.get_user(member).role == "member"
    assert users_repo.update_user_role(member, "viewer", actor_user_id=owner).role == "viewer"
    assert users_repo.disable_user(member, actor_user_id=owner).disabled_at is not None


@pytest.mark.parametrize("error_number", [errno.EACCES, errno.EIO])
def test_lstat_error_aborts_export_and_leaves_wipe_retryable(
    private_workspace, workspaces_repo, sessions_repo, temp_db, tmp_path, monkeypatch, error_number
):
    ws, owner = private_workspace
    root = Path(ws.root_path)
    archive = tmp_path / "export.tgz"
    session = sessions_repo.create_session(ws.id, "Keep until cleanup", "solo", "always", owner)
    lstat = os.lstat

    def denied(path, **kwargs):
        if path in (root, root / "files"):
            raise OSError(error_number, "fixture lstat failure")
        return lstat(path, **kwargs)

    with monkeypatch.context() as patcher:
        patcher.setattr(os, "lstat", denied)
        with pytest.raises(OSError) as export_error:
            workspaces_repo.export_workspace(ws.id, archive, b"key", actor_user_id=owner)
        with pytest.raises(OSError) as wipe_error:
            workspaces_repo.wipe_workspace(ws.id, actor_user_id=owner)
        assert export_error.value.errno == wipe_error.value.errno == error_number
    assert not archive.exists()
    assert root.is_dir()
    assert temp_db.execute("SELECT status FROM workspaces WHERE id=?", (ws.id,)).fetchone()[0] == "wiping"
    assert temp_db.execute("SELECT id FROM sessions WHERE id=?", (session.id,)).fetchone()
    assert not temp_db.execute("SELECT id FROM audit_events WHERE workspace_id=? AND action='wipe'", (ws.id,)).fetchone()
    workspaces_repo.wipe_workspace(ws.id, actor_user_id=owner)
    assert not root.exists()


def test_file_io_and_export_reject_hardlinks(private_workspace, workspaces_repo, tmp_path):
    ws, owner = private_workspace
    outside = Path(ws.root_path).parent / "original"
    outside.write_bytes(b"fixture contents")
    files = Path(ws.root_path) / "files"
    (files / "linked").hardlink_to(outside)
    (files / "regular").write_bytes(b"regular")
    with pytest.raises(PermissionError):
        workspaces_repo.read_workspace_file(ws, "linked", actor_user_id=owner)
    with pytest.raises(PermissionError):
        workspaces_repo.write_workspace_file(ws, "linked", b"replacement", actor_user_id=owner)
    with pytest.raises(PermissionError):
        workspaces_repo.open_workspace_file_fd(ws, "linked", flags=os.O_WRONLY | os.O_TRUNC, actor_user_id=owner)
    assert outside.read_bytes() == b"fixture contents"
    archive = tmp_path / "single-links.tgz"
    workspaces_repo.export_workspace(ws.id, archive, b"key", actor_user_id=owner)
    assert workspaces_repo.verify_workspace_export(archive, b"key")
    with tarfile.open(archive) as tar:
        assert [name for name in tar.getnames() if name.startswith("files/")] == ["files/regular"]
