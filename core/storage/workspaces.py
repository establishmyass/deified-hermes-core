"""Workspace CRUD, RBAC membership, descriptor-anchored file isolation, signed export, and retryable atomic wipe."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import shutil
import sqlite3
import stat
import tarfile
import time
import uuid
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any, Callable, Optional

import re

from core.platform_compat import SUPPORTS_DIR_FD, validate_rel_segments

from .models import (
    Role,
    WorkspaceKind,
    WorkspaceMemberRecord,
    WorkspaceMemoryEntry,
    WorkspaceRecord,
    WorkspaceRole,
)
from .schema import immediate_transaction

_KIND_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


def _active_user_role(conn: sqlite3.Connection, user_id: str) -> Role | None:
    if not isinstance(user_id, str) or not user_id.strip():
        return None
    row = conn.execute(
        "SELECT role FROM users WHERE id = ? AND disabled_at IS NULL", (user_id,)
    ).fetchone()
    return row["role"] if row else None


def authorize_workspace_action(
    conn: sqlite3.Connection, user_id: str, workspace_id: str, action: str, *, allow_wiping_status: bool = False
) -> bool:
    if not isinstance(user_id, str) or not user_id.strip():
        return False
    row = conn.execute(
        """SELECT u.role, w.status, w.kind, w.owner_user_id, m.workspace_role
           FROM workspaces w JOIN users u ON u.id = ? AND u.disabled_at IS NULL
           LEFT JOIN workspace_members m ON m.workspace_id = w.id AND m.user_id = u.id
           WHERE w.id = ?""",
        (user_id, workspace_id),
    ).fetchone()
    if row is None:
        return False
    if row["status"] != "active" and not (
        allow_wiping_status and action == "wipe_workspace" and row["status"] == "wiping"
    ):
        return False
    if row["role"] == "owner":
        return True
    if action in ("export_workspace", "wipe_workspace"):
        return row["role"] == "member" and row["kind"] == "personal" and row["owner_user_id"] == user_id
    membership = row["workspace_role"]
    if membership is None:
        return False
    if action in ("read_session", "read_files", "search_memory", "list_members"):
        return True
    if row["role"] != "member":
        return False
    if action in ("write_message", "edit_memory", "upload_file"):
        return membership in ("admin", "editor")
    return action in ("manage_workspace", "manage_members") and membership == "admin"


def require_workspace_action(conn: sqlite3.Connection, user_id: str, workspace_id: str, action: str) -> None:
    if not authorize_workspace_action(conn, user_id, workspace_id, action):
        raise PermissionError(f"Unauthorized workspace action: {action}")


def require_active_workspace(conn: sqlite3.Connection, workspace_id: str) -> None:
    if not conn.execute("SELECT 1 FROM workspaces WHERE id=? AND status='active'", (workspace_id,)).fetchone():
        raise PermissionError("An active workspace is required")


@contextmanager
def workspace_read(
    conn: sqlite3.Connection, workspace_id: str, actor_user_id: str | None, *, trusted_system: bool
) -> Iterator[None]:
    """Keep authorization and the tenant read in one snapshot, including inside an existing transaction."""
    conn.execute("SAVEPOINT workspace_read")
    try:
        if actor_user_id is None and trusted_system is True:
            require_active_workspace(conn, workspace_id)
        elif actor_user_id is None:
            raise PermissionError("An authenticated workspace reader is required")
        else:
            require_workspace_action(conn, actor_user_id, workspace_id, "read_session")
        yield
    finally:
        conn.execute("RELEASE workspace_read")


def _is_safe_archive_member_name(name: str) -> bool:
    if not name or "\x00" in name or "\\" in name or name.startswith("/"):
        return False
    parts = name.split("/")
    return all(part not in ("", ".", "..") for part in parts)


class WorkspaceRepository:
    """Manage workspaces with DB-authoritative RBAC, FD-anchored file safety, signed export, and retryable wipe."""

    def __init__(self, conn: sqlite3.Connection, data_root: Path | str):
        self.conn = conn
        self.data_root = Path(data_root)

    def _require_active_workspace(self, workspace_id: str) -> WorkspaceRecord:
        ws = self._get_workspace(workspace_id)
        if ws is None:
            raise FileNotFoundError(f"Workspace not found: {workspace_id}")
        if ws.status != "active":
            raise PermissionError(f"Workspace {workspace_id} is not active (status={ws.status})")
        return ws

    def create_workspace(
        self,
        slug: str,
        name: str,
        kind: WorkspaceKind = "personal",
        owner_user_id: str = "",
        default_model_group: str = "main",
        metadata: dict[str, Any] | None = None,
    ) -> WorkspaceRecord:
        """Create a workspace for its authenticated creator, owner_user_id."""
        clean_kind = (kind or "").strip().lower()
        if not _KIND_RE.fullmatch(clean_kind):
            raise ValueError(f"Invalid workspace kind/profile identifier: {kind!r}")
        metadata_json = json.dumps(metadata or {}, separators=(",", ":"))
        workspace_id = str(uuid.uuid4())
        created_at = time.time()
        workspace_dir = self.data_root / "workspaces" / workspace_id
        root_path = str(workspace_dir)
        browser_profile_path = str(workspace_dir / "browser")
        memory_namespace = f"ws_{workspace_id}"

        with ExitStack() as cleanup:
            with immediate_transaction(self.conn):
                role = _active_user_role(self.conn, owner_user_id)
                if role != "owner" and not (role == "member" and clean_kind == "personal"):
                    raise PermissionError("User cannot create this kind of workspace")
                cursor = self.conn.cursor()
                cursor.execute(
                    """
                    INSERT INTO workspaces (
                        id, slug, name, kind, owner_user_id, root_path,
                        browser_profile_path, memory_namespace, default_model_group, metadata_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        workspace_id,
                        slug,
                        name,
                        clean_kind,
                        owner_user_id,
                        root_path,
                        browser_profile_path,
                        memory_namespace,
                        default_model_group,
                        metadata_json,
                        created_at,
                    ),
                )
                cursor.execute(
                    """
                    INSERT INTO workspace_members (workspace_id, user_id, workspace_role, added_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (workspace_id, owner_user_id, "admin", created_at),
                )
                workspace_dir.mkdir(parents=True, mode=0o700)
                cleanup.callback(shutil.rmtree, workspace_dir)
                (workspace_dir / "files").mkdir(mode=0o700)
                (workspace_dir / "browser").mkdir(mode=0o700)
            cleanup.pop_all()

        return WorkspaceRecord(
            id=workspace_id,
            slug=slug,
            name=name,
            kind=clean_kind,
            owner_user_id=owner_user_id,
            root_path=root_path,
            browser_profile_path=browser_profile_path,
            memory_namespace=memory_namespace,
            default_model_group=default_model_group,
            created_at=created_at,
            metadata_json=metadata_json,
        )

    def update_workspace(
        self,
        workspace_id: str,
        *,
        actor_user_id: str,
        name: str | None = None,
        default_model_group: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> WorkspaceRecord:
        with immediate_transaction(self.conn):
            require_workspace_action(self.conn, actor_user_id, workspace_id, "manage_workspace")
            cur = self._require_active_workspace(workspace_id)
            new_name = name if name is not None else cur.name
            new_group = default_model_group if default_model_group is not None else cur.default_model_group
            if metadata is not None:
                existing_meta = json.loads(cur.metadata_json or "{}")
                merged = {**existing_meta, **metadata}
                new_meta_json = json.dumps(merged, separators=(",", ":"))
            else:
                new_meta_json = cur.metadata_json
            self.conn.execute(
                "UPDATE workspaces SET name = ?, default_model_group = ?, metadata_json = ? WHERE id = ?",
                (new_name, new_group, new_meta_json, workspace_id),
            )
            updated = self._get_workspace(workspace_id)
            assert updated is not None
            return updated

    def get_workspace(
        self, workspace_id: str, *, actor_user_id: str | None = None, trusted_system: bool = False
    ) -> Optional[WorkspaceRecord]:
        with workspace_read(self.conn, workspace_id, actor_user_id, trusted_system=trusted_system):
            return self._get_workspace(workspace_id)

    def _get_workspace(self, workspace_id: str) -> Optional[WorkspaceRecord]:
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM workspaces WHERE id = ?", (workspace_id,))
        row = cursor.fetchone()
        if row is None:
            return None
        return WorkspaceRecord(
            id=row["id"],
            slug=row["slug"],
            name=row["name"],
            kind=row["kind"],  # type: ignore
            owner_user_id=row["owner_user_id"],
            root_path=row["root_path"],
            browser_profile_path=row["browser_profile_path"],
            memory_namespace=row["memory_namespace"],
            default_model_group=row["default_model_group"],
            status=row["status"],  # type: ignore
            created_at=row["created_at"],
            metadata_json=row["metadata_json"] if "metadata_json" in row.keys() else "{}",
        )

    def list_user_workspaces(self, user_id: str) -> list[WorkspaceRecord]:
        role = _active_user_role(self.conn, user_id)
        if role is None:
            return []

        cursor = self.conn.cursor()
        cursor.execute(
            """
            SELECT DISTINCT w.* FROM workspaces w
            INNER JOIN workspace_members wm ON w.id = wm.workspace_id
            WHERE wm.user_id = ? AND w.status = 'active'
            ORDER BY w.created_at DESC
            """,
            (user_id,),
        )
        rows = cursor.fetchall()
        return [
            WorkspaceRecord(
                id=row["id"],
                slug=row["slug"],
                name=row["name"],
                kind=row["kind"],  # type: ignore
                owner_user_id=row["owner_user_id"],
                root_path=row["root_path"],
                browser_profile_path=row["browser_profile_path"],
                memory_namespace=row["memory_namespace"],
                default_model_group=row["default_model_group"],
                status=row["status"],  # type: ignore
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def add_workspace_member(
        self,
        workspace_id: str,
        user_id: str,
        workspace_role: WorkspaceRole,
        *,
        actor_user_id: str,
    ) -> WorkspaceMemberRecord:
        with immediate_transaction(self.conn):
            require_workspace_action(self.conn, actor_user_id, workspace_id, "manage_members")
            if _active_user_role(self.conn, user_id) is None:
                raise PermissionError(f"User missing or disabled: {user_id}")

            added_at = time.time()
            cursor = self.conn.cursor()
            cursor.execute(
                """
                INSERT INTO workspace_members (workspace_id, user_id, workspace_role, added_at)
                VALUES (?, ?, ?, ?)
                """,
                (workspace_id, user_id, workspace_role, added_at),
            )
        return WorkspaceMemberRecord(
            workspace_id=workspace_id,
            user_id=user_id,
            workspace_role=workspace_role,
            added_at=added_at,
        )

    def get_workspace_role(
        self,
        workspace_id: str,
        user_id: str,
    ) -> Optional[WorkspaceRole]:
        cursor = self.conn.cursor()
        cursor.execute(
            """
            SELECT workspace_role FROM workspace_members
            WHERE workspace_id = ? AND user_id = ?
            """,
            (workspace_id, user_id),
        )
        row = cursor.fetchone()
        return row["workspace_role"] if row is not None else None  # type: ignore

    def can_export_or_wipe_workspace(
        self,
        user_id: str,
        workspace_id: str,
        global_role: Optional[Role] = None,  # Deprecated/ignored: DB role is authoritative
        *,
        allow_wiping_status: bool = False,
    ) -> bool:
        return authorize_workspace_action(
            self.conn, user_id, workspace_id, "wipe_workspace", allow_wiping_status=allow_wiping_status
        )

    def authorize_workspace_action(
        self,
        user_id: str,
        global_role: Optional[Role] = None,  # Deprecated/ignored: DB role is authoritative
        workspace_id: str = "",
        action: str = "",
    ) -> bool:
        return authorize_workspace_action(self.conn, user_id, workspace_id, action)

    def _open_trusted_files_dir_fd(self, workspace: WorkspaceRecord) -> int:
        """Open workspace/files anchored via O_NOFOLLOW directory descriptors."""
        root_fd = os.open(workspace.root_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            files_fd = os.open("files", os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=root_fd)
            return files_fd
        finally:
            os.close(root_fd)

    def open_workspace_file_fd(
        self,
        workspace: WorkspaceRecord,
        rel_path: str,
        *,
        actor_user_id: str,
        flags: int = os.O_RDONLY,
    ) -> int:
        """Open a regular file strictly inside workspace/files using O_NOFOLLOW segment walking."""
        write_flags = os.O_ACCMODE | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        action = "upload_file" if flags & write_flags else "read_files"
        require_workspace_action(self.conn, actor_user_id, workspace.id, action)
        fresh = self._require_active_workspace(workspace.id)
        if not rel_path or "\x00" in rel_path or rel_path.startswith("/"):
            raise PermissionError("Invalid relative workspace path")
        parts = [p for p in Path(rel_path).parts]
        if not parts or any(p in ("", ".", "..", "/") for p in parts):
            raise PermissionError(f"Path traversal rejected: {rel_path}")

        if not SUPPORTS_DIR_FD:
            files_root = Path(fresh.root_path) / "files"
            if Path(fresh.root_path).is_symlink() or files_root.is_symlink():
                raise PermissionError("Symlinked workspace directory rejected")
            cur = files_root.resolve(strict=True)
            for part in parts[:-1]:
                cur = cur / part
                if cur.is_symlink() or not cur.is_dir():
                    raise PermissionError("Workspace path refused")
            target = cur / parts[-1]
            if target.is_symlink() or (target.exists() and not target.is_file()):
                raise PermissionError(f"Non-regular file rejected: {rel_path}")
            return os.open(target, flags, 0o600)

        cur_fd = self._open_trusted_files_dir_fd(fresh)
        try:
            for part in parts[:-1]:
                next_fd = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = next_fd
            # O_TRUNC would modify the inode before fstat can validate it.
            open_flags = (flags & ~os.O_TRUNC) | os.O_NOFOLLOW | os.O_NONBLOCK
            file_fd = os.open(parts[-1], open_flags, 0o600, dir_fd=cur_fd)
            try:
                st = os.fstat(file_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PermissionError(f"Non-regular file rejected: {rel_path}")
                if st.st_nlink > 1:
                    raise PermissionError(f"Hard-linked file rejected: {rel_path}")
                if flags & os.O_TRUNC:
                    os.ftruncate(file_fd, 0)
                return file_fd
            except Exception:
                os.close(file_fd)
                raise
        finally:
            os.close(cur_fd)

    def read_workspace_file(self, workspace: WorkspaceRecord, rel_path: str, *, actor_user_id: str) -> bytes:
        fd = self.open_workspace_file_fd(workspace, rel_path, actor_user_id=actor_user_id)
        with os.fdopen(fd, "rb") as file:
            return file.read()

    def write_workspace_file(
        self, workspace: WorkspaceRecord, rel_path: str, data: bytes, *, actor_user_id: str
    ) -> None:
        fd = self.open_workspace_file_fd(
            workspace, rel_path, flags=os.O_WRONLY | os.O_CREAT | os.O_TRUNC, actor_user_id=actor_user_id
        )
        with os.fdopen(fd, "wb") as file:
            file.write(data)

    def resolve_workspace_path(
        self,
        workspace: WorkspaceRecord,
        rel_path: str,
    ) -> Path:
        """Validation only. Use read_workspace_file or write_workspace_file for descriptor-anchored I/O."""
        if "\x00" in rel_path:
            raise ValueError("Path contains NUL byte")
        fresh = self._require_active_workspace(workspace.id)
        if rel_path.startswith("/"):
            raise PermissionError(f"Absolute path rejected: {rel_path}")

        # Verify workspace root and files/ are real non-symlink directories via O_NOFOLLOW
        try:
            files_fd = self._open_trusted_files_dir_fd(fresh)
            os.close(files_fd)
        except OSError as exc:
            raise PermissionError(f"Untrusted symlink or missing workspace files root: {exc}") from exc

        workspace_files = Path(fresh.root_path) / "files"
        raw_parts = Path(rel_path).parts
        if any(p == ".." for p in raw_parts):
            raise PermissionError(f"Path traversal rejected: {rel_path}")

        # Walk existing prefix components with lstat to reject any intermediate symlink
        probe = workspace_files
        for part in raw_parts:
            if part in ("", "."):
                continue
            probe = probe / part
            try:
                st = os.lstat(probe)
            except FileNotFoundError:
                break
            if stat.S_ISLNK(st.st_mode):
                raise PermissionError(f"Symlink component rejected: {probe}")

        files_resolved = workspace_files.resolve()
        full_path = (workspace_files / rel_path).resolve()
        try:
            full_path.relative_to(files_resolved)
        except ValueError as exc:
            raise PermissionError(f"Path escapes workspace: {rel_path}") from exc

        return full_path

    def export_workspace(
        self,
        workspace_id: str,
        dest_tar_gz: str | Path,
        signing_key: bytes,
        *,
        actor_user_id: str,
    ) -> None:
        """Export an active workspace into an integrity-checked, HMAC-signed .tar.gz archive."""
        if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) == 0:
            raise ValueError("Non-empty signing_key is required for workspace export")

        if not self.can_export_or_wipe_workspace(actor_user_id, workspace_id):
            raise PermissionError(f"User {actor_user_id} is not authorized to export workspace {workspace_id}")

        workspace = self._require_active_workspace(workspace_id)
        dest_tar_gz = Path(dest_tar_gz)
        dest_tar_gz.parent.mkdir(parents=True, exist_ok=True)

        # Anchor files/ via O_NOFOLLOW before archiving (fails closed if files/ is a symlink)
        files_fd: Optional[int] = None
        workspace_files = Path(workspace.root_path) / "files"
        try:
            os.lstat(workspace_files)
        except FileNotFoundError:
            pass
        else:
            try:
                files_fd = self._open_trusted_files_dir_fd(workspace)
            except OSError as exc:
                raise PermissionError(f"Workspace files/ root is untrusted: {exc}") from exc

        checksums: dict[str, str] = {}
        try:
            with tarfile.open(dest_tar_gz, "w:gz") as tar:
                manifest = {
                    "id": workspace.id,
                    "slug": workspace.slug,
                    "name": workspace.name,
                    "kind": workspace.kind,
                    "owner_user_id": workspace.owner_user_id,
                    "created_at": workspace.created_at,
                }
                self._add_json_and_hash(tar, "manifest.json", manifest, checksums)
                self._add_json_and_hash(
                    tar,
                    "sessions.json",
                    self._export_sessions_with_transcripts(workspace_id),
                    checksums,
                )
                self._add_json_and_hash(tar, "memory.json", self._export_memory(workspace_id), checksums)
                self._add_json_and_hash(tar, "usage.json", self._export_usage(workspace_id), checksums)

                if files_fd is not None:
                    self._archive_dir_fd(tar, files_fd, "files", checksums)

                # Write checksums.json and HMAC-SHA256 signature.json over sorted checksums
                self._add_json_to_tar(tar, "checksums.json", checksums)
                canonical_checksums = json.dumps(checksums, sort_keys=True, separators=(",", ":")).encode("utf-8")
                sig_hex = hmac.new(bytes(signing_key), canonical_checksums, hashlib.sha256).hexdigest()
                signature_data = {
                    "algorithm": "HMAC-SHA256",
                    "signature": sig_hex,
                    "checksums_key": "checksums.json",
                }
                self._add_json_to_tar(tar, "signature.json", signature_data)
        finally:
            if files_fd is not None:
                os.close(files_fd)

    def _archive_dir_fd(
        self,
        tar: tarfile.TarFile,
        dir_fd: int,
        prefix: str,
        checksums: dict[str, str],
    ) -> None:
        """Traverse directory anchored to dir_fd using O_NOFOLLOW; archive verified regular files only."""
        for name in sorted(os.listdir(dir_fd)):
            arcname = f"{prefix}/{name}"
            if not _is_safe_archive_member_name(arcname):
                continue
            try:
                lst = os.lstat(name, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(lst.st_mode):
                continue

            if stat.S_ISDIR(lst.st_mode):
                try:
                    sub_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=dir_fd)
                except FileNotFoundError:
                    continue
                try:
                    self._archive_dir_fd(tar, sub_fd, arcname, checksums)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(lst.st_mode):
                try:
                    file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
                except FileNotFoundError:
                    continue
                try:
                    fst = os.fstat(file_fd)
                    if not stat.S_ISREG(fst.st_mode) or fst.st_nlink > 1:
                        continue
                    with os.fdopen(file_fd, "rb", closefd=False) as fobj:
                        file_data = fobj.read()
                finally:
                    os.close(file_fd)
                tarinfo = tarfile.TarInfo(name=arcname)
                tarinfo.size = len(file_data)
                tarinfo.mode = stat.S_IMODE(fst.st_mode)
                tar.addfile(tarinfo, io.BytesIO(file_data))
                checksums[arcname] = hashlib.sha256(file_data).hexdigest()

    def _add_json_and_hash(
        self,
        tar: tarfile.TarFile,
        arcname: str,
        obj: Any,
        checksums: dict[str, str],
    ) -> None:
        data = json.dumps(obj, indent=2, sort_keys=True).encode("utf-8")
        info = tarfile.TarInfo(name=arcname)
        info.size = len(data)
        info.mode = 0o600
        tar.addfile(info, io.BytesIO(data))
        checksums[arcname] = hashlib.sha256(data).hexdigest()

    def _add_json_to_tar(self, tar: tarfile.TarFile, arcname: str, obj: Any) -> None:
        data = json.dumps(obj, indent=2, sort_keys=True).encode("utf-8")
        info = tarfile.TarInfo(name=arcname)
        info.size = len(data)
        info.mode = 0o600
        tar.addfile(info, io.BytesIO(data))

    def _export_sessions_with_transcripts(self, workspace_id: str) -> list[dict[str, Any]]:
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM sessions WHERE workspace_id = ? ORDER BY created_at ASC", (workspace_id,))
        session_rows = cursor.fetchall()
        sessions = []
        for sess_row in session_rows:
            cursor.execute(
                "SELECT * FROM messages WHERE session_id = ? AND workspace_id = ? ORDER BY seq ASC",
                (sess_row["id"], workspace_id),
            )
            message_rows = cursor.fetchall()
            sessions.append(
                {
                    "id": sess_row["id"],
                    "title": sess_row["title"],
                    "mode": sess_row["mode"],
                    "trigger_mode": sess_row["trigger_mode"],
                    "created_by_user_id": sess_row["created_by_user_id"],
                    "created_at": sess_row["created_at"],
                    "updated_at": sess_row["updated_at"],
                    "messages": [
                        {
                            "id": m["id"],
                            "seq": m["seq"],
                            "role": m["role"],
                            "actor_user_id": m["actor_user_id"],
                            "content_json": m["content_json"],
                            "content_text": m["content_text"],
                            "tool_calls_json": m["tool_calls_json"],
                            "created_at": m["created_at"],
                        }
                        for m in message_rows
                    ],
                }
            )
        return sessions

    def _export_memory(self, workspace_id: str) -> dict[str, str]:
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT key, content FROM workspace_memory WHERE workspace_id = ? ORDER BY key ASC",
            (workspace_id,),
        )
        return {row["key"]: row["content"] for row in cursor.fetchall()}

    def _export_usage(self, workspace_id: str) -> list[dict[str, Any]]:
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM usage_ledger WHERE workspace_id = ? ORDER BY created_at ASC",
            (workspace_id,),
        )
        return [
            {
                "id": row["id"],
                "session_id": row["session_id"],
                "actor_user_id": row["actor_user_id"],
                "provider_id": row["provider_id"],
                "model": row["model"],
                "input_tokens": row["input_tokens"],
                "output_tokens": row["output_tokens"],
                "estimated_cost_usd": row["estimated_cost_usd"],
                "created_at": row["created_at"],
            }
            for row in cursor.fetchall()
        ]

    def verify_workspace_export(
        self,
        tar_path: str | Path,
        signing_key: bytes,
    ) -> bool:
        """Verify complete archive inventory, safe regular-file members, SHA-256 digests, and HMAC signature."""
        if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) == 0:
            return False

        tar_path = Path(tar_path)
        with tarfile.open(tar_path, "r:gz") as tar:
            members = tar.getmembers()
            seen_names: set[str] = set()
            member_map: dict[str, tarfile.TarInfo] = {}

            for member in members:
                if not member.isreg():
                    return False
                if not _is_safe_archive_member_name(member.name):
                    return False
                if member.name in seen_names:
                    return False
                seen_names.add(member.name)
                member_map[member.name] = member

            if "checksums.json" not in member_map or "signature.json" not in member_map:
                return False

            try:
                cs_f = tar.extractfile(member_map["checksums.json"])
                sig_f = tar.extractfile(member_map["signature.json"])
                if cs_f is None or sig_f is None:
                    return False
                checksums = json.load(cs_f)
                sig_data = json.load(sig_f)
            except (json.JSONDecodeError, OSError):
                return False

            if not isinstance(checksums, dict) or not isinstance(sig_data, dict):
                return False

            # Every archive member MUST be accounted for — zero unauthenticated extra files
            expected_names = set(checksums.keys()) | {"checksums.json", "signature.json"}
            if seen_names != expected_names:
                return False
            for required_meta in ("manifest.json", "sessions.json", "memory.json", "usage.json"):
                if required_meta not in checksums:
                    return False

            # Verify signature first using constant-time compare
            expected_sig = sig_data.get("signature")
            if not isinstance(expected_sig, str) or sig_data.get("algorithm") != "HMAC-SHA256":
                return False
            canonical_checksums = json.dumps(checksums, sort_keys=True, separators=(",", ":")).encode("utf-8")
            actual_sig = hmac.new(bytes(signing_key), canonical_checksums, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(actual_sig, expected_sig):
                return False

            # Verify every listed file's SHA-256
            for name, expected_hash in checksums.items():
                if not isinstance(expected_hash, str):
                    return False
                fobj = tar.extractfile(member_map[name])
                if fobj is None:
                    return False
                actual_hash = hashlib.sha256(fobj.read()).hexdigest()
                if not hmac.compare_digest(actual_hash, expected_hash):
                    return False

        return True

    def wipe_workspace(
        self,
        workspace_id: str,
        actor_user_id: str,
        cleanup_hook: Optional[Callable[[str], None]] = None,
    ) -> None:
        """Seal the workspace, purge files and database pages, then record completion."""
        with immediate_transaction(self.conn):
            if not self.can_export_or_wipe_workspace(actor_user_id, workspace_id, allow_wiping_status=True):
                raise PermissionError("Unauthorized workspace wipe")
            workspace = self._get_workspace(workspace_id)
            self.conn.execute("UPDATE workspaces SET status = 'wiping' WHERE id = ?", (workspace_id,))

        # Cleanup errors leave the workspace sealed for retry.
        if cleanup_hook is not None:
            cleanup_hook(workspace_id)

        workspace_dir = Path(workspace.root_path)
        try:
            root_stat = os.lstat(workspace_dir)
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISLNK(root_stat.st_mode):
                os.unlink(workspace_dir)
            else:
                shutil.rmtree(workspace_dir)

        with immediate_transaction(self.conn):
            for table in ("messages", "workspace_memory", "sessions", "usage_ledger", "workspace_members"):
                self.conn.execute(f"DELETE FROM {table} WHERE workspace_id = ?", (workspace_id,))

        with self.conn:
            self.conn.execute("INSERT INTO messages_fts(messages_fts) VALUES('optimize')")
            self.conn.execute("PRAGMA incremental_vacuum").fetchall()
        busy, _, _ = self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if busy:
            raise sqlite3.OperationalError("WAL checkpoint is busy. Retry the workspace wipe.")

        # Publish completion only after old pages have been erased, including on a retry.
        with immediate_transaction(self.conn):
            cursor = self.conn.execute(
                "UPDATE workspaces SET status = 'wiped' WHERE id = ? AND status = 'wiping'", (workspace_id,)
            )
            if cursor.rowcount == 0:
                return
            audit_id = str(uuid.uuid4())
            now = time.time()
            cursor.execute(
                """
                INSERT INTO audit_events (
                    id, actor_user_id, workspace_id, category, action,
                    target, decision, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    actor_user_id,
                    workspace_id,
                    "workspace",
                    "wipe",
                    workspace_id,
                    "allow",
                    json.dumps({"workspace_id": workspace_id}),
                    now,
                ),
            )

    def set_memory(
        self,
        workspace_id: str,
        key: str,
        content: str,
        actor_user_id: str,
    ) -> WorkspaceMemoryEntry:
        with immediate_transaction(self.conn):
            require_workspace_action(self.conn, actor_user_id, workspace_id, "edit_memory")
            entry_id = str(uuid.uuid4())
            now = time.time()
            cursor = self.conn.cursor()
            cursor.execute(
                """
                INSERT INTO workspace_memory (
                    id, workspace_id, key, content, updated_by_user_id, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(workspace_id, key) DO UPDATE SET
                    content = excluded.content,
                    updated_by_user_id = excluded.updated_by_user_id,
                    updated_at = excluded.updated_at
                """,
                (entry_id, workspace_id, key, content, actor_user_id, now),
            )
        return WorkspaceMemoryEntry(
            id=entry_id,
            workspace_id=workspace_id,
            key=key,
            content=content,
            updated_by_user_id=actor_user_id,
            updated_at=now,
        )

    def get_memory(self, workspace_id: str, key: str, *, actor_user_id: str) -> Optional[WorkspaceMemoryEntry]:
        require_workspace_action(self.conn, actor_user_id, workspace_id, "search_memory")
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM workspace_memory WHERE workspace_id = ? AND key = ?",
            (workspace_id, key),
        )
        row = cursor.fetchone()
        if row is None:
            return None
        return WorkspaceMemoryEntry(
            id=row["id"],
            workspace_id=row["workspace_id"],
            key=row["key"],
            content=row["content"],
            updated_by_user_id=row["updated_by_user_id"],
            updated_at=row["updated_at"],
        )

    def list_memory(self, workspace_id: str, *, actor_user_id: str) -> dict[str, str]:
        require_workspace_action(self.conn, actor_user_id, workspace_id, "search_memory")
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT key, content FROM workspace_memory WHERE workspace_id = ? ORDER BY updated_at DESC",
            (workspace_id,),
        )
        return {row["key"]: row["content"] for row in cursor.fetchall()}

    def delete_memory(self, workspace_id: str, key: str, *, actor_user_id: str) -> bool:
        with immediate_transaction(self.conn):
            require_workspace_action(self.conn, actor_user_id, workspace_id, "edit_memory")
            cursor = self.conn.cursor()
            cursor.execute(
                "DELETE FROM workspace_memory WHERE workspace_id = ? AND key = ?",
                (workspace_id, key),
            )
        return cursor.rowcount > 0
