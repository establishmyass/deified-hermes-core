"""Gated Creator Mode manager: path-jailed .staging/, TOCTOU digest freeze, durable state, and promotion gate."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import stat
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.kernel.loader import PluginLoader, read_plugin_metadata
from core.kernel.manifest import PluginManifest, parse_manifest
from core.kernel.sandbox_runner import SandboxReport, run_staged_sandbox
from core.kernel.types import PermissionSet
from core.platform_compat import resolve_sandbox_mode

_log = logging.getLogger(__name__)

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_REV_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_MAX_STAGED_FILE_BYTES = 512 * 1024
_MAX_STAGED_FILES = 64


def _validate_rel_path(rel_path: str) -> list[str]:
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path or "\\" in rel_path or rel_path.startswith("/"):
        raise PermissionError(f"Invalid staged relative path: {rel_path!r}")
    parts = [p for p in Path(rel_path).parts]
    if not parts or any(p in ("", ".", "..", "/") for p in parts):
        raise PermissionError(f"Path traversal rejected: {rel_path!r}")
    return parts


def _atomic_write_json(path: Path, payload: Any) -> None:
    raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
        os.replace(tmp, path)
    except BaseException:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise


def _permissions_to_dict(perms: PermissionSet) -> dict[str, Any]:
    return {
        "secrets": list(perms.secrets),
        "network_egress": list(perms.network_egress),
        "workspace_fs": perms.workspace_fs,
        "external_control": perms.external_control,
        "ui_widget": perms.ui_widget,
        "routes": list(perms.routes),
    }


def _permissions_from_dict(data: dict[str, Any]) -> PermissionSet:
    return PermissionSet(
        secrets=tuple(str(x) for x in data.get("secrets", ())),
        network_egress=tuple(str(x) for x in data.get("network_egress", ("none",))),
        workspace_fs=str(data.get("workspace_fs", "none")),  # type: ignore[arg-type]
        external_control=str(data.get("external_control", "none")),  # type: ignore[arg-type]
        ui_widget=str(data.get("ui_widget", "none")),  # type: ignore[arg-type]
        routes=tuple(str(x) for x in data.get("routes", ())),
    )


def compute_tree_digest(directory: Path) -> str:
    """Compute a deterministic SHA-256 content digest across every regular file in a directory (O_NOFOLLOW)."""
    root_st = os.lstat(directory)
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise PermissionError("Target is not a real directory")

    entries: list[tuple[str, str]] = []

    def _walk(dir_fd: int, prefix: str, depth: int) -> None:
        if depth > 12:
            raise PermissionError("Staged directory exceeds max nesting depth")
        for name in sorted(os.listdir(dir_fd)):
            if name == "__pycache__":
                continue
            st = os.lstat(name, dir_fd=dir_fd)
            if stat.S_ISLNK(st.st_mode):
                raise PermissionError(f"Symlink rejected in staged plugin: {prefix}{name}")
            rel = f"{prefix}{name}"
            if stat.S_ISDIR(st.st_mode):
                sub_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=dir_fd)
                try:
                    _walk(sub_fd, rel + "/", depth + 1)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st.st_mode):
                if st.st_nlink > 1:
                    raise PermissionError(f"Hard-linked file rejected in staged plugin: {rel}")
                file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
                with os.fdopen(file_fd, "rb") as handle:
                    h = hashlib.sha256(handle.read()).hexdigest()
                entries.append((rel, h))
            else:
                raise PermissionError(f"Special file rejected in staged plugin: {rel}")

    root_fd = os.open(directory, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        _walk(root_fd, "", 0)
    finally:
        os.close(root_fd)

    payload = json.dumps(entries, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def check_auto_approve_eligibility(manifest: PluginManifest) -> tuple[bool, tuple[str, ...]]:
    """Return (eligible, escalation_reasons). Only strictly zero-privilege isolated plugins qualify."""
    reasons: list[str] = []
    if manifest.tier != "isolated":
        reasons.append(f"tier={manifest.tier!r} (must be 'isolated')")
    perms = manifest.permissions
    if tuple(perms.secrets):
        reasons.append(f"requests secrets: {list(perms.secrets)}")
    egress = tuple(perms.network_egress)
    if egress not in ((), ("none",)):
        reasons.append(f"requests network_egress: {list(egress)}")
    if perms.external_control != "none":
        reasons.append(f"requests external_control: {perms.external_control!r}")
    if perms.workspace_fs not in ("none", "ro"):
        reasons.append(f"requests workspace_fs: {perms.workspace_fs!r}")
    if perms.ui_widget not in ("none", "declarative"):
        reasons.append(f"requests ui_widget: {perms.ui_widget!r}")
    if tuple(perms.routes):
        reasons.append(f"requests routes: {list(perms.routes)}")
    return (len(reasons) == 0, tuple(reasons))


@dataclass
class StagingRecord:
    """Lifecycle record for one agent-authored plugin revision inside .staging/."""

    plugin_id: str
    rev: str
    staged_dir: Path
    status: str = "staged"  # staged | tested | pending_approval | promoted | rejected
    tree_digest: str | None = None
    manifest: PluginManifest | None = None
    sandbox_report: SandboxReport | None = None
    auto_approve_eligible: bool = False
    escalation_reasons: tuple[str, ...] = ()
    created_at: float = 0.0
    updated_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        perms = _permissions_to_dict(self.manifest.permissions) if self.manifest is not None else None
        return {
            "plugin_id": self.plugin_id,
            "rev": self.rev,
            "status": self.status,
            "tree_digest": self.tree_digest,
            "tier": self.manifest.tier if self.manifest else None,
            "name": self.manifest.name if self.manifest else self.plugin_id,
            "version": self.manifest.version if self.manifest else None,
            "permissions": perms,
            "sandbox_report": self.sandbox_report.to_dict() if self.sandbox_report else None,
            "auto_approve_eligible": self.auto_approve_eligible,
            "escalation_reasons": list(self.escalation_reasons),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class CreatorManager:
    """Owns .staging/ containment, throwaway sandbox verification, durable registry, and promotion."""

    def __init__(self, data_root: str | Path, loader: PluginLoader | None = None) -> None:
        self.data_root = Path(data_root).resolve()
        self.plugins_root = self.data_root / "plugins"
        self.staging_root = self.plugins_root / ".staging"
        self.active_root = self.plugins_root / "active"
        self.staging_index_path = self.plugins_root / ".staging_index.json"
        self.installed_index_path = self.plugins_root / ".installed.json"
        self.staging_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.active_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.loader = loader
        self._lock = threading.RLock()
        self._records: dict[tuple[str, str], StagingRecord] = {}
        self._load_staging_index_locked()

    def _loader_uses_bwrap(self) -> bool:
        # Subprocess modes run plugins as the server user, so agent-written code must not be mounted there.
        return self.loader is not None and resolve_sandbox_mode(self.loader.sandbox_mode) == "bwrap"

    def _validate_ids(self, plugin_id: str, rev: str) -> tuple[str, str]:
        if not isinstance(plugin_id, str) or not _ID_RE.match(plugin_id):
            raise PermissionError(f"Invalid plugin_id: {plugin_id!r}")
        if not isinstance(rev, str) or not _REV_RE.match(rev):
            raise PermissionError(f"Invalid revision: {rev!r}")
        return plugin_id, rev

    def _stage_dir(self, plugin_id: str, rev: str) -> Path:
        pid, rv = self._validate_ids(plugin_id, rev)
        target = (self.staging_root / pid / rv).resolve()
        if not target.is_relative_to(self.staging_root):
            raise PermissionError("Staging path escaped .staging root")
        return target

    def _load_staging_index_locked(self) -> None:
        if not self.staging_index_path.is_file():
            return
        try:
            raw = json.loads(self.staging_index_path.read_text(encoding="utf-8"))
        except Exception:
            return
        if not isinstance(raw, list):
            return
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            try:
                pid, rv = self._validate_ids(str(entry.get("plugin_id", "")), str(entry.get("rev", "")))
                staged_dir = self._stage_dir(pid, rv)
            except Exception:
                continue
            manifest = None
            for mname in ("plugin.yaml", "plugin.yml"):
                mfile = staged_dir / mname
                if mfile.is_file():
                    try:
                        manifest = parse_manifest(mfile.read_text(encoding="utf-8"))
                    except Exception:
                        manifest = None
                    break
            rep_data = entry.get("sandbox_report")
            report = None
            if isinstance(rep_data, dict):
                report = SandboxReport(
                    passed=bool(rep_data.get("passed", False)),
                    duration_ms=int(rep_data.get("duration_ms", 0)),
                    manifest_id=str(rep_data.get("manifest_id", "")),
                    tools_registered=tuple(str(x) for x in rep_data.get("tools_registered", ())),
                    ui_slots=tuple(x for x in rep_data.get("ui_slots", ()) if isinstance(x, dict)),
                    routes_registered=tuple(str(x) for x in rep_data.get("routes_registered", ())),
                    test_output=str(rep_data.get("test_output", "")),
                    errors=tuple(str(x) for x in rep_data.get("errors", ())),
                )
            self._records[(pid, rv)] = StagingRecord(
                plugin_id=pid,
                rev=rv,
                staged_dir=staged_dir,
                status=str(entry.get("status", "staged")),
                tree_digest=entry.get("tree_digest") if isinstance(entry.get("tree_digest"), str) else None,
                manifest=manifest,
                sandbox_report=report,
                auto_approve_eligible=bool(entry.get("auto_approve_eligible", False)),
                escalation_reasons=tuple(str(x) for x in entry.get("escalation_reasons", ())),
                created_at=float(entry.get("created_at", 0.0)),
                updated_at=float(entry.get("updated_at", 0.0)),
            )

    def _save_staging_index_locked(self) -> None:
        items = [r.to_dict() for r in sorted(self._records.values(), key=lambda x: (x.plugin_id, x.rev))]
        _atomic_write_json(self.staging_index_path, items)

    def list_installed_records(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            if not self.installed_index_path.is_file():
                return {}
            try:
                data = json.loads(self.installed_index_path.read_text(encoding="utf-8"))
            except Exception:
                return {}
            return data if isinstance(data, dict) else {}

    def record_installed_plugin(
        self,
        plugin_id: str,
        directory: Path,
        permissions: PermissionSet,
        *,
        owner_granted_tier1: bool = False,
        tree_digest: str | None = None,
    ) -> None:
        if not _ID_RE.match(plugin_id):
            raise PermissionError(f"Invalid plugin_id: {plugin_id!r}")
        with self._lock:
            installed = self.list_installed_records()
            installed[plugin_id] = {
                "plugin_id": plugin_id,
                "directory": str(Path(directory).resolve()),
                "permissions": _permissions_to_dict(permissions),
                "owner_granted_tier1": bool(owner_granted_tier1),
                "tree_digest": tree_digest or compute_tree_digest(Path(directory)),
                "updated_at": time.time(),
            }
            _atomic_write_json(self.installed_index_path, installed)

    def remove_installed_plugin(self, plugin_id: str, *, delete_active_files: bool = True) -> bool:
        with self._lock:
            installed = self.list_installed_records()
            existed = plugin_id in installed
            if existed:
                installed.pop(plugin_id, None)
                _atomic_write_json(self.installed_index_path, installed)
            if delete_active_files and _ID_RE.match(plugin_id):
                active_dir = (self.active_root / plugin_id).resolve()
                if active_dir.is_relative_to(self.active_root) and active_dir.exists():
                    shutil.rmtree(active_dir, ignore_errors=True)
            return existed

    def mount_persisted_plugins(self, *, secret_source: Any = None) -> list[str]:
        """Re-mount durable installed plugins on server startup after verifying tree digest."""
        if self.loader is None:
            return []
        mounted_ids: list[str] = []
        with self._lock:
            installed = self.list_installed_records()
            for plugin_id, entry in sorted(installed.items()):
                if plugin_id in self.loader._hosts:
                    mounted_ids.append(plugin_id)
                    continue
                try:
                    directory = Path(str(entry["directory"])).resolve()
                    if not directory.is_dir():
                        _log.warning("Persisted plugin directory missing for %s: %s", plugin_id, directory)
                        continue
                    expected_digest = entry.get("tree_digest")
                    if isinstance(expected_digest, str) and expected_digest:
                        actual_digest = compute_tree_digest(directory)
                        if actual_digest != expected_digest:
                            _log.error("Refusing to mount mutated persisted plugin %s (digest mismatch)", plugin_id)
                            continue
                    if directory.is_relative_to(self.active_root) and not self._loader_uses_bwrap():
                        _log.error("Refusing to mount Creator Mode plugin %s without Bubblewrap", plugin_id)
                        continue
                    perms = _permissions_from_dict(entry.get("permissions") or {})
                    tier1 = bool(entry.get("owner_granted_tier1", False))
                    self.loader.mount(
                        directory,
                        approved_permissions=perms,
                        owner_granted_tier1=tier1,
                        secret_source=secret_source,
                        expected_id=plugin_id,
                    )
                    mounted_ids.append(plugin_id)
                except Exception as exc:
                    _log.warning("Skipping persisted plugin %s during startup mount: %s", plugin_id, exc)
        return mounted_ids

    def stage_plugin(self, plugin_id: str, rev: str, files: dict[str, str | bytes]) -> StagingRecord:
        """Write plugin source files strictly under .staging/<plugin_id>/<rev>/ (zero main-process import)."""
        pid, rv = self._validate_ids(plugin_id, rev)
        if not isinstance(files, dict) or not files or len(files) > _MAX_STAGED_FILES:
            raise ValueError("Provide between 1 and 64 files to stage")

        with self._lock:
            target_dir = self._stage_dir(pid, rv)
            if target_dir.exists():
                shutil.rmtree(target_dir)
            target_dir.mkdir(parents=True, mode=0o700, exist_ok=True)

            root_fd = os.open(target_dir, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
            try:
                for rel_path, content in files.items():
                    parts = _validate_rel_path(rel_path)
                    raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
                    if len(raw) > _MAX_STAGED_FILE_BYTES:
                        raise ValueError(f"Staged file {rel_path!r} exceeds 512 KiB cap")
                    cur_fd = os.dup(root_fd)
                    try:
                        for folder in parts[:-1]:
                            try:
                                os.mkdir(folder, mode=0o700, dir_fd=cur_fd)
                            except FileExistsError:
                                pass
                            next_fd = os.open(folder, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=cur_fd)
                            os.close(cur_fd)
                            cur_fd = next_fd
                        file_fd = os.open(
                            parts[-1],
                            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                            0o600,
                            dir_fd=cur_fd,
                        )
                        with os.fdopen(file_fd, "wb") as handle:
                            handle.write(raw)
                    finally:
                        os.close(cur_fd)
            finally:
                os.close(root_fd)

            now = time.time()
            rec = StagingRecord(
                plugin_id=pid,
                rev=rv,
                staged_dir=target_dir,
                status="staged",
                created_at=now,
                updated_at=now,
            )
            self._records[(pid, rv)] = rec
            self._save_staging_index_locked()
            return rec

    def test_stage(
        self,
        plugin_id: str,
        rev: str,
        *,
        timeout_sec: float = 15.0,
        memory_limit_mb: int = 256,
    ) -> StagingRecord:
        """Run the throwaway ephemeral sandbox verifier and freeze the verified content digest."""
        pid, rv = self._validate_ids(plugin_id, rev)
        with self._lock:
            rec = self._records.get((pid, rv))
            staged_dir = rec.staged_dir if rec else self._stage_dir(pid, rv)
            if not staged_dir.is_dir():
                raise FileNotFoundError(f"Staged revision not found: {pid}@{rv}")

            digest_before = compute_tree_digest(staged_dir)
            raw_meta = read_plugin_metadata(staged_dir)
            if raw_meta.get("tier") == "kernel":
                raise PermissionError("Creator Mode plugins cannot request tier: kernel")
            manifest_file = staged_dir / ("plugin.yaml" if (staged_dir / "plugin.yaml").is_file() else "plugin.yml")
            manifest = parse_manifest(manifest_file.read_text(encoding="utf-8"))
            if manifest.id != pid:
                raise PermissionError(f"Manifest id {manifest.id!r} does not match staged plugin_id {pid!r}")
            if manifest.tier != "isolated":
                raise PermissionError("Creator Mode plugins must declare tier: isolated")

            report = run_staged_sandbox(staged_dir, timeout_sec=timeout_sec, memory_limit_mb=memory_limit_mb)
            digest_after = compute_tree_digest(staged_dir)
            if digest_before != digest_after:
                raise PermissionError("Staged plugin mutated during sandbox verification")

            eligible, reasons = check_auto_approve_eligibility(manifest)
            now = time.time()
            if rec is None:
                rec = StagingRecord(plugin_id=pid, rev=rv, staged_dir=staged_dir, created_at=now)
                self._records[(pid, rv)] = rec
            rec.tree_digest = digest_after
            rec.manifest = manifest
            rec.sandbox_report = report
            rec.auto_approve_eligible = eligible and report.passed
            rec.escalation_reasons = reasons
            rec.status = "tested" if report.passed else "staged"
            rec.updated_at = now
            self._save_staging_index_locked()
            return rec

    def submit_for_approval(
        self,
        plugin_id: str,
        rev: str,
        *,
        auto_approve_authorized_by_owner: bool = False,
        actor_role: str = "member",
    ) -> StagingRecord:
        """Queue for Owner approval, or auto-promote ONLY if Owner authorized AND strictly zero-privilege."""
        pid, rv = self._validate_ids(plugin_id, rev)
        if auto_approve_authorized_by_owner and actor_role != "owner":
            raise PermissionError("Only an Owner may authorize auto-approve")

        with self._lock:
            rec = self._records.get((pid, rv))
            if rec is None or rec.sandbox_report is None or rec.manifest is None or rec.tree_digest is None:
                raise PermissionError("Run sandbox verification before submitting for approval")
            if not rec.sandbox_report.passed:
                raise PermissionError("Cannot promote a plugin that failed sandbox verification")
            if rec.manifest.tier != "isolated":
                raise PermissionError("Creator Mode plugins cannot request tier: kernel")

            if compute_tree_digest(rec.staged_dir) != rec.tree_digest:
                raise PermissionError("Staged plugin changed after sandbox verification; re-run sandbox test")

            eligible, reasons = check_auto_approve_eligibility(rec.manifest)
            rec.auto_approve_eligible = eligible
            rec.escalation_reasons = reasons

            if auto_approve_authorized_by_owner and eligible:
                return self._promote_locked(rec)

            rec.status = "pending_approval"
            rec.updated_at = time.time()
            self._save_staging_index_locked()
            return rec

    def approve_stage(
        self,
        plugin_id: str,
        rev: str,
        *,
        actor_role: str,
        owner_granted_tier1: bool = False,
        secret_source: Any = None,
    ) -> StagingRecord:
        """Explicit Owner promotion after verifying sandbox pass and TOCTOU content digest."""
        if actor_role != "owner":
            raise PermissionError("Owner role required to approve staged plugins")
        pid, rv = self._validate_ids(plugin_id, rev)
        with self._lock:
            rec = self._records.get((pid, rv))
            if rec is None or rec.sandbox_report is None or rec.manifest is None or rec.tree_digest is None:
                raise FileNotFoundError(f"Verified staging record not found: {pid}@{rv}")
            if not rec.sandbox_report.passed:
                raise PermissionError("Cannot approve a plugin that failed sandbox verification")
            if rec.manifest.tier != "isolated":
                raise PermissionError("Cannot approve tier: kernel plugin via Creator Mode")
            if compute_tree_digest(rec.staged_dir) != rec.tree_digest:
                raise PermissionError("Staged plugin changed after sandbox verification; re-run sandbox test")
            return self._promote_locked(
                rec,
                owner_granted_tier1=owner_granted_tier1,
                secret_source=secret_source,
            )

    def reject_stage(self, plugin_id: str, rev: str, *, actor_role: str) -> StagingRecord:
        if actor_role != "owner":
            raise PermissionError("Owner role required to reject staged plugins")
        pid, rv = self._validate_ids(plugin_id, rev)
        with self._lock:
            rec = self._records.get((pid, rv))
            if rec is None:
                raise FileNotFoundError(f"Staging record not found: {pid}@{rv}")
            rec.status = "rejected"
            rec.updated_at = time.time()
            self._save_staging_index_locked()
            return rec

    def list_staged(self) -> list[dict[str, Any]]:
        with self._lock:
            return [r.to_dict() for r in sorted(self._records.values(), key=lambda x: x.updated_at, reverse=True)]

    def _promote_locked(
        self,
        rec: StagingRecord,
        *,
        owner_granted_tier1: bool = False,
        secret_source: Any = None,
    ) -> StagingRecord:
        assert rec.manifest is not None
        if self.loader is not None and not self._loader_uses_bwrap():
            raise PermissionError("Creator Mode plugins can only be mounted under the Bubblewrap sandbox")
        dest = (self.active_root / rec.plugin_id).resolve()
        if not dest.is_relative_to(self.active_root):
            raise PermissionError("Active plugin destination escaped active root")
        tmp_dest = self.active_root / f".promote-{rec.plugin_id}-{os.getpid()}-{int(time.time() * 1000)}"
        shutil.copytree(rec.staged_dir, tmp_dest, symlinks=False)
        try:
            if dest.exists():
                backup = self.active_root / f".old-{rec.plugin_id}-{int(time.time() * 1000)}"
                os.replace(dest, backup)
                try:
                    os.replace(tmp_dest, dest)
                except BaseException:
                    os.replace(backup, dest)
                    raise
                shutil.rmtree(backup, ignore_errors=True)
            else:
                os.replace(tmp_dest, dest)
        except BaseException:
            shutil.rmtree(tmp_dest, ignore_errors=True)
            raise

        if self.loader is not None:
            if rec.plugin_id in self.loader._hosts:
                self.loader.reload(
                    rec.plugin_id,
                    dest,
                    approved_permissions=rec.manifest.permissions,
                    owner_granted_tier1=owner_granted_tier1,
                    secret_source=secret_source,
                )
            else:
                self.loader.mount(
                    dest,
                    approved_permissions=rec.manifest.permissions,
                    owner_granted_tier1=owner_granted_tier1,
                    secret_source=secret_source,
                    expected_id=rec.plugin_id,
                )

        self.record_installed_plugin(
            rec.plugin_id,
            dest,
            rec.manifest.permissions,
            owner_granted_tier1=owner_granted_tier1,
            tree_digest=compute_tree_digest(dest),
        )
        rec.status = "promoted"
        rec.updated_at = time.time()
        self._save_staging_index_locked()
        return rec
