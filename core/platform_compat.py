"""Cross-platform OS, filesystem descriptor, and sandbox capability helpers.

Enforces full kernel hardening on Linux (O_NOFOLLOW + dir_fd + bwrap + libseccomp)
while providing clean, fail-safe portable execution on macOS, BSD, Windows, and
nested rootless containers.
"""

from __future__ import annotations

import ctypes
import errno
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Sequence

IS_LINUX: bool = sys.platform.startswith("linux")
IS_POSIX: bool = os.name == "posix"
SUPPORTS_DIR_FD: bool = (
    (os.open in getattr(os, "supports_dir_fd", set()))
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
)

try:
    import resource as _resource
except ImportError:  # pragma: no cover - Windows
    _resource = None  # type: ignore[assignment]


def locate_binary(name: str, search_path: str | None = None) -> tuple[str, ...] | None:
    """Locate an executable binary on search_path (or os.defpath / PATH)."""
    effective_path = search_path if search_path is not None else (os.environ.get("PATH") or os.defpath)
    resolved = shutil.which(name, path=effective_path)
    if not resolved:
        resolved = shutil.which(name, path=os.defpath)
    return (resolved,) if resolved else None


def probe_bwrap_usable(search_path: str | None = None) -> bool:
    """Return True only on Linux when bwrap exists and user namespaces are permitted."""
    if not IS_LINUX:
        return False
    cmd = locate_binary("bwrap", search_path=search_path)
    if not cmd:
        return False
    true_bin = shutil.which("true", path="/usr/bin:/bin") or "/bin/true"
    if not os.path.exists(true_bin):
        return False
    try:
        res = subprocess.run(
            [*cmd, "--unshare-user", "--ro-bind", "/", "/", "--", true_bin],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
            check=False,
        )
        return res.returncode == 0
    except OSError:
        return False
    except subprocess.SubprocessError:
        return False


def resolve_sandbox_mode(requested: str | None = None) -> str:
    """Resolve 'auto' to 'bwrap' when usable on Linux, otherwise 'portable_subprocess'."""
    mode = (requested or os.environ.get("DEIFY_PLUGIN_SANDBOX_MODE") or "auto").strip()
    if mode == "auto":
        return "bwrap" if probe_bwrap_usable() else "portable_subprocess"
    if mode in ("bwrap", "container_subprocess", "portable_subprocess"):
        return mode
    return "bwrap" if IS_LINUX else "portable_subprocess"


def apply_process_limits(
    *,
    memory_mb: int = 512,
    cpu_sec: int | None = None,
    block_fork: bool = False,
    require_seccomp: bool = False,
) -> None:
    """Apply POSIX rlimits where supported and Linux seccomp fork-blocking when available."""
    if _resource is not None:
        try:
            _resource.setrlimit(_resource.RLIMIT_CORE, (0, 0))
        except (ValueError, OSError):
            pass
        try:
            mem_bytes = memory_mb * 1024 * 1024
            _soft, hard = _resource.getrlimit(_resource.RLIMIT_AS)
            target_as = mem_bytes if hard == _resource.RLIM_INFINITY else min(mem_bytes, hard)
            _resource.setrlimit(_resource.RLIMIT_AS, (target_as, target_as))
        except (ValueError, OSError, AttributeError):
            # macOS XNU rejects setrlimit(RLIMIT_AS) with EINVAL.
            pass
        if cpu_sec is not None:
            try:
                _soft_cpu, hard_cpu = _resource.getrlimit(_resource.RLIMIT_CPU)
                target_cpu = cpu_sec if hard_cpu == _resource.RLIM_INFINITY else min(cpu_sec, hard_cpu)
                _resource.setrlimit(_resource.RLIMIT_CPU, (target_cpu, target_cpu))
            except (ValueError, OSError, AttributeError):
                pass

    if not block_fork:
        return
    if not IS_LINUX:
        if require_seccomp:
            raise RuntimeError("Linux seccomp is unavailable on this platform")
        return

    try:
        lib = ctypes.CDLL("libseccomp.so.2")
    except OSError as exc:
        if require_seccomp:
            raise RuntimeError("libseccomp.so.2 is required in strict sandbox mode") from exc
        return

    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_load.argtypes = lib.seccomp_release.argtypes = [ctypes.c_void_p]

    class ArgComparison(ctypes.Structure):
        _fields_ = [
            ("arg", ctypes.c_uint),
            ("op", ctypes.c_uint),
            ("mask", ctypes.c_uint64),
            ("value", ctypes.c_uint64),
        ]

    lib.seccomp_rule_add_array.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.POINTER(ArgComparison),
    ]
    rules = lib.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
    if not rules:
        if require_seccomp:
            raise RuntimeError("cannot initialize plugin process limits")
        return
    try:
        machine = os.uname().machine if hasattr(os, "uname") else ""
        flag_arg = 1 if machine.startswith("s390") else 0
        thread_absent = ArgComparison(flag_arg, 7, 0x10000, 0)  # MASKED_EQ, CLONE_THREAD
        for name, error, comparison in (
            (b"fork", errno.EPERM, None),
            (b"vfork", errno.EPERM, None),
            (b"clone3", errno.ENOSYS, None),
            (b"clone", errno.EPERM, thread_absent),
        ):
            nr = lib.seccomp_syscall_resolve_name(name)
            if nr == -1 or lib.seccomp_rule_add_array(
                rules,
                0x50000 | error,
                nr,
                int(comparison is not None),
                ctypes.pointer(comparison) if comparison is not None else None,
            ) < 0:
                if require_seccomp:
                    raise RuntimeError("cannot install plugin process rule")
                return
        if lib.seccomp_load(rules) < 0 and require_seccomp:
            raise RuntimeError("cannot apply plugin process limits")
    finally:
        lib.seccomp_release(rules)


def validate_rel_segments(rel_path: str) -> list[str]:
    """Validate a POSIX-style relative workspace path and return safe path segments."""
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        raise PermissionError("Invalid relative workspace path")
    normalized = rel_path.replace("\\", "/") if os.sep == "\\" else rel_path
    if "\\" in normalized or normalized.startswith("/"):
        raise PermissionError("Invalid relative workspace path")
    parts = [p for p in normalized.split("/") if p != ""]
    if not parts or any(p in (".", "..") for p in parts):
        raise PermissionError(f"Path traversal rejected: {rel_path}")
    return parts


def ensure_rel_parent_dirs(files_root: str | Path, parts: Sequence[str]) -> None:
    """Create intermediate subdirectories inside files_root without following symlinks."""
    root = Path(files_root)
    if SUPPORTS_DIR_FD:
        cur_fd = os.open(root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            for part in parts[:-1]:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = next_fd
        finally:
            os.close(cur_fd)
        return

    cur = root.resolve(strict=True)
    if root.is_symlink():
        raise PermissionError("Symlinked workspace root rejected")
    for part in parts[:-1]:
        nxt = cur / part
        if nxt.exists():
            if nxt.is_symlink() or not nxt.is_dir():
                raise PermissionError("Symlink or non-directory in workspace path")
        else:
            nxt.mkdir(mode=0o700)
        cur = nxt


def list_files_no_follow(files_root: str | Path, *, max_depth: int = 16) -> list[dict[str, float | int | str]]:
    """Recursively list regular single-link files inside files_root without following symlinks."""
    root = Path(files_root)
    if SUPPORTS_DIR_FD:
        fd = os.open(root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            return _list_fd_recursive(fd, "", depth=0, max_depth=max_depth)
        finally:
            os.close(fd)

    if root.is_symlink() or not root.is_dir():
        raise PermissionError("Invalid workspace files directory")
    items: list[dict[str, float | int | str]] = []
    _list_path_recursive(root, "", depth=0, max_depth=max_depth, out=items)
    return items


def _list_fd_recursive(
    dir_fd: int, prefix: str, *, depth: int, max_depth: int
) -> list[dict[str, float | int | str]]:
    if depth > max_depth:
        return []
    items: list[dict[str, float | int | str]] = []
    for entry in sorted(os.listdir(dir_fd)):
        if entry.startswith(".MEMORY") or entry == ".scratch":
            continue
        try:
            st = os.lstat(entry, dir_fd=dir_fd)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            continue
        rel = f"{prefix}/{entry}" if prefix else entry
        if stat.S_ISDIR(st.st_mode):
            sub_fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=dir_fd)
            try:
                items.extend(_list_fd_recursive(sub_fd, rel, depth=depth + 1, max_depth=max_depth))
            finally:
                os.close(sub_fd)
        elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
            items.append({"path": rel, "size": st.st_size, "mtime": st.st_mtime})
    return items


def _list_path_recursive(
    cur: Path, prefix: str, *, depth: int, max_depth: int, out: list[dict[str, float | int | str]]
) -> None:
    if depth > max_depth:
        return
    for entry in sorted(cur.iterdir(), key=lambda p: p.name):
        if entry.name == ".scratch" or entry.is_symlink():
            continue
        rel = f"{prefix}/{entry.name}" if prefix else entry.name
        try:
            st = entry.lstat()
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            _list_path_recursive(entry, rel, depth=depth + 1, max_depth=max_depth, out=out)
        elif stat.S_ISREG(st.st_mode):
            out.append({"path": rel, "size": st.st_size, "mtime": st.st_mtime})
