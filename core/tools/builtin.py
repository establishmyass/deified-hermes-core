"""Minimal, portable, descriptor-jailed workspace tools for v1.0 Core.

Provides only the five irreducible workspace primitives (`read_file`, `write_file`,
`patch`, `search_files`, `terminal`). Browser automation, web search, MCP, SSH,
VPS control, and vertical capabilities live outside Core as isolated plugins.
"""

from __future__ import annotations

import errno
import functools
import os
import re
import signal
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from core.platform_compat import (
    IS_POSIX,
    SUPPORTS_DIR_FD,
    ensure_rel_parent_dirs,
    list_files_no_follow,
    locate_binary,
    probe_bwrap_usable,
    validate_rel_segments,
)

_MAX_READ_BYTES = 256 * 1024
_MAX_WRITE_BYTES = 2 * 1024 * 1024
_MAX_CMD_OUTPUT_CHARS = 65_536
_DEFAULT_CMD_TIMEOUT_SEC = 30.0
_MAX_CMD_TIMEOUT_SEC = 120.0

CORE_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "read_file",
        "description": "Read UTF-8 text from a relative file path inside the active workspace.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative path inside the workspace."},
                "start_line": {"type": "integer", "minimum": 1},
                "end_line": {"type": "integer", "minimum": 1},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "write_file",
        "description": "Atomically create or overwrite a UTF-8 text file inside the active workspace.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative path inside the workspace."},
                "content": {"type": "string", "description": "Full text content to write."},
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
    },
    {
        "name": "patch",
        "description": "Replace exact text inside a workspace file without rewriting unrelated sections.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "old_text": {"type": "string"},
                "new_text": {"type": "string"},
                "replace_all": {"type": "boolean"},
            },
            "required": ["path", "old_text", "new_text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "search_files",
        "description": "Search regular text files inside the active workspace by regex or substring.",
        "parameters": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 200},
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
    },
    {
        "name": "terminal",
        "description": "Run a shell command inside the workspace directory with a scrubbed environment.",
        "parameters": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "timeout_sec": {"type": "number", "minimum": 1, "maximum": 120},
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
]


def _read_bytes_jailed(files_root: Path, rel_path: str, max_bytes: int = _MAX_READ_BYTES) -> bytes:
    parts = validate_rel_segments(rel_path)
    if SUPPORTS_DIR_FD:
        cur_fd = os.open(files_root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            for part in parts[:-1]:
                nxt = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
            file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=cur_fd)
            with os.fdopen(file_fd, "rb") as handle:
                st = os.fstat(handle.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                    raise PermissionError("Workspace files must be single-link regular files")
                return handle.read(max_bytes + 1)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise PermissionError("Symlinks are prohibited inside workspace files") from exc
            raise
        finally:
            os.close(cur_fd)

    root_resolved = files_root.resolve(strict=True)
    cur = root_resolved
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise PermissionError("Symlinks are prohibited inside workspace files")
    if not cur.resolve(strict=True).is_relative_to(root_resolved) or not cur.is_file():
        raise FileNotFoundError(rel_path)
    with open(cur, "rb") as handle:
        return handle.read(max_bytes + 1)


def _write_bytes_jailed(files_root: Path, rel_path: str, data: bytes) -> None:
    if len(data) > _MAX_WRITE_BYTES:
        raise ValueError("Content exceeds 2 MiB workspace tool write cap")
    parts = validate_rel_segments(rel_path)
    ensure_rel_parent_dirs(files_root, parts)

    if SUPPORTS_DIR_FD:
        cur_fd = os.open(files_root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            for part in parts[:-1]:
                nxt = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
            tmp_name = f".tmp.{parts[-1]}.{os.getpid()}.{threading.get_ident()}"
            tmp_fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=cur_fd,
            )
            try:
                with os.fdopen(tmp_fd, "wb") as handle:
                    handle.write(data)
                # Reject overwriting a symlink or multi-link file if target exists
                try:
                    existing_st = os.lstat(parts[-1], dir_fd=cur_fd)
                    if stat.S_ISLNK(existing_st.st_mode) or not stat.S_ISREG(existing_st.st_mode) or existing_st.st_nlink > 1:
                        raise PermissionError("Refusing to overwrite symlink, directory, or hardlink")
                except FileNotFoundError:
                    pass
                os.replace(tmp_name, parts[-1], src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
            except BaseException:
                try:
                    os.unlink(tmp_name, dir_fd=cur_fd)
                except OSError:
                    pass
                raise
        finally:
            os.close(cur_fd)
        return

    root_resolved = files_root.resolve(strict=True)
    target = root_resolved.joinpath(*parts)
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise PermissionError("Refusing to overwrite symlink or non-regular file")
    tmp = target.parent / f".tmp.{target.name}.{os.getpid()}.{threading.get_ident()}"
    try:
        tmp.write_bytes(data)
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _scrubbed_terminal_env(files_root: Path) -> dict[str, str]:
    """Return a minimal environment stripped of all server, provider, and plugin secrets."""
    safe_path = os.environ.get("DEIFY_SAFE_TOOL_PATH") or os.defpath
    env: dict[str, str] = {
        "PATH": safe_path,
        "HOME": str(files_root),
        "TMPDIR": str(files_root),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "dumb",
        "PYTHONUNBUFFERED": "1",
    }
    if os.name == "nt":  # pragma: no cover - Windows portability
        for win_key in ("SYSTEMROOT", "COMSPEC", "PATHEXT", "TEMP", "TMP"):
            if val := os.environ.get(win_key):
                env[win_key] = val
    return env


@functools.lru_cache(maxsize=1)
def terminal_sandbox_available() -> bool:
    return probe_bwrap_usable()


def _bwrap_terminal_argv(workdir: str, shell_cmd: list[str]) -> list[str]:
    """Wrap a shell command so it sees read-only system dirs and only this workspace's files at /workspace."""
    launcher = locate_binary("bwrap", search_path=os.defpath)
    if not launcher:
        raise PermissionError("Bubblewrap is required for the sandboxed terminal")
    args = [*launcher, "--unshare-all", "--share-net", "--die-with-parent", "--new-session", "--cap-drop", "ALL"]
    for path in ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc"):
        if os.path.islink(path):
            args += ["--symlink", os.readlink(path), path]
        elif os.path.isdir(path):
            args += ["--ro-bind", path, path]
    args += [
        "--bind", workdir, "/workspace",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--chdir", "/workspace",
        "--", *shell_cmd,
    ]
    return args


def execute_core_tool(
    tool_name: str,
    args: dict[str, Any],
    *,
    files_root: Path,
    allow_write: bool = True,
    allow_unsandboxed_terminal: bool = False,
) -> dict[str, Any]:
    """Execute one built-in workspace tool strictly anchored inside files_root."""
    files_root.mkdir(parents=True, mode=0o700, exist_ok=True)

    if tool_name == "read_file":
        rel = str(args.get("path") or "")
        raw = _read_bytes_jailed(files_root, rel)
        truncated = len(raw) > _MAX_READ_BYTES
        text = raw[:_MAX_READ_BYTES].decode("utf-8", errors="replace")
        lines = text.splitlines()
        start = max(1, int(args.get("start_line") or 1))
        end = int(args.get("end_line") or len(lines))
        selected = "\n".join(lines[start - 1 : end])
        return {
            "success": True,
            "path": rel,
            "total_lines": len(lines),
            "truncated": truncated,
            "content": selected,
        }

    if tool_name == "write_file":
        if not allow_write:
            raise PermissionError("Viewer role cannot write workspace files")
        rel = str(args.get("path") or "")
        content = str(args.get("content") if args.get("content") is not None else "")
        encoded = content.encode("utf-8")
        _write_bytes_jailed(files_root, rel, encoded)
        return {"success": True, "path": rel, "bytes_written": len(encoded)}

    if tool_name == "patch":
        if not allow_write:
            raise PermissionError("Viewer role cannot modify workspace files")
        rel = str(args.get("path") or "")
        old_text = str(args.get("old_text") or "")
        new_text = str(args.get("new_text") if args.get("new_text") is not None else "")
        replace_all = bool(args.get("replace_all", False))
        if not old_text:
            return {"success": False, "error": "old_text must be non-empty"}
        raw = _read_bytes_jailed(files_root, rel, max_bytes=_MAX_WRITE_BYTES)
        if len(raw) > _MAX_WRITE_BYTES:
            return {"success": False, "error": "File exceeds 2 MiB patch limit"}
        current = raw.decode("utf-8")
        occurrences = current.count(old_text)
        if occurrences == 0:
            return {"success": False, "error": "old_text not found in file"}
        if occurrences > 1 and not replace_all:
            return {
                "success": False,
                "error": f"old_text matched {occurrences} locations; set replace_all=true or provide more context",
            }
        updated = current.replace(old_text, new_text) if replace_all else current.replace(old_text, new_text, 1)
        encoded = updated.encode("utf-8")
        _write_bytes_jailed(files_root, rel, encoded)
        return {"success": True, "path": rel, "replacements": occurrences if replace_all else 1}

    if tool_name == "search_files":
        pattern = str(args.get("pattern") or "")
        if not pattern:
            return {"success": False, "error": "pattern is required"}
        max_results = max(1, min(int(args.get("max_results") or 50), 200))
        try:
            regex = re.compile(pattern)
        except re.error:
            regex = re.compile(re.escape(pattern))

        matches: list[dict[str, Any]] = []
        for entry in list_files_no_follow(files_root):
            if len(matches) >= max_results:
                break
            rel = str(entry["path"])
            if int(entry["size"]) > _MAX_READ_BYTES:
                continue
            try:
                raw = _read_bytes_jailed(files_root, rel)
            except OSError:
                continue
            if b"\x00" in raw[:1024]:
                continue
            for idx, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), start=1):
                if regex.search(line):
                    matches.append({"path": rel, "line": idx, "text": line[:300]})
                    if len(matches) >= max_results:
                        break
        return {"success": True, "matches": matches}

    if tool_name == "terminal":
        if not allow_write:
            raise PermissionError("Viewer role cannot execute terminal commands")
        command = str(args.get("command") or "").strip()
        if not command:
            return {"success": False, "error": "command is required"}
        timeout = max(1.0, min(float(args.get("timeout_sec") or _DEFAULT_CMD_TIMEOUT_SEC), _MAX_CMD_TIMEOUT_SEC))
        if files_root.is_symlink():
            raise PermissionError("Symlinked workspace directory rejected")
        cwd = str(files_root.resolve(strict=True))
        shell_cmd = ["/bin/sh", "-c", command] if IS_POSIX else ["cmd.exe", "/d", "/s", "/c", command]
        if terminal_sandbox_available():
            env = _scrubbed_terminal_env(Path("/workspace"))
            shell_cmd = _bwrap_terminal_argv(cwd, shell_cmd)
        elif allow_unsandboxed_terminal:
            env = _scrubbed_terminal_env(Path(cwd))
        else:
            # Without a sandbox the shell runs as the server user and can read every secret under the data root.
            raise PermissionError("Terminal requires Bubblewrap on this host (owner-only without it)")
        proc = subprocess.Popen(
            shell_cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=env,
            close_fds=IS_POSIX,
            start_new_session=IS_POSIX,
        )
        try:
            out_b, err_b = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if IS_POSIX:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:  # pragma: no cover
                proc.kill()
            proc.communicate()
            return {"success": False, "timed_out": True, "error": f"Command timed out after {timeout:.1f}s"}

        stdout = out_b.decode("utf-8", errors="replace")[:_MAX_CMD_OUTPUT_CHARS]
        stderr = err_b.decode("utf-8", errors="replace")[:_MAX_CMD_OUTPUT_CHARS]
        return {
            "success": proc.returncode == 0,
            "exit_code": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
        }

    return {"success": False, "error": f"Unknown core tool: {tool_name!r}"}
