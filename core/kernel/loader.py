"""Install-time admission and lifecycle of isolated plugins from local directory or repo checkouts."""

from collections import defaultdict, deque
from dataclasses import asdict
import errno
import math
import os
from pathlib import Path
import re
import stat
import threading

import yaml

from core.kernel.host import PluginHost
from core.kernel.manifest import parse_manifest
from core.kernel.types import PermissionSet
from core.platform_compat import SUPPORTS_DIR_FD

NO_PERMISSIONS = PermissionSet((), ("none",), "none", "none", "none", ())
_VALID_LOADER_SANDBOX_MODES = frozenset({"auto", "bwrap", "container_subprocess", "portable_subprocess"})


def _open_directory(path: Path) -> int:
    path = path.absolute()
    if ".." in path.parts:
        raise PermissionError("plugin directory cannot contain traversal")
    if not SUPPORTS_DIR_FD:
        cur = Path(path.anchor)
        for part in path.parts[1:]:
            cur = cur / part
            if cur.is_symlink():
                raise PermissionError("expected a real plugin directory")
        if not path.is_dir():
            raise FileNotFoundError(str(path))
        return -1

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    fd = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException as exc:
        os.close(fd)
        if isinstance(exc, OSError) and exc.errno in (errno.ENOTDIR, errno.ELOOP):
            raise PermissionError("expected a real plugin directory") from exc
        raise


def _close_directory_fd(fd: int) -> None:
    if fd >= 0:
        os.close(fd)


def _metadata(fd: int, fallback_dir: Path | None = None) -> dict:
    if fd >= 0 and SUPPORTS_DIR_FD:
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        try:
            manifest_fd = os.open("plugin.yaml", flags, dir_fd=fd)
        except FileNotFoundError:
            manifest_fd = os.open("plugin.yml", flags, dir_fd=fd)
        with os.fdopen(manifest_fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("expected regular plugin.yaml")
            raw = stream.read(65537)
    else:
        assert fallback_dir is not None
        candidate = fallback_dir / "plugin.yaml"
        if not candidate.exists():
            candidate = fallback_dir / "plugin.yml"
        if candidate.is_symlink() or not candidate.is_file():
            raise ValueError("expected regular plugin.yaml")
        with open(candidate, "rb") as stream:
            raw = stream.read(65537)

    if len(raw) > 65536:
        raise ValueError("plugin manifest exceeds 64 KiB")
    depth = 0
    for event in yaml.parse(raw, Loader=yaml.SafeLoader):
        if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
            depth += 1
        elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
            depth -= 1
        if depth > 32 or isinstance(event, yaml.AliasEvent):
            raise ValueError("plugin manifest exceeds YAML structure limits")
    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError("expected plugin manifest mapping")
    return data


def read_plugin_metadata(directory) -> dict:
    """Read external checkout metadata for discovery without executing or sniffing its code."""
    p = Path(directory)
    fd = _open_directory(p)
    try:
        return _metadata(fd, p)
    finally:
        _close_directory_fd(fd)


def _read_manifest(fd: int, dirname: str, approved, fallback_dir: Path | None = None):
    data = _metadata(fd, fallback_dir)
    if data.get("tier") == "kernel":
        raise PermissionError("external plugins require tier: isolated")
    legacy = "tier" not in data
    if legacy:
        if approved is None:
            raise PermissionError("legacy plugins require explicit operator approval")
        data.setdefault("id", dirname)
        data.setdefault("name", data["id"])
        data.setdefault("version", "0")
        data.update(tier="isolated", entry="__init__:register")
        data.setdefault("permissions", asdict(approved))
    p = data.setdefault("permissions", {})
    if not isinstance(p, dict):
        raise ValueError("expected permission mapping")
    if "vps_broker" in p:
        broker = p.pop("vps_broker")
        if "external_control" in p and p["external_control"] != broker:
            raise PermissionError("conflicting broker grants")
        p["external_control"] = broker
    if p.keys() - PermissionSet.__dataclass_fields__.keys():
        raise ValueError("unknown plugin permission")
    for source, fields in ((data, ("inject", "provides")), (p, ("secrets", "network_egress", "routes"))):
        for key in fields:
            values = source.get(key, ())
            if not isinstance(values, (list, tuple)) or not all(isinstance(item, str) for item in values):
                raise ValueError(f"expected a list of strings in {key}")
    manifest = parse_manifest(yaml.safe_dump(data))
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,63}", manifest.id):
        raise ValueError("invalid plugin id")
    if not re.fullmatch(r"(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*:[A-Za-z_]\w*", manifest.entry):
        raise ValueError("invalid plugin entry")
    grant = approved or NO_PERMISSIONS
    if any(
        tuple(getattr(grant, key)) != tuple(getattr(manifest.permissions, key))
        for key in ("secrets", "network_egress", "routes")
    ) or any(
        getattr(grant, key) != getattr(manifest.permissions, key)
        for key in ("workspace_fs", "external_control", "ui_widget")
    ):
        raise PermissionError("manifest permissions differ from the approved installation")
    return manifest, legacy


def _secret_values(names, source):
    values = {}
    for name in names:
        if (
            not re.fullmatch(r"[A-Z][A-Z0-9_]*", name)
            or name.startswith(
                (
                    "LLM_",
                    "AUTH_",
                    "BROKER_",
                    "DB_",
                    "OPENAI_",
                    "ANTHROPIC_",
                    "GEMINI_",
                    "SESSION_",
                    "JWT_",
                    "PYTHON",
                    "LD_",
                )
            )
            or name in {"DEIFY_MASTER_KEY", "TIER1_HMAC_KEY", "PATH"}
        ):
            raise PermissionError("reserved plugin secret name")
        value = None
        if source:
            value = source(name)
        if value is None and name.startswith("PLUGIN_") and source is None:
            value = os.environ.get(name)
        if value is None:
            raise PermissionError(f"no plugin-scoped secret supplied for {name}")
        values[name] = value
    return values


class PluginLoader:
    """Binds workspace/actor-aware services, encrypted secret sources, and sandboxed hosts."""

    def __init__(
        self,
        kernel,
        *,
        workspace=None,
        broker_call=None,
        audit=None,
        default_secret_source=None,
        timeout=10.0,
        sandbox_mode="bwrap",
    ):
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("expected positive finite RPC timeout")
        if sandbox_mode not in _VALID_LOADER_SANDBOX_MODES:
            raise ValueError(f"unsupported sandbox_mode: {sandbox_mode!r}")
        self.kernel = kernel
        self.workspace = workspace
        self.broker_call = broker_call
        self.audit = audit
        self.default_secret_source = default_secret_source
        self.timeout = timeout
        self.sandbox_mode = sandbox_mode
        self._deaths = defaultdict(deque)
        self._hosts = {}
        self._lock = threading.RLock()
        self._registration_lock = threading.RLock()

    def _effective_secret_source(self, explicit_source):
        if explicit_source is not None:
            return explicit_source
        if self.default_secret_source is None:
            return None

        def _combined(name: str):
            val = self.default_secret_source(name)
            if val is not None:
                return val
            if name.startswith("PLUGIN_"):
                return os.environ.get(name)
            return None

        return _combined

    def _prepare(self, directory, approved_permissions, owner_granted_tier1, secret_source):
        path = Path(directory)
        fd = _open_directory(path)
        try:
            manifest, legacy = _read_manifest(fd, path.name, approved_permissions, path)
            if manifest.permissions.external_control == "tier1" and owner_granted_tier1 is not True:
                raise PermissionError("Tier 1 requires explicit install-time Owner approval")
            eff_source = self._effective_secret_source(secret_source)
            values = _secret_values(manifest.permissions.secrets, eff_source)
            return PluginHost(
                self.kernel,
                manifest,
                fd,
                plugin_path=path.absolute(),
                legacy=legacy,
                secret_values=values,
                owner_granted_tier1=owner_granted_tier1,
                workspace=self.workspace,
                broker_call=self.broker_call,
                audit=self.audit,
                timeout=self.timeout,
                deaths=self._deaths[manifest.id],
                registration_lock=self._registration_lock,
                sandbox_mode=self.sandbox_mode,
            )
        except BaseException:
            _close_directory_fd(fd)
            raise

    def _mount(self, host):
        try:
            scope = self.kernel.mount(host.manifest, host.apply)
        except BaseException:
            host.close()
            raise
        self._hosts[host.manifest.id] = scope
        return host

    def mount(
        self,
        directory,
        *,
        approved_permissions=None,
        owner_granted_tier1=False,
        secret_source=None,
        expected_id=None,
    ):
        with self._lock:
            host = self._prepare(directory, approved_permissions, owner_granted_tier1, secret_source)
            if expected_id is not None and expected_id != host.manifest.id:
                host.close()
                raise PermissionError("approved plugin identity has changed")
            return self._mount(host)

    def reload(
        self,
        plugin_id,
        directory,
        *,
        approved_permissions=None,
        owner_granted_tier1=False,
        secret_source=None,
    ):
        with self._lock:
            host = self._prepare(directory, approved_permissions, owner_granted_tier1, secret_source)
            if host.manifest.id != plugin_id:
                host.close()
                raise ValueError("reload must preserve plugin id")
            self.unmount(plugin_id)
            return self._mount(host)

    def unmount(self, plugin_id):
        with self._lock:
            scope = self._hosts.pop(plugin_id, None)
            if scope is not None and self.kernel._scopes.get(plugin_id) is scope:
                self.kernel.unmount(plugin_id)

    def mount_repo(self, root, *, approvals=None):
        """Mount a checkout or collection atomically. Approvals are keyed by checkout directory name."""
        root = Path(root)
        with self._lock:
            def has_manifest(path):
                return any((path / filename).is_file() for filename in ("plugin.yaml", "plugin.yml"))

            dirs = (
                [root]
                if has_manifest(root)
                else sorted(p for p in root.iterdir() if not p.name.startswith(".") and has_manifest(p))
            )
            mounted = []
            try:
                for path in dirs:
                    grant = (approvals or {}).get(path.name, {})
                    host = self.mount(
                        path,
                        approved_permissions=grant.get("approved_permissions") or grant.get("permissions"),
                        owner_granted_tier1=grant.get("owner_granted_tier1", False),
                        secret_source=grant.get("secret_source"),
                        expected_id=grant.get("id"),
                    )
                    mounted.append(host)
                return tuple(mounted)
            except BaseException:
                for h in reversed(mounted):
                    self.unmount(h.manifest.id)
                raise
