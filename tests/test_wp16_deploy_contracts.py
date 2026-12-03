"""WP-04 & WP-16 Deploy Pack & Trust-Boundary (TB-1..TB-6) Contract Tests.

Verifies static and behavioral guarantees of the hardened VPS deployment pack:
- deploy/Dockerfile (pinned digest, SQLite >= 3.51.3 + SHA-256, non-root UID 10001,
  zero compilers/docker-cli/sudo in runtime stage, SUID strip, immutable /opt, tini PID 1)
- deploy/compose.yaml & deploy/compose.tailscale.yaml (read_only, cap_drop ALL,
  no-new-privileges, bounded tmpfs, no forbidden host mounts, strict caddy/agent split)
- deploy/Caddyfile (strict dual-origin isolation: AGENT_DOMAIN vs APPROVE_DOMAIN)
- deploy/policy.example.yaml (strict JSON subset accepted by broker/internal/policy.Parse)
- deploy/agent-broker.service (systemd hardening + caddy group ownership on auth dir)
- deploy/egress-firewall.sh, install-broker.sh, verify-container-hardening.sh (syntax & rules)
- hermes_cli.main user create/list & doctor against isolated temp DEIFY_DATA_ROOT
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DEPLOY_DIR = REPO_ROOT / "deploy"


def _read(rel: str) -> str:
    return (DEPLOY_DIR / rel).read_text(encoding="utf-8")


def test_dockerfile_hardening_invariants():
    """G-CONT-1: Multi-stage Dockerfile enforces pinned SQLite, non-root, no compilers/SUID/docker-cli."""
    content = _read("Dockerfile")

    # Pinned base image digest & pinned SQLite >= 3.51.3 with SHA-256 check
    assert "@sha256:" in content
    assert "SQLITE_AUTOCONF_VERSION=3530400" in content
    assert "sha256sum -c /tmp/sqlite.sha256" in content
    assert "sqlite3.sqlite_version_info >= (3, 51, 3)" in content
    assert "-DSQLITE_ENABLE_FTS5" in content
    assert "-DSQLITE_SECURE_DELETE" in content

    # Isolate the final runtime stage text
    runtime_idx = content.index("AS runtime")
    runtime_stage = content[runtime_idx:]

    # Runtime stage MUST NOT install compilers, docker-cli, or sudo
    apt_blocks = re.findall(r"apt-get[^\n]*install[^\n]*(?:\\\n[^\n]*)*", runtime_stage)
    assert apt_blocks, "Expected apt-get install block in runtime stage"
    joined_apt = "\n".join(apt_blocks)
    for forbidden in ("build-essential", "gcc", "g++", "make", "cmake", "docker-cli", "sudo"):
        assert not re.search(rf"(?<![\w-]){re.escape(forbidden)}(?![\w-])", joined_apt), (
            f"Forbidden package {forbidden!r} installed in runtime stage"
        )

    # Non-root UID 10001, immutable /opt, SUID/SGID stripping, tini PID 1, container_subprocess mode
    assert "USER 10001:10001" in runtime_stage
    assert "chmod -R a-w /opt/agent /opt/venv" in runtime_stage
    assert "-perm -4000" in runtime_stage and "chmod a-s" in runtime_stage
    assert 'ENTRYPOINT ["/usr/bin/tini", "--"]' in runtime_stage
    assert 'DEIFY_PLUGIN_SANDBOX_MODE="container_subprocess"' in runtime_stage
    assert 'DEIFY_STATIC_DIR="/opt/agent/frontend/dist"' in runtime_stage
    assert "HEALTHCHECK" in runtime_stage and "/api/health" in runtime_stage


def test_compose_hardening_and_mount_boundaries():
    """G-CONT-1 & TB-2/TB-3: Compose enforces rootless read-only agent and forbids dangerous mounts."""
    data = yaml.safe_load(_read("compose.yaml"))
    services = data["services"]

    agent = services["agent"]
    assert agent["read_only"] is True
    assert "ALL" in agent["cap_drop"]
    assert "no-new-privileges:true" in agent["security_opt"]
    assert agent["pids_limit"] <= 512
    assert "mem_limit" in agent
    assert "10001" in str(agent["user"])
    assert any(str(t).startswith("/tmp:") for t in agent["tmpfs"])
    assert any(str(p).startswith("127.0.0.1:8000:") for p in agent["ports"])
    assert not any(str(p).startswith("0.0.0.0:") or str(p) == "8000:8000" for p in agent["ports"])

    # Agent volumes: ONLY /data and restart-safe /run/agent-broker:ro
    agent_vols = [str(v) for v in agent["volumes"]]
    assert "agent_data:/data" in agent_vols
    assert "/run/agent-broker:/run/agent-broker:ro" in agent_vols
    assert len(agent_vols) == 2

    # Never mount docker.sock, host /, /etc/agent-broker, /run/agent-broker-auth, or lock dir into agent
    all_service_vols = [
        str(v)
        for svc in services.values()
        for v in svc.get("volumes", [])
    ]
    for forbidden_anywhere in ("/var/run/docker.sock", "/etc/agent-broker", "/run/agent-broker-lock"):
        assert not any(forbidden_anywhere in v for v in all_service_vols)
    assert not any("/run/agent-broker-auth" in v for v in agent_vols)
    assert not any(v.startswith("/:") for v in all_service_vols)

    # Caddy runs under 'public' profile, mounts ONLY approve socket dir, and is NOT managed-by=deified-agent
    caddy = services["caddy"]
    assert "public" in caddy["profiles"]
    assert caddy["read_only"] is True
    assert "ALL" in caddy["cap_drop"]
    assert "no-new-privileges:true" in caddy["security_opt"]
    assert any("/run/agent-broker-auth:/run/agent-broker-auth:ro" in str(v) for v in caddy["volumes"])
    assert "managed-by=deified-agent" not in [str(x) for x in caddy.get("labels", [])]

    # Optional profiles exist
    assert "searxng" in services["searxng"]["profiles"]
    assert "local-voice" in services["asr"]["profiles"]
    assert "local-voice" in services["tts"]["profiles"]

    # Tailscale override parses cleanly and stays loopback-only
    ts_raw = _read("compose.tailscale.yaml").replace("!override", "")
    ts_data = yaml.safe_load(ts_raw)
    assert ts_data["services"]["agent"]["ports"] == ["127.0.0.1:8000:8000"]


def test_caddyfile_dual_origin_isolation():
    """TB-3 & G-UI-1: AGENT_DOMAIN and APPROVE_DOMAIN are strictly isolated in Caddyfile."""
    caddyfile = "\n".join(
        line for line in _read("Caddyfile").splitlines() if not line.lstrip().startswith("#")
    )

    agent_block_start = caddyfile.index("{$AGENT_DOMAIN} {")
    approve_block_start = caddyfile.index("{$APPROVE_DOMAIN} {")
    assert agent_block_start < approve_block_start

    agent_block = caddyfile[agent_block_start:approve_block_start]
    approve_block = caddyfile[approve_block_start:]

    # AGENT_DOMAIN must block /broker-auth/* and NEVER talk to approve.sock
    assert "/broker-auth/*" in agent_block
    assert "respond" in agent_block and "404" in agent_block
    assert "approve.sock" not in agent_block
    assert "Strict-Transport-Security" in agent_block
    assert "X-Content-Type-Options" in agent_block
    assert "Referrer-Policy" in agent_block

    # APPROVE_DOMAIN must proxy ONLY /broker-auth/* to approve.sock, return 404 otherwise,
    # and NEVER proxy to the agent container
    assert "unix//run/agent-broker-auth/approve.sock" in approve_block
    assert "AGENT_UPSTREAM" not in approve_block
    assert "agent:8000" not in approve_block
    assert 'respond "Not Found" 404' in approve_block
    assert "Content-Security-Policy" in approve_block
    assert "Cross-Origin-Opener-Policy" in approve_block
    assert "Cache-Control" in approve_block


def test_broker_policy_example_and_systemd_unit():
    """TB-2: policy.example.yaml is strict valid JSON matching broker schema; systemd unit is hardened."""
    policy = json.loads(_read("policy.example.yaml"))
    assert policy["tier1_hmac_key_file"] == "/etc/agent-broker/tier1.key"
    assert policy["allowed_peer_uids"] == [10001]
    assert policy["allowed_peer_gids"] == [10001]
    assert policy["tier1_container_label"] == "managed-by=deified-agent"

    unit = _read("agent-broker.service")
    assert "User=broker" in unit
    assert "Group=agent-container" in unit
    assert "ExecStartPre=+/usr/bin/chgrp caddy /run/agent-broker-auth" in unit
    assert "RuntimeDirectoryPreserve=yes" in unit
    assert "ProtectSystem=strict" in unit
    assert "NoNewPrivileges=yes" in unit
    assert "RestrictAddressFamilies=AF_UNIX AF_NETLINK" in unit


def test_shell_scripts_syntax_and_egress_self_defense():
    """G-CONT-1: All deploy scripts pass bash -n; egress firewall blocks metadata/host without censoring outbound."""
    scripts = ("egress-firewall.sh", "install-broker.sh", "verify-container-hardening.sh")
    for name in scripts:
        path = DEPLOY_DIR / name
        assert path.exists()
        assert os.access(path, os.X_OK), f"{name} must be executable"
        res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
        assert res.returncode == 0, f"bash -n failed for {name}: {res.stderr}"

    # Verify egress firewall dry-run ruleset
    dry = subprocess.run(
        [str(DEPLOY_DIR / "egress-firewall.sh"), "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry.returncode == 0, dry.stderr
    ruleset = dry.stdout
    assert "169.254.169.254/32" in ruleset
    assert "169.254.0.0/16" in ruleset
    assert "fd00:ec2::254/128" in ruleset
    assert "fe80::/10" in ruleset
    assert 'iifname "br-deify"' in ruleset
    # Operator-freedom invariant: forward chain keeps policy accept (never default-drop outbound research)
    assert "hook forward priority -10; policy accept;" in ruleset

    # Verify installer dry-run completes cleanly
    inst = subprocess.run(
        [str(DEPLOY_DIR / "install-broker.sh"), "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert inst.returncode == 0, inst.stderr
    assert "enroll-owner" in inst.stdout
    assert "setfacl -m u:broker:r /etc/agent-broker/owner_credentials.json" in inst.stdout


def test_cli_user_bootstrap_and_doctor(tmp_path: Path):
    """Standalone `python -m core` CLI workflow: user create -> user list -> doctor."""
    env = os.environ.copy()
    env["DEIFY_DATA_ROOT"] = str(tmp_path / "data")
    env["DEIFY_PLUGIN_SANDBOX_MODE"] = "container_subprocess"

    create = subprocess.run(
        [
            sys.executable,
            "-m",
            "core",
            "--dev-http",
            "user",
            "create",
            "--username",
            "owner",
            "--display-name",
            "VPS Owner",
            "--role",
            "owner",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert create.returncode == 0, create.stderr
    created_json = json.loads(create.stdout)
    assert created_json["username"] == "owner"
    assert "otpauth://totp/" in created_json["otpauth_uri"]

    listed = subprocess.run(
        [sys.executable, "-m", "core", "--dev-http", "user", "list"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert listed.returncode == 0, listed.stderr
    rows = json.loads(listed.stdout)
    assert len(rows) == 1
    assert rows[0]["username"] == "owner"

    doctor = subprocess.run(
        [sys.executable, "-m", "core", "doctor"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert doctor.returncode == 0, doctor.stderr
    doc = json.loads(doctor.stdout)
    assert doc["effective_sandbox_mode"] == "container_subprocess"
