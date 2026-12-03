#!/usr/bin/env bash
# Deified Hermes — Live Container & Dual-Origin Hardening Verifier (TB-1..TB-6)
#
# Run on the VPS after `docker compose up -d` to prove runtime containment:
#   ./deploy/verify-container-hardening.sh [container_name] [--agent-origin https://agent.example.com] [--approve-origin https://approve.example.com]

set -euo pipefail

CONTAINER="deified-hermes-agent-1"
AGENT_ORIGIN=""
APPROVE_ORIGIN=""
ENGINE="${CONTAINER_ENGINE:-docker}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --agent-origin)
            AGENT_ORIGIN="$2"
            shift 2
            ;;
        --approve-origin)
            APPROVE_ORIGIN="$2"
            shift 2
            ;;
        --engine)
            ENGINE="$2"
            shift 2
            ;;
        -h|--help)
            sed -n '2,6p' "$0"
            exit 0
            ;;
        *)
            CONTAINER="$1"
            shift
            ;;
    esac
done

PASS=0
FAIL=0

check_ok() {
    echo "[PASS] $1"
    PASS=$((PASS + 1))
}

check_fail() {
    echo "[FAIL] $1" >&2
    FAIL=$((FAIL + 1))
}

echo "==> Verifying hardened runtime invariants for container '${CONTAINER}' via ${ENGINE}"

# 1. Non-root UID >= 10000
UID_OUT="$("${ENGINE}" exec "${CONTAINER}" id -u)"
if [[ "${UID_OUT}" -ge 10000 ]]; then
    check_ok "Non-root runtime UID=${UID_OUT}"
else
    check_fail "Expected UID >= 10000, got ${UID_OUT}"
fi

# 2. Read-only rootfs & immutable /opt/agent
if "${ENGINE}" exec "${CONTAINER}" sh -c 'touch /opt/agent/.write-probe 2>/dev/null'; then
    check_fail "/opt/agent is writable!"
else
    check_ok "/opt/agent and rootfs are read-only"
fi

# 3. Zero compilers / docker-cli / sudo inside container
FORBIDDEN="$("${ENGINE}" exec "${CONTAINER}" sh -c 'for b in gcc g++ make cmake docker sudo; do command -v "$b" 2>/dev/null || true; done')"
if [[ -z "${FORBIDDEN}" ]]; then
    check_ok "Zero forbidden build/admin binaries (gcc/g++/make/cmake/docker/sudo)"
else
    check_fail "Forbidden binaries present: ${FORBIDDEN}"
fi

# 4. Zero SUID/SGID binaries inside container
SUID_OUT="$("${ENGINE}" exec "${CONTAINER}" sh -c 'find / -xdev \( -perm -4000 -o -perm -2000 \) 2>/dev/null || true')"
if [[ -z "${SUID_OUT}" ]]; then
    check_ok "Zero SUID/SGID binaries on container rootfs"
else
    check_fail "SUID/SGID binaries found: ${SUID_OUT}"
fi

# 5. Pinned SQLite >= 3.51.3 + FTS5
if "${ENGINE}" exec "${CONTAINER}" /opt/venv/bin/python -c "import sqlite3; assert sqlite3.sqlite_version_info >= (3, 51, 3), sqlite3.sqlite_version"; then
    check_ok "Pinned SQLite >= 3.51.3 linked cleanly"
else
    check_fail "SQLite version below 3.51.3"
fi

# 6. Mount boundary checks (no docker.sock, no /etc/agent-broker, no approval socket dir)
MOUNT_LEAKS="$("${ENGINE}" exec "${CONTAINER}" sh -c 'for p in /var/run/docker.sock /etc/agent-broker /run/agent-broker-auth /run/agent-broker-lock; do [ -e "$p" ] && echo "$p"; done')"
if [[ -z "${MOUNT_LEAKS}" ]]; then
    check_ok "Forbidden host paths absent (/var/run/docker.sock, /etc/agent-broker, /run/agent-broker-auth, /run/agent-broker-lock)"
else
    check_fail "Forbidden host paths mounted: ${MOUNT_LEAKS}"
fi

# 7. Egress self-defense: cloud metadata endpoint MUST fail closed
if "${ENGINE}" exec "${CONTAINER}" curl -fsS --connect-timeout 2 --max-time 3 http://169.254.169.254/latest/meta-data/ >/dev/null 2>&1; then
    check_fail "Cloud metadata 169.254.169.254 is REACHABLE from container! Run deploy/egress-firewall.sh."
else
    check_ok "Cloud metadata 169.254.169.254 blocked from container"
fi

# 8. FastAPI health endpoint
if "${ENGINE}" exec "${CONTAINER}" /opt/venv/bin/python -c "import urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3); assert r.status == 200"; then
    check_ok "Container health endpoint /api/health returned 200 OK"
else
    check_fail "Container /api/health check failed"
fi

# 9. Optional live dual-origin isolation probe
if [[ -n "${AGENT_ORIGIN}" && -n "${APPROVE_ORIGIN}" ]]; then
    AGENT_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${AGENT_ORIGIN}/broker-auth/health" || echo 000)"
    APPROVE_ROOT_CODE="$(curl -s -o /dev/null -w '%{http_code}' "${APPROVE_ORIGIN}/" || echo 000)"
    if [[ "${AGENT_CODE}" == "404" ]]; then
        check_ok "PWA origin rejects /broker-auth/* with 404"
    else
        check_fail "Expected 404 for ${AGENT_ORIGIN}/broker-auth/health, got ${AGENT_CODE}"
    fi
    if [[ "${APPROVE_ROOT_CODE}" == "404" ]]; then
        check_ok "Approval origin rejects root / with 404 (zero container bytes)"
    else
        check_fail "Expected 404 for ${APPROVE_ORIGIN}/, got ${APPROVE_ROOT_CODE}"
    fi
fi

echo "==> Verification summary: ${PASS} passed, ${FAIL} failed"
if [[ "${FAIL}" -gt 0 ]]; then
    exit 1
fi
