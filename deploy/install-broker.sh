#!/usr/bin/env bash
# Deified Hermes — Idempotent Host Broker Installer (TB-2 / TB-3)
#
# Provisions on the bare VPS host:
#   - agent-container group (GID 10001 default), caddy group, broker system user
#   - Static Go binary at /usr/local/sbin/agent-broker (0755 root:root)
#   - /etc/agent-broker (0750 root:root) with policy.yaml (0640) and 32-byte tier1.key (0640)
#   - POSIX ACL granting user 'broker' read-only access to policy.yaml & tier1.key
#   - systemd unit /etc/systemd/system/agent-broker.service enabled & started
#
# Usage:
#   sudo ./deploy/install-broker.sh [--binary /path/to/agent-broker] [--agent-uid 10001] [--agent-gid 10001] [--dry-run]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BINARY_SRC=""
AGENT_UID="10001"
AGENT_GID="10001"
DRY_RUN="0"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary)
            BINARY_SRC="$2"
            shift 2
            ;;
        --agent-uid)
            AGENT_UID="$2"
            shift 2
            ;;
        --agent-gid)
            AGENT_GID="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN="1"
            shift
            ;;
        -h|--help)
            sed -n '2,14p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

run() {
    if [[ "$DRY_RUN" == "1" ]]; then
        printf '[dry-run] %s\n' "$*"
    else
        "$@"
    fi
}

if [[ "$DRY_RUN" != "1" && "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "Error: $0 must be run as root (or pass --dry-run)." >&2
    exit 1
fi

# 1. Build static agent-broker binary if no prebuilt binary was passed
TMP_BUILD=""
cleanup() {
    if [[ -n "$TMP_BUILD" && -f "$TMP_BUILD" ]]; then
        rm -f "$TMP_BUILD"
    fi
}
trap cleanup EXIT

if [[ -z "$BINARY_SRC" ]]; then
    if [[ "$DRY_RUN" == "1" ]]; then
        echo "[dry-run] (cd ${REPO_ROOT}/broker && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /usr/local/sbin/agent-broker ./cmd/agent-broker)"
        BINARY_SRC="/tmp/agent-broker-dryrun"
    else
        if ! command -v go >/dev/null 2>&1; then
            echo "Error: go toolchain not found; pass --binary /path/to/prebuilt/agent-broker" >&2
            exit 1
        fi
        GO_VER="$(go env GOVERSION 2>/dev/null || go version | awk '{print $3}')"
        GO_MINOR="$(printf '%s' "$GO_VER" | sed -E 's/^go1\.([0-9]+).*/\1/')"
        if [[ "$GO_MINOR" =~ ^[0-9]+$ ]] && (( GO_MINOR < 22 )); then
            echo "Error: Go >= 1.22 required to build broker (found ${GO_VER}); upgrade Go or pass --binary." >&2
            exit 1
        fi
        TMP_BUILD="$(mktemp /tmp/agent-broker-build.XXXXXX)"
        (
            cd "${REPO_ROOT}/broker"
            CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$TMP_BUILD" ./cmd/agent-broker
        )
        BINARY_SRC="$TMP_BUILD"
    fi
fi

# 2. Provision host groups and broker system account idempotently
if ! getent group agent-container >/dev/null 2>&1; then
    run groupadd --gid "${AGENT_GID}" agent-container
fi
if ! getent group caddy >/dev/null 2>&1; then
    run groupadd --system caddy
fi
if ! id -u broker >/dev/null 2>&1; then
    run useradd --system --gid agent-container --no-create-home --shell /usr/sbin/nologin broker
fi

# 3. Install static binary
run install -o root -g root -m 0755 "${BINARY_SRC}" /usr/local/sbin/agent-broker

# 4. Provision /etc/agent-broker (host-only, NEVER mounted into container)
run install -d -o root -g root -m 0750 /etc/agent-broker

if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] generate 32-byte /etc/agent-broker/tier1.key (root:root 0640) if absent"
    echo "[dry-run] write /etc/agent-broker/policy.yaml (root:root 0640) with peer UID=${AGENT_UID} GID=${AGENT_GID} if absent"
else
    if [[ ! -f /etc/agent-broker/tier1.key ]]; then
        umask 0177
        head -c 32 /dev/urandom > /etc/agent-broker/tier1.key
        chown root:root /etc/agent-broker/tier1.key
        chmod 0640 /etc/agent-broker/tier1.key
    fi
    if [[ ! -f /etc/agent-broker/policy.yaml ]]; then
        sed -e "s/10001/${AGENT_UID}/" "${SCRIPT_DIR}/policy.example.yaml" | \
            awk -v gid="${AGENT_GID}" '{ if ($0 ~ /allowed_peer_gids/) { sub(/\[[0-9]+\]/, "[" gid "]") } print }' \
            > /etc/agent-broker/policy.yaml
        chown root:root /etc/agent-broker/policy.yaml
        chmod 0640 /etc/agent-broker/policy.yaml
    fi
fi

# Grant user 'broker' least-privilege read/traverse ACL without relaxing root:root ownership
if command -v setfacl >/dev/null 2>&1; then
    run setfacl -m u:broker:rx /etc/agent-broker
    run setfacl -m u:broker:r /etc/agent-broker/policy.yaml
    run setfacl -m u:broker:r /etc/agent-broker/tier1.key
else
    echo "Warning: setfacl not installed (install package 'acl' so broker can read root:root 0640 policy/key)." >&2
fi

# 5. Install and start systemd unit
run install -o root -g root -m 0644 "${SCRIPT_DIR}/agent-broker.service" /etc/systemd/system/agent-broker.service
run systemctl daemon-reload
run systemctl enable --now agent-broker.service

CADDY_GID="$(getent group caddy | cut -d: -f3 || echo 999)"
cat <<EOF

[OK] agent-broker installed and enabled.
Detected host CADDY_GID=${CADDY_GID} (set CADDY_GID=${CADDY_GID} in deploy/.env if using Compose --profile public).

Next step — enroll the host Owner for Tier 2 WebAuthn/TOTP approvals on a private host TTY:
  sudo /usr/local/sbin/agent-broker enroll-owner \\
    --origin https://approve.example.com \\
    --pwa-origin https://agent.example.com \\
    --rp-id approve.example.com \\
    --actor <owner_user_id>
  sudo setfacl -m u:broker:r /etc/agent-broker/owner_credentials.json
  sudo systemctl restart agent-broker.service
EOF
