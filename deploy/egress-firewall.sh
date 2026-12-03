#!/usr/bin/env bash
# Deified Hermes — Host Egress Self-Defense Firewall (TB-1 / G-CONT-1)
#
# Blocks ONLY cloud metadata, link-local, and host-loopback/admin surfaces from
# the agent container bridge (br-deify / 172.28.0.0/24).
#
# Operator-Freedom Invariant:
#   Normal outbound TCP/UDP/HTTPS/ICMP traffic to authorized external targets
#   (security research, nmap/nuclei/curl, GitHub, LLM APIs) is NEVER blocked.
#
# Usage:
#   sudo ./deploy/egress-firewall.sh [--apply | --remove | --status | --dry-run]

set -euo pipefail

DEIFY_BRIDGE="${DEIFY_BRIDGE:-br-deify}"
DEIFY_SUBNET="${DEIFY_SUBNET:-172.28.0.0/24}"
ACTION="apply"

for arg in "$@"; do
    case "$arg" in
        --apply)   ACTION="apply" ;;
        --remove)  ACTION="remove" ;;
        --status)  ACTION="status" ;;
        --dry-run) ACTION="dry-run" ;;
        -h|--help)
            sed -n '2,12p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown argument: $arg" >&2
            exit 2
            ;;
    esac
done

generate_nft_ruleset() {
    cat <<EOF
table inet deify_egress {
    chain forward {
        type filter hook forward priority -10; policy accept;

        # Always permit return traffic
        ct state established,related accept

        # Block cloud metadata & link-local ranges from agent container bridge
        iifname "${DEIFY_BRIDGE}" ip daddr 169.254.169.254/32 counter reject with icmp type admin-prohibited
        iifname "${DEIFY_BRIDGE}" ip daddr 169.254.0.0/16 counter reject with icmp type admin-prohibited
        iifname "${DEIFY_BRIDGE}" ip daddr 100.100.100.200/32 counter reject with icmp type admin-prohibited
        iifname "${DEIFY_BRIDGE}" ip6 daddr fd00:ec2::254/128 counter reject with icmpv6 type admin-prohibited
        iifname "${DEIFY_BRIDGE}" ip6 daddr fe80::/10 counter reject with icmpv6 type admin-prohibited

        # Source-subnet defense in depth (covers routed packets even if bridge name changes)
        ip saddr ${DEIFY_SUBNET} ip daddr 169.254.169.254/32 counter reject with icmp type admin-prohibited
        ip saddr ${DEIFY_SUBNET} ip daddr 169.254.0.0/16 counter reject with icmp type admin-prohibited
        ip saddr ${DEIFY_SUBNET} ip daddr 100.100.100.200/32 counter reject with icmp type admin-prohibited
    }

    chain input {
        type filter hook input priority -10; policy accept;

        # Permit established connections and DNS resolver queries if host-served
        iifname "${DEIFY_BRIDGE}" ct state established,related accept
        iifname "${DEIFY_BRIDGE}" udp dport 53 accept
        iifname "${DEIFY_BRIDGE}" tcp dport 53 accept

        # Block container traffic targeting VPS host services (SSH, localhost admin ports, etc.)
        iifname "${DEIFY_BRIDGE}" counter reject with icmp type admin-prohibited
    }
}
EOF
}

if [[ "$ACTION" == "dry-run" ]]; then
    echo "# Dry-run nftables ruleset (bridge=${DEIFY_BRIDGE}, subnet=${DEIFY_SUBNET}):"
    generate_nft_ruleset
    exit 0
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "Error: $0 must be run as root (or pass --dry-run)." >&2
    exit 1
fi

if command -v nft >/dev/null 2>&1; then
    case "$ACTION" in
        apply)
            nft delete table inet deify_egress 2>/dev/null || true
            generate_nft_ruleset | nft -f -
            echo "[OK] Applied nftables table 'inet deify_egress' for ${DEIFY_BRIDGE} (${DEIFY_SUBNET})."
            ;;
        remove)
            nft delete table inet deify_egress 2>/dev/null || true
            echo "[OK] Removed nftables table 'inet deify_egress'."
            ;;
        status)
            nft list table inet deify_egress
            ;;
    esac
    exit 0
fi

# Fallback to iptables / ip6tables when nft is unavailable
if command -v iptables >/dev/null 2>&1; then
    case "$ACTION" in
        apply)
            iptables -N DEIFY_EGRESS 2>/dev/null || iptables -F DEIFY_EGRESS
            iptables -C DOCKER-USER -i "${DEIFY_BRIDGE}" -j DEIFY_EGRESS 2>/dev/null || \
                iptables -I DOCKER-USER 1 -i "${DEIFY_BRIDGE}" -j DEIFY_EGRESS
            iptables -A DEIFY_EGRESS -d 169.254.169.254/32 -j REJECT --reject-with icmp-admin-prohibited
            iptables -A DEIFY_EGRESS -d 169.254.0.0/16 -j REJECT --reject-with icmp-admin-prohibited
            iptables -A DEIFY_EGRESS -d 100.100.100.200/32 -j REJECT --reject-with icmp-admin-prohibited
            iptables -A DEIFY_EGRESS -j RETURN

            iptables -N DEIFY_HOST_INPUT 2>/dev/null || iptables -F DEIFY_HOST_INPUT
            iptables -C INPUT -i "${DEIFY_BRIDGE}" -j DEIFY_HOST_INPUT 2>/dev/null || \
                iptables -I INPUT 1 -i "${DEIFY_BRIDGE}" -j DEIFY_HOST_INPUT
            iptables -A DEIFY_HOST_INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
            iptables -A DEIFY_HOST_INPUT -p udp --dport 53 -j ACCEPT
            iptables -A DEIFY_HOST_INPUT -p tcp --dport 53 -j ACCEPT
            iptables -A DEIFY_HOST_INPUT -j REJECT --reject-with icmp-admin-prohibited

            if command -v ip6tables >/dev/null 2>&1; then
                ip6tables -N DEIFY_EGRESS6 2>/dev/null || ip6tables -F DEIFY_EGRESS6
                ip6tables -C FORWARD -i "${DEIFY_BRIDGE}" -j DEIFY_EGRESS6 2>/dev/null || \
                    ip6tables -I FORWARD 1 -i "${DEIFY_BRIDGE}" -j DEIFY_EGRESS6
                ip6tables -A DEIFY_EGRESS6 -d fd00:ec2::254/128 -j REJECT --reject-with icmp6-adm-prohibited
                ip6tables -A DEIFY_EGRESS6 -d fe80::/10 -j REJECT --reject-with icmp6-adm-prohibited
                ip6tables -A DEIFY_EGRESS6 -j RETURN
            fi
            echo "[OK] Applied iptables/ip6tables self-defense chains for ${DEIFY_BRIDGE}."
            ;;
        remove)
            iptables -D DOCKER-USER -i "${DEIFY_BRIDGE}" -j DEIFY_EGRESS 2>/dev/null || true
            iptables -F DEIFY_EGRESS 2>/dev/null || true
            iptables -X DEIFY_EGRESS 2>/dev/null || true
            iptables -D INPUT -i "${DEIFY_BRIDGE}" -j DEIFY_HOST_INPUT 2>/dev/null || true
            iptables -F DEIFY_HOST_INPUT 2>/dev/null || true
            iptables -X DEIFY_HOST_INPUT 2>/dev/null || true
            if command -v ip6tables >/dev/null 2>&1; then
                ip6tables -D FORWARD -i "${DEIFY_BRIDGE}" -j DEIFY_EGRESS6 2>/dev/null || true
                ip6tables -F DEIFY_EGRESS6 2>/dev/null || true
                ip6tables -X DEIFY_EGRESS6 2>/dev/null || true
            fi
            echo "[OK] Removed iptables/ip6tables self-defense chains."
            ;;
        status)
            iptables -L DEIFY_EGRESS -n -v
            iptables -L DEIFY_HOST_INPUT -n -v
            ;;
    esac
    exit 0
fi

echo "Error: neither nft nor iptables found on host." >&2
exit 1
