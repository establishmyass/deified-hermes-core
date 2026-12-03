# Deified Hermes — Hardened VPS Deployment Runbook

Deploy **Deified Hermes** on a Linux VPS (recommended: Debian 12/13 or Ubuntu 24.04, 4–8 GB RAM, 2+ vCPU, Docker Engine + Compose plugin or Podman Compose, `nftables`, `acl`).

---

## Architecture & Trust Boundaries

| Surface | Location | Purpose |
| :--- | :--- | :--- |
| **Agent Runtime + PWA** | Rootless container (`UID 10001`, `read_only: true`, `cap_drop: [ALL]`) | FastAPI server, React PWA, SQLite (`>= 3.51.3`), isolated plugins, per-workspace Chromium |
| **VPS Host Broker** | Bare host systemd service (`User=broker`, static Go binary) | Enforces Tier 0/1 allowlists (`SO_PEERCRED` + HMAC principal) & Tier 2 WebAuthn/TOTP |
| **PWA Origin (`https://agent.<domain>`)** | Reverse-proxied by Caddy → `agent:8000` | Team workspaces, chat, files, LLM providers, plugins (`/broker-auth/*` returns `404`) |
| **Approval Origin (`https://approve.<domain>`)** | Reverse-proxied by Caddy → `unix//run/agent-broker-auth/approve.sock` | Broker-exclusive Tier 2 WebAuthn/TOTP approvals (serves **zero** container bytes) |

> **Security vs. Operator Freedom:** The container cannot escape to the VPS host, read cloud metadata (`169.254.169.254`), or forge Tier 2 approvals. Normal outbound traffic (security research tools, `curl`, `nmap`, `nuclei`, GitHub, LLM APIs) is **never** censored.

---

## Step 1 — DNS & Host Prerequisites

1. Point **two distinct hostnames** to your VPS IPv4/IPv6 address (mandatory for browser origin isolation `TB-3`/`TB-6`):
   - `agent.example.com` → PWA & API
   - `approve.example.com` → Broker-exclusive Tier 2 approval surface
2. Install prerequisites on the VPS:
   ```bash
   sudo apt-get update
   sudo apt-get install -y acl curl git nftables
   # Plus Docker Engine + docker-compose-plugin (and Go >= 1.24 if building agent-broker on host)
   ```

---

## Step 2 — Install the Go Host Broker & Egress Firewall

```bash
# 1. Build and install /usr/local/sbin/agent-broker, /etc/agent-broker/*, and systemd unit
sudo ./deploy/install-broker.sh

# 2. Apply container egress self-defense rules (blocks metadata/link-local/host admin ports)
sudo ./deploy/egress-firewall.sh --apply
sudo ./deploy/egress-firewall.sh --status
```

Note the `Detected host CADDY_GID=<gid>` printed by `install-broker.sh` — put that value in `deploy/.env` if running Caddy via Compose `--profile public`.

> **Rootless Docker / User-Namespace Remapping:** If your container engine remaps container UID `10001` to a subordinate host UID (e.g., `110001`), edit `/etc/agent-broker/policy.yaml` so `allowed_peer_uids` and `allowed_peer_gids` match the host-visible UID/GID, then `sudo systemctl restart agent-broker.service`.

---

## Step 3 — Configure Environment & Start the Stack

```bash
cp deploy/.env.example deploy/.env
chmod 0600 deploy/.env
# Edit deploy/.env: set AGENT_DOMAIN, APPROVE_DOMAIN, DEIFY_ALLOWED_ORIGINS,
# DEIFY_BROKER_APPROVAL_ORIGIN, DEIFY_RP_ID, ACME_EMAIL, and CADDY_GID
```

### Mode A: Public HTTPS via Containerized Caddy (Recommended Turnkey Setup)
```bash
docker compose -f deploy/compose.yaml --env-file deploy/.env --profile public up -d --build
```

### Mode B: Private Tailnet Only (Zero Public Ports)
```bash
docker compose -f deploy/compose.yaml -f deploy/compose.tailscale.yaml --env-file deploy/.env up -d --build
```
Then configure host Caddy or `tailscale serve` so `agent.<tailnet>` proxies to `127.0.0.1:8000` and a separate `approve.<tailnet>` host proxies `/broker-auth/*` to `unix//run/agent-broker-auth/approve.sock`.

### Optional Profiles
- Private SearXNG web search: add `--profile searxng`
- Local CPU ASR/TTS voice sidecars: add `--profile local-voice`

---

## Step 4 — Bootstrap Owner Account & Enroll Tier 2 Host Auth

1. **Create the initial PWA Owner account** (prints a one-time TOTP secret + `otpauth://` URI):
   ```bash
   docker compose -f deploy/compose.yaml exec agent \
     /opt/venv/bin/python -m hermes_cli.main user create \
     --username owner --display-name "VPS Owner" --role owner
   ```
   Save the printed `id` (`<owner_user_id>`) and scan/enter the TOTP secret into your authenticator app.

2. **Run container health doctor:**
   ```bash
   docker compose -f deploy/compose.yaml exec agent \
     /opt/venv/bin/python -m hermes_cli.main doctor
   ```

3. **Enroll the host Owner for Tier 2 approvals** on a private SSH/console TTY:
   ```bash
   sudo /usr/local/sbin/agent-broker enroll-owner \
     --origin https://approve.example.com \
     --pwa-origin https://agent.example.com \
     --rp-id approve.example.com \
     --actor <owner_user_id>
   sudo setfacl -m u:broker:r /etc/agent-broker/owner_credentials.json
   sudo systemctl restart agent-broker.service
   ```
   Scan/enter this **separate** host TOTP secret into your authenticator app (optionally pass `--device /dev/hidrawX` for hardware FIDO2 passkey enrollment).

---

## Step 5 — Verify All Hardening Boundaries Live

```bash
./deploy/verify-container-hardening.sh \
  deified-hermes-agent-1 \
  --agent-origin https://agent.example.com \
  --approve-origin https://approve.example.com
```

Every check (`UID >= 10000`, read-only `/opt/agent`, zero compilers/SUID/`docker-cli`, SQLite `>= 3.51.3`, forbidden mount absence, `169.254.169.254` blocked, `/api/health` 200, dual-origin 404 isolation) must print `[PASS]`.

---

## Step 6 — Sign In & Add Your First LLM Provider

1. Open `https://agent.example.com` and sign in with `owner` + your PWA TOTP code.
2. Open **Providers** and add your LLM endpoint(s) (OpenAI / Anthropic / Gemini / OpenAI-compatible). Keys are encrypted at rest inside `/data/llm_endpoints.db` using `/data/secrets/master.key` (`0600`) and are never echoed back in full.
3. Create a workspace and start collaborating with `@agent`.

---

## Backups & Upgrades

- **Backup:** Stop `agent` briefly or snapshot the `agent_data` volume (contains `/data/deify.db`, `/data/llm_endpoints.db`, `/data/secrets/master.key`, `/data/workspaces/`). Keep `/etc/agent-broker/` backed up separately on the host.
- **Upgrade:** Pull latest `deify/main`, rebuild with `docker compose -f deploy/compose.yaml --env-file deploy/.env --profile public up -d --build`, and re-run `sudo ./deploy/install-broker.sh` when `broker/` changes.
