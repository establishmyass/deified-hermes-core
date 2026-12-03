# Deified Hermes Core (v1.0.0)

A thin, portable, security-hardened microkernel foundation for multi-vertical AI agents.

Deified Hermes Core strips away 760,000+ lines of legacy chatbot/CLI bloat down to a self-contained ~14K-line foundation (`core/` + `frontend/` + optional `broker/`). Domain verticals—cross-border e-commerce, offensive/defensive security, software engineering, VPS operations, personal assistants, financial/legal advisory—attach from the outside as isolated plugins, themes, and routing hooks without modifying Core.

## Core Architecture (5 Irreducible Primitives)

1. **Identity, Open Workspaces & Encrypted Vault (`core/storage/`)**
   - Passkey (WebAuthn ES256) + TOTP authentication and RBAC (`owner`, `member`, `viewer`).
   - Descriptor-anchored (`O_NOFOLLOW`) isolated workspace directories, open `kind` profile identifiers + JSON metadata/theme config, SQLite WAL + `FTS5` session search, immutable `audit_events`, `usage_ledger`, and Fernet-encrypted `plugin_secrets`.
2. **Deterministic Turn Engine + 5 Plugin Hooks (`core/server/agent_runner.py`, `core/tools/builtin.py`)**
   - Serialized per-session turn lock (`active_turn_lock_id`), 5 minimal workspace-jailed built-in tools (`read_file`, `write_file`, `patch`, `search_files`, `terminal` — the shell runs inside Bubblewrap seeing only the workspace's `files/`), and automatic `.scratch/` file offloading for oversized tool outputs.
   - Five live Cordis-style turn hooks (`turn.before_prompt` waterfall, `turn.before_llm` waterfall for smart model/tool routing, `turn.before_tool` bail for policy/budget gates, `turn.after_tool` waterfall for sanitization, `turn.after_turn` emit).
3. **Four-Wire Native LLM Router (`core/llm/`)**
   - Fernet-encrypted `EndpointStore` and ordered `FailoverRouter` across `anthropic`, `openai_chat`, `openai_responses`, and `gemini`, extensible via `register_wire_adapter()`.
4. **Reversible Plugin Microkernel & Portable Sandbox (`core/kernel/`)**
   - `ServiceKernel` (`mount` / `unmount` / `reload` with LIFO disposer rollback, reactive `inject()`, `emit()`, `bail()`, `waterfall()`).
   - Automatic OS sandbox selection (`DEIFY_PLUGIN_SANDBOX_MODE=auto`): enforces Linux `bubblewrap + libseccomp` on capable Linux hosts and falls back cleanly to scrubbed `portable_subprocess` on macOS, Windows, BSD, or nested containers.
   - **Only Bubblewrap isolates.** The `portable_subprocess` / `container_subprocess` fallbacks (and the Docker deploy's default) run plugins as the server user with access to `DEIFY_DATA_ROOT`, including the master key. In those modes only trusted bundled plugins should be installed; Creator Mode (agent-written plugins) refuses to test or mount anything, and the `terminal` tool is offered to owners only.
5. **Minimal 3-View Adaptive Frontend + Optional Go Host Broker (`frontend/`, `broker/`)**
   - **3 Core Views**: `LoginView`, `WorkspaceView` (conversation stream, toggleable `Files` drawer, dynamic plugin tabs & side panels), and `AdminView` (`Providers`, `Plugins & Secrets`, `Usage & Audit`), styled via CSS custom properties (`--dh-bg`, `--dh-surface`, `--dh-ink`, `--dh-accent`).
   - **Optional `broker/`**: Static Go 1.22+ daemon enforcing `SO_PEERCRED`, Tier 0/1/2 policy, and out-of-band WebAuthn + TOTP hardware approval on a separate `APPROVE_DOMAIN`.

## Quickstart (Any OS — Linux, macOS, WSL/Windows)

```bash
pip install -e ".[dev]"
python -m core doctor
python -m core user create --username admin --role owner
python -m core serve --host 127.0.0.1 --port 8000
```

## Bundled Reference Addons (`plugins/`)

Core runs with **zero plugins mounted by default**. Optional isolated addons in `plugins/` can be installed from `Settings -> Plugins & Secrets` or via `python -m core plugin install <name>`:

- `plugins/vps-ops`: Dynamically mounts the `VPS Ops` workspace tab and Tier 0 broker telemetry tool.
- `plugins/mcp-client`: Streamable HTTP MCP client with SHA-256 `tools/list` schema pinning (blocks post-approval rug pulls).
- `plugins/channel-telegram`: Webhook-authenticated Telegram adapter (`PLUGIN_TELEGRAM_BOT_TOKEN`).
- `plugins/remote-ssh`: Explicit-argv SSH execution manager (`PLUGIN_SSH_TARGETS`).

## Verification

```bash
./scripts/check.sh --all
```
