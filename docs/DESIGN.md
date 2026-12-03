# Deified Hermes — Design (V1 draft)

Status: draft for iteration, 2026-12-03. Replaces the old v1.0.0 design entirely.

## 1. Vision

A foundation for AI agents. Plugins, styling and customization turn it into vertical
products: code development, cross-border e-commerce, red/blue team security, VPS/VM
operations, personal assistant, finance, legal.

The core value is **adaptability**. We don't control which model is best this month, and
the way people interact with AI will change. The foundation must absorb both without
being rewritten.

## 2. Principles

1. **The core holds only what won't change**: identity, capabilities/policy, an event
   log, and the agent loop (input → model → tools → output). Nothing else.
2. **The core has no interface of its own.** Every surface (web, messaging, voice, API,
   agent-to-agent) is a channel plugin.
3. **Models are chosen by capability, not by vendor.** Callers ask for `fast`,
   `reasoning`, `vision` or `long-context`; config maps those to concrete models.
4. **Plugins talk to the core over a protocol, not by importing its code.** They run as
   separate processes, in any language, isolated by default, compatible with MCP.
5. **A vertical is a packaged setup, not a fork**: plugins + prompts/skills + policy +
   styling + model preferences, shipped as one package.
6. **The core enforces security, and the docs state it honestly.** Plugins declare
   capabilities and the core grants or denies them. We never claim isolation the
   platform can't provide. Risky actions go through an approval policy.
7. **Prove the core with one vertical first.** V1 = core + code development, end to end.

## 3. V1 scope

| In V1 | Not until V2 or later |
|---|---|
| Single user (the owner, as tester) | Multiple users, teams, roles |
| Web channel only | Telegram, voice, API, other channels |
| Code-development vertical | Every other vertical |
| Linux host | macOS/Windows isolation |
| Anthropic + OpenAI-compatible providers | Other provider adapters |
| MCP tools only | Skills (MCP prompts/resources) |
| No approval prompts or budgets | Approval prompts, spending limits, usage view |

The data model still carries `user_id` and `workspace_id` everywhere, so V2's
multi-user support needs no migration.

## 4. Architecture

```
 Browser (TS UI)
      │  HTTP: JSON POST + Server-Sent Events
 ┌────▼─────────────┐
 │ web channel (Go) │  channel plugin: serves the UI, relays calls and events
 └────┬─────────────┘
      │  plugin protocol (JSON-RPC over stdio)
 ┌────▼──────────────────────────────────────────────┐
 │ core daemon (Rust)                                │
 │  identity · policy/capabilities · event log       │
 │  agent loop · model router · plugin supervisor    │
 └────┬───────────────────────────┬──────────────────┘
      │ MCP (stdio)               │ HTTPS
 ┌────▼──────────────────┐   ┌────▼──────────────┐
 │ tool plugins          │   │ model providers   │
 │ (sandboxed processes) │   │ (Anthropic, OAI…) │
 └───────────────────────┘   └───────────────────┘
```

### Language per part

| Part | Language | Why |
|---|---|---|
| Core daemon | Rust | Memory safety at the trust boundary; long-running; good sandbox crates (landlock, seccomp) |
| Web channel | Go | Simple, robust HTTP/WebSocket server; single static binary |
| Web UI | TypeScript + React | The browser runs nothing else; React has ready-made diff and file-tree components |
| Code tools plugin | Rust | Runs untrusted commands; shares sandbox code with the core |
| Storage | SQLite | One file, no server, enough for one user and fine for small teams |

Third-party MCP servers in any language can be mounted as tool plugins.

### Core components

- **Identity**: V1 has one owner, who signs in with a username and password. On first run
  the owner creates the account in the UI. When the web channel listens only on loopback,
  that needs nothing more; when other machines can reach it, it also needs a one-time setup
  code that hermesd prints at startup. From the UI's account panel the owner can turn on
  two-factor codes from an authenticator app (TOTP), which signs out every other browser,
  and can sign out everywhere. Turning 2FA on or off asks for the password again. After
  five failed checks within a minute, the next check waits until the oldest failure is a
  minute old. Channels pass a login token on every call; the core stores only its hash.
  Passkeys were dropped because Linux browsers have no built-in authenticator; they may
  return as an option. To reset a lost password or authenticator, stop hermesd, run
  `sqlite3 <data_dir>/hermes.db 'DELETE FROM owner'` and start it again. It signs out every
  browser and lets the owner create the account again. Sessions stay, because the owner's
  user id (`owner`) never changes; the username is only for signing in.
- **Policy**: each plugin's manifest declares its capabilities: filesystem paths,
  network egress, secrets, exec, approval-required actions. The core denies anything
  undeclared. Approval-required actions are declared now but enforced after V1.
- **Event log**: append-only. Turns, model calls, tool calls, approvals and errors are
  all recorded. It is the source of truth for history, auditing, usage/cost and replay.
- **Agent loop**: one turn per session at a time, and it can be interrupted;
  token and cost budgets come after V1. Plugins hook in at fixed points: before the
  model call, before a tool call (may veto), after a tool call, and after the turn.
- **Model router**: maps capability → ordered list of models, with failover. Provider
  adapters sit behind one trait.
- **Plugin supervisor**: starts, stops and restarts plugin processes. It applies the
  sandbox from the manifest and routes protocol messages.

### Plugin protocol

- **Tools**: MCP over stdio, the industry standard, so we don't invent our own.
- **Channels and hooks**: a small JSON-RPC protocol over the same transport. Channels
  submit input and subscribe to the event stream. Hooks answer calls at the loop's hook
  points.
- Manifest: `plugin.toml` with id, version, kind (`tool` / `channel` / `hook`), command, config,
  and capabilities.

### Isolation (Linux, V1)

The core starts every plugin under bubblewrap (`bwrap`), built from its manifest
(`core/src/sandbox.rs`). Enforced:

- **Namespaces**: new user, mount, pid, ipc, uts and cgroup namespaces, and a new network
  namespace (loopback only) unless the manifest lists a `network` grant. The plugin can't
  create further user namespaces (`--disable-userns`).
- **Privileges**: all capabilities dropped, `no_new_privs` set, its own session (no
  terminal injection), killed when hermesd dies.
- **Files**: an empty, read-only root holding only: `/usr`, `/bin`, `/sbin`, `/lib*` and
  the dynamic linker's config, read-only; a fresh `/proc`, a minimal `/dev`, and a private
  writable `/tmp` in memory; with a network grant, `/etc` files for DNS and TLS roots; each
  `fs` grant at its own path, `r` or `rw`; and last, the plugin's directory and command
  binary, read-only. Nothing else from the host: no home directories (only empty
  directories leading to a mount), no `/run`, no other `/etc`. hermesd refuses a workspace
  that holds its `data_dir`, its config file or its own binary, so no plugin sees the
  history or rewrites what hermesd runs next.
- **Environment**: `PATH` and the plugin's declared secrets only.
- **Fail closed**: if bubblewrap is missing or can't create the sandbox (for example, when
  unprivileged user namespaces are disabled), the core refuses to start the plugin and
  reports bubblewrap's error. It never falls back to running it unsandboxed.

Not enforced in V1:

- **Per-host network filtering.** Any `network` grant gives the plugin the host's whole
  network, including services listening on the host's loopback.
- **`exec`.** Every plugin can start processes inside its sandbox. Blocking that needs
  seccomp.
- **Landlock and seccomp.** Neither is used yet, so the plugin can make any system call an
  unprivileged process can. A kernel bug can break out of the sandbox.
- **Resource limits.** No CPU, memory, process count or `/tmp` size limits.
- **Nested git repositories.** Only the workspace's own `.git` is read-only. A repository
  the agent creates inside the workspace (`git init sub`) can carry config, such as
  `core.fsmonitor`, that runs on the host when the owner runs git in it, or when an editor
  that scans nested repositories does.

The code-tools plugin gets the workspace read-write and its `.git` read-only, because hooks
or config written there would run outside the sandbox the next time the owner uses git.
Don't make the hermes checkout the workspace: the agent could rewrite programs the owner
later runs outside the sandbox. hermesd refuses it only when the checkout holds the running
hermesd or the config file. Commands the plugin runs see only what is under `/usr` and
friends: a toolchain installed elsewhere (say `~/.cargo`) needs an `fs` grant.

## 5. V1 vertical: code development

- A **workspace** is a git repository directory, `workspace` in hermes.toml. V1 has one, with
  id `default`.
- **Tools**: read, write and edit files; search; run commands in the sandbox; git
  status, diff and commit.
- **Safety in V1** comes from the sandbox alone. Approval prompts come later.
- **Web UI**: chat stream, file tree, diff view.

## 6. Milestones

| # | Deliverable | Done when |
|---|---|---|
| M0 | Protocol + manifest spec, repo skeleton | Spec reviewed; core, channel and plugin build in CI |
| M1 | Core: event log, agent loop, router with one provider | A test channel runs a full turn with a fake tool |
| M2 | Plugin supervisor + sandboxed code-tools plugin | The agent edits a file and runs tests in a sandboxed repo |
| M3 | Go web channel + UI, username and password login with optional 2FA | Owner codes through the browser end to end |

V1 = M0–M3. After V1: approval prompts, spending limits and usage view, then a week
of real daily use.

## 7. Decided

- Frontend: React.
- Repo: fresh orphan branch `rewrite`; the old code stays in `main`'s history.
- V1 uses MCP tools only; skills come later.
- The browser talks to the web channel over JSON POST and Server-Sent Events, not a
  WebSocket. Events flow one way, and `EventSource` reconnects by itself and resumes
  after the last `seq` it received. A stream ends when its login does (logout, signing out
  everywhere, 2FA turned on from another login, or expiry), and the reconnect then finds
  the browser signed out.
- The core owns identity: the account, 2FA, logins, and the user behind each call. A
  channel relays the username, password and codes and holds the token. The web channel keeps the
  token in an HttpOnly, SameSite=Strict cookie.
