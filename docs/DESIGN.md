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
      │  HTTPS + WebSocket
 ┌────▼─────────────┐
 │ web channel (Go) │  channel plugin: serves the UI, handles login, relays events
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

- **Identity**: V1 has one owner. Login is by passkey, with a recovery code. Sessions
  are bound to channels.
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

Each plugin gets its own process with:
- bubblewrap (namespaces) and landlock (filesystem access);
- seccomp (system call filtering);
- no network unless declared;
- secrets injected per plugin, never the master key.

If isolation isn't available, the core refuses to start untrusted plugins. It never
silently falls back to running them unisolated.

## 5. V1 vertical: code development

- A **workspace** is a git repository directory.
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
| M3 | Go web channel + UI, passkey login | Owner codes through the browser end to end |

V1 = M0–M3. After V1: approval prompts, spending limits and usage view, then a week
of real daily use.

## 7. Decided

- Frontend: React.
- Repo: fresh orphan branch `rewrite`; the old code stays in `main`'s history.
- V1 uses MCP tools only; skills come later.
