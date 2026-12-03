# Plugin protocol (draft, `hermes/0`)

Every plugin is a child process that the core starts. They talk over the plugin's
stdin and stdout: one JSON-RPC 2.0 message per line, UTF-8, with no embedded newlines.
stderr is the plugin's log and the core passes it through. The pipe is the credential,
so there is no socket and no token.

| Plugin kind | Speaks | Notes |
|---|---|---|
| `tool` | MCP (stdio transport, `2025-06-18`) | Any MCP server works unchanged |
| `channel` | `hermes/0` (this document) | Surfaces: web, messaging, API… |
| `hook` | `hermes/0` (this document) | Joins the agent loop at fixed points |

## Lifecycle (all kinds)

1. The core spawns the plugin's `command` from its directory, with a cleared
   environment: only `PATH` and the secrets the plugin declared.
2. The core sends `initialize` and the plugin replies.
3. The core sends the `initialized` notification. For MCP this is
   `notifications/initialized`.
4. To stop the plugin, the core closes the plugin's stdin. The plugin must exit within
   5 s or it is killed.

### `initialize` (core → plugin, `hermes/0`)

```json
{"jsonrpc":"2.0","id":1,"method":"initialize",
 "params":{"protocolVersion":"hermes/0","pluginId":"hermes.web","config":{"listen":"127.0.0.1:7878"}}}
```

`config` is the manifest's `[config]` table. The reply must echo the protocol version
and the plugin's kind:

```json
{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"hermes/0","kind":"channel","info":{"name":"hermes-web","version":"0.1.0"}}}
```

If the plugin can't start, for example because its port is taken, it replies with a
JSON-RPC `error`, and the core treats the plugin as failed.

## Channel methods (channel → core)

Planned for M1/M3. Everything is scoped to the authenticated actor.

| Method | Params | Result |
|---|---|---|
| `session.create` | `{workspaceId}` | `{sessionId}` |
| `session.list` | `{workspaceId}` | `{sessions:[…]}` |
| `turn.submit` | `{sessionId, input:{text}}` | `{turnId}` |
| `turn.interrupt` | `{turnId}` | `{}` |
| `events.subscribe` | `{sessionId, afterSeq}` | `{}`, then `event` notifications |
| `identity.*` | passkey begin/finish, with opaque WebAuthn JSON | defined in M3 |

### `event` notification (core → channel)

```json
{"jsonrpc":"2.0","method":"event","params":{"sessionId":"…","seq":42,"type":"message.delta","data":{"text":"Hel"}}}
```

Event types: `turn.started`, `message.delta`, `message.completed`, `tool.call`,
`tool.result`, `turn.completed`, `turn.failed`, `turn.interrupted`.

`seq` is the event-log sequence number. A channel that reconnects resubscribes with
the last `seq` it saw.

## Hook methods (core → hook)

Planned after V1.

| Method | Kind | Result |
|---|---|---|
| `hook.beforeModel` | request | `{request}`, possibly modified |
| `hook.beforeTool` | request | `{allow: bool, reason?}` |
| `hook.afterTool` | request | `{result}`, possibly modified |
| `hook.afterTurn` | notification | — |

## Manifest (`plugin.toml`)

```toml
id = "hermes.web"            # lowercase, digits, '.', '-'; 2–64 chars; unique
version = "0.1.0"
kind = "channel"             # tool | channel | hook
command = ["./hermes-web"]   # a path containing '/' resolves from the plugin dir; otherwise from PATH

[capabilities]               # everything is denied unless listed here
fs = [{ path = "$WORKSPACE", access = "rw" }]   # absolute, or under $WORKSPACE; access r | rw
network = ["listen:127.0.0.1:7878"]             # listen:<host>:<port> | connect:<host>[:<port>]
exec = false                                    # may spawn subprocesses
secrets = []                                    # UPPER_SNAKE_CASE names, injected as env vars

[config]                     # free-form; passed in `initialize`
listen = "127.0.0.1:7878"
```

Unknown keys are rejected. Capabilities are parsed and validated now; the sandbox
enforces them from M2.
