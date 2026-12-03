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

1. The core spawns the plugin's `command` in its sandbox (see [Manifest](#manifest-plugintoml)),
   from the plugin's directory, with a cleared environment: only `PATH` and the declared
   secrets that are set in hermesd's environment.
2. The core sends `initialize` and the plugin replies.
3. The core sends the `initialized` notification. For MCP this is
   `notifications/initialized`.
4. To stop the plugin, the core closes the plugin's stdin. The plugin must exit within
   5 s or it is killed.

When the core stops waiting for a request it sent (a timeout, or an interrupted turn), it
sends MCP's `notifications/cancelled` `{requestId}` to every kind of plugin. The plugin should
stop that work; a late reply is ignored.

### `initialize` (core → plugin, `hermes/0`)

```json
{"jsonrpc":"2.0","id":1,"method":"initialize",
 "params":{"protocolVersion":"hermes/0","pluginId":"hermes.web","config":{"listen":"127.0.0.1:7878"},"origin":"http://localhost:7878"}}
```

`config` is the manifest's `[config]` table. `origin` is `[identity] origin` from
`hermes.toml`, the address where the owner opens the UI. The web channel serves only requests
whose `Host` is that origin's host, which turns away DNS-rebinding pages, and answers any
other host with 421 and a link to the origin. The reply must echo the protocol version
and the plugin's kind:

```json
{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"hermes/0","kind":"channel","info":{"name":"hermes-web","version":"0.1.0"}}}
```

If the plugin can't start, for example because its port is taken, it replies with a
JSON-RPC `error`, and the core treats the plugin as failed.

## Channel methods (channel → core)

Every method except `identity.status`, `identity.setup`, `identity.login` and
`identity.logout` takes a `token` param: a login token from `identity.setup` or
`identity.login`. The call acts as the token's user and sees only that user's sessions.
A missing, unknown or expired token fails with error code `-32001`.

| Method | Params | Result |
|---|---|---|
| `session.create` | `{token, workspaceId}`: V1 has one workspace, `"default"`; other ids are rejected | `{sessionId}` |
| `session.list` | `{token, workspaceId}` | `{sessions:[{sessionId, createdAt}]}` |
| `turn.submit` | `{token, sessionId, input:{text}}` | `{turnId}` |
| `turn.interrupt` | `{token, turnId}` | `{}` |
| `events.subscribe` | `{token, sessionId, afterSeq}` | `{events, expiresAt}`: the stored events after `afterSeq`; live ones follow as `event` notifications |

### Identity methods

The core owns identity. The owner signs in with a password and, once they turn it on, a
6-digit code from an authenticator app (TOTP, RFC 6238).

| Method | Params | Result |
|---|---|---|
| `identity.status` | `{token?}` | `{needsSetup, totpEnabled, authenticated}` |
| `identity.setup` | `{setupCode, password}` | `{token, expiresAt}` |
| `identity.login` | `{password, totp?}` | `{token, expiresAt}` |
| `identity.logout` | `{token}` | `{}` |
| `identity.totp.begin` | `{token}` | `{secret, uri}` |
| `identity.totp.enable` | `{token, password, code}` | `{}` |
| `identity.totp.disable` | `{token, password, code}` | `{}` |

- While the owner has no password, hermesd prints a one-time setup code to stderr at
  startup. `identity.setup` needs that code and a password of at least 12 characters.
  It retires the code and logs the owner in. The core stores the password as an argon2id hash.
- With 2FA on, `identity.login` needs `totp`, the code the app shows. Without it the call
  fails with `-32002` before the password is checked. The channel then asks for the code.
- `identity.totp.begin` returns a new base32 `secret` and its
  `otpauth://totp/Deified%20Hermes:owner?secret=…&issuer=Deified%20Hermes` URI for a QR
  code. Nothing changes until `identity.totp.enable` confirms that secret with the password
  and a code from it. `identity.totp.disable` takes the password and a current code. A
  stolen token alone can't change 2FA.
- Codes use HMAC-SHA-1, 6 digits and 30-second steps. The core accepts the code of the
  current step and of the steps on either side. Each code works once: after a code is
  accepted, codes of its step and of earlier steps fail.
- A wrong setup code, password or 2FA code fails with `-32001`, the same code as a bad
  token. With 2FA on, a wrong password and a wrong code get the same message.
- After 5 such failures within a minute, every check fails with `-32001` and a message
  that says how many seconds to wait. The limit is held in memory and counts failures from
  all clients together.
- A login token is 256 random bits. The core stores only its SHA-256 hash. It expires
  after 7 days or at `identity.logout`. `expiresAt` is in Unix milliseconds.

### `event` notification (core → channel)

```json
{"jsonrpc":"2.0","method":"event","params":{"sessionId":"…","turnId":"…","seq":42,"type":"tool.result","data":{…},"at":1796292288000}}
```

`seq` is the event-log sequence number. A channel that reconnects resubscribes with
the last `seq` it saw. The stored events come in the `events.subscribe` reply. Live events
can arrive before that reply, so hold them until the reply's events are out, and skip any
`seq` already seen. `expiresAt` is when the token's login ends; a channel ends the stream
then, and at `identity.logout`. Delta events are streamed live but never stored, so they
have `"seq": null` and are not replayed; the `message.completed` that follows carries the
full text.

| Type | Stored | `data` |
|---|---|---|
| `turn.started` | yes | `{input:{text}}` |
| `reasoning.delta` | no | `{text}`: a piece of the model's reasoning |
| `message.delta` | no | `{text}`: a piece of the answer |
| `message.completed` | yes | `{text, reasoning, toolCalls:[{id,name,arguments}], model, usage:{input,output}}` |
| `tool.result` | yes | `{callId, name, content, isError}` |
| `turn.completed` | yes | `{usage:{input,output}}`: totals for the turn |
| `turn.failed` | yes | `{error}` |
| `turn.interrupted` | yes | `{}` |

A session runs one turn at a time: `turn.submit` fails while one is running.
A turn still running when hermesd stops gets its `turn.interrupted` when hermesd next starts.
`turn.interrupt` stops it at once; tool calls it left unanswered are answered with a
placeholder the next time the transcript is sent to a model. A tool call in flight is
cancelled as above: code-tools kills a running `run_command` and its process group within
about 10 ms. What already happened stays done: a file already written, or output a command
already produced. A process the command moved out of its group (`setsid`) lives on, inside
the sandbox, until the plugin stops. A third-party MCP server may ignore the cancel.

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
command = ["./hermes-web"]   # a path containing '/' resolves from the plugin dir; otherwise from PATH.
                             # Arguments may use $WORKSPACE, like fs paths.

[capabilities]               # everything is denied unless listed here
fs = [{ path = "$WORKSPACE", access = "rw" }]   # absolute, or under $WORKSPACE; access r | rw; must exist
network = ["listen:127.0.0.1:7878"]             # listen:<host>:<port> | connect:<host>[:<port>]
exec = false                                    # may spawn subprocesses
secrets = []                                    # UPPER_SNAKE_CASE names, injected as env vars

[config]                     # free-form; passed in `initialize`
listen = "127.0.0.1:7878"
```

Unknown keys are rejected. `$WORKSPACE` is hermes.toml's `workspace`; a plugin that uses it
won't start without one.

The core runs each plugin under bubblewrap and enforces the capabilities like this
(details in [DESIGN.md](DESIGN.md#isolation-linux-v1)):

| Capability | Enforced as |
|---|---|
| `fs` | Each path is mounted at the same place, read-only (`r`) or writable (`rw`). Grants apply in order, so a later one overrides an earlier one beneath it. Nothing else of the host's files is visible except read-only system directories (`/usr`, `/lib`…). |
| `network` | Any entry gives the plugin the host's network. With none, it has its own network namespace with only a loopback. Hosts and ports are **not** filtered. |
| `exec` | **Not enforced**: any plugin can start processes inside its sandbox. Needs seccomp; after V1. |
| `secrets` | Passed as environment variables if set in hermesd's environment; nothing else is. |

The plugin's own directory and its command binary are always read-only, even inside an `rw`
grant. If bubblewrap is missing or can't create the sandbox, the plugin does not start.
