# Deified Hermes

An adaptable foundation for AI agents. Plugins, styling and customization turn it into
vertical products. V1 targets code development through a web UI.

- Design: [docs/DESIGN.md](docs/DESIGN.md)
- Plugin protocol and manifest: [docs/PROTOCOL.md](docs/PROTOCOL.md)

Status: **M3**. The core runs full agent turns: event log, model router (any
OpenAI-compatible server), MCP tools, interrupts. Every plugin runs in a bubblewrap sandbox
built from its manifest. The code-tools plugin reads, writes, edits and searches files and
runs commands in the workspace. The owner signs in to the web UI with a password and an
optional authenticator-app code, then chats with streamed answers and tool results, and
can stop a turn.

## Layout

| Path | What | Language |
|---|---|---|
| `core/` | `hermesd`, the core daemon | Rust |
| `plugins/code-tools/` | Code tools, as an MCP server | Rust |
| `plugins/web/` | Web channel (`hermes-web`) | Go |
| `plugins/web/ui/` | Browser UI | TypeScript + React |

## Run

Needs Rust (stable), Go 1.25+, Node 24+, Linux with bubblewrap (`bwrap`) and unprivileged
user namespaces. On Ubuntu 24.04+ that means
`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.

```bash
./scripts/check.sh          # build and test everything, as CI does (downloads Chromium once)
cp hermes.example.toml hermes.toml   # set your model server and workspace (a git repo)
./target/debug/hermesd plugins
```

Then set up the owner:

1. Open http://localhost:7878. The web channel answers only at the `origin` in
   `hermes.toml`, so use `localhost`, not `127.0.0.1`.
2. Enter the setup code that hermesd printed on its first start, and choose a password of
   at least 12 characters.
3. Optional: to also ask for a code from an authenticator app at each sign-in, open
   **Account**, choose **Set up 2FA**, and scan the QR code.

Press Ctrl-C to stop hermesd.

If you lose the password or the authenticator, stop hermesd, run
`sqlite3 .hermes/hermes.db 'DELETE FROM owner'` (the database is in your `data_dir`), and
start hermesd again. It signs out every browser and prints a new setup code. Your sessions
stay.

The web channel serves plain HTTP on `127.0.0.1`. Before you open it from another machine,
put it behind HTTPS, because the password would otherwise cross the network unencrypted.

To run the UI from `npm run dev`, set `origin = "http://localhost:5173"` under
`[identity]` in `hermes.toml`.

Try a real turn against a local OpenAI-compatible model, from the core (prints the
events live) or through the browser (prints the transcript and saves a screenshot):

```bash
HERMES_LIVE_URL=http://127.0.0.1:8080/v1 HERMES_LIVE_MODEL=inkblot-2-mini \
  cargo test -p hermes-core --test turn live -- --ignored --nocapture
(cd plugins/web/ui && HERMES_LIVE_URL=http://127.0.0.1:8080/v1 npx playwright test -g live)
```

Or let it fix a failing test in a throwaway repo, through the sandboxed code tools:

```bash
HERMES_LIVE_URL=http://127.0.0.1:8080/v1 HERMES_LIVE_MODEL=inkblot-2-mini \
  cargo test -p hermes-code-tools --test sandbox live -- --ignored --nocapture
```
