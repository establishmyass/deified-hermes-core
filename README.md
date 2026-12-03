# Deified Hermes

An adaptable foundation for AI agents. Plugins, styling and customization turn it into
vertical products. V1 targets code development through a web UI.

- Design: [docs/DESIGN.md](docs/DESIGN.md)
- Plugin protocol and manifest: [docs/PROTOCOL.md](docs/PROTOCOL.md)

Status: **M1**. The core runs full agent turns: event log, model router (any
OpenAI-compatible server), MCP tools, interrupts. The web UI can't drive turns until M3.

## Layout

| Path | What | Language |
|---|---|---|
| `core/` | `hermesd`, the core daemon | Rust |
| `plugins/code-tools/` | Code tools, as an MCP server | Rust |
| `plugins/web/` | Web channel (`hermes-web`) | Go |
| `plugins/web/ui/` | Browser UI | TypeScript + React |

## Run

Needs Rust (stable), Go 1.24+, Node 24+, Linux.

```bash
./scripts/check.sh          # build and test everything, as CI does
cp hermes.example.toml hermes.toml   # point it at your model server
./target/debug/hermesd plugins
# open http://127.0.0.1:7878, Ctrl-C to stop
```

Try a real turn against a local OpenAI-compatible model (prints the events live):

```bash
HERMES_LIVE_URL=http://127.0.0.1:8080/v1 HERMES_LIVE_MODEL=inkblot-2-mini \
  cargo test -p hermes-core --test turn live -- --ignored --nocapture
```
