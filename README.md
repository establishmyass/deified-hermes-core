# Deified Hermes

An adaptable foundation for AI agents. Plugins, styling and customization turn it into
vertical products. V1 targets code development through a web UI.

- Design: [docs/DESIGN.md](docs/DESIGN.md)
- Plugin protocol and manifest: [docs/PROTOCOL.md](docs/PROTOCOL.md)

Status: **M0**, a walking skeleton. The core starts plugins and handshakes with them;
there is no agent loop yet.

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
./target/debug/hermesd plugins
# open http://127.0.0.1:7878, Ctrl-C to stop
```
