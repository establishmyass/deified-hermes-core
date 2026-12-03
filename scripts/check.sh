#!/usr/bin/env bash
# Everything CI checks, runnable locally: ./scripts/check.sh
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$1"; }

step "rust: fmt, clippy, test"
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

step "go: vet, test, build"
(cd plugins/web && test -z "$(gofmt -l .)" && go vet ./... && go test ./... && go build -o hermes-web .)

step "ui: install, typecheck, build"
(cd plugins/web/ui && npm ci --no-audit --no-fund && npm run build)

step "e2e: core starts and handshakes every plugin"
cargo build --workspace
ws=$(mktemp -d)
trap 'rm -rf "$ws"' EXIT
git init -q "$ws/repo"
sed "s|^workspace = .*|workspace = \"$ws/repo\"|" hermes.example.toml > "$ws/hermes.toml"
./target/debug/hermesd --check --config "$ws/hermes.toml" plugins

step "browser: password and 2FA sign-in, streamed turn with a tool, interrupt (Playwright)"
(cd plugins/web/ui && npx playwright install chromium-headless-shell && npx playwright test)

printf '\nall checks passed\n'
