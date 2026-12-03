#!/bin/bash
# Standalone verification suite for Deified Hermes Core v1.0.
# Verifies zero external legacy imports, Python Core tests, Go Host Broker race tests, and React 3-View Shell.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

RUN_PYTHON=0
RUN_BROKER=0
RUN_FRONTEND=0
RUN_HYGIENE=0

if [ "$#" -eq 0 ]; then
  RUN_PYTHON=1
  RUN_BROKER=1
  RUN_FRONTEND=1
  RUN_HYGIENE=1
else
  for arg in "$@"; do
    case "$arg" in
      --all) RUN_PYTHON=1; RUN_BROKER=1; RUN_FRONTEND=1; RUN_HYGIENE=1 ;;
      --python) RUN_PYTHON=1 ;;
      --broker) RUN_BROKER=1 ;;
      --frontend) RUN_FRONTEND=1 ;;
      --hygiene) RUN_HYGIENE=1 ;;
      *) echo "Unknown flag: $arg" >&2; exit 2 ;;
    esac
  done
fi

step() {
  printf '\n==> [core_check] %s\n' "$1"
}

run_hygiene() {
  step "Standalone Core isolation & secret hygiene check"
  if grep -rnE --exclude-dir=node_modules --exclude-dir=.git \
    "BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY" core broker frontend deploy plugins 2>/dev/null; then
    echo "ERROR: Private key material detected!" >&2
    exit 1
  fi
  if grep -rnE "^(from|import) (agent|tools|hermes_cli|gateway|cron|persistence|providers|hermes_platform)\b" core/ 2>/dev/null; then
    echo "ERROR: Legacy upstream import detected inside core/!" >&2
    exit 1
  fi
  echo "Hygiene & zero-legacy-import check OK."
}

run_python() {
  step "Python Core verification (tests/)"
  if [ -n "${DEIFY_PYTHON:-}" ] && [ -x "${DEIFY_PYTHON}" ]; then
    PYTHONPATH="$REPO_ROOT" TZ=UTC LANG=C.UTF-8 PYTHONHASHSEED=0 "${DEIFY_PYTHON}" -m pytest -q tests
  elif [ -x "$REPO_ROOT/.venv/bin/python" ]; then
    PYTHONPATH="$REPO_ROOT" TZ=UTC LANG=C.UTF-8 PYTHONHASHSEED=0 "$REPO_ROOT/.venv/bin/python" -m pytest -q tests
  else
    PYTHONPATH="$REPO_ROOT" TZ=UTC LANG=C.UTF-8 PYTHONHASHSEED=0 python3 -m pytest -q tests
  fi
}

run_broker() {
  step "Go Host Broker race verification (broker/)"
  (cd broker && go vet ./... && go test -race -count=1 ./...)
}

run_frontend() {
  step "Minimal 3-View React Shell verification (frontend/)"
  (cd frontend && npm run typecheck && npm run test && npm run build)
}

[ "$RUN_HYGIENE" -eq 1 ] && run_hygiene
[ "$RUN_PYTHON" -eq 1 ] && run_python
[ "$RUN_BROKER" -eq 1 ] && run_broker
[ "$RUN_FRONTEND" -eq 1 ] && run_frontend

printf '\n==> [core_check] ALL CHECKS PASSED.\n'
