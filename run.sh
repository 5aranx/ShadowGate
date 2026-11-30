#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [[ "${1:-}" == "--check" ]]; then
  uv sync --extra dev
  uv run ruff check src tests
  uv run mypy
  uv run pytest -q
  exit 0
fi

# Operator tokens, highest precedence first:
#   1. SHADOWGATE_API_TOKENS_JSON or SHADOWGATE_API_TOKENS already set in the shell
#      (an empty value is respected and makes the server refuse to start);
#   2. either name defined in ./.env, which the server reads itself;
#   3. the public development map below -- loopback use only.
dev_tokens='{"admin-token":"admin","op-token":"operator","view-token":"viewer"}'

# Names are matched case-insensitively, as the server's settings loader does.
tokens_configured() {
  env | grep -Eqi '^SHADOWGATE_API_TOKENS(_JSON)?=' && return 0
  [[ -f .env ]] && grep -Eqi \
    '^[[:space:]]*(export[[:space:]]+)?SHADOWGATE_API_TOKENS(_JSON)?[[:space:]]*=' .env
}

uv sync --extra dev
echo "ShadowGate on http://127.0.0.1:8080  (dashboard: /ui)"
if tokens_configured; then
  echo "operator tokens: from the environment or .env"
else
  export SHADOWGATE_API_TOKENS_JSON="$dev_tokens"
  echo "operator tokens: development defaults admin-token / op-token / view-token"
fi
echo "stop with Ctrl-C"
exec uv run uvicorn --factory shadowgate.server.app:create_app --host 127.0.0.1 --port 8080
