#!/usr/bin/env bash
# ShadowGate end-to-end demo, entirely on this machine:
#   HTTPS server -> 3 enrolled agents -> a runbook run -> verified audit log -> tamper check.
# Everything lives in a temporary directory that is removed on exit. Needs curl and jq.
set -euo pipefail

for tool in curl jq; do
  command -v "$tool" >/dev/null || { echo "demo needs $tool" >&2; exit 2; }
done
REPO=$(cd "$(dirname "$0")/.." && pwd)
SG=(uv run --project "$REPO" --frozen -q shadowgate)
WORK=$(mktemp -d)
PIDS=()
cleanup() {
  for pid in "${PIDS[@]}"; do kill -TERM "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT
cd "$WORK"

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
random() { python3 -c 'import secrets; print(secrets.token_urlsafe(24))'; }
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
BASE="https://localhost:$PORT"

ADMIN=$(random); OPERATOR=$(random); VIEWER=$(random)  # fresh per run, never printed
export SHADOWGATE_API_TOKENS_JSON="{\"$ADMIN\":\"admin\",\"$OPERATOR\":\"operator\",\"$VIEWER\":\"viewer\"}"
api() {  # api TOKEN METHOD PATH [JSON]
  curl -sf --cacert tls/ca.crt -X "$2" "$BASE$3" -H "Authorization: Bearer $1" \
       -H 'Content-Type: application/json' ${4:+-d "$4"}
}

step "1. Create a private CA and server certificate"
"${SG[@]}" tls init --dir tls >/dev/null
ls -l tls | awk 'NR>1 {print "   " $1, $NF}'

step "2. Start the server over HTTPS on port $PORT"
"${SG[@]}" server --port "$PORT" --tls-cert tls/server.crt --tls-key tls/server.key \
  >server.log 2>&1 &
PIDS+=($!)
for _ in $(seq 100); do curl -sf --cacert tls/ca.crt "$BASE/healthz" >/dev/null && break; sleep 0.1; done
curl -sf --cacert tls/ca.crt "$BASE/healthz" | jq -c .

step "3. Enroll three agents (one-time tokens via stdin; credentials saved mode 600)"
for agent in web-1 web-2 db-1; do
  api "$ADMIN" POST /tokens "{\"agent_id\":\"$agent\"}" | jq -r .token |
    "${SG[@]}" agent enroll --server "$BASE" --ca-file tls/ca.crt --agent-id "$agent" \
      --tags linux --config "$agent.json"
  "${SG[@]}" agent run --config "$agent.json" --poll-interval 0.2 >"$agent.log" 2>&1 &
  PIDS+=($!)
done
api "$VIEWER" GET /agents | jq -c '[.agents[].id]'

step "4. Register the example runbook and run it on every 'linux' agent"
uv run --project "$REPO" --frozen -q python -c \
  'import json,sys,yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1]))))' \
  "$REPO/examples/runbooks/disk-health-audit.yaml" >runbook.json
api "$ADMIN" POST /runbooks "$(cat runbook.json)" | jq -c .
RUN=$(api "$OPERATOR" POST /runs '{"runbook":"disk-health-audit"}' | jq -r .run_id)
for _ in $(seq 100); do
  STATUS=$(api "$VIEWER" GET "/runs/$RUN" | jq -r .status)
  [[ "$STATUS" != running ]] && break
  sleep 0.2
done
api "$VIEWER" GET "/runs/$RUN" | jq -c '{status, steps}'
[[ "$STATUS" == done ]] || { echo "run did not finish: $STATUS" >&2; exit 1; }

step "5. Verify the audit log"
api "$VIEWER" GET '/audit?verify=true' | jq -c '.verification'
api "$VIEWER" GET /audit | jq -r '.entries | group_by(.event) | map("   \(.[0].event): \(length)") | .[]'

step "6. Tamper check: cut the newest audit entry and verify again"
AUDIT=$(python3 -c 'import os; print(os.environ.get("SHADOWGATE_AUDIT_LOG_PATH", ".shadowgate/audit.log"))')
sed -i '$ d' "$AUDIT"
api "$VIEWER" GET '/audit?verify=true' | jq -c '.verification | {ok, error}'

step "Done. All state was in $WORK and is removed now."
